//! FFI for generating an RP pairing file on-device.
//!
//! The caller owns the whole networking dance. It opens the listening socket,
//! advertises the `_remotepairing-pairable-host._tcp` Bonjour service, waits
//! for the device to connect, and hands the accepted socket's file descriptor
//! to `pairable_host_handshake`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::os::fd::FromRawFd;
use std::ptr::null_mut;

use idevice::IdeviceError;
use idevice::remote_pairing::{PairableHost, PairableHostInfo, RpPairingFile, RpPairingSocket};

use crate::rp_pairing_file::RpPairingFileHandle;
use crate::{IdeviceFfiError, ffi_err, run_sync_local};

/// Called when the device issues a setup PIN, so the caller can surface it to the
/// user. May be NULL.
pub type PairableHostPinCb = Option<extern "C" fn(pin: *const c_char, ctx: *mut c_void)>;

/// Opaque handle holding the freshly generated host identity between
/// `pairable_host_new` and `pairable_host_handshake`.
pub struct PairableHostHandle {
    pairing_file: RpPairingFile,
    host_info: PairableHostInfo,
}

/// Wrapper so the raw PIN-callback context pointer can cross the async boundary.
/// The caller keeps it valid for the blocking duration of the handshake.
struct PinCtx(*mut c_void);
unsafe impl Send for PinCtx {}

/// Generates a fresh host identity and returns everything the caller needs to
/// advertise the Bonjour service.
///
/// # Arguments
/// * `name` - human-readable name shown on the device.
/// * `model` - hardware model shown on the device. iOS treats the host as a
///   computer, so this should be a Mac identifier.
/// * `out_handle` - receives the host handle; pass it to `pairable_host_handshake`
///   and free it with `pairable_host_free`.
/// * `out_service_id` - receives the Bonjour service instance name. Free with
///   `idevice_string_free`.
/// * `out_txt_data`/`out_txt_len` - receive an XML plist dictionary of the TXT
///   records to publish. Free with `idevice_data_free`.
///
/// A fresh identity is generated on every call; AltStore does not persist it, so
/// each pairing presents the device with a new host.
///
/// # Returns
/// An IdeviceFfiError on error, null on success.
///
/// # Safety
/// `name`/`model` must be valid null-terminated C strings. All out-pointers must
/// be valid and non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pairable_host_new(
    name: *const c_char,
    model: *const c_char,
    out_handle: *mut *mut PairableHostHandle,
    out_service_id: *mut *mut c_char,
    out_txt_data: *mut *mut u8,
    out_txt_len: *mut usize,
) -> *mut IdeviceFfiError {
    if name.is_null()
        || model.is_null()
        || out_handle.is_null()
        || out_service_id.is_null()
        || out_txt_data.is_null()
        || out_txt_len.is_null()
    {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let (name, model) = match (
        unsafe { CStr::from_ptr(name) }.to_str(),
        unsafe { CStr::from_ptr(model) }.to_str(),
    ) {
        (Ok(name), Ok(model)) => (name, model),
        _ => return ffi_err!(IdeviceError::FfiInvalidString),
    };

    let pairing_file = RpPairingFile::generate(name);
    let host_info = PairableHostInfo::generate(name, model);
    let service_id = pairing_file.identifier.clone();

    // Serialize the TXT records as an XML plist dictionary for the caller to publish.
    let mut dict = plist::Dictionary::new();
    for (key, value) in host_info.mdns_txt_records(&service_id) {
        dict.insert(key, plist::Value::String(value));
    }
    let mut txt = Vec::new();
    if let Err(e) = plist::to_writer_xml(&mut txt, &plist::Value::Dictionary(dict)) {
        return ffi_err!(IdeviceError::InternalError(format!(
            "failed to encode TXT records: {e}"
        )));
    }

    let service_id = match CString::new(service_id) {
        Ok(s) => s,
        Err(_) => return ffi_err!(IdeviceError::FfiInvalidString),
    };

    let handle = Box::new(PairableHostHandle {
        pairing_file,
        host_info,
    });

    let len = txt.len();
    let ptr = txt.as_mut_ptr();
    std::mem::forget(txt);

    unsafe {
        *out_handle = Box::into_raw(handle);
        *out_service_id = service_id.into_raw();
        *out_txt_data = ptr;
        *out_txt_len = len;
    }
    null_mut()
}

/// Runs the pair-setup handshake against a device that has already connected to
/// `fd`, a connected TCP socket the caller owns.
///
/// Blocks the calling thread until pairing succeeds or fails.
///
/// Shutting the socket down from another thread makes this call return with a 
/// socket error, which is how the caller cancels a pairing that is in progress.
///
/// # Arguments
/// * `handle` - a host handle from `pairable_host_new`.
/// * `fd` - a connected TCP socket to the device.
/// * `pin_cb` - invoked with the setup PIN to display. May be NULL.
/// * `ctx` - opaque pointer passed back to `pin_cb`.
/// * `out_pairing_file` - on success, receives the completed pairing file. Free it
///   with `rp_pairing_file_free`; serialize it with `rp_pairing_file_to_bytes`.
///
/// # Returns
/// An IdeviceFfiError on error, null on success.
///
/// # Safety
/// `handle` must be a valid handle from `pairable_host_new`. `fd` must be a valid
/// connected socket. `out_pairing_file` must be valid and non-null. `pin_cb`/`ctx`
/// must stay valid until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pairable_host_handshake(
    handle: *mut PairableHostHandle,
    fd: i32,
    pin_cb: PairableHostPinCb,
    ctx: *mut c_void,
    out_pairing_file: *mut *mut RpPairingFileHandle,
) -> *mut IdeviceFfiError {
    if handle.is_null() || out_pairing_file.is_null() || fd == 0 {
        return ffi_err!(IdeviceError::FfiInvalidArg);
    }

    let handle = unsafe { &*handle };
    let host_info = handle.host_info.clone();
    let mut pairing_file = handle.pairing_file.clone();
    let pin_ctx = PinCtx(ctx);

    let res = run_sync_local(async move {
        // Duplicate the fd so the caller keeps ownership (mirrors idevice_from_fd).
        let dup_fd = unsafe { libc::dup(fd) };
        if dup_fd < 0 {
            return Err(IdeviceError::Socket(std::io::Error::last_os_error()));
        }
        let std_stream = unsafe { std::net::TcpStream::from_raw_fd(dup_fd) };
        std_stream.set_nonblocking(true).map_err(IdeviceError::Socket)?;
        let stream = tokio::net::TcpStream::from_std(std_stream).map_err(IdeviceError::Socket)?;

        let socket = RpPairingSocket::new_device(stream);
        let mut host = PairableHost::new(socket, host_info);
        host.accept(&mut pairing_file, move |pin| async move {
            if let (Some(cb), Ok(c)) = (pin_cb, CString::new(pin)) {
                cb(c.as_ptr(), pin_ctx.0);
            }
        })
        .await?;

        Ok::<RpPairingFile, IdeviceError>(pairing_file)
    });

    match res {
        Ok(pairing_file) => {
            unsafe {
                *out_pairing_file = Box::into_raw(Box::new(RpPairingFileHandle(pairing_file)))
            };
            null_mut()
        }
        Err(e) => ffi_err!(e),
    }
}

/// Frees a `PairableHostHandle`.
///
/// # Safety
/// `handle` must be a handle from `pairable_host_new`, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pairable_host_free(handle: *mut PairableHostHandle) {
    if !handle.is_null() {
        let _ = unsafe { Box::from_raw(handle) };
    }
}

fn opt_str(ptr: *const c_char, default: &str) -> String {
    if ptr.is_null() {
        return default.to_string();
    }
    match unsafe { CStr::from_ptr(ptr) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => default.to_string(),
    }
}
