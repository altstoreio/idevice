// Jackson Coxson
//! FFI bindings for the RPPairing *host*: generates an RP pairing file on-device
//! by advertising `_remotepairing-pairable-host._tcp` and driving the device's
//! pair-setup, exactly as StikPair/SideInstaller do.
//!
//! mDNS advertising is left to the Swift side (NetService/NWListener) to avoid
//! the iOS multicast entitlement, so just before `accept()` the service id, port
//! and TXT records are handed out through `ready_cb` for Swift to publish.

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ptr::null_mut;

use idevice::IdeviceError;
use idevice::remote_pairing::{PairableHost, PairableHostInfo, RpPairingFile, RpPairingSocket};
use tokio::net::TcpListener;

use crate::run_sync_local;

/// Called once the listener is bound, so Swift can publish the Bonjour service.
/// `txt_keys`/`txt_vals` are parallel arrays of `txt_count` C strings.
pub type RpPairingHostReadyCb = Option<
    extern "C" fn(
        ctx: *mut c_void,
        service_id: *const c_char,
        port: u16,
        txt_keys: *const *const c_char,
        txt_vals: *const *const c_char,
        txt_count: usize,
    ),
>;

/// Called when the device issues a PIN, so Swift can surface it to the user.
pub type RpPairingHostPinCb = Option<extern "C" fn(pin: *const c_char, ctx: *mut c_void)>;

/// Output of `rp_pairing_host_run`. On success the `device_*`/`pairing_file_path`
/// fields are set and `error` is null; on failure `error` carries the message and
/// the rest are null. Free with `rp_pairing_host_result_free`. Self-contained by
/// design so the caller never needs idevice's own error-free FFI (which is hidden
/// when this is shipped as a symbol-localized object alongside minimuxer).
#[repr(C)]
pub struct RpPairingHostResult {
    pub error: *mut c_char,
    pub device_name: *mut c_char,
    pub device_model: *mut c_char,
    pub device_udid: *mut c_char,
    pub pairing_file_path: *mut c_char,
}

impl RpPairingHostResult {
    fn empty() -> Self {
        Self {
            error: null_mut(),
            device_name: null_mut(),
            device_model: null_mut(),
            device_udid: null_mut(),
            pairing_file_path: null_mut(),
        }
    }
}

// The C callbacks and their ctx are shared into the async task; the caller keeps
// them valid for the (blocking) duration of the run.
struct Callbacks {
    ready: RpPairingHostReadyCb,
    pin: RpPairingHostPinCb,
    ctx: *mut c_void,
}
unsafe impl Send for Callbacks {}

struct Paired {
    name: String,
    model: String,
    udid: String,
    path: String,
}

/// Runs the RPPairing host to completion, writing the pairing file to `out_path`.
///
/// Blocks the calling (FFI) thread until pairing succeeds or fails, so call it
/// off the main thread. Returns 0 on success (with `out.device_*` populated) or
/// 1 on failure (with `out.error` set). Never returns idevice's own error type,
/// so the caller needs none of idevice's other FFI.
///
/// # Safety
/// All `*const c_char` args must be null or valid C strings; `out` must be a
/// valid, writable `RpPairingHostResult`. The callbacks and `ctx` must stay
/// valid until this call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rp_pairing_host_run(
    bind_addr: *const c_char,
    port: u16,
    name: *const c_char,
    model: *const c_char,
    out_path: *const c_char,
    ready_cb: RpPairingHostReadyCb,
    pin_cb: RpPairingHostPinCb,
    ctx: *mut c_void,
    out: *mut RpPairingHostResult,
) -> i32 {
    if out.is_null() {
        return 1;
    }
    unsafe { *out = RpPairingHostResult::empty() };

    if out_path.is_null() {
        unsafe { (*out).error = cstr("out_path was null".to_string()) };
        return 1;
    }

    let bind_addr = opt_str(bind_addr, "0.0.0.0");
    let name = opt_str(name, "AltStore");
    let model = opt_str(model, "Mac17,7");
    let out_path = match unsafe { CStr::from_ptr(out_path) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => {
            unsafe { (*out).error = cstr("out_path was not valid UTF-8".to_string()) };
            return 1;
        }
    };
    let cbs = Callbacks { ready: ready_cb, pin: pin_cb, ctx };

    match run_sync_local(run(bind_addr, port, name, model, out_path, cbs)) {
        Ok(res) => {
            unsafe {
                (*out).device_name = cstr(res.name);
                (*out).device_model = cstr(res.model);
                (*out).device_udid = cstr(res.udid);
                (*out).pairing_file_path = cstr(res.path);
            }
            0
        }
        Err(e) => {
            unsafe { (*out).error = cstr(format!("{e:?}")) };
            1
        }
    }
}

async fn run(
    bind_addr: String,
    port: u16,
    name: String,
    model: String,
    out_path: String,
    cbs: Callbacks,
) -> Result<Paired, IdeviceError> {
    let ip: IpAddr = bind_addr.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let listener = TcpListener::bind(SocketAddr::new(ip, port))
        .await
        .map_err(IdeviceError::Socket)?;
    let port = listener.local_addr().map_err(IdeviceError::Socket)?.port();
    tracing::info!("RPPairing host: listening on port {port}");

    // Persisting alt_irk across runs would keep already-paired devices working;
    // for the POC a fresh identity per run is fine.
    let mut pairing_file = RpPairingFile::generate(&name);
    let host_info = PairableHostInfo::generate(&name, &model);
    let service_identifier = pairing_file.identifier.clone();

    tracing::info!("RPPairing host: advertising service {service_identifier}");
    emit_ready(&cbs, &service_identifier, port, &host_info);

    tracing::info!("RPPairing host: waiting for a device to connect on port {port}");
    let (stream, peer_addr) = listener.accept().await.map_err(IdeviceError::Socket)?;
    tracing::info!("RPPairing host: device connected from {peer_addr}");

    let socket = RpPairingSocket::new_device(stream);
    let mut host = PairableHost::new(socket, host_info);

    let peer = host
        .accept(&mut pairing_file, move |pin| async move {
            tracing::info!("RPPairing host: PIN issued — enter {pin} on the device");
            if let (Some(cb), Ok(c)) = (cbs.pin, CString::new(pin)) {
                cb(c.as_ptr(), cbs.ctx);
            }
        })
        .await?;
    tracing::info!("RPPairing host: handshake complete for {} ({})", peer.name, peer.model);

    pairing_file.write_to_file(&out_path).await?;

    Ok(Paired {
        name: peer.name,
        model: peer.model,
        udid: peer.remotepairing_udid,
        path: out_path,
    })
}

fn emit_ready(cbs: &Callbacks, service_id: &str, port: u16, host_info: &PairableHostInfo) {
    let Some(cb) = cbs.ready else { return };

    let records = host_info.mdns_txt_records(service_id);
    let keys: Vec<CString> = records
        .iter()
        .map(|(k, _)| CString::new(k.as_str()).unwrap_or_default())
        .collect();
    let vals: Vec<CString> = records
        .iter()
        .map(|(_, v)| CString::new(v.as_str()).unwrap_or_default())
        .collect();
    let key_ptrs: Vec<*const c_char> = keys.iter().map(|s| s.as_ptr()).collect();
    let val_ptrs: Vec<*const c_char> = vals.iter().map(|s| s.as_ptr()).collect();

    let Ok(id_c) = CString::new(service_id) else { return };
    cb(
        cbs.ctx,
        id_c.as_ptr(),
        port,
        key_ptrs.as_ptr(),
        val_ptrs.as_ptr(),
        records.len(),
    );
}

/// Frees the owned strings inside a `RpPairingHostResult`.
///
/// # Safety
/// `r` must be null or a result previously populated by `rp_pairing_host_run`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rp_pairing_host_result_free(r: *mut RpPairingHostResult) {
    if r.is_null() {
        return;
    }
    unsafe {
        for p in [
            (*r).error,
            (*r).device_name,
            (*r).device_model,
            (*r).device_udid,
            (*r).pairing_file_path,
        ] {
            if !p.is_null() {
                let _ = CString::from_raw(p);
            }
        }
        *r = RpPairingHostResult::empty();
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

fn cstr(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_default().into_raw()
}
