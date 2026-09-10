// swift-tools-version:5.5
import PackageDescription

let package = Package(
    name: "IDevice",
    platforms: [
        .iOS(.v12),
        .macOS(.v11),
    ],
    products: [
        .library(
            name: "IDevice",
            targets: ["IDevice"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "IDevice",
            url: "https://github.com/altstoreio/idevice/releases/download/v0.1.67/IDevice.xcframework.zip",
            checksum: "f57f1a7625f40c20bc74d99a85211b8b7f2e7219dc181df212af2d3851c47d14"
        ),
    ]
)
