// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BeeDecode",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "BeeDecodeCore", targets: ["BeeDecodeCore"])
    ],
    targets: [
        .target(name: "BeeDecodeCore"),
        .testTarget(name: "BeeDecodeCoreTests", dependencies: ["BeeDecodeCore"])
    ]
)
