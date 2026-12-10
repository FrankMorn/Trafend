// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Sysext",
    platforms: [.macOS(.v15)],
    products: [.library(name: "Sysext", type: .dynamic, targets: ["Sysext"])],
    dependencies: [],
    targets: [
        .target(name: "Sysext"),
    ],
    swiftLanguageModes: [.v5]
)
