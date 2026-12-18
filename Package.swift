// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "Keys",
    // The interface is written in Brazilian Portuguese and translated in Sources/Keys/Resources.
    defaultLocalization: "pt-BR",
    platforms: [.macOS(.v26), .iOS(.v26)],
    products: [
        // The cryptography of Keys Cloud, shared by the Mac app and, later, the iPhone app.
        .library(name: "KeysCore", targets: ["KeysCore"]),
    ],
    targets: [
        .target(
            name: "KeysCore",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "KeysCoreTests",
            dependencies: ["KeysCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .executableTarget(
            name: "Keys",
            dependencies: ["KeysCore"],
            resources: [.process("Resources")],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "KeysTests",
            dependencies: ["Keys", "KeysCore"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
