// swift-tools-version: 6.2
// 6.2 is the oldest tools version that knows macOS 26, and the newest the CI runner's Xcode is
// guaranteed to ship. Swift 6 language mode (complete concurrency checking) is the default here.

import PackageDescription

let package = Package(
    name: "PassStoreKit",
    platforms: [
        .macOS(.v26),
    ],
    products: [
        // Code both the app and the `passstore` tool link. Nothing in this package can read a
        // vault: it has no persistence, no keychain access and no app types.
        .library(name: "PassStoreRefs", targets: ["PassStoreRefs"]),
        .library(name: "PassStoreIPC", targets: ["PassStoreIPC"]),
        .library(name: "SSHAgentCore", targets: ["SSHAgentCore"]),
    ],
    targets: [
        .target(name: "PassStoreRefs"),
        .target(name: "PassStoreIPC", dependencies: ["PassStoreRefs"]),
        .testTarget(name: "PassStoreRefsTests", dependencies: ["PassStoreRefs"]),
        .testTarget(
            name: "PassStoreIPCTests",
            dependencies: ["PassStoreIPC", "PassStoreRefs"],
            exclude: ["Golden"]
        ),
        .target(name: "SSHAgentCore", dependencies: ["PassStoreIPC"]),
        .testTarget(
            name: "SSHAgentCoreTests",
            dependencies: ["SSHAgentCore", "PassStoreIPC"],
            exclude: ["Golden"]
        ),
    ]
)
