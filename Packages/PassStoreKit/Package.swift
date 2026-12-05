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
        .target(
            name: "PassStoreIPC",
            dependencies: ["PassStoreRefs"],
            // `audit_token_to_pid` and friends (peer inspection) live in libbsm.
            linkerSettings: [.linkedLibrary("bsm")]
        ),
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

// Access policy: who may get what, when an approval is needed, approval windows, rate limits
// and the access-log entry model. Pure and clock-injected; it never touches a vault.
package.products.append(.library(name: "PassStorePolicy", targets: ["PassStorePolicy"]))
package.targets.append(contentsOf: [
    .target(name: "PassStorePolicy", dependencies: ["PassStoreIPC"]),
    .testTarget(
        name: "PassStorePolicyTests",
        dependencies: ["PassStorePolicy", "PassStoreIPC"],
        exclude: ["Golden"]
    ),
])

// PassStore Agent: the LaunchAgent that serves the two Mach services of terminal access and
// hands the tool the app's endpoint (rendezvous). It holds no secret and links no vault code;
// the app links it too, for the protocol and so its tests can run the agent in-process.
package.products.append(.library(name: "PassStoreAgentCore", targets: ["PassStoreAgentCore"]))
package.targets.append(contentsOf: [
    .target(name: "PassStoreAgentCore", dependencies: ["PassStoreIPC"]),
    .testTarget(name: "PassStoreAgentCoreTests", dependencies: ["PassStoreAgentCore", "PassStoreIPC"]),
])

// The `passstore` command-line tool. Its logic is the `PassStoreCLI` library, so it can be unit
// tested and linked by the Xcode target that embeds the tool in PassStore.app
// (`Contents/Helpers/passstore`). It depends on `PassStoreRefs`, `PassStoreIPC` and
// `PassStoreAgentCore` (the agent's rendezvous protocol) only: no policy, persistence or app
// types, so the tool cannot read a vault.
package.products.append(contentsOf: [
    .library(name: "PassStoreCLI", targets: ["PassStoreCLI"]),
    .executable(name: "passstore", targets: ["passstore"]),
])
package.targets.append(contentsOf: [
    .target(name: "PassStoreCLI", dependencies: ["PassStoreRefs", "PassStoreIPC", "PassStoreAgentCore"]),
    .executableTarget(name: "passstore", dependencies: ["PassStoreCLI"]),
    .testTarget(
        name: "PassStoreCLITests",
        // `passstore` so that `swift test` builds the tool the process-level tests run.
        dependencies: ["PassStoreCLI", "PassStoreIPC", "PassStoreRefs", "PassStoreAgentCore", "passstore"],
        exclude: ["Golden"]
    ),
])
