import Foundation
import PassStoreIPC
import Testing
@testable import PassStore

/// The `passstore` embedded in this test host at `Contents/Helpers/passstore`. Its transport is
/// tested in PassStoreKit (`PassStoreCLITests`, in-process against the real agent service and a
/// fake app); here, what only the built app shows: that the tool is embedded, knows the bundle
/// it is in, and, unsigned as it is in tests and CI, connects to nothing (X7).
@Suite(.serialized, .timeLimit(.minutes(1)))
struct PassStoreToolBundleTests {
    static let repository = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    static var tool: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/passstore") }

    struct Run {
        var status: Int32
        var stdout: String
        var stderr: String
    }

    /// Runs the embedded tool with a minimal environment, without blocking the main actor.
    func run(_ arguments: [String]) async throws -> Run {
        let process = Process()
        process.executableURL = Self.tool
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin", "HOME": NSTemporaryDirectory()]
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let deadline = Date().addingTimeInterval(30)
        while process.isRunning, Date() < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        if process.isRunning {
            process.terminate()
            Issue.record("passstore did not finish")
        }
        process.waitUntilExit()
        return Run(
            status: process.terminationStatus,
            stdout: String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self),
            stderr: String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        )
    }

    @MainActor @Test func theToolIsEmbeddedAndReportsTheAppsVersion() async throws {
        #expect(FileManager.default.isExecutableFile(atPath: Self.tool.path))
        let identity = TerminalAccessController.buildIdentity()
        let result = try await run(["--version"])
        #expect(result.status == 0, "\(result.stderr)")
        #expect(result.stdout == "passstore \(identity.version) (\(identity.build)), protocol \(ProtocolVersion.xpcCurrent)\n")
    }

    @Test func anUnsignedToolConnectsToNothing() async throws {
        let result = try await run(["list"])
        #expect(result.status == 7, "\(result.stderr)")
        #expect(result.stderr.contains("needs a signed build"))
    }

    /// The tool runs unsandboxed with no entitlements at all (a sandboxed tool would run every
    /// `passstore run` command inside PassStore's sandbox); its hardened runtime is a build
    /// setting, checked on signed builds by `scripts/xcode/verify-embedded-helpers.sh`.
    @Test func theToolHasNoEntitlements() throws {
        let data = try Data(contentsOf: Self.repository.appendingPathComponent("PassStoreTool/PassStoreTool.entitlements"))
        let entitlements = try #require(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        #expect(entitlements.isEmpty)
    }

    /// The release and App Store checks know the tool: the build's verify phase holds it to its
    /// identifier, and the App Store variant removes it with the agent.
    @Test func theBuildScriptsKnowTheTool() throws {
        let verify = try String(contentsOf: Self.repository.appendingPathComponent("scripts/xcode/verify-embedded-helpers.sh"), encoding: .utf8)
        #expect(verify.contains("\"passstore:\(PassStoreSigningIdentifier.cli)\""))
        let strip = try String(contentsOf: Self.repository.appendingPathComponent("scripts/xcode/strip-agent-for-app-store.sh"), encoding: .utf8)
        #expect(strip.contains("Contents/Helpers/passstore"))
    }
}
