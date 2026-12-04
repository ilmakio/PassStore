import Darwin
import Foundation
import PassStoreIPC
import Testing
@testable import PassStore

/// The `passstore` embedded in this test host (`Contents/Helpers/passstore`, a DEBUG build)
/// against the real `IPCServer` and `VaultAccessService`: the protocol as both sides really
/// speak it (the app's challenge first, echoed in every message; the tool's nonce echoed in the
/// app's hello; the peer re-checked after every frame). The tool is unsigned here, so it trusts
/// this process through the explicit development pin of its cdhash.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct PassStoreToolEndToEndTests {
    static var tool: String? {
        let path = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/passstore").path
        return FileManager.default.isExecutableFile(atPath: path) ? path : nil
    }

    struct Run {
        var status: Int32
        var stdout: String
        var stderr: String
    }

    /// Runs the tool without blocking the main actor, which serves the request.
    func run(_ arguments: [String], fixture: TerminalAccessIntegrationTests.Fixture) async throws -> Run {
        let tool = try #require(Self.tool, "the test host has no embedded passstore")
        let cdhash = try #require(CodeSigning.ownIdentity().value?.cdhash).map { String(format: "%02x", $0) }.joined()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.environment = [
            "PATH": "/usr/bin:/bin",
            "HOME": fixture.directory.path,
            "PASSSTORE_DEV_SOCKET_DIR": fixture.directory.path + "/" + SocketLocation.directoryName,
            "PASSSTORE_DEV_APP_CDHASH": cdhash,
            "PASSSTORE_DEV_REPLY_TIMEOUT": "20",
        ]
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

    @Test func getReceivesTheValueAfterApproval() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let result = try await run(["get", "ps://api/Prod/Stripe/apiKey"], fixture: fixture)
        #expect(result.status == 0, "\(result.stderr)")
        #expect(result.stdout == VaultAccessServiceTests.apiKey)
        #expect(result.stderr.contains("signature is NOT verified"), "the development pin must say so")
    }

    @Test func aDenialInTheAppIsExitFive() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        fixture.service.presenter.autoAnswer = .deny
        let result = try await run(["get", "ps://api/Prod/Stripe/apiKey"], fixture: fixture)
        #expect(result.status == 5, "\(result.stderr)")
        #expect(result.stdout.isEmpty)
        #expect(result.stderr.contains("Denied in PassStore."))
    }

    @Test func statusNeedsNoApproval() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        let result = try await run(["status"], fixture: fixture)
        #expect(result.status == 0, "\(result.stderr)")
        #expect(result.stdout.contains("PassStore 2.0.0 (1), protocol 2"))
        #expect(result.stdout.contains("Vault: unlocked"))
        #expect(fixture.service.presenter.currentApproval == nil)
    }
}
