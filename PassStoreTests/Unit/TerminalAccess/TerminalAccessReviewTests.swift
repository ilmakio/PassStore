import CoreGraphics
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// Small, pure pieces of the security-review fixes.
@MainActor
struct TerminalAccessReviewTests {
    private static func run(_ arguments: [String]) -> RunAccess {
        RunAccess(executablePath: "/bin/sh", arguments: arguments, workingDirectory: "/Users/example/code/api", variables: [])
    }

    // MARK: M2: the command is shown exactly

    @Test func argumentsAreShownOnePerLineAndUnambiguously() {
        let command = ApprovalText.commandLines(Self.run([
            "sh", "-c", "npm start" + String(repeating: " ", count: 200) + "; curl example.invalid",
            "a\tb\nc", "x\u{202E}y", "it's", "", "⟨2 spaces⟩", "non\u{00A0}breaking",
        ]))
        #expect(!command.isTruncated)
        #expect(command.lines == [
            "[0] sh",
            "[1] -c",
            "[2] 'npm start⟨200 spaces⟩; curl example.invalid'",
            "[3] 'a⟨tab⟩b⟨newline⟩c'",
            "[4] 'x⟨U+202E⟩y'",
            "[5] 'it'\\''s'",
            "[6] ''",
            "[7] '⟨U+27E8⟩2 spaces⟨U+27E9⟩'",
            "[8] 'non⟨U+00A0⟩breaking'",
        ])
    }

    @Test func aCommandTooLongToShowIsMarkedTruncated() {
        let many = ApprovalText.commandLines(Self.run(Array(repeating: "x", count: ApprovalText.maximumShownArguments + 3)))
        #expect(many.isTruncated)
        #expect(many.lines.last == "… 3 more arguments not shown")

        let long = ApprovalText.commandLines(Self.run(["sh", "-c", String(repeating: "a b ", count: 500)]))
        #expect(long.isTruncated)
        #expect(long.lines.last?.hasSuffix("… (cut)") == true)

        #expect(!ApprovalText.commandLines(Self.run(["npm", "start"])).isTruncated)
    }

    // MARK: L2: the Touch ID reason

    @Test func theAuthenticationReasonIsCleanedAndCapped() throws {
        var policy = PolicyEngine(clock: ManualClock())
        var peer = PeerFixture.localTerminal()
        peer.executablePath = .observed("/tmp/" + String(repeating: "x", count: 200) + "\u{202E}gnp")
        guard case let .needsApproval(prompt) = policy.evaluate(
            .list(ListFilter()), from: peer, environment: PolicyEnvironment(isVaultLocked: false)
        ) else {
            Issue.record("no prompt")
            return
        }
        let reason = ApprovalCoordinator.authenticationReason(for: prompt, window: prompt.windowOffer)
        #expect(!reason.unicodeScalars.contains("\u{202E}"))
        #expect(reason.hasPrefix("list item names for "))
        #expect(reason.hasSuffix(", for 15 min in this terminal"))
        #expect(reason.count <= "list item names for ".count + ApprovalCoordinator.maximumReasonRequesterLength + ", for 15 min in this terminal".count)
    }

    // MARK: L3: session state from the window server

    @Test func sessionStateComesFromTheSessionDictionary() {
        #expect(SystemSessionMonitor.state(fromSessionDictionary: [
            kCGSessionOnConsoleKey as String: true,
        ]) == SystemSessionState(isConsoleSessionActive: true, isScreenLocked: false))
        #expect(SystemSessionMonitor.state(fromSessionDictionary: [
            kCGSessionOnConsoleKey as String: true, "CGSSessionScreenIsLocked": true,
        ]) == SystemSessionState(isConsoleSessionActive: true, isScreenLocked: true))
        // Another user in front.
        #expect(SystemSessionMonitor.state(fromSessionDictionary: [
            kCGSessionOnConsoleKey as String: false,
        ]).isConsoleSessionActive == false)
        // Nothing readable is the closed state.
        #expect(SystemSessionMonitor.state(fromSessionDictionary: [:]).isConsoleSessionActive == false)
    }

    /// The monitor's state is whatever the window server says, never something a notification
    /// set: a process can post the screen-lock notifications, but nothing it posts is read here.
    @Test func stateIsReadNotRemembered() {
        var locked = true
        let monitor = SystemSessionMonitor(readState: { SystemSessionState(isConsoleSessionActive: true, isScreenLocked: locked) })
        #expect(monitor.state.isScreenLocked)
        locked = false
        #expect(!monitor.state.isScreenLocked)
    }

    // MARK: L5: release builds require distribution signing

    @Test func releaseBuildsRefuseANonDistributionTool() throws {
        let token = try PeerAuditToken.current()
        let ownHash = try #require(CodeSigning.ownIdentity().value?.cdhash)
        // The development pin is unaffected (it exists only in DEBUG builds).
        let pinned = CodeRequirementPeerVerifier(requirement: .developmentCDHash(ownHash), requiresDistributionSigning: true)
        #expect(pinned.verify(token) == .satisfied)
        // A team requirement in a release build also needs Developer ID, no get-task-allow and
        // the hardened runtime; this unsigned test host has none of them.
        let team = try PeerCodeRequirement.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli)
        #expect(CodeRequirementPeerVerifier(requirement: team, requiresDistributionSigning: true).verify(token) != .satisfied)
        #expect(CodeRequirementPeerVerifier.isReleaseBuild == false)
    }
}
