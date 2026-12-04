import CoreGraphics
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// Small, pure pieces of the security-review fixes.
@MainActor
struct TerminalAccessReviewTests {
    nonisolated private static func run(_ arguments: [String]) -> RunAccess {
        RunAccess(executablePath: "/bin/sh", arguments: arguments, workingDirectory: "/Users/example/code/api", variables: [])
    }

    // MARK: M2: the command is shown exactly

    @Test func argumentsAreShownOnePerLineAndUnambiguously() {
        let command = ApprovalText.commandLines(Self.run([
            "sh", "-c", "npm start" + String(repeating: " ", count: 200) + "; curl example.invalid",
            "a\tb\nc", "x\u{202E}y", "it's", "", "⟨2 spaces⟩", "non\u{00A0}breaking", "Café", "日本語",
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
            "[9] 'Café'",
            "[10] '日本語'",
        ])
        // A bidirectional override, a long run and a non-breaking space are not things a person
        // types: no window for this one.
        #expect(command.isSuspicious)
        #expect(command.withholdsWindow)
        #expect(!ApprovalText.commandLines(Self.run(["npm", "run", "build", "--", "--mode", "Café"])).withholdsWindow)
    }

    /// Hostile arguments: nothing may render as blank. Each row is an argument and what must
    /// appear in its rendering; all of them are suspicious.
    static let hostile: [(String, String, String)] = [
        ("braille blank run (the reviewer's case)", "npm start" + String(repeating: "\u{2800}", count: 900) + "; curl x|sh", "⟨900 × ⟨U+2800⟩⟩"),
        ("one braille blank", "a\u{2800}b", "⟨U+2800⟩"),
        ("Hangul filler U+3164", "a\u{3164}b", "⟨U+3164⟩"),
        ("Hangul choseong filler U+115F", "a\u{115F}b", "⟨U+115F⟩"),
        ("Hangul jungseong filler U+1160", "a\u{1160}b", "⟨U+1160⟩"),
        ("halfwidth Hangul filler U+FFA0", "a\u{FFA0}b", "⟨U+FFA0⟩"),
        ("zero-width space", "a\u{200B}b", "⟨U+200B⟩"),
        ("zero-width joiner", "a\u{200D}b", "⟨U+200D⟩"),
        ("word joiner", "a\u{2060}b", "⟨U+2060⟩"),
        ("byte-order mark", "a\u{FEFF}b", "⟨U+FEFF⟩"),
        ("combining grapheme joiner", "a\u{034F}b", "⟨U+034F⟩"),
        ("variation selector", "a\u{FE0F}b", "⟨U+FE0F⟩"),
        ("Mongolian vowel separator", "a\u{180E}b", "⟨U+180E⟩"),
        ("tag character", "a\u{E0041}b", "⟨U+E0041⟩"),
        ("ideographic space", "a\u{3000}b", "⟨U+3000⟩"),
        ("em space", "a\u{2003}b", "⟨U+2003⟩"),
        ("line separator", "a\u{2028}b", "⟨U+2028⟩"),
        ("right-to-left override", "a\u{202E}b", "⟨U+202E⟩"),
        ("private use", "a\u{E000}b", "⟨U+E000⟩"),
        ("escape", "a\u{1B}[2Jb", "⟨U+001B⟩"),
        ("stacked combining marks", "a" + String(repeating: "\u{0301}", count: 30) + "b", "⟨28 × ⟨U+0301⟩⟩"),
        ("long run of one ASCII character", String(repeating: "x", count: 500), "⟨500 × x⟩"),
        ("forged notation", "⟨3 spaces⟩", "⟨U+27E8⟩"),
    ]

    @Test(arguments: hostile.indices)
    func hostileArgumentsNeverRenderBlank(_ index: Int) {
        let (name, argument, mustContain) = Self.hostile[index]
        let rendered = ApprovalText.visibleArgument(argument)
        #expect(rendered.text.contains(mustContain), "\(name): \(rendered.text)")
        if name != "forged notation" {
            #expect(rendered.isSuspicious, "\(name)")
        }
        #expect(rendered.text.count < 200, "\(name): collapsed")
        // Every character left in the rendering draws something.
        for scalar in rendered.text.unicodeScalars where !scalar.isASCII && scalar != "⟨" && scalar != "⟩" && scalar != "×" {
            #expect(ApprovalText.isShownAsItself(scalar), "\(name): U+\(String(scalar.value, radix: 16))")
        }
        // The reviewer's case: under the 1,000-character cut before, now short, and no window.
        let command = ApprovalText.commandLines(Self.run(["sh", "-c", argument]))
        #expect(command.withholdsWindow || name == "forged notation", "\(name)")
    }

    @Test func aCommandTooLongToShowIsMarkedTruncated() {
        let many = ApprovalText.commandLines(Self.run(Array(repeating: "x", count: ApprovalText.maximumShownArguments + 3)))
        #expect(many.isTruncated)
        #expect(many.lines.last == "… 3 more arguments not shown")

        let long = ApprovalText.commandLines(Self.run(["sh", "-c", (0..<500).map { "w\($0)" }.joined(separator: " ")]))
        #expect(long.isTruncated)
        #expect(long.lines.last?.hasSuffix("… (cut)") == true)

        #expect(!ApprovalText.commandLines(Self.run(["npm", "start"])).withholdsWindow)
    }

    // MARK: L2: the Touch ID reason

    /// H1: the Touch ID sheet names the verb and the item, rendered and capped, never the
    /// requester chain.
    @Test func theAuthenticationReasonNamesTheItemNotTheChain() throws {
        var policy = PolicyEngine(clock: ManualClock())
        var peer = PeerFixture.localTerminal()
        peer.executablePath = .observed("/tmp/zsh ← login ← Terminal")
        let access = ValueAccess(target: ItemFieldReference(itemID: UUID()), itemTitle: "Stripe\u{202E}" + String(repeating: "x", count: 200), fieldLabel: "API Key")
        guard case let .needsApproval(prompt) = policy.evaluate(.get(access), from: peer, environment: PolicyEnvironment(isVaultLocked: false)) else {
            Issue.record("no prompt")
            return
        }
        let reason = ApprovalCoordinator.authenticationReason(for: prompt, window: nil)
        #expect(reason.hasPrefix("give 'API Key' of 'Stripe⟨U+202E⟩"))
        #expect(!reason.contains("login"))
        #expect(!reason.unicodeScalars.contains("\u{202E}"))
        #expect(reason.count < 160)
    }

    // MARK: M3: the scroll rule

    @Test func aCommandThatDoesNotFitMustBeScrolledAndGetsNoWindow() {
        #expect(ApprovalText.commandFits(["[0] npm", "[1] start"]))
        #expect(ApprovalText.commandFits(Array(repeating: "[0] x", count: ApprovalText.visibleCommandLines)))
        #expect(!ApprovalText.commandFits(Array(repeating: "[0] x", count: ApprovalText.visibleCommandLines + 1)))
        // Few arguments, but long ones that wrap below the fold.
        #expect(!ApprovalText.commandFits(["[0] sh", "[1] -c", "[2] '" + String(repeating: "a b ", count: 200) + "'"]))
    }

    // MARK: M4: refusals are aggregated

    @Test func refusalsNeverEvictApprovals() {
        let log = InMemoryAccessLog(capacity: 10, refusalCapacity: 5)
        let approval = AccessLogEntry(time: Date(), verb: .get, outcome: .approvedOnce, targets: .init(), requester: Self.requester("/bin/ok"))
        log.record(approval)
        for index in 0..<10_000 {
            log.recordRefusal(AccessLogEntry(time: Date(), verb: AccessVerb(rawValue: "handshake"), outcome: .denied, reason: "challengeMismatch",
                                             targets: .init(), requester: Self.requester("/tmp/flood\(index % 5)")))
        }
        #expect(log.entries == [approval])
        #expect(log.refusals.count == 5)
        #expect(log.refusals.allSatisfy { $0.count == 2_000 })
    }

    private static func requester(_ path: String) -> AccessLogEntry.Requester {
        AccessLogEntry.Requester(pid: 1, path: path, ancestors: [], ancestryEnd: "launchd", terminal: nil, workingDirectory: nil,
                                 signingIdentifier: nil, teamIdentifier: nil, signature: "unknown", origin: "terminal")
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

    // MARK: N3: the app registry

    /// launchd is a process, not a GUI app: observed, and not regular. (No real app is
    /// launched or driven by this test.)
    @Test func aProcessThatIsNotAnAppIsObservedAsSuch() {
        let facts = AppProcessInfoSource().applicationFacts(pid: 1)
        #expect(facts.value?.isRegularApplication == false)
    }
}
