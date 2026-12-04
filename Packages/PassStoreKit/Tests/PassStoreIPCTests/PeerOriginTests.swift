import Darwin
import Foundation
import PassStoreIPC
import Testing

private typealias F = PeerFixture

@Suite("Origin classification")
struct PeerOriginTests {
    enum Expected: Equatable {
        case terminal(anchorPID: pid_t, app: String?)
        case application(pid: pid_t)
        case remote(pid: pid_t)
        case headless(pid: pid_t)
        case undetermined
    }

    static let tty = F.tty
    static let iTerm = F.ancestor(510, "/Applications/iTerm.app/Contents/MacOS/iTerm2", offset: 6000)
    static let code = F.ancestor(520, "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", offset: 6000)

    static let cases: [(String, PeerDescription, Expected)] = [
        ("Terminal.app → login → zsh", F.localTerminal(), .terminal(anchorPID: 700, app: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")),
        ("iTerm2 without login", F.peer(ancestors: [F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1), iTerm, F.launchd]),
         .terminal(anchorPID: 800, app: "/Applications/iTerm.app/Contents/MacOS/iTerm2")),
        // No verified app above the shell: indistinguishable from a background job that opened
        // a pty (`script -q /dev/null passstore …`), so it is not a local session.
        ("tmux server reparented to launchd", F.peer(ancestors: [
            F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1),
            F.ancestor(600, "/opt/homebrew/bin/tmux", offset: 50),
            F.launchd,
        ]), .headless(pid: 1)),
        ("a pty made by script under a launchd job", F.peer(ancestors: [
            F.ancestor(800, "/usr/bin/script", terminal: tty, offset: 1),
            F.ancestor(700, "/bin/sh", offset: 2),
            F.launchd,
        ]), .headless(pid: 1)),
        ("a fake app in a cache folder", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/bin/sh", offset: 1),
            F.ancestor(530, "/Users/example/Library/Caches/x/Visual Studio Code.app/Contents/MacOS/Electron", offset: 2, verified: false),
            F.launchd,
        ]), .headless(pid: 530)),
        ("a fake terminal app with a pty", F.peer(ancestors: [
            F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1),
            F.ancestor(530, "/tmp/Terminal.app/Contents/MacOS/Terminal", offset: 2, verified: false),
            F.launchd,
        ]), .headless(pid: 530)),
        // N3: signed apps that only run scripts, or an app's binary run as a tool.
        ("Python.app from the Command Line Tools, under script", F.peer(ancestors: [
            F.ancestor(800, "/usr/bin/script", terminal: tty, offset: 1),
            F.ancestor(700, "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python", offset: 2),
            F.launchd,
        ]), .headless(pid: 700)),
        ("VS Code's binary run as Node by a job", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/bin/sh", offset: 1),
            F.ancestor(530, "/Applications/Visual Studio Code.app/Contents/MacOS/Code", offset: 2, running: false),
            F.launchd,
        ]), .headless(pid: 530)),
        ("VS Code's terminal: helper, then the running app", F.peer(ancestors: [
            F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1),
            F.ancestor(540, "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", offset: 2, running: false),
            F.ancestor(530, "/Applications/Visual Studio Code.app/Contents/MacOS/Code", offset: 3),
            F.launchd,
        ]), .terminal(anchorPID: 800, app: "/Applications/Visual Studio Code.app/Contents/MacOS/Code")),
        ("a helper signed by someone else", F.peer(ancestors: [
            F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1),
            AncestorProcess(pid: 540, executablePath: .observed("/tmp/Other.app/Contents/MacOS/Other"),
                            startTime: ProcessStartTime(seconds: F.start.seconds - 2, microseconds: 0), terminal: .none,
                            codeIdentity: .observed(CodeIdentity(signingIdentifier: "com.other", teamIdentifier: "ZZZZZ99999", validityError: nil,
                                                                 anchor: .developerTeam, isPlatformBinary: false, isHardenedRuntime: true, cdhash: nil))),
            F.ancestor(530, "/Applications/Visual Studio Code.app/Contents/MacOS/Code", offset: 3),
            F.launchd,
        ]), .headless(pid: 540)),
        ("an app registered from another bundle", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/bin/sh", offset: 1),
            AncestorProcess(pid: 530, executablePath: .observed("/tmp/copy/Terminal.app/Contents/MacOS/Terminal"),
                            startTime: ProcessStartTime(seconds: F.start.seconds - 2, microseconds: 0), terminal: .none,
                            codeIdentity: F.appIdentity(for: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", verified: true),
                            application: .observed(ApplicationFacts(isRegularApplication: true, bundlePath: "/System/Applications/Utilities/Terminal.app",
                                                                    launchTime: ProcessStartTime(seconds: F.start.seconds - 2, microseconds: 0)))),
            F.launchd,
        ]), .headless(pid: 530)),
        ("an app launched at another time (pid reused)", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/bin/sh", offset: 1),
            AncestorProcess(pid: 530, executablePath: .observed("/Applications/Visual Studio Code.app/Contents/MacOS/Code"),
                            startTime: ProcessStartTime(seconds: F.start.seconds - 2, microseconds: 0), terminal: .none,
                            codeIdentity: F.appIdentity(for: "/Applications/Visual Studio Code.app/Contents/MacOS/Code", verified: true),
                            application: .observed(ApplicationFacts(isRegularApplication: true, bundlePath: "/Applications/Visual Studio Code.app",
                                                                    launchTime: ProcessStartTime(seconds: F.start.seconds - 600, microseconds: 0)))),
            F.launchd,
        ]), .headless(pid: 530)),
        ("an accessory (menu bar) app", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/bin/sh", offset: 1),
            AncestorProcess(pid: 530, executablePath: .observed("/Applications/Tool.app/Contents/MacOS/Tool"),
                            startTime: ProcessStartTime(seconds: F.start.seconds - 2, microseconds: 0), terminal: .none,
                            codeIdentity: F.appIdentity(for: "/Applications/Tool.app/Contents/MacOS/Tool", verified: true),
                            application: .observed(ApplicationFacts(isRegularApplication: false, bundlePath: "/Applications/Tool.app",
                                                                    launchTime: ProcessStartTime(seconds: F.start.seconds - 2, microseconds: 0)))),
            F.launchd,
        ]), .headless(pid: 530)),
        ("iTerm2 session restoration: shells under iTermServer, reparented to launchd", F.peer(ancestors: [
            F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1),
            F.ancestor(600, "/Users/example/Library/Application Support/iTerm2/iTermServer-3.5.0", offset: 50),
            F.launchd,
        ]), .headless(pid: 1)),
        ("an app whose signature could not be read", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/usr/bin/git", offset: 1),
            AncestorProcess(pid: 520, executablePath: .observed("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
                            startTime: ProcessStartTime(seconds: F.start.seconds - 6000, microseconds: 0), terminal: .none,
                            codeIdentity: .notDetermined(.permissionDenied)),
            F.launchd,
        ]), .headless(pid: 520)),
        ("IDE without a terminal", F.peer(terminal: .observed(.none), ancestors: [F.ancestor(800, "/usr/bin/git", offset: 1), code, F.launchd]),
         .application(pid: 520)),
        ("ssh login session", F.peer(ancestors: [
            F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1),
            F.ancestor(700, "/usr/libexec/sshd-session", offset: 2),
            F.ancestor(690, "/usr/libexec/sshd-session", offset: 3),
            F.ancestor(600, "/usr/sbin/sshd", offset: 4),
            F.launchd,
        ]), .remote(pid: 700)),
        ("Homebrew sshd", F.peer(ancestors: [F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1), F.ancestor(700, "/opt/homebrew/sbin/sshd", offset: 2), F.launchd]),
         .remote(pid: 700)),
        ("mosh", F.peer(ancestors: [F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1), F.ancestor(700, "/opt/homebrew/bin/mosh-server", offset: 2), F.launchd]),
         .remote(pid: 700)),
        ("sshd beyond an unknown ancestor", F.peer(ancestors: [F.ancestor(800, nil, terminal: tty, offset: 1), F.ancestor(700, "/usr/libexec/sshd-session", offset: 2), F.launchd]),
         .remote(pid: 700)),
        ("sshd in an incomplete chain", F.peer(ancestors: [F.ancestor(700, "/usr/libexec/sshd-session", offset: 2)], end: .parentExited),
         .remote(pid: 700)),
        ("cron", F.peer(terminal: .observed(.none), ancestors: [F.ancestor(800, "/bin/sh", offset: 1), F.ancestor(700, "/usr/sbin/cron", offset: 2), F.launchd]),
         .headless(pid: 700)),
        ("at", F.peer(terminal: .observed(.none), ancestors: [F.ancestor(800, "/bin/sh", offset: 1), F.ancestor(700, "/usr/libexec/atrun", offset: 2), F.launchd]),
         .headless(pid: 700)),
        ("launchd agent", F.peer(terminal: .observed(.none), ancestors: [F.ancestor(800, "/bin/sh", offset: 1), F.launchd]), .headless(pid: 1)),
        ("helper inside an app bundle, run by launchd", F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/Applications/PassStore.app/Contents/Helpers/passstore", offset: 1), F.launchd,
        ]), .headless(pid: 1)),
        ("the requester's own bundle is not an app ancestor",
         F.peer(path: "/Applications/Some.app/Contents/MacOS/Some", terminal: .observed(.none), ancestors: [F.launchd]), .headless(pid: 1)),
        ("unknown ancestor path", F.peer(ancestors: [F.ancestor(800, nil, terminal: tty, offset: 1), F.terminalApp, F.launchd]), .undetermined),
        ("unknown requester path", F.peer(path: nil, ancestors: [F.terminalApp, F.launchd]), .undetermined),
        ("launchd's own path unknown is fine", F.peer(ancestors: [F.terminalApp, F.ancestor(1, nil, offset: 100_000)]),
         .terminal(anchorPID: 900, app: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")),
        ("parent exited", F.peer(ancestors: [F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1)], end: .parentExited), .undetermined),
        ("depth limit", F.peer(ancestors: [F.ancestor(800, "/bin/zsh", terminal: tty, offset: 1)], end: .depthLimit), .undetermined),
        ("parent unreadable", F.peer(ancestors: [], end: .failed(.permissionDenied)), .undetermined),
        ("terminal unknown", F.peer(terminal: .notDetermined(.changedDuringInspection), ancestors: [F.terminalApp, F.launchd]), .undetermined),
    ]

    @Test(arguments: cases.indices)
    func classify(_ index: Int) {
        let (name, peer, expected) = Self.cases[index]
        let actual: Expected
        switch OriginClassifier.classify(peer) {
        case let .terminal(anchor):
            guard case .terminal = anchor.kind else { Issue.record("\(name): wrong anchor kind"); return }
            actual = .terminal(anchorPID: anchor.pid, app: anchor.applicationPath)
        case let .application(anchor):
            actual = .application(pid: anchor.pid)
            #expect(anchor.kind == .application(path: anchor.applicationPath ?? ""), "\(name)")
        case let .remote(indicator): actual = .remote(pid: indicator.pid)
        case let .headless(indicator): actual = .headless(pid: indicator.pid)
        case .undetermined: actual = .undetermined
        }
        #expect(actual == expected, "\(name)")
    }

    @Test func onlyLocalOriginsHaveASession() {
        for (name, peer, expected) in Self.cases {
            let origin = OriginClassifier.classify(peer)
            switch expected {
            case .terminal, .application: #expect(origin.isLocalInteractive, "\(name)")
            default: #expect(!origin.isLocalInteractive && origin.sessionAnchor == nil, "\(name)")
            }
        }
    }

    @Test func sessionAnchorsSeparateTerminalsAndTabs() {
        let first = OriginClassifier.classify(F.localTerminal()).sessionAnchor
        var otherTab = F.localTerminal()
        otherTab.ancestors[1].pid = 701
        #expect(first != OriginClassifier.classify(otherTab).sessionAnchor)
        var reusedPid = F.localTerminal()
        reusedPid.ancestors[1].startTime.seconds += 1
        #expect(first != OriginClassifier.classify(reusedPid).sessionAnchor)
        // Another command in the same tab is the same session.
        var sameTab = F.localTerminal()
        sameTab.executablePath = .observed("/opt/homebrew/bin/git")
        #expect(first == OriginClassifier.classify(sameTab).sessionAnchor)
    }

    @Test(arguments: [
        ("/Applications/iTerm.app/Contents/MacOS/iTerm2", "/Applications/iTerm.app"),
        ("/Applications/Xcode.app/Contents/Developer/usr/bin/git", nil),
        ("/Applications/PassStore.app/Contents/Helpers/passstore", nil),
        ("/Applications/A.app/Contents/Library/B.app/Contents/MacOS/B", "/Applications/A.app/Contents/Library/B.app"),
        ("/Contents/MacOS/x", nil),
        ("/.app/Contents/MacOS/x", nil),
        ("/usr/bin/ssh", nil),
    ] as [(String, String?)])
    func appMainExecutables(_ path: String, _ bundle: String?) {
        #expect(OriginClassifier.applicationBundle(ofMainExecutable: path) == bundle)
    }
}

@Suite("Requester formatting")
struct PeerPresentationTests {
    let formatter = PeerDescriptionFormatter(homeDirectory: "/Users/example")

    @Test func localTerminal() {
        let text = formatter.present(F.localTerminal())
        #expect(text.requesterLine == "passstore ← zsh ← login ← Terminal · ttys003 · ~/code/api")
        #expect(text.details == [
            "Requester: /Applications/PassStore.app/Contents/Helpers/passstore (pid 900)",
            "Parent: /bin/zsh (pid 800)",
            "Parent: /usr/bin/login (pid 700)",
            "App: /System/Applications/Utilities/Terminal.app (pid 500). Apple-signed, part of macOS (com.apple.Terminal).",
        ])
        #expect(text.application?.name == "Terminal")
        #expect(text.application?.bundlePath == "/System/Applications/Utilities/Terminal.app")
        #expect(text.identityLine == "Code signature could not be checked (not inspected).")
    }

    @Test func unknownFactsAreSaidToBeUnknown() {
        let peer = F.peer(
            path: nil,
            terminal: .notDetermined(.permissionDenied),
            ancestors: [F.ancestor(800, nil, offset: 1)],
            end: .parentExited,
            workingDirectory: .notDetermined(.changedDuringInspection)
        )
        let text = formatter.present(peer)
        #expect(text.requesterLine == "unknown process (pid 900) ← unknown process (pid 800) ← (parent exited) · terminal unknown")
        #expect(text.details == [
            "The requester's executable could not be determined (permission denied); pid 900.",
            "Parent: unknown path (pid 800)",
            "No running, signed app was found above the requester.",
            "The terminal could not be determined (permission denied).",
            "The working directory could not be determined (the process changed while being inspected).",
        ])
    }

    /// An app is named by its bundle only when its signature backs the name.
    @Test func anUnverifiedAppIsShownByItsPath() {
        let peer = F.peer(terminal: .observed(.none), ancestors: [
            F.ancestor(800, "/bin/sh", offset: 1),
            F.ancestor(530, "/Users/example/Library/Caches/x/Visual Studio Code.app/Contents/MacOS/Electron", offset: 2, verified: false),
            F.launchd,
        ], workingDirectory: .observed("/tmp"))
        let text = formatter.present(peer)
        #expect(text.requesterLine == "passstore ← sh ← unverified app 'Visual Studio Code.app' · no terminal · /tmp")
        #expect(text.details.contains("Not a verified app: '~/Library/Caches/x/Visual Studio Code.app' (pid 530). Ad-hoc signed (no developer identity); claims to be “com.example.app”."))
        #expect(text.application == nil)
    }

    /// A file named like a chain is one quoted name; the real chain is in the details.
    @Test func aForgedChainNameIsOneQuotedName() {
        let peer = F.peer(path: "/tmp/zsh ← login ← Terminal", ancestors: [
            F.ancestor(800, "/bin/sh", terminal: F.tty, offset: 1),
            F.ancestor(600, "/Applications/Visual Studio Code.app/Contents/MacOS/Code", offset: 100),
            F.launchd,
        ])
        let text = formatter.present(peer)
        #expect(text.requesterLine.hasPrefix("'zsh ← login ← Terminal' ← sh ← 'Visual Studio Code'"))
        #expect(text.processes.first?.path == "'/tmp/zsh ← login ← Terminal'")
        #expect(text.application?.name == "'Visual Studio Code'")

        let rtl = F.peer(path: "/tmp/\u{202E}gnp.exe", ancestors: [F.terminalApp, F.launchd])
        #expect(formatter.present(rtl).requesterLine.contains("⟨U+202E⟩"))
        let hebrew = F.peer(path: "/tmp/a/\u{05D0}\u{05D1}/b", ancestors: [F.terminalApp, F.launchd])
        #expect(formatter.present(hebrew).details.first?.contains("⟨U+05D0⟩") == true)
    }

    /// Filler processes cannot push the app out of the prompt: the middle folds, the app stays.
    @Test func fillerNeverHidesTheApp() {
        let filler = (0..<40).map { F.ancestor(pid_t(800 - $0), "/bin/sh", terminal: F.tty, offset: UInt64($0 + 1)) }
        let peer = F.peer(ancestors: filler + [F.terminalApp, F.launchd])
        let text = formatter.present(peer)
        #expect(text.application?.name == "Terminal")
        #expect(text.requesterLine.contains("… 36 more processes … ← sh ← Terminal"))
        #expect(text.processes.count + text.collapsedProcesses.count == 41)
    }

    @Test func longChainsAreCut() {
        let ancestors = (0..<10).map { F.ancestor(pid_t(800 - $0), "/bin/sh", offset: UInt64($0 + 1)) } + [F.launchd]
        let text = PeerDescriptionFormatter(maximumChainLength: 4).present(F.peer(terminal: .observed(.none), ancestors: ancestors, workingDirectory: .observed("/tmp")))
        // The middle is folded, never the ends; every process is still listed with its path.
        #expect(text.requesterLine == "passstore ← sh ← … 8 more processes … ← sh · no terminal · /tmp")
        #expect(text.collapsedProcesses.count == 8)
        #expect(text.details.filter { $0.hasPrefix("Parent: /bin/sh") }.count == 10)
    }

    @Test func homeIsOnlyAbbreviatedAtAComponentBoundary() {
        #expect(formatter.abbreviate("/Users/example") == "~")
        #expect(formatter.abbreviate("/Users/example/x") == "~/x")
        #expect(formatter.abbreviate("/Users/examples/x") == "/Users/examples/x")
        #expect(PeerDescriptionFormatter().abbreviate("/Users/example/x") == "/Users/example/x")
    }

    static func identity(_ anchor: CodeAnchor, id: String? = "com.example.tool", team: String? = nil, valid: Bool = true, platform: Bool = false) -> Observed<CodeIdentity> {
        .observed(CodeIdentity(signingIdentifier: id, teamIdentifier: team, validityError: valid ? nil : -67061, anchor: anchor,
                               isPlatformBinary: platform, isHardenedRuntime: false, cdhash: nil))
    }

    @Test(arguments: [
        (identity(.apple, id: "com.apple.ssh", platform: true), "Apple-signed, part of macOS (com.apple.ssh)."),
        (identity(.apple, id: "com.apple.dt.Xcode"), "Apple-signed (com.apple.dt.Xcode)."),
        (identity(.developerTeam, id: "app.makio.PassStore.cli", team: "ABCDE12345"), "Signed by developer team ABCDE12345 as app.makio.PassStore.cli."),
        (identity(.adHoc), "Ad-hoc signed (no developer identity); claims to be “com.example.tool”."),
        (identity(.unverified, team: "ABCDE12345"), "Signature not issued by Apple; claims to be “com.example.tool” from team ABCDE12345."),
        (identity(.unverified, id: nil), "Signature not issued by Apple; claims to be no identifier."),
        (identity(.apple, id: "com.apple.ssh", valid: false), "Code signature is not valid; claims to be “com.apple.ssh”."),
        (.notDetermined(.permissionDenied), "Code signature could not be checked (permission denied)."),
    ] as [(Observed<CodeIdentity>, String)])
    func identityWording(_ identity: Observed<CodeIdentity>, _ expected: String) {
        #expect(formatter.identityLine(identity) == expected)
    }
}
