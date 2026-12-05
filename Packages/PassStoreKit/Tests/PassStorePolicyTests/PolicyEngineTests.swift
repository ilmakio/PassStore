import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing

private func engine(_ clock: ManualClock = ManualClock(), settings: PolicySettings = PolicySettings()) -> PolicyEngine {
    PolicyEngine(settings: settings, formatter: PeerDescriptionFormatter(homeDirectory: "/Users/example"), clock: clock)
}

/// Asks, approves for a window, and returns the window.
private func openWindow(_ engine: inout PolicyEngine, _ request: AccessRequest, from peer: PeerDescription = Peers.terminal()) throws -> WindowID {
    let prompt = try #require(engine.evaluate(request, from: peer, environment: .unlocked).prompt)
    let resolution = engine.resolve(prompt, outcome: .approvedForWindow)
    guard case let .granted(id?) = resolution else {
        Issue.record("no window opened: \(resolution)")
        throw CancellationError()
    }
    return id
}

@Suite("Policy decisions")
struct PolicyDecisionTests {
    @Test func statusIsAllowedForAnyOriginButOnlyOurUser() {
        var policy = engine()
        for peer in [Peers.terminal(), Peers.remote, Peers.cron, Peers.undetermined] {
            #expect(policy.evaluate(.status, from: peer, environment: .locked) == .allow(.noApprovalNeeded))
        }
        let root = Peers.make(terminal: .none, ancestors: [], euid: 0)
        #expect(policy.evaluate(.status, from: root, environment: .unlocked) == .deny(.otherUser(0)))
    }

    static let denials: [(String, PeerDescription, PolicyEnvironment, AccessRequest, PolicyDenial, DenialReason)] = [
        ("other user", Peers.make(terminal: .none, ancestors: [], euid: getuid() + 1), .unlocked, Requests.list,
         .otherUser(getuid() + 1), .policy),
        ("ssh session", Peers.remote, .unlocked, Requests.list,
         .remoteOrigin(OriginIndicator(pid: 700, executablePath: "/usr/libexec/sshd-session")), .remote),
        ("cron", Peers.cron, .unlocked, Requests.get, .headlessOrigin(OriginIndicator(pid: 700, executablePath: "/usr/sbin/cron")), .remote),
        ("launchd agent", Peers.launchAgent, .unlocked, Requests.run(), .headlessOrigin(OriginIndicator(pid: 1, executablePath: nil, cause: .noRunningApplication)), .remote),
        ("undetermined lineage", Peers.undetermined, .unlocked, Requests.sshAuth(), .originUndetermined, .remote),
        ("console inactive", Peers.terminal(), PolicyEnvironment(isVaultLocked: false, isConsoleSessionActive: false), Requests.list,
         .consoleSessionInactive, .remote),
        ("screen locked", Peers.terminal(), PolicyEnvironment(isVaultLocked: false, isScreenLocked: true), Requests.list, .screenLocked, .remote),
        ("forwarded agent", Peers.ssh, .unlocked, Requests.sshAuth(forwarding: .forwarded), .forwardedAgent, .policy),
        ("forwarded agent signature", Peers.ssh, .unlocked, Requests.sshSignature(forwarding: .forwarded), .forwardedAgent, .policy),
        ("reserved name", Peers.terminal(), .unlocked,
         Requests.run(variables: [RunVariable(name: "DYLD_INSERT_LIBRARIES", source: ItemFieldReference(itemID: itemA), origin: .explicitVariable)]),
         .reservedVariableName("DYLD_INSERT_LIBRARIES"), .policy),
        ("D12 implicit variable", Peers.terminal(), .unlocked,
         Requests.run(variables: [RunVariable(name: "STRIPE_API_KEY", source: ItemFieldReference(itemID: itemB, fieldKey: "secretKey"), origin: .implicitFromOtherItem)]),
         .implicitVariable("STRIPE_API_KEY"), .policy),
        ("D10 strict scan while locked", Peers.terminal(), .locked,
         .scanStaged(StagedScanAccess(repositoryPath: "/Users/example/code/api", strict: true)), .vaultLockedStrictScan, .policy),
    ]

    /// A reserved key that comes from a `.env` item is vault content: refusing it before an
    /// approval would tell the requester that the item resolved. The engine prompts; the
    /// caller refuses after the approval.
    @Test func reservedNamesFromEnvItemsAreLeftForAfterApproval() {
        var policy = engine()
        let run = Requests.run(variables: [RunVariable(name: "PATH", source: ItemFieldReference(itemID: itemA), origin: .envItem)])
        #expect(policy.evaluate(run, from: Peers.terminal(), environment: .unlocked).prompt != nil)
        guard case let .run(access) = run else { return }
        #expect(PolicyEngine.reservedEnvItemVariable(in: access) == .reservedVariableName("PATH"))
        // Whatever --allow-reserved says: an item's own key is not the person's choice of name.
        var allowed = access
        allowed.allowReserved = true
        #expect(PolicyEngine.reservedEnvItemVariable(in: allowed) == .reservedVariableName("PATH"))
    }

    @Test(arguments: denials.indices)
    func deniedWithoutPrompt(_ index: Int) {
        let (name, peer, environment, request, expected, reason) = Self.denials[index]
        var policy = engine()
        let decision = policy.evaluate(request, from: peer, environment: environment)
        #expect(decision == .deny(expected), "\(name)")
        #expect(expected.wireReason == reason, "\(name)")
        #expect(expected.wireReason.rawValue == reason.rawValue)
    }

    @Test func remoteIsDeniedEvenWithAMatchingWindow() throws {
        var policy = engine()
        _ = try openWindow(&policy, Requests.list)
        var lookalike = Peers.remote
        // Same anchor fields as the local terminal would not help: the lineage decides first.
        lookalike.ancestors.insert(Peers.ancestor(700, "/usr/bin/login", offset: 11), at: 1)
        #expect(policy.evaluate(Requests.list, from: lookalike, environment: .unlocked).denial != nil)
    }

    @Test func reservedNamesPassWithAllowReserved() {
        var policy = engine()
        let request = Requests.run(variables: [RunVariable(name: "PATH", source: ItemFieldReference(itemID: itemA), origin: .explicitVariable)], allowReserved: true)
        #expect(policy.evaluate(request, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func implicitVariablesAreDeniedEvenWithAllowReserved() {
        var policy = engine()
        let request = Requests.run(variables: [RunVariable(name: "X", source: ItemFieldReference(itemID: itemB), origin: .implicitFromOtherItem)], allowReserved: true)
        #expect(policy.evaluate(request, from: Peers.terminal(), environment: .unlocked) == .deny(.implicitVariable("X")))
    }

    @Test(arguments: ["PATH", "BASH_ENV", "ENV", "IFS", "PS4", "SHELLOPTS", "PROMPT_COMMAND", "DYLD_LIBRARY_PATH", "LD_PRELOAD", "PASSSTORE_SOCKET"])
    func reservedNames(_ name: String) {
        #expect(ReservedVariableNames.isReserved(name))
    }

    @Test(arguments: ["PATHS", "MY_PATH", "path", "NODE_ENV", "ENVIRONMENT", "LDFLAGS"])
    func ordinaryNames(_ name: String) {
        #expect(!ReservedVariableNames.isReserved(name))
    }

    // MARK: Locked vault

    @Test func lockedVault() {
        var policy = engine()
        let peer = Peers.terminal()
        for (name, request, _) in Requests.all where name != "scanStaged" {
            let prompt = policy.evaluate(request, from: name.hasPrefix("ssh") ? Peers.ssh : peer, environment: .locked).prompt
            #expect(prompt?.requiresUnlock == true, "\(name)")
        }
        #expect(policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .locked) == .needsUnlock)
        #expect(policy.evaluate(Requests.scanStaged, from: peer, environment: .locked) == .failOpen(.vaultLockedScanSkipped))
    }

    @Test func unlockedIdentityListingNeedsNoApproval() {
        var policy = engine()
        #expect(policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .unlocked) == .allow(.noApprovalNeeded))
        #expect(policy.evaluate(.sshIdentities, from: Peers.remote, environment: .unlocked).denial != nil)
    }

    @Test func windowsNeverApplyWhileLocked() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.list)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked) == .allow(.window(id)))
        // The lock event was never delivered; the locked environment alone ends the window.
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .locked).prompt?.requiresUnlock == true)
        #expect(policy.activeWindows().isEmpty)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func approvingWhileLockedCanOpenAWindow() throws {
        var policy = engine()
        let prompt = try #require(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .locked).prompt)
        #expect(prompt.windowOffer != nil)
        guard case let .granted(id?) = policy.resolve(prompt, outcome: .approvedForWindow) else {
            Issue.record("no window")
            return
        }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked) == .allow(.window(id)))
    }
}

@Suite("Approval windows")
struct ApprovalWindowTests {
    /// D4: which requests get a window offer, of what kind and length.
    @Test(arguments: Requests.all.indices)
    func offers(_ index: Int) {
        let (name, request, kind) = Requests.all[index]
        var policy = engine()
        // SSHSIG data comes from `ssh-keygen` (git): `ssh` itself never gets a window for it.
        let peer = name == "sshSignature" ? Peers.sshKeygen : name.hasPrefix("ssh") ? Peers.ssh : Peers.terminal()
        let prompt = policy.evaluate(request, from: peer, environment: .unlocked).prompt
        #expect(prompt != nil, "\(name)")
        #expect(prompt?.windowOffer?.scope.kind == kind, "\(name)")
        if let kind {
            #expect(prompt?.windowOffer?.duration == kind.ceiling.duration, "\(name)")
            #expect(prompt?.windowOffer?.maximumUses == kind.ceiling.maximumUses, "\(name)")
        }
    }

    @Test func ceilingsMatchTheDesign() {
        #expect(WindowKind.run.ceiling == WindowLimits(duration: 600))
        #expect(WindowKind.metadata.ceiling == WindowLimits(duration: 900))
        #expect(WindowKind.stagedScan.ceiling == WindowLimits(duration: 3600))
        #expect(WindowKind.sshSign.ceiling == WindowLimits(duration: 600, maximumUses: 50))
    }

    @Test func getAndCopyAreNeverWindowed() {
        var policy = engine()
        for request in [Requests.get, Requests.copy] {
            let prompt = policy.evaluate(request, from: Peers.terminal(), environment: .unlocked).prompt!
            #expect(prompt.windowOffer == nil)
            // Asking for a window anyway grants this request only.
            #expect(policy.resolve(prompt, outcome: .approvedForWindow) == .granted(window: nil))
            #expect(policy.evaluate(request, from: Peers.terminal(), environment: .unlocked).prompt != nil)
        }
        #expect(policy.activeWindows().isEmpty)
    }

    @Test func runWindowCoversOnlyTheIdenticalRequest() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.run())
        let peer = Peers.terminal()
        #expect(policy.evaluate(Requests.run(), from: peer, environment: .unlocked) == .allow(.window(id)))
        // Another command in the same terminal tab, same everything else.
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(path: "/usr/local/bin/passstore"), environment: .unlocked) == .allow(.window(id)))

        let different: [(String, AccessRequest, PeerDescription)] = [
            ("argv", Requests.run(arguments: ["api-server", "run", "deploy"]), peer),
            ("argv split differently", Requests.run(arguments: ["api-server start"]), peer),
            ("executable", Requests.run(executable: "/Users/example/.evil/api-server"), peer),
            ("cwd", Requests.run(cwd: "/Users/example/code/other"), peer),
            ("items", Requests.run(variables: [RunVariable(name: "STRIPE_KEY", source: ItemFieldReference(itemID: itemB), origin: .envItem)]), peer),
            ("variable names", Requests.run(variables: [
                RunVariable(name: "STRIPE", source: ItemFieldReference(itemID: itemA), origin: .envItem),
                RunVariable(name: "DATABASE_URL", source: ItemFieldReference(itemID: itemA), origin: .envItem),
            ]), peer),
            ("allowReserved", Requests.run(allowReserved: true), peer),
            ("other terminal", Requests.run(), Peers.terminal(device: 0x1000004)),
            ("other tab, same tty number reused", Requests.run(), Peers.terminal(loginPID: 701)),
            ("IDE", Requests.run(), Peers.ide),
        ]
        for (name, request, requester) in different {
            #expect(policy.evaluate(request, from: requester, environment: .unlocked).prompt != nil, "\(name)")
        }
    }

    @Test func sshWindowIsBoundToKeyHostKeyAndTerminal() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.sshAuth(), from: Peers.ssh)
        #expect(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked) == .allow(.window(id)))
        // The user-assigned host name is display only.
        #expect(policy.evaluate(Requests.sshAuth(hostName: nil), from: Peers.ssh, environment: .unlocked) == .allow(.window(id)))
        #expect(policy.evaluate(Requests.sshAuth(hostKey: "SHA256:other"), from: Peers.ssh, environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.sshAuth(key: "SHA256:key2"), from: Peers.ssh, environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.sshAuth(hostKey: nil), from: Peers.ssh, environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.sshAuth(), from: Peers.terminal(device: 0x1000004, path: "/usr/bin/ssh"), environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.ssh, environment: .unlocked).prompt != nil)
    }

    /// Security review of #62, M2: a key narrowed back to "every signature" is never covered
    /// by a window it opened before, and revoking its windows ends only that key's.
    @Test func aKeyThatAsksEveryTimeIgnoresItsOldWindows() throws {
        var policy = engine()
        let auth = try openWindow(&policy, Requests.sshAuth(), from: Peers.ssh)
        let signature = try openWindow(&policy, Requests.sshSignature(), from: Peers.sshKeygen)
        let other = try openWindow(&policy, Requests.sshAuth(key: "SHA256:key2"), from: Peers.ssh)
        // The key's setting no longer allows windows: no lookup, and no window offered.
        let asked = try #require(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked, allowsWindow: false).prompt)
        #expect(asked.windowOffer == nil)
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.sshKeygen, environment: .unlocked, allowsWindow: false).prompt != nil)
        // Revoking the key ends its two windows and leaves the other key's.
        #expect(policy.revokeSSHWindows(keyFingerprint: "SHA256:key1") == 2)
        #expect(!policy.activeWindows().map(\.id).contains(auth))
        #expect(!policy.activeWindows().map(\.id).contains(signature))
        #expect(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.sshAuth(key: "SHA256:key2"), from: Peers.ssh, environment: .unlocked) == .allow(.window(other)))
    }

    @Test func sshSignatureWindowIsBoundToTheNamespace() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.sshSignature(), from: Peers.sshKeygen)
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.sshKeygen, environment: .unlocked) == .allow(.window(id)))
        #expect(policy.evaluate(Requests.sshSignature(namespace: "file"), from: Peers.sshKeygen, environment: .unlocked).prompt != nil)
    }

    /// SSHSIG data names no host and its connection never binds: the window belongs to the
    /// program that asked, by file and code identity, not to everything in the terminal.
    @Test func sshSignatureWindowIsBoundToTheRequestingProgram() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.sshSignature(), from: Peers.sshKeygen)
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.sshKeygen, environment: .unlocked) == .allow(.window(id)))
        // Another program in the same terminal session.
        let node = Peers.terminal(path: "/opt/homebrew/bin/node")
        #expect(policy.evaluate(Requests.sshSignature(), from: node, environment: .unlocked).prompt != nil)
        // The same path, another code identity (the file was replaced).
        var replaced = Peers.sshKeygen
        replaced.codeIdentity = .observed(CodeIdentity(
            signingIdentifier: "ssh-keygen", teamIdentifier: nil, validityError: nil,
            anchor: .adHoc, isPlatformBinary: false, isHardenedRuntime: false, cdhash: Data(repeating: 1, count: 20)
        ))
        #expect(policy.evaluate(Requests.sshSignature(), from: replaced, environment: .unlocked).prompt != nil)
    }

    /// A non-binding `ssh -A` session in the terminal where `ssh-keygen` was granted a window
    /// must not sign through it: `ssh` never gets an SSHSIG window, neither its own nor another's.
    @Test func theSSHClientNeverGetsAnSSHSignatureWindow() throws {
        var policy = engine()
        _ = try openWindow(&policy, Requests.sshSignature(), from: Peers.sshKeygen)
        let prompt = try #require(policy.evaluate(Requests.sshSignature(), from: Peers.ssh, environment: .unlocked).prompt)
        #expect(prompt.windowOffer == nil)
        #expect(policy.resolve(prompt, outcome: .approvedForWindow) == .granted(window: nil))
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.ssh, environment: .unlocked).prompt != nil)
        // Authentication windows are bound to a verified host key instead, and stay.
        let id = try openWindow(&policy, Requests.sshAuth(), from: Peers.ssh)
        #expect(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked) == .allow(.window(id)))
    }

    @Test func sshWindowEndsAfterFiftyUses() throws {
        let clock = ManualClock()
        var policy = engine(clock)
        let id = try openWindow(&policy, Requests.sshAuth(), from: Peers.ssh)
        // The approval itself was use 1. Window-covered requests count toward the global cap of
        // 30 a minute, so the uses are spread out.
        for use in 2...50 {
            clock.advance(2.5)
            #expect(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked) == .allow(.window(id)), "use \(use)")
        }
        clock.advance(2.5)
        #expect(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked).prompt != nil)
    }

    @Test func listAndCompletionsShareAWindowPerFilter() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.list)
        #expect(policy.evaluate(Requests.completions, from: Peers.terminal(), environment: .unlocked) == .allow(.window(id)))
        #expect(policy.evaluate(.list(ListFilter(workspace: "Work")), from: Peers.terminal(), environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(.list(ListFilter(workspace: "Work", environment: "Prod", includeArchived: true)), from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    /// Each scan matches uploaded text against every stored secret; a window would make one
    /// approval an unlimited guessing oracle.
    @Test func stagedScansAreApprovedPerRequest() throws {
        var policy = engine()
        let prompt = try #require(policy.evaluate(Requests.scanStaged, from: Peers.terminal(), environment: .unlocked).prompt)
        #expect(prompt.windowOffer == nil)
        #expect(policy.resolve(prompt, outcome: .approvedForWindow) == .granted(window: nil))
        #expect(policy.evaluate(Requests.scanStaged, from: Peers.terminal(), environment: .unlocked).prompt != nil)
        #expect(PolicyEngine.windowScope(
            for: Requests.scanStaged, session: try #require(OriginClassifier.classify(Peers.terminal()).sessionAnchor), peer: Peers.terminal()
        ) == nil)
    }

    // MARK: Expiry

    @Test(arguments: WindowKind.allCases.filter { $0 != .stagedScan })
    func windowsExpireAtTheirDuration(_ kind: WindowKind) throws {
        let request: AccessRequest = switch kind {
        case .run: Requests.run()
        case .metadata: Requests.list
        case .stagedScan: Requests.scanStaged
        case .sshSign: Requests.sshAuth()
        }
        let peer = kind == .sshSign ? Peers.ssh : Peers.terminal()
        let clock = ManualClock()
        var policy = engine(clock)
        let id = try openWindow(&policy, request, from: peer)
        clock.advance(kind.ceiling.duration - 1)
        #expect(policy.evaluate(request, from: peer, environment: .unlocked) == .allow(.window(id)))
        clock.advance(1)
        #expect(policy.evaluate(request, from: peer, environment: .unlocked).prompt != nil)
        #expect(policy.activeWindows().isEmpty)
    }

    @Test(arguments: PolicyEvent.allCases)
    func eventsEndEveryWindow(_ event: PolicyEvent) throws {
        var policy = engine()
        _ = try openWindow(&policy, Requests.run())
        _ = try openWindow(&policy, Requests.sshAuth(), from: Peers.ssh)
        #expect(policy.activeWindows().count == 2)
        policy.handle(event)
        #expect(policy.activeWindows().isEmpty)
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.sshAuth(), from: Peers.ssh, environment: .unlocked).prompt != nil)
    }

    @Test(arguments: PolicyEvent.allCases)
    func eventsVoidPromptsOnScreen(_ event: PolicyEvent) throws {
        var policy = engine()
        let prompt = try #require(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked).prompt)
        policy.handle(event)
        #expect(policy.resolve(prompt, outcome: .approvedForWindow) == .refused(.expired))
        #expect(policy.resolve(prompt, outcome: .approvedOnce) == .refused(.expired))
        #expect(policy.activeWindows().isEmpty)
    }

    @Test func aClockThatGoesBackwardsEndsWindows() throws {
        let clock = ManualClock()
        var policy = engine(clock)
        _ = try openWindow(&policy, Requests.list)
        clock.advance(-3600)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    // MARK: Revocation and settings

    @Test func revocation() throws {
        var policy = engine()
        let run = try openWindow(&policy, Requests.run())
        let list = try openWindow(&policy, Requests.list)
        #expect(policy.activeWindows().map(\.id) == [run, list])
        let revoked = policy.revokeWindow(run)
        let revokedAgain = policy.revokeWindow(run)
        #expect(revoked && !revokedAgain)
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked) == .allow(.window(list)))
        policy.revokeAllWindows()
        #expect(policy.activeWindows().isEmpty)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func activeWindowsDescribeTheirScope() throws {
        let clock = ManualClock()
        var policy = engine(clock)
        let id = try openWindow(&policy, Requests.sshAuth(), from: Peers.ssh)
        let window = try #require(policy.activeWindows().first)
        #expect(window.id == id)
        #expect(window.createdAt == clock.now())
        #expect(window.expiresAt == clock.now().addingTimeInterval(600))
        #expect(window.uses == 1)
        #expect(window.maximumUses == 50)
        #expect(window.scope == .sshAuthentication(session: OriginClassifier.classify(Peers.ssh).sessionAnchor!, keyFingerprint: "SHA256:key1", hostKeyFingerprint: "SHA256:hostkey1"))
    }

    @Test func settingsCannotExceedTheDesign() {
        var settings = PolicySettings()
        settings.windowLimits[.run] = WindowLimits(duration: 24 * 3600)
        settings.windowLimits[.sshSign] = WindowLimits(duration: 60, maximumUses: 1000)
        settings.windowLimits[.metadata] = WindowLimits(duration: 0)
        #expect(settings.effectiveLimits(for: .run) == WindowLimits(duration: 600))
        #expect(settings.effectiveLimits(for: .sshSign) == WindowLimits(duration: 60, maximumUses: 50))
        #expect(settings.effectiveLimits(for: .metadata) == nil)
        settings.offersWindows = false
        #expect(WindowKind.allCases.allSatisfy { settings.effectiveLimits(for: $0) == nil })
    }

    @Test func windowsOffMeansEveryRequestAsks() {
        var settings = PolicySettings()
        settings.offersWindows = false
        var policy = engine(settings: settings)
        let prompt = policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked).prompt!
        #expect(prompt.windowOffer == nil)
        #expect(policy.resolve(prompt, outcome: .approvedForWindow) == .granted(window: nil))
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func shorterSettingsApplyAndEndExistingWindows() throws {
        let clock = ManualClock()
        var policy = engine(clock)
        _ = try openWindow(&policy, Requests.run())
        var settings = PolicySettings()
        settings.windowLimits[.run] = WindowLimits(duration: 60)
        policy.updateSettings(settings)
        #expect(policy.activeWindows().isEmpty)
        let id = try openWindow(&policy, Requests.run())
        clock.advance(59)
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked) == .allow(.window(id)))
        clock.advance(1)
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }
}

@Suite("Rate limits")
struct RateLimitTests {
    private func deny(_ policy: inout PolicyEngine, _ outcome: ApprovalOutcome = .denied, from peer: PeerDescription = Peers.terminal()) {
        let prompt = policy.evaluate(Requests.get, from: peer, environment: .unlocked).prompt!
        _ = policy.resolve(prompt, outcome: outcome)
    }

    @Test func threeDenialsBlockTheSessionForFiveMinutes() {
        let clock = ManualClock()
        var policy = engine(clock)
        deny(&policy)
        clock.advance(20)
        deny(&policy, .timedOut)
        clock.advance(20)
        deny(&policy)
        let decision = policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked)
        #expect(decision == .deny(.sessionRateLimited(until: clock.now().addingTimeInterval(300))))
        #expect(decision.denial?.wireReason == .rateLimited)
        // Another terminal is unaffected.
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(device: 0x1000004), environment: .unlocked).prompt != nil)
        // Windows from the blocked session do not bypass the block either.
        clock.advance(299)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).denial != nil)
        clock.advance(1)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    /// A connection caught with another process talking (`PeerBindingCheck` in the app) counts like a denial
    /// for the session it came from; a peer with no session counts nowhere.
    @Test func refusalsWithoutAPromptCountTowardTheSession() {
        let clock = ManualClock()
        var policy = engine(clock)
        policy.recordRefusal(from: Peers.cron)
        policy.recordRefusal(from: Peers.terminal())
        deny(&policy)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
        policy.recordRefusal(from: Peers.terminal())
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).denial?.wireReason == .rateLimited)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(device: 0x1000004), environment: .unlocked).prompt != nil)
    }

    /// A new pty per attempt (`script`) makes a new terminal session every time; the running
    /// app above them all collects the denials too, and blocks after six.
    @Test func denialsAcrossNewPtysBlockTheApp() {
        let clock = ManualClock()
        var policy = engine(clock)
        for attempt in 0..<6 {
            let pty = Peers.terminal(device: 0x1000100 + UInt32(attempt), loginPID: 7000 + pid_t(attempt))
            let prompt = policy.evaluate(Requests.get, from: pty, environment: .unlocked).prompt!
            _ = policy.resolve(prompt, outcome: .denied)
            clock.advance(5)
        }
        let fresh = Peers.terminal(device: 0x1000200, loginPID: 7100)
        #expect(policy.evaluate(Requests.list, from: fresh, environment: .unlocked).denial?.wireReason == .rateLimited)
        clock.advance(300)
        #expect(policy.evaluate(Requests.list, from: fresh, environment: .unlocked).prompt != nil)
    }

    @Test func denialsSpreadOverMoreThanAMinuteDoNotBlock() {
        let clock = ManualClock()
        var policy = engine(clock)
        for _ in 0..<6 {
            deny(&policy)
            clock.advance(31)
        }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func cancellationsAndApprovalsDoNotCount() {
        var policy = engine()
        for _ in 0..<5 {
            deny(&policy, .cancelled)
            deny(&policy, .approvedOnce)
        }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func globalCap() {
        let clock = ManualClock()
        var policy = engine(clock)
        for index in 0..<30 {
            let peer = Peers.terminal(device: UInt32(0x1000100 + index))
            #expect(policy.evaluate(Requests.list, from: peer, environment: .unlocked).prompt != nil)
            clock.advance(1)
        }
        let decision = policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked)
        #expect(decision == .deny(.globalRateLimited))
        // The cap slides: the first request leaves the minute.
        clock.advance(30)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked) == .deny(.globalRateLimited))
    }

    /// ssh lists the keys before every connection: a client listing in a loop must not use up
    /// the cap that signatures and tool requests share, so listings have a cap of their own.
    @Test func identityListingsHaveTheirOwnCap() {
        let clock = ManualClock()
        var policy = engine(clock)
        for index in 0..<120 {
            #expect(policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .unlocked) == .allow(.noApprovalNeeded), "listing \(index)")
        }
        #expect(policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .unlocked) == .deny(.globalRateLimited))
        // Signatures and tool requests still have their whole cap.
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.sshKeygen, environment: .unlocked).prompt != nil)
        for index in 0..<29 {
            let peer = Peers.terminal(device: UInt32(0x1000100 + index))
            #expect(policy.evaluate(Requests.list, from: peer, environment: .unlocked).prompt != nil)
        }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked) == .deny(.globalRateLimited))
        // And a full cap of requests leaves listing alone.
        clock.advance(61)
        for index in 0..<30 {
            let peer = Peers.terminal(device: UInt32(0x1000200 + index))
            #expect(policy.evaluate(Requests.list, from: peer, environment: .unlocked).prompt != nil)
        }
        #expect(policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .unlocked) == .allow(.noApprovalNeeded))
    }

    /// Security review of #62, M1: a client listing in a loop uses up only its own session's
    /// listings. Another session still lists, and the key lookup in front of a signature
    /// consumes nothing and is still admitted, so the signature reaches its prompt.
    @Test func aListingLoopStarvesNeitherOtherSessionsNorSignatures() {
        let clock = ManualClock()
        var policy = engine(clock)
        for _ in 0..<500 { _ = policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .unlocked) }
        #expect(policy.evaluate(.sshIdentities, from: Peers.ssh, environment: .unlocked) == .deny(.globalRateLimited))
        let otherSession = Peers.terminal(device: 0x1000999)
        #expect(policy.evaluate(.sshIdentities, from: otherSession, environment: .unlocked) == .allow(.noApprovalNeeded))
        #expect(policy.sshKeyLookupDenial(from: Peers.ssh, environment: .unlocked) == nil)
        #expect(policy.sshKeyLookupDenial(from: Peers.sshKeygen, environment: .unlocked) == nil)
        #expect(policy.evaluate(Requests.sshSignature(), from: Peers.sshKeygen, environment: .unlocked).prompt != nil)
        // The lookup consumes nothing: thousands of them leave the shared cap whole.
        for _ in 0..<1000 { #expect(policy.sshKeyLookupDenial(from: Peers.sshKeygen, environment: .unlocked) == nil) }
        for index in 0..<29 {
            #expect(policy.evaluate(Requests.list, from: Peers.terminal(device: UInt32(0x1000300 + index)), environment: .unlocked).prompt != nil)
        }
    }

    /// The lookup still refuses what needs no evaluation.
    @Test func theSignKeyLookupRefusesRemoteOriginsAndALockedScreen() {
        let policy = engine()
        #expect(policy.sshKeyLookupDenial(from: Peers.remote, environment: .unlocked) != nil)
        var locked = PolicyEnvironment.unlocked
        locked.isScreenLocked = true
        #expect(policy.sshKeyLookupDenial(from: Peers.ssh, environment: locked) == .screenLocked)
    }

    /// The design caps requests, not prompts: requests a window covers count too.
    @Test func windowCoveredRequestsCountTowardTheCap() throws {
        var policy = engine()
        let id = try openWindow(&policy, Requests.run())
        for _ in 0..<29 {
            #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked) == .allow(.window(id)))
        }
        #expect(policy.evaluate(Requests.run(), from: Peers.terminal(), environment: .unlocked) == .deny(.globalRateLimited))
    }

    @Test func refusedOriginsDoNotUseTheCap() {
        var policy = engine()
        for _ in 0..<100 {
            #expect(policy.evaluate(Requests.list, from: Peers.remote, environment: .unlocked).denial != nil)
            #expect(policy.evaluate(.status, from: Peers.terminal(), environment: .unlocked) == .allow(.noApprovalNeeded))
        }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }
}

@Suite("Policy properties")
struct PolicyPropertyTests {
    enum Step {
        case evaluate(Int, Int, Bool)
        case resolve(ApprovalOutcome)
        case event(PolicyEvent)
        case advance(TimeInterval)
        case revokeAll
    }

    static let peers: [PeerDescription] = [Peers.terminal(), Peers.terminal(device: 0x1000004), Peers.ssh, Peers.ide, Peers.remote, Peers.cron, Peers.undetermined]

    static func randomSteps(seed: UInt64, count: Int) -> [Step] {
        var random = SplitMix64(seed: seed)
        return (0..<count).map { _ in
            switch Int.random(in: 0..<20, using: &random) {
            case 0..<10: .evaluate(Int.random(in: 0..<Requests.all.count, using: &random), Int.random(in: 0..<peers.count, using: &random), Int.random(in: 0..<8, using: &random) == 0)
            case 10..<15: .resolve(ApprovalOutcome.allCases.randomElement(using: &random)!)
            case 15: .event(PolicyEvent.allCases.randomElement(using: &random)!)
            case 16: .revokeAll
            default: .advance(Double(Int.random(in: 0..<400, using: &random)))
            }
        }
    }

    enum Logged: Equatable {
        case decision(PolicyDecision)
        case resolution(ApprovalResolution)
    }

    /// Runs the steps, checking invariants, and returns every decision.
    static func run(_ steps: [Step]) -> [Logged] {
        let clock = ManualClock()
        var policy = engine(clock)
        var pending: [(ApprovalPrompt, AccessRequest, PeerDescription)] = []
        var log: [Logged] = []
        for step in steps {
            switch step {
            case let .evaluate(requestIndex, peerIndex, locked):
                let request = Requests.all[requestIndex].1
                let peer = peers[peerIndex]
                let decision = policy.evaluate(request, from: peer, environment: locked ? .locked : .unlocked)
                log.append(.decision(decision))
                let origin = OriginClassifier.classify(peer)
                switch decision {
                case .allow(.noApprovalNeeded):
                    Issue.record("only status and identity listing are free: \(request)")
                case let .allow(.window(id)):
                    #expect(!locked, "window used while locked")
                    #expect(origin.isLocalInteractive)
                    #expect(Requests.all[requestIndex].2 != nil, "window for a non-windowable request")
                    let window = policy.activeWindows().first { $0.id == id }
                    if let window {
                        #expect(window.scope == PolicyEngine.windowScope(for: request, session: origin.sessionAnchor!, peer: peer))
                        #expect(clock.now() < window.expiresAt)
                    }
                case let .needsApproval(prompt):
                    #expect(origin.isLocalInteractive)
                    #expect(prompt.requiresUnlock == locked)
                    if prompt.windowOffer != nil { #expect(Requests.all[requestIndex].2 != nil) }
                    pending.append((prompt, request, peer))
                case .deny, .failOpen, .needsUnlock:
                    break
                }
                if !origin.isLocalInteractive { #expect(decision.denial != nil, "non-local origin not denied") }
            case let .resolve(outcome):
                guard !pending.isEmpty else { continue }
                let (prompt, _, _) = pending.removeFirst()
                let resolution = policy.resolve(prompt, outcome: outcome)
                log.append(.resolution(resolution))
                if case .granted(let id?) = resolution { #expect(prompt.windowOffer != nil && outcome == .approvedForWindow, "\(id)") }
            case let .event(event):
                policy.handle(event)
                #expect(policy.activeWindows().isEmpty)
            case let .advance(seconds):
                clock.advance(seconds)
            case .revokeAll:
                policy.revokeAllWindows()
            }
            for window in policy.activeWindows() {
                #expect(window.expiresAt.timeIntervalSince(window.createdAt) <= window.scope.kind.ceiling.duration)
                if let cap = window.maximumUses { #expect(window.uses < cap) }
            }
        }
        return log
    }

    @Test(arguments: 0..<40)
    func invariantsHold(_ seed: Int) {
        _ = Self.run(Self.randomSteps(seed: UInt64(seed), count: 300))
    }

    @Test func decisionsAreDeterministic() {
        let steps = Self.randomSteps(seed: 4242, count: 500)
        #expect(Self.run(steps) == Self.run(steps))
    }
}


/// H2 and M1 of the third review: what a run window is bound to, and lockouts that cannot be
/// extended or aimed at a whole app.
@Suite("Run windows and lockouts")
struct RunWindowAndLockoutTests {
    private func openWindow(_ policy: inout PolicyEngine, _ request: AccessRequest) throws -> WindowID {
        let prompt = try #require(policy.evaluate(request, from: Peers.terminal(), environment: .unlocked).prompt)
        guard case let .granted(id?) = policy.resolve(prompt, outcome: .approvedForWindow) else {
            throw CancellationError()
        }
        return id
    }

    @Test func aRunWindowIsBoundToTheEnvironmentAndTheProgramFile() throws {
        var policy = PolicyEngine(clock: ManualClock())
        let id = try openWindow(&policy, .run(Requests.runAccess()))
        #expect(policy.evaluate(.run(Requests.runAccess()), from: Peers.terminal(), environment: .unlocked) == .allow(.window(id)))

        // NODE_OPTIONS (or anything else) in the inherited environment: asked again.
        let changedEnvironment = Requests.runAccess(environment: ["HOME=/Users/example", "TERM=xterm-256color", "NODE_OPTIONS=--require /tmp/x.js"])
        #expect(policy.evaluate(.run(changedEnvironment), from: Peers.terminal(), environment: .unlocked).prompt != nil)

        // The program file edited (size, mtime) or replaced (inode): asked again.
        var edited = Requests.programFile
        edited.modifiedSeconds += 1
        #expect(policy.evaluate(.run(Requests.runAccess(file: edited)), from: Peers.terminal(), environment: .unlocked).prompt != nil)
        var replaced = Requests.programFile
        replaced.inode += 1
        #expect(policy.evaluate(.run(Requests.runAccess(file: replaced)), from: Peers.terminal(), environment: .unlocked).prompt != nil)
        var resigned = Requests.programFile
        resigned.cdhash = Data(repeating: 0xCD, count: 20)
        #expect(policy.evaluate(.run(Requests.runAccess(file: resigned)), from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test(arguments: [
        ("no environment digest", { var run = Requests.runAccess(); run.environmentDigest = nil; return run }()),
        ("no file identity", Requests.runAccess(file: nil)),
        ("a script (#!)", { var file = Requests.programFile; file.isScript = true; return Requests.runAccess(file: file) }()),
        ("an interpreter", Requests.runAccess(arguments: ["python3", "manage.py"], executable: "/usr/bin/python3")),
        ("a launcher", Requests.runAccess(arguments: ["env", "npm", "start"], executable: "/usr/bin/env")),
        ("make", Requests.runAccess(arguments: ["make", "deploy"], executable: "/usr/bin/make")),
        // Security review of #62, Low 6: tools that run code from the working folder.
        ("npm", Requests.runAccess(arguments: ["npm", "start"], executable: "/opt/homebrew/bin/npm")),
        ("git", Requests.runAccess(arguments: ["git", "commit"], executable: "/usr/bin/git")),
        ("cargo", Requests.runAccess(arguments: ["cargo", "run"], executable: "/Users/example/.cargo/bin/cargo")),
        ("xcodebuild", Requests.runAccess(arguments: ["xcodebuild", "test"], executable: "/usr/bin/xcodebuild")),
        // Security review of #62, M3: a file this user can change needs a valid signature,
        // and a file identity without the change time (an older tool) binds nothing.
        ("an unsigned file the user can write", {
            var file = Requests.programFile; file.cdhash = nil; file.writableByUser = true; return Requests.runAccess(file: file)
        }()),
        ("an unsigned file, writability unknown", {
            var file = Requests.programFile; file.cdhash = nil; file.writableByUser = nil; return Requests.runAccess(file: file)
        }()),
        ("no change time", { var file = Requests.programFile; file.changedSeconds = nil; return Requests.runAccess(file: file) }()),
    ] as [(String, RunAccess)])
    func noWindowIsOfferedWithoutSomethingToBindTo(_ name: String, _ run: RunAccess) throws {
        var policy = PolicyEngine(clock: ManualClock())
        let prompt = try #require(policy.evaluate(.run(run), from: Peers.terminal(), environment: .unlocked).prompt)
        #expect(prompt.windowOffer == nil, "\(name)")
        #expect(policy.resolve(prompt, outcome: .approvedForWindow) == .granted(window: nil), "\(name)")
    }

    /// Security review of #62, M3: a window binds to an unsigned file only when this user
    /// cannot change it (a system tool), and to a signed one wherever it is (Homebrew).
    @Test func aWindowBindsToSignedFilesAndFilesOutOfReach() throws {
        var unsignedSystem = Requests.programFile
        unsignedSystem.cdhash = nil
        unsignedSystem.writableByUser = false
        var signedWritable = Requests.programFile
        signedWritable.writableByUser = true
        for file in [unsignedSystem, signedWritable] {
            var policy = PolicyEngine(clock: ManualClock())
            let prompt = try #require(policy.evaluate(.run(Requests.runAccess(file: file)), from: Peers.terminal(), environment: .unlocked).prompt)
            #expect(prompt.windowOffer != nil)
        }
        // The change time is part of the binding: a rewrite with the modification time set
        // back is asked about again.
        var policy = PolicyEngine(clock: ManualClock())
        _ = try openWindow(&policy, .run(Requests.runAccess()))
        var rewritten = Requests.programFile
        rewritten.changedNanoseconds = 1
        #expect(policy.evaluate(.run(Requests.runAccess(file: rewritten)), from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    /// Refusals at connect count against the session only: six of them, from one process
    /// opening a new pty each time, never block the app.
    @Test func refusalsAtConnectNeverBlockTheApp() {
        let clock = ManualClock()
        var policy = PolicyEngine(clock: clock)
        for attempt in 0..<12 {
            policy.recordRefusal(from: Peers.terminal(device: 0x1000300 + UInt32(attempt), loginPID: 7300 + pid_t(attempt)))
        }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(device: 0x1000400, loginPID: 7400), environment: .unlocked).prompt != nil)
    }

    /// A block runs its course: refusals and denials during it do not extend it.
    @Test func aBlockCannotBeExtended() {
        let clock = ManualClock()
        var policy = PolicyEngine(clock: clock)
        for _ in 0..<3 { policy.recordRefusal(from: Peers.terminal()) }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).denial?.wireReason == .rateLimited)
        #expect(policy.blockCause(for: Peers.terminal()) == "/Applications/PassStore.app/Contents/Helpers/passstore (pid 900)")
        for _ in 0..<50 {
            clock.advance(5)
            policy.recordRefusal(from: Peers.terminal())
        }
        clock.advance(301 - 250)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }

    @Test func limitsCanBeReset() {
        var policy = PolicyEngine(clock: ManualClock())
        for _ in 0..<3 { policy.recordRefusal(from: Peers.terminal()) }
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).denial != nil)
        policy.resetRateLimits()
        #expect(policy.blockCause(for: Peers.terminal()) == nil)
        #expect(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt != nil)
    }
}
