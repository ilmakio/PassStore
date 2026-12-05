import Foundation
import PassStoreIPC

/// Decides every terminal and SSH-agent request: deny, ask, or covered by a window (§3).
///
/// A deterministic state machine. Its only inputs are the arguments, the injected clock and
/// its own state (windows, rate-limit history), so the same sequence of calls always gives the
/// same decisions. It never touches the vault and never shows UI.
///
/// ## Order of checks in `evaluate`
///
/// 1. The peer must run as our user (§2.3), even for `status`.
/// 2. `status` is then always allowed.
/// 3. Origin (D11): remote, headless or undetermined lineage is denied without a prompt.
/// 4. Session state: inactive console or locked screen is denied without a prompt.
/// 5. Rate limits (§3.6): a blocked session, then the global cap. SSH identity listing has its
///    own cap instead (`RateLimits.identityListingCap`), counted per terminal session: a client
///    listing in a loop uses up only its own session's listings, never another session's, and
///    never the cap that signatures and tool requests share. The key lookup in front of a
///    signature is not a listing and consumes nothing (`sshKeyLookupDenial`).
/// 6. Request rules: forwarded agent (§5.5), D12 implicit variables, reserved names (§4.3).
/// 7. Locked vault: `scan --staged` fails open (D10) or, with `--strict`, closed; SSH identity
///    listing needs an unlock only; everything else is a prompt that unlocks and approves.
///    Windows never apply while locked.
/// 8. Unlocked: SSH identity listing is allowed; a live window with an identical scope allows;
///    anything else is a prompt, offering a window where D4 permits one.
public struct PolicyEngine: Sendable {
    public private(set) var settings: PolicySettings
    public var formatter: PeerDescriptionFormatter
    private let clock: any PolicyClock

    private var windows: [WindowID: ApprovalWindow] = [:]
    private var nextWindowID: UInt64 = 1
    private var nextPromptID: UInt64 = 1
    /// Bumped by every event that ends windows; prompts from an older epoch are void.
    private var epoch: UInt64 = 0
    /// Times of requests admitted past the global cap.
    private var admitted: [Date] = []
    /// Times of SSH identity listings admitted past their own cap, per session.
    private var admittedListings: [SessionAnchor: [Date]] = [:]
    private var recentDenials: [RateLimitKey: [Date]] = [:]
    private var blocked: [RateLimitKey: Date] = [:]
    private var blockCauses: [RateLimitKey: String] = [:]

    /// Denials count per terminal session and, separately, per running app: a new pty
    /// (`script`) makes a new session, but not a new app.
    enum RateLimitKey: Hashable, Sendable {
        case session(SessionAnchor)
        case application(ApplicationProcess)

        static func keys(for session: SessionAnchor) -> [RateLimitKey] {
            [.session(session)] + (session.application.map { [.application($0)] } ?? [])
        }
    }

    public init(settings: PolicySettings = PolicySettings(), formatter: PeerDescriptionFormatter = PeerDescriptionFormatter(), clock: any PolicyClock = SystemPolicyClock()) {
        self.settings = settings
        self.formatter = formatter
        self.clock = clock
    }

    // MARK: - Evaluation

    /// - Parameter allowsWindow: `false` when the request's own setting rules windows out (an
    ///   SSH key set to ask for every signature, X6): no live window is looked up and the
    ///   prompt offers none. A window opened while the setting allowed it can then never cover
    ///   the request (security review of #62, M2).
    public mutating func evaluate(
        _ request: AccessRequest,
        from peer: PeerDescription,
        environment: PolicyEnvironment,
        allowsWindow: Bool = true
    ) -> PolicyDecision {
        let now = clock.now()
        guard peer.euid == environment.userID else { return .deny(.otherUser(peer.euid)) }
        if case .status = request { return .allow(.noApprovalNeeded) }

        let origin = OriginClassifier.classify(peer)
        let session: SessionAnchor
        switch origin {
        case let .terminal(anchor), let .application(anchor): session = anchor
        case let .remote(indicator): return .deny(.remoteOrigin(indicator))
        case let .headless(indicator): return .deny(.headlessOrigin(indicator))
        case .undetermined: return .deny(.originUndetermined)
        }

        guard environment.isConsoleSessionActive else { return .deny(.consoleSessionInactive) }
        guard !environment.isScreenLocked else { return .deny(.screenLocked) }

        let limits = settings.rateLimits
        pruneRateLimitHistory(at: now)
        if let until = RateLimitKey.keys(for: session).compactMap({ blocked[$0] }).max() {
            return .deny(.sessionRateLimited(until: until))
        }
        if case .sshIdentities = request {
            admittedListings = admittedListings.compactMapValues { times in
                let recent = times.filter { $0 > now - limits.globalInterval && $0 <= now }
                return recent.isEmpty ? nil : recent
            }
            let listings = admittedListings[session] ?? []
            guard listings.count < limits.identityListingCap else { return .deny(.globalRateLimited) }
            admittedListings[session] = listings + [now]
        } else {
            admitted.removeAll { $0 <= now - limits.globalInterval || $0 > now }
            guard admitted.count < limits.globalRequestCap else { return .deny(.globalRateLimited) }
            admitted.append(now)
        }

        if let denial = Self.requestRuleViolation(request) { return .deny(denial) }

        if environment.isVaultLocked {
            // A locked vault has no windows, whether or not the lock event was delivered.
            if !windows.isEmpty { endAllWindows() }
            switch request {
            case let .scanStaged(scan):
                return scan.strict ? .deny(.vaultLockedStrictScan) : .failOpen(.vaultLockedScanSkipped)
            case .sshIdentities:
                return .needsUnlock
            default:
                return .needsApproval(makePrompt(request, peer: peer, origin: origin, session: session, requiresUnlock: true, allowsWindow: allowsWindow))
            }
        }

        if case .sshIdentities = request { return .allow(.noApprovalNeeded) }

        if allowsWindow, let scope = Self.windowScope(for: request, session: session, peer: peer) {
            pruneWindows(at: now)
            if let id = windows.values.filter({ $0.scope == scope && $0.isLive(at: now) }).map(\.id).min() {
                windows[id]!.uses += 1
                if let cap = windows[id]!.maximumUses, windows[id]!.uses >= cap { windows[id] = nil }
                return .allow(.window(id))
            }
        }
        return .needsApproval(makePrompt(request, peer: peer, origin: origin, session: session, requiresUnlock: false, allowsWindow: allowsWindow))
    }

    /// Whether the key lookup in front of an SSH signature is refused outright: checks 1, 3, 4
    /// and a blocked session or app of `evaluate`, and nothing else. It consumes no rate-limit
    /// budget and changes no state: the signature that follows is evaluated in full
    /// (`evaluate(.sshSign…)`), and counts once there. A client listing keys in a loop can
    /// therefore never make a real signature fail (security review of #62, M1).
    public func sshKeyLookupDenial(from peer: PeerDescription, environment: PolicyEnvironment) -> PolicyDenial? {
        let now = clock.now()
        guard peer.euid == environment.userID else { return .otherUser(peer.euid) }
        let session: SessionAnchor
        switch OriginClassifier.classify(peer) {
        case let .terminal(anchor), let .application(anchor): session = anchor
        case let .remote(indicator): return .remoteOrigin(indicator)
        case let .headless(indicator): return .headlessOrigin(indicator)
        case .undetermined: return .originUndetermined
        }
        guard environment.isConsoleSessionActive else { return .consoleSessionInactive }
        guard !environment.isScreenLocked else { return .screenLocked }
        if let until = RateLimitKey.keys(for: session).compactMap({ blocked[$0] }).filter({ $0 > now }).max() {
            return .sessionRateLimited(until: until)
        }
        return nil
    }

    /// Records the user's answer to a prompt this engine issued.
    public mutating func resolve(_ prompt: ApprovalPrompt, outcome: ApprovalOutcome) -> ApprovalResolution {
        let now = clock.now()
        switch outcome {
        case .denied:
            recordDenial(for: RateLimitKey.keys(for: prompt.session), at: now, cause: prompt.requester.details.first)
            return .refused(.user)
        case .timedOut:
            recordDenial(for: RateLimitKey.keys(for: prompt.session), at: now, cause: prompt.requester.details.first)
            return .refused(.timeout)
        case .cancelled:
            return .refused(.cancelled)
        case .approvedOnce, .approvedForWindow:
            guard prompt.epoch == epoch else { return .refused(.expired) }
            guard outcome == .approvedForWindow, let offer = prompt.windowOffer,
                  let limits = settings.effectiveLimits(for: offer.scope.kind)
            else { return .granted(window: nil) }
            let id = WindowID(rawValue: nextWindowID)
            nextWindowID += 1
            let window = ApprovalWindow(
                id: id,
                scope: offer.scope,
                createdAt: now,
                expiresAt: now.addingTimeInterval(min(offer.duration, limits.duration)),
                uses: 1,
                maximumUses: limits.maximumUses
            )
            if !(window.maximumUses.map { window.uses >= $0 } ?? false) { windows[id] = window }
            return .granted(window: id)
        }
    }

    /// A refusal that was not an answered prompt (refused at connect, or caught with another
    /// process talking than the one inspected): it counts toward the requester's *session*
    /// only, never its app, so one process cannot lock the person out of a whole terminal app;
    /// and not while that session is already blocked, so it cannot extend a block either. A
    /// peer with no local session counts nowhere.
    public mutating func recordRefusal(from peer: PeerDescription) {
        guard let session = OriginClassifier.classify(peer).sessionAnchor else { return }
        let cause = peer.executablePath.value.map { "\($0) (pid \(peer.pid))" } ?? "pid \(peer.pid)"
        recordDenial(for: [.session(session)], at: clock.now(), cause: cause)
    }

    /// What caused the block that applies to `peer`'s session or app, if one does: the
    /// requester of the denial that completed it.
    public func blockCause(for peer: PeerDescription) -> String? {
        guard let session = OriginClassifier.classify(peer).sessionAnchor else { return nil }
        let now = clock.now()
        return RateLimitKey.keys(for: session).first { (blocked[$0] ?? .distantPast) > now }.flatMap { blockCauses[$0] }
    }

    /// Clears every rate-limit block and the denial history (the person asked, or unlocked
    /// the vault). Windows are untouched.
    public mutating func resetRateLimits() {
        blocked.removeAll()
        blockCauses.removeAll()
        recentDenials.removeAll()
        admitted.removeAll()
        admittedListings.removeAll()
    }

    // MARK: - Events, revocation, settings

    /// Lock, sleep, screen lock, session switch, biometric change and quit end every window and
    /// void every prompt on screen.
    public mutating func handle(_ event: PolicyEvent) {
        endAllWindows()
    }

    /// Ends one window (Settings → revoke). Returns whether it existed.
    @discardableResult
    public mutating func revokeWindow(_ id: WindowID) -> Bool {
        windows.removeValue(forKey: id) != nil
    }

    public mutating func revokeAllWindows() {
        windows.removeAll()
    }

    /// Ends every SSH window of the key with this fingerprint (its setting changed, or it is
    /// no longer offered). Returns how many ended (security review of #62, M2).
    @discardableResult
    public mutating func revokeSSHWindows(keyFingerprint: String) -> Int {
        let ending = windows.filter { $0.value.scope.sshKeyFingerprint == keyFingerprint }.keys
        for id in ending { windows[id] = nil }
        return ending.count
    }

    /// New settings apply to new windows; existing windows end, so a shortened or disabled
    /// window cannot outlive the change.
    public mutating func updateSettings(_ newSettings: PolicySettings) {
        settings = newSettings
        endAllWindows()
    }

    /// Live windows, oldest first, for Settings.
    public func activeWindows() -> [ApprovalWindow] {
        let now = clock.now()
        return windows.values.filter { $0.isLive(at: now) }.sorted { $0.id < $1.id }
    }

    // MARK: - Rules

    /// D4: which requests can be covered by a window, and by what scope. `peer` is the
    /// requester: an SSHSIG window is bound to its program (`SSHSignatureRequester`).
    public static func windowScope(for request: AccessRequest, session: SessionAnchor, peer: PeerDescription) -> WindowScope? {
        switch request {
        case .status, .get, .copy, .scanPaths, .sshIdentities:
            return nil
        case let .list(filter), let .completions(filter):
            return .metadata(session: session, filter: filter)
        case let .run(run):
            // A window covers only this exact command, environment and program file. Without
            // the environment digest or the file's identity there is nothing to bind, and a
            // program that runs other code (a script, an interpreter, a launcher such as `env`)
            // is not covered by its own file's identity: per request only.
            // The file must also be one a window can safely bind to: validly signed, or out of
            // this user's reach (`ExecutableIdentity.canBeCoveredByWindow`).
            guard let environmentDigest = run.environmentDigest, let executable = run.executable,
                  executable.canBeCoveredByWindow, !runsOtherCode(run.executablePath)
            else { return nil }
            return .run(
                session: session,
                argumentsDigest: run.argumentsDigest,
                executablePath: run.executablePath,
                workingDirectory: run.workingDirectory,
                variables: Set(run.variables.map { VariableBinding(name: $0.name, source: $0.source) }),
                allowReserved: run.allowReserved,
                environmentDigest: environmentDigest,
                executable: executable
            )
        case .scanStaged:
            // No window: the repository path is only what the client claims, and each scan is
            // a match/no-match test of uploaded text against every stored secret. A window would
            // turn one approval into an unlimited guessing oracle.
            return nil
        case let .sshSign(sign):
            guard sign.forwarding != .forwarded else { return nil }
            switch sign.purpose {
            case let .authentication(_, hostKey?, _):
                return .sshAuthentication(session: session, keyFingerprint: sign.keyFingerprint, hostKeyFingerprint: hostKey)
            case .authentication(_, nil, _), .unrecognized:
                return nil
            case let .signature(namespace):
                // SSHSIG data carries no host key and no session binding, so the forwarding
                // state is always unknown: the window is bound to the program that asked too,
                // and never covers `ssh` itself (a connection that never binds, such as an
                // `ssh -A` session, could otherwise sign through a window `ssh-keygen` opened).
                guard let requester = SSHSignatureRequester(peer) else { return nil }
                return .sshSignature(session: session, keyFingerprint: sign.keyFingerprint, namespace: namespace, requester: requester)
            }
        }
    }

    static func requestRuleViolation(_ request: AccessRequest) -> PolicyDenial? {
        switch request {
        case let .sshSign(sign) where sign.forwarding == .forwarded:
            return .forwardedAgent
        case let .run(run):
            if let variable = run.variables.first(where: { $0.origin == .implicitFromOtherItem }) {
                return .implicitVariable(variable.name)
            }
            // Only names the requester typed (`--var NAME=`). A reserved key inside a `.env`
            // item is vault content: saying so before an approval would reveal that the item
            // resolved, so the caller checks those after approval (`reservedEnvItemVariable`).
            if !run.allowReserved,
               let variable = run.variables.first(where: { $0.origin == .explicitVariable && ReservedVariableNames.isReserved($0.name) }) {
                return .reservedVariableName(variable.name)
            }
            return nil
        default:
            return nil
        }
    }

    /// A reserved name among the variables a `.env` item provides, for the caller to refuse
    /// after the approval (see `requestRuleViolation`). Refused whatever `--allow-reserved`
    /// says: what an item defines is not the person's choice of name (the tool agrees).
    public static func reservedEnvItemVariable(in run: RunAccess) -> PolicyDenial? {
        guard let variable = run.variables.first(where: { $0.origin == .envItem && ReservedVariableNames.isReserved($0.name) })
        else { return nil }
        return .reservedVariableName(variable.name)
    }

    /// Programs whose own file says nothing about the code they run: interpreters, launchers
    /// that run a program named in their arguments, and tools that run code from the working
    /// folder or its configuration (build scripts, package scripts, hooks, plug-ins: security
    /// review of #62, Low 6). None of them gets a `run` window.
    public static let launcherNames: Set<String> = [
        "env", "xargs", "nohup", "nice", "time", "timeout", "caffeinate", "sudo", "doas", "open", "script", "arch",
        "exec", "command", "npx", "bunx", "pnpx", "uvx", "pipx", "make", "gmake", "just", "task",
        "git", "cargo", "go", "docker", "terraform", "npm", "pnpm", "yarn", "bun", "deno", "gradle", "mvn", "rake",
        "bundle", "pip", "pip3", "uv", "poetry", "swift", "xcodebuild",
    ]

    /// An interpreter (`OriginClassifier.isInterpreter`) or a launcher (`launcherNames`).
    public static func runsOtherCode(_ executablePath: String) -> Bool {
        let name = executablePath.split(separator: "/").last.map(String.init)?.lowercased() ?? ""
        return OriginClassifier.isInterpreter(executablePath) || launcherNames.contains(name)
    }

    // MARK: - Helpers

    private mutating func makePrompt(
        _ request: AccessRequest, peer: PeerDescription, origin: PeerOrigin, session: SessionAnchor, requiresUnlock: Bool, allowsWindow: Bool
    ) -> ApprovalPrompt {
        let id = PromptID(rawValue: nextPromptID)
        nextPromptID += 1

        var offer: WindowOffer?
        if allowsWindow, let scope = Self.windowScope(for: request, session: session, peer: peer), let limits = settings.effectiveLimits(for: scope.kind) {
            offer = WindowOffer(scope: scope, duration: limits.duration, maximumUses: limits.maximumUses)
        }

        var notes: [PromptNote] = []
        let subject: PromptSubject
        switch request {
        case let .get(value): subject = .value(value, delivery: .requester)
        case let .copy(value): subject = .value(value, delivery: .clipboard)
        case let .run(run):
            subject = .run(run)
            notes.append(.environmentReadableBySameUser)
        case let .list(filter): subject = .metadata(filter, isCompletion: false)
        case let .completions(filter): subject = .metadata(filter, isCompletion: true)
        case let .scanStaged(scan): subject = .stagedScan(repositoryPath: scan.repositoryPath)
        case .scanPaths: subject = .pathScan
        case let .sshSign(sign):
            subject = .sshSign(sign)
            if sign.forwarding == .unknown { notes.append(.forwardingUnknown) }
            if case .unrecognized = sign.purpose { notes.append(.unrecognizedData) }
        case .status, .sshIdentities:
            // Never prompted; kept total for exhaustiveness.
            subject = .pathScan
        }
        if case .terminal = session.kind, session.applicationPath == nil { notes.append(.terminalWithoutApplication) }
        if !(peer.codeIdentity.value?.isAttested ?? false) { notes.append(.requesterNotAttested) }

        return ApprovalPrompt(
            id: id,
            verb: request.verb,
            subject: subject,
            requester: formatter.present(peer),
            origin: origin,
            requiresUnlock: requiresUnlock,
            windowOffer: offer,
            notes: notes,
            coalescingKey: PromptCoalescingKey(session: session, request: request),
            epoch: epoch
        )
    }

    private mutating func endAllWindows() {
        windows.removeAll()
        epoch += 1
    }

    private mutating func pruneWindows(at now: Date) {
        windows = windows.filter { $0.value.isLive(at: now) }
    }

    /// Keeps the history bounded by the number of recently active sessions.
    private mutating func pruneRateLimitHistory(at now: Date) {
        let interval = settings.rateLimits.denialInterval
        blocked = blocked.filter { now < $0.value }
        blockCauses = blockCauses.filter { blocked[$0.key] != nil }
        recentDenials = recentDenials.compactMapValues { times in
            let recent = times.filter { $0 > now - interval && $0 <= now }
            return recent.isEmpty ? nil : recent
        }
    }

    /// Counts a denial against each key, except keys already blocked: a block runs its
    /// course and is never extended by what happens during it.
    private mutating func recordDenial(for keys: [RateLimitKey], at now: Date, cause: String?) {
        let limits = settings.rateLimits
        for key in keys where (blocked[key] ?? .distantPast) <= now {
            let threshold: Int
            switch key {
            case .session: threshold = limits.denialThreshold
            case .application: threshold = limits.applicationDenialThreshold
            }
            var times = (recentDenials[key] ?? []).filter { $0 > now - limits.denialInterval && $0 <= now }
            times.append(now)
            if times.count >= threshold {
                blocked[key] = now.addingTimeInterval(limits.sessionBlockDuration)
                blockCauses[key] = cause
                recentDenials[key] = nil
            } else {
                recentDenials[key] = times
            }
        }
    }
}
