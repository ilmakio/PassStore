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
/// 5. Rate limits (§3.6): a blocked session, then the global cap.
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
    private var recentDenials: [RateLimitKey: [Date]] = [:]
    private var blocked: [RateLimitKey: Date] = [:]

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

    public mutating func evaluate(_ request: AccessRequest, from peer: PeerDescription, environment: PolicyEnvironment) -> PolicyDecision {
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
        admitted.removeAll { $0 <= now - limits.globalInterval || $0 > now }
        guard admitted.count < limits.globalRequestCap else { return .deny(.globalRateLimited) }
        admitted.append(now)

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
                return .needsApproval(makePrompt(request, peer: peer, origin: origin, session: session, requiresUnlock: true))
            }
        }

        if case .sshIdentities = request { return .allow(.noApprovalNeeded) }

        if let scope = Self.windowScope(for: request, session: session) {
            pruneWindows(at: now)
            if let id = windows.values.filter({ $0.scope == scope && $0.isLive(at: now) }).map(\.id).min() {
                windows[id]!.uses += 1
                if let cap = windows[id]!.maximumUses, windows[id]!.uses >= cap { windows[id] = nil }
                return .allow(.window(id))
            }
        }
        return .needsApproval(makePrompt(request, peer: peer, origin: origin, session: session, requiresUnlock: false))
    }

    /// Records the user's answer to a prompt this engine issued.
    public mutating func resolve(_ prompt: ApprovalPrompt, outcome: ApprovalOutcome) -> ApprovalResolution {
        let now = clock.now()
        switch outcome {
        case .denied:
            recordDenial(for: prompt.session, at: now)
            return .refused(.user)
        case .timedOut:
            recordDenial(for: prompt.session, at: now)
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

    /// A refusal that was not an answered prompt, such as a connection caught with another
    /// process talking than the one inspected (`PeerBinding`): it counts toward the requester's
    /// session denial budget like a denial. A peer with no local session counts nowhere.
    public mutating func recordRefusal(from peer: PeerDescription) {
        guard let session = OriginClassifier.classify(peer).sessionAnchor else { return }
        recordDenial(for: session, at: clock.now())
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

    /// D4: which requests can be covered by a window, and by what scope.
    public static func windowScope(for request: AccessRequest, session: SessionAnchor) -> WindowScope? {
        switch request {
        case .status, .get, .copy, .scanPaths, .sshIdentities:
            return nil
        case let .list(filter), let .completions(filter):
            return .metadata(session: session, filter: filter)
        case let .run(run):
            return .run(
                session: session,
                argumentsDigest: run.argumentsDigest,
                executablePath: run.executablePath,
                workingDirectory: run.workingDirectory,
                variables: Set(run.variables.map { VariableBinding(name: $0.name, source: $0.source) }),
                allowReserved: run.allowReserved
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
                return .sshSignature(session: session, keyFingerprint: sign.keyFingerprint, namespace: namespace)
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
    /// after the approval (see `requestRuleViolation`).
    public static func reservedEnvItemVariable(in run: RunAccess) -> PolicyDenial? {
        guard !run.allowReserved,
              let variable = run.variables.first(where: { $0.origin == .envItem && ReservedVariableNames.isReserved($0.name) })
        else { return nil }
        return .reservedVariableName(variable.name)
    }

    // MARK: - Helpers

    private mutating func makePrompt(_ request: AccessRequest, peer: PeerDescription, origin: PeerOrigin, session: SessionAnchor, requiresUnlock: Bool) -> ApprovalPrompt {
        let id = PromptID(rawValue: nextPromptID)
        nextPromptID += 1

        var offer: WindowOffer?
        if let scope = Self.windowScope(for: request, session: session), let limits = settings.effectiveLimits(for: scope.kind) {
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
        recentDenials = recentDenials.compactMapValues { times in
            let recent = times.filter { $0 > now - interval && $0 <= now }
            return recent.isEmpty ? nil : recent
        }
    }

    private mutating func recordDenial(for session: SessionAnchor, at now: Date) {
        let limits = settings.rateLimits
        for key in RateLimitKey.keys(for: session) {
            let threshold: Int
            switch key {
            case .session: threshold = limits.denialThreshold
            case .application: threshold = limits.applicationDenialThreshold
            }
            var times = (recentDenials[key] ?? []).filter { $0 > now - limits.denialInterval && $0 <= now }
            times.append(now)
            if times.count >= threshold {
                blocked[key] = now.addingTimeInterval(limits.sessionBlockDuration)
                recentDenials[key] = nil
            } else {
                recentDenials[key] = times
            }
        }
    }
}
