import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import PassStoreRefs

/// The parts of the Mac's state the policy needs (§3.5): another user's session in front, or the
/// screen locked, denies without a prompt.
struct SystemSessionState: Equatable, Sendable {
    var isConsoleSessionActive = true
    var isScreenLocked = false
}

/// Answers `passstore` requests from the unlocked vault (§3, §4).
///
/// For every request except `status`:
///
/// 1. **Locked vault.** The policy is asked about the request as far as it can be known without
///    the vault (who is asking, from where, how often). Remote, headless and rate-limited
///    requests are denied here. `scan --staged` fails open at once (D10: the tool decides,
///    with `--strict`, whether that fails the commit); for a scan this happens before its
///    upload is accepted (`preflightScan`). Anything else waits for the person to unlock
///    PassStore themselves (an `awaitingUnlock` event, and the panel saying so); the vault is
///    never unlocked implicitly. No unlock within the timeout is `lockedTimeout`.
/// 2. **Resolution** against the vault's metadata. Whether a reference resolves is never told
///    to a requester before an approval: a reference that does not resolve gets the same prompt
///    flow, showing the reference exactly as typed, and its error (not found, ambiguous with
///    candidates, defined twice) is the answer to an approved prompt.
/// 3. **Policy.** Denied, covered by a window, or a prompt (`awaitingApproval`) for this one
///    requester, approved only with Touch ID, an Apple Watch, or, under D3, the login password.
/// 4. **After an approval**, the request is served only if nothing happened in between: no
///    lock, sleep, screen lock or session switch, the requester still connected, the vault
///    still unlocked.
/// 5. **Values** are read only now, from the vault as it is, into wipeable buffers. A
///    one-time-code field yields the current code, never its seed. A scan runs off the main
///    actor on a snapshot of the secrets, bounded and cancellable, and reports where a line
///    matched a stored secret, never which one.
///
/// Every outcome is recorded as an `AccessLogEntry` (IDs, field keys, the requester, argv as
/// a digest; never a value).
@MainActor
final class VaultAccessService: IPCRequestHandling {
    let approvals: ApprovalCoordinator
    /// Runs after an approval: an approved prompt counts as activity for auto-lock, IPC traffic
    /// alone does not (§3.2).
    var onApprovedInteraction: () -> Void = {}
    /// Bytes × secrets one scan may compare (`SecretScanner.workUnits`). Measured on an M-series
    /// Mac in a release build: about 1.8 billion per second on one long line (the slow case),
    /// 7.7 billion on short lines, so this is about two seconds of work at most, off the main
    /// actor and cancellable.
    var scanWorkLimit = 4_000_000_000
    /// Lines one approved scan may check: generous for a real staged diff, small enough that
    /// one approval cannot test millions of candidate strings against the vault.
    var scanLineLimit = 100_000

    private let vault: any VaultAccessReading
    private var policy: PolicyEngine
    private let auditLog: any AccessLogRecording
    private let clipboard: ClipboardService
    private let clipboardClearInterval: () -> TimeInterval
    private let sessionState: () -> SystemSessionState
    private let clock: any PolicyClock
    private let formatter: PeerDescriptionFormatter

    /// Connections whose requester went away. Cleared when the server says the connection is
    /// finished.
    private var cancelledConnections: Set<IPCConnectionID> = []
    /// Bumped by every lock, sleep, screen lock, session switch and quit. A request approved
    /// before one and served after it would outlive the event.
    private var eventGeneration: UInt64 = 0
    private var runningScans: [IPCConnectionID: Task<ScanOutcome, Never>] = [:]

    init(
        vault: any VaultAccessReading,
        presenter: any ApprovalPresenting,
        authenticator: any ApprovalAuthenticating,
        timers: any ApprovalTimerScheduling,
        auditLog: any AccessLogRecording,
        clipboard: ClipboardService,
        clipboardClearInterval: @escaping () -> TimeInterval,
        sessionState: @escaping () -> SystemSessionState,
        clock: any PolicyClock = SystemPolicyClock(),
        policySettings: PolicySettings = PolicySettings(),
        formatter: PeerDescriptionFormatter = PeerDescriptionFormatter()
    ) {
        self.vault = vault
        self.auditLog = auditLog
        self.clipboard = clipboard
        self.clipboardClearInterval = clipboardClearInterval
        self.sessionState = sessionState
        self.clock = clock
        self.formatter = formatter
        self.policy = PolicyEngine(settings: policySettings, formatter: formatter, clock: clock)
        var resolveHook: (ApprovalPrompt, ApprovalOutcome) -> ApprovalResolution = { _, _ in .refused(.cancelled) }
        self.approvals = ApprovalCoordinator(
            presenter: presenter,
            authenticator: authenticator,
            timers: timers,
            resolve: { resolveHook($0, $1) }
        )
        resolveHook = { [weak self] prompt, outcome in
            self?.policy.resolve(prompt, outcome: outcome) ?? .refused(.cancelled)
        }
    }

    // MARK: - Events

    /// Ends every window, voids every prompt and unlock wait, and stops every scan.
    func handle(_ event: PolicyEvent) {
        eventGeneration &+= 1
        policy.handle(event)
        approvals.expireAll()
        for task in runningScans.values { task.cancel() }
    }

    func vaultDidUnlock() {
        // Whoever unlocked is the person: a lockout set by a local process ends here.
        policy.resetRateLimits()
        approvals.vaultDidUnlock()
    }

    /// Live windows, for Settings.
    func activeWindows() -> [ApprovalWindow] { policy.activeWindows() }

    /// Ends the windows of one SSH key: its setting changed (security review of #62, M2).
    func revokeSSHWindows(keyFingerprint: String) {
        policy.revokeSSHWindows(keyFingerprint: keyFingerprint)
    }

    /// Scans running off the main actor.
    var runningScanCount: Int { runningScans.count }

    func cancel(_ connection: IPCConnectionID) {
        // Recorded even before `handle` has started for this connection: the hang-up can
        // reach the main actor first.
        cancelledConnections.insert(connection)
        approvals.cancel(connection)
        runningScans[connection]?.cancel()
    }

    func connectionFinished(_ connection: IPCConnectionID) {
        cancelledConnections.remove(connection)
        brokenBindings.remove(connection)
    }

    /// Connections caught with another process talking than the one inspected.
    private var brokenBindings: Set<IPCConnectionID> = []

    /// Another process is using the connection than the one inspected at connect: whatever it
    /// asked is cancelled, it counts as a denial for the session it was attributed to (and for
    /// the impostor's own, when it has one), and it is logged. Once per connection.
    func peerBindingBroken(_ connection: IPCConnectionID, inspected: PeerDescription?, current: PeerDescription?, verb: AccessVerb?) {
        guard brokenBindings.insert(connection).inserted else { return }
        cancelledConnections.insert(connection)
        approvals.cancel(connection)
        runningScans[connection]?.cancel()
        let sessions = [inspected, current].compactMap { $0 }
        var counted: Set<SessionAnchor> = []
        for peer in sessions {
            guard let session = OriginClassifier.classify(peer).sessionAnchor, counted.insert(session).inserted else { continue }
            policy.recordRefusal(from: peer)
        }
        guard let requester = current ?? inspected else { return }
        auditLog.recordRefusal(AccessLogEntry(
            time: clock.now(), verb: verb ?? AccessVerb(rawValue: "handshake"), outcome: .denied, reason: Self.peerChangedReason,
            targets: AccessLogEntry.Targets(), requester: AccessLogEntry.Requester(requester)
        ))
    }

    /// Refused before its request (a token in `hello` that is not the sender's, a silent
    /// client, too many connections). Counted against the requester's *session* only
    /// and never while it is already blocked (`PolicyEngine.recordRefusal`), and logged as an
    /// aggregate. `observed` is nil when the server could not afford to describe the peer.
    /// A cap that other sessions filled (`IPCRefusalReason.countsAgainstSession`) is logged and
    /// never counted: anyone can fill it, and the requester refused is the victim.
    func connectionRefused(_ connection: IPCConnectionID, observed: PeerDescription?, reason: String) {
        if let observed, IPCRefusalReason.countsAgainstSession(reason) { policy.recordRefusal(from: observed) }
        let requester = observed.map(AccessLogEntry.Requester.init)
            ?? AccessLogEntry.Requester(pid: 0, path: nil, ancestors: [], ancestryEnd: "unknown", terminal: nil, workingDirectory: nil,
                                        signingIdentifier: nil, teamIdentifier: nil, signature: "unknown", origin: "undetermined")
        auditLog.recordRefusal(AccessLogEntry(
            time: clock.now(), verb: AccessVerb(rawValue: "handshake"), outcome: .denied, reason: reason,
            targets: AccessLogEntry.Targets(), requester: requester
        ))
    }

    /// Clears every rate-limit block (the person asked: Settings, later). Also done on unlock.
    func resetRateLimits() {
        policy.resetRateLimits()
    }

    /// Logs a decision: refusals no person saw go to the aggregate, so they cannot evict the
    /// decisions that matter.
    private func log(_ entry: AccessLogEntry) {
        switch entry.outcome {
        case .remoteDenied, .rateLimited: auditLog.recordRefusal(entry)
        case .denied where entry.reason != "user" && entry.reason != "timeout": auditLog.recordRefusal(entry)
        default: auditLog.record(entry)
        }
    }

    /// The error for a decision, naming what caused a rate-limit block.
    private func errorResponse(for decision: PolicyDecision, peer: PeerDescription) -> ErrorResponse {
        var response = Self.errorResponse(for: decision)
        if case .deny(.sessionRateLimited) = decision, let cause = policy.blockCause(for: peer) {
            response.message = "Too many denied requests from this terminal, the last from \(VisibleText.render(cause).text); try again in a few minutes, or reset the limits in PassStore."
        }
        return response
    }

    /// The access-log reason for a connection whose peer changed.
    static let peerChangedReason = "peerChanged"

    /// Immediately before anything is released: the process on the connection must still be the
    /// one inspected and shown.
    private func peerIsStillTheRequester(_ context: IPCRequestContext) -> Bool {
        guard case .intact = context.checkPeerBinding() else { return false }
        // Read after the check: the server may have reported another process meanwhile.
        return !brokenBindings.contains(context.connection)
    }

    // MARK: - Handling

    func preflightScan(_ begin: ScanBegin, context: IPCRequestContext) -> ServerMessage? {
        let placeholder = Self.lockedPlaceholder(for: .scan(begin, []))
        let decision = policy.evaluate(placeholder, from: context.peer, environment: environment())
        switch decision {
        case .deny:
            log(lockedEntry(placeholder, peer: context.peer, decision: decision))
            return .error(errorResponse(for: decision, peer: context.peer))
        case .failOpen:
            log(lockedEntry(placeholder, peer: context.peer, decision: decision))
            return Self.stagedScanSkipped
        case let .needsApproval(prompt):
            _ = policy.resolve(prompt, outcome: .cancelled)
            return nil
        case .allow, .needsUnlock:
            return nil
        }
    }

    func handle(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage {
        let peer = context.peer
        if case .status = request {
            let decision = policy.evaluate(.status, from: peer, environment: environment())
            auditLog.record(AccessLogEntry(time: clock.now(), request: .status, peer: peer, decision: decision))
            guard case .allow = decision else { return .error(errorResponse(for: decision, peer: context.peer)) }
            return .status(StatusResult(isLocked: !vault.isUnlocked))
        }
        guard !cancelledConnections.contains(context.connection) else { return Self.cancelledResponse }

        if !vault.isUnlocked {
            if let response = await waitWhileLocked(request, context: context) { return response }
        }
        return await serveUnlocked(request, context: context)
    }

    // MARK: Locked

    /// `nil` once the vault is unlocked and the request should carry on.
    private func waitWhileLocked(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage? {
        let peer = context.peer
        let placeholder = Self.lockedPlaceholder(for: request)
        let decision = policy.evaluate(placeholder, from: peer, environment: environment())
        switch decision {
        case .deny, .failOpen:
            log(lockedEntry(placeholder, peer: peer, decision: decision))
            if case .failOpen = decision { return Self.stagedScanSkipped }
            return .error(errorResponse(for: decision, peer: context.peer))
        case let .needsApproval(prompt):
            // The real prompt is built once the vault can say what the request is about.
            _ = policy.resolve(prompt, outcome: .cancelled)
        case .needsUnlock, .allow:
            break
        }

        guard !cancelledConnections.contains(context.connection) else { return Self.cancelledResponse }
        let generation = eventGeneration
        context.sendEvent(.awaitingUnlock)
        let model = UnlockRequestModel(id: context.connection, summary: Self.summary(of: request), requester: formatter.present(peer))
        let result = await approvals.waitForUnlock(model)
        let outcome: AccessOutcome
        let reason: String?
        let response: ServerMessage
        switch result {
        case .unlocked:
            if vault.isUnlocked, generation == eventGeneration, isStillWanted(context) { return nil }
            outcome = .cancelled
            reason = "expired"
            response = Self.cancelledResponse
        case .timedOut:
            outcome = .lockedTimeout
            reason = "timeout"
            response = .error(ErrorResponse(code: .lockedTimeout, message: "PassStore stayed locked. Unlock it and try again."))
        case .denied:
            outcome = .denied
            reason = "user"
            response = .error(ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user))
        case .cancelled, .expired:
            outcome = .cancelled
            reason = result == .expired ? "expired" : "cancelled"
            response = Self.cancelledResponse
        }
        auditLog.record(AccessLogEntry(
            time: clock.now(), verb: placeholder.verb, outcome: outcome, reason: reason,
            targets: Self.lockedTargets(placeholder), requester: AccessLogEntry.Requester(peer)
        ))
        return response
    }

    private func lockedEntry(_ placeholder: AccessRequest, peer: PeerDescription, decision: PolicyDecision) -> AccessLogEntry {
        var entry = AccessLogEntry(time: clock.now(), request: placeholder, peer: peer, decision: decision)
        entry.targets = Self.lockedTargets(placeholder)
        return entry
    }

    /// What the policy can be told about a request without resolving it. Item names are
    /// unknown, so a value request names the reference exactly as it was typed.
    static func lockedPlaceholder(for request: IPCRequest) -> AccessRequest {
        switch request {
        case .status:
            return .status
        case let .list(list):
            return .list(listFilter(list))
        case let .get(value):
            return .get(unresolvedAccess(value.reference))
        case let .copy(value):
            return .copy(unresolvedAccess(value.reference))
        case let .run(run):
            // The `--var` names are what the requester typed, so they are known without the
            // vault: a reserved one is refused here exactly as it would be after resolution.
            return .run(RunAccess(
                executablePath: run.executablePath,
                arguments: run.arguments,
                workingDirectory: run.workingDirectory,
                variables: (run.variables ?? []).map {
                    RunVariable(name: $0.name, source: ItemFieldReference(itemID: unknownItem), origin: .explicitVariable)
                },
                allowReserved: run.allowReserved ?? false,
                environmentDigest: run.environmentDigest,
                executable: run.executable
            ))
        case let .scan(begin, _):
            if begin.mode == .staged, let repository = begin.repositoryPath {
                return .scanStaged(StagedScanAccess(repositoryPath: repository))
            }
            return .scanPaths
        }
    }

    /// A value request before resolution: the reference as typed stands in for the item, and
    /// the item ID is the nil UUID.
    private static func unresolvedAccess(_ wire: WireReference) -> ValueAccess {
        var withoutField = wire
        withoutField.field = nil
        let reference = cappedText(literal(withoutField), limit: 200)
        let field = wire.field.map { cappedText($0, limit: 100) } ?? "its sensitive field"
        return ValueAccess(target: ItemFieldReference(itemID: unknownItem), itemTitle: reference, fieldLabel: field)
    }

    /// A reference as the requester wrote it.
    static func literal(_ wire: WireReference) -> String {
        (try? wire.itemReference())?.description ?? "an item"
    }

    private static func lockedTargets(_ placeholder: AccessRequest) -> AccessLogEntry.Targets {
        switch placeholder {
        case .get, .copy: AccessLogEntry.Targets()
        default: AccessLogEntry.Targets(placeholder)
        }
    }

    // MARK: Unlocked

    private enum Resolved {
        case list(ListFilter, workspace: WorkspaceSelector, environment: EnvironmentSelector)
        case value(ValueAccess, isOneTimeCode: Bool, delivery: ValueDelivery)
        case run(RunAccess, oneTimeCodeSources: Set<ItemFieldReference>)
        case scan(AccessRequest, [ScanBlob])

        var request: AccessRequest {
            switch self {
            case let .list(filter, _, _): .list(filter)
            case let .value(access, _, delivery): delivery == .clipboard ? .copy(access) : .get(access)
            case let .run(access, _): .run(access)
            case let .scan(request, _): request
            }
        }
    }

    private func serveUnlocked(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage {
        let peer = context.peer
        let catalog = VaultAccessCatalog(vault: vault)
        let resolved: Resolved
        switch resolve(request, in: catalog) {
        case let .success(value):
            resolved = value
        case let .failure(rejection):
            // Whether a reference matches anything is itself vault content: the answer goes
            // only to a requester whose prompt was approved.
            let placeholder = Self.lockedPlaceholder(for: request)
            let decision = policy.evaluate(placeholder, from: peer, environment: environment())
            switch decision {
            case .deny, .failOpen, .needsUnlock:
                log(lockedEntry(placeholder, peer: peer, decision: decision))
                return .error(errorResponse(for: decision, peer: context.peer))
            case .allow:
                log(lockedEntry(placeholder, peer: peer, decision: decision))
                return rejection.message
            case let .needsApproval(prompt):
                let lines = Self.requestedLines(request) + ["PassStore says whether this matches anything only if you allow it."]
                switch await approve(prompt, request: placeholder, logTargets: Self.lockedTargets(placeholder),
                                     context: context, extraLines: lines, allowsWindow: false) {
                case .granted: return rejection.message
                case let .finished(response): return response
                }
            }
        }

        let accessRequest = resolved.request
        let decision = policy.evaluate(accessRequest, from: peer, environment: environment())
        switch decision {
        case .allow:
            auditLog.record(AccessLogEntry(time: clock.now(), request: accessRequest, peer: peer, decision: decision))
            return await serve(resolved, context: context, generation: eventGeneration)
        case .deny, .failOpen, .needsUnlock:
            log(AccessLogEntry(time: clock.now(), request: accessRequest, peer: peer, decision: decision))
            return .error(errorResponse(for: decision, peer: peer))
        case let .needsApproval(prompt):
            switch await approve(prompt, request: accessRequest, logTargets: AccessLogEntry.Targets(accessRequest),
                                 context: context, extraLines: Self.extraLines(for: resolved), allowsWindow: true) {
            case .granted: return await serve(resolved, context: context, generation: eventGeneration)
            case let .finished(response): return response
            }
        }
    }

    private enum ApprovalStep {
        case granted
        case finished(ServerMessage)
    }

    /// Shows `prompt` to the person for this requester alone and waits. Granted only if, once
    /// approved, nothing happened in between (`isStillWanted`, no system event).
    private func approve(
        _ prompt: ApprovalPrompt,
        request: AccessRequest,
        logTargets: AccessLogEntry.Targets,
        context: IPCRequestContext,
        extraLines: [String],
        allowsWindow: Bool
    ) async -> ApprovalStep {
        let peer = context.peer
        func record(_ resolution: ApprovalResolution) {
            var entry = AccessLogEntry(time: clock.now(), request: request, peer: peer, prompt: prompt, resolution: resolution)
            entry.targets = logTargets
            auditLog.record(entry)
        }
        guard !cancelledConnections.contains(context.connection) else {
            // Gone before the prompt: counted like a denial.
            _ = policy.resolve(prompt, outcome: .denied)
            record(.refused(.cancelled))
            return .finished(Self.cancelledResponse)
        }
        let generation = eventGeneration
        context.sendEvent(.awaitingApproval)
        guard let resolution = await approvals.requestApproval(
            prompt, for: context.connection, extraLines: extraLines, allowsWindow: allowsWindow
        ) else {
            _ = policy.resolve(prompt, outcome: .cancelled)
            var entry = AccessLogEntry(time: clock.now(), verb: request.verb, outcome: .rateLimited, reason: "queueFull",
                                       targets: logTargets, requester: AccessLogEntry.Requester(peer))
            entry.targets = logTargets
            auditLog.record(entry)
            return .finished(.error(ErrorResponse(code: .denied, message: "Too many requests are waiting in PassStore.", reason: .rateLimited)))
        }
        switch resolution {
        case .granted:
            guard generation == eventGeneration, isStillWanted(context) else {
                record(.refused(.expired))
                return .finished(Self.cancelledResponse)
            }
            record(resolution)
            onApprovedInteraction()
            return .granted
        case let .refused(reason):
            record(resolution)
            return .finished(.error(Self.refusalResponse(reason)))
        }
    }

    /// The vault is open and the requester is still there and still waiting.
    private func isStillWanted(_ context: IPCRequestContext) -> Bool {
        vault.isUnlocked && !cancelledConnections.contains(context.connection) && context.isConnected()
    }

    private func resolve(_ request: IPCRequest, in catalog: VaultAccessCatalog) -> Result<Resolved, IPCRejection> {
        do {
            switch request {
            case .status:
                return .failure(IPCRejection(ErrorResponse(code: .unsupportedRequest, message: "Unexpected request.")))
            case let .list(list):
                return .success(.list(Self.listFilter(list), workspace: Self.workspaceSelector(list.workspace, list.noWorkspace),
                                      environment: Self.environmentSelector(list.environment)))
            case let .get(value), let .copy(value):
                let delivery: ValueDelivery = if case .copy = request { .clipboard } else { .requester }
                let field = try resolveField(value.reference, includeArchived: value.includeArchived ?? false, in: catalog)
                return .success(.value(field.access, isOneTimeCode: field.isOneTimeCode, delivery: delivery))
            case let .run(run):
                return try .success(resolveRun(run, in: catalog))
            case let .scan(begin, blobs):
                let access: AccessRequest = if begin.mode == .staged, let repository = begin.repositoryPath {
                    .scanStaged(StagedScanAccess(repositoryPath: repository))
                } else {
                    .scanPaths
                }
                return .success(.scan(access, blobs))
            }
        } catch let error as ErrorResponseError {
            return .failure(IPCRejection(error.response))
        } catch {
            return .failure(IPCRejection(ErrorResponse(code: .internalError, message: "The request could not be resolved.")))
        }
    }

    private struct ErrorResponseError: Error {
        let response: ErrorResponse
    }

    private func resolveField(_ wire: WireReference, includeArchived: Bool, in catalog: VaultAccessCatalog) throws -> (access: ValueAccess, isOneTimeCode: Bool) {
        let reference: ItemReference
        do {
            reference = try wire.itemReference()
        } catch {
            throw ErrorResponseError(response: ErrorResponse(code: .invalidReference, message: "The reference is not well formed."))
        }
        let field: ResolvedField
        do {
            field = try catalog.resolver.resolve(reference, options: ResolutionOptions(includeArchived: includeArchived))
        } catch {
            throw ErrorResponseError(response: Self.resolutionResponse(error))
        }
        let item = catalog.resolver.items.first { $0.id == field.itemID }
        let label = item?.fields.first { $0.key == field.fieldKey }?.label ?? field.fieldKey
        return (
            ValueAccess(target: ItemFieldReference(itemID: field.itemID, fieldKey: field.fieldKey), itemTitle: item?.title ?? "", fieldLabel: label),
            field.isOneTimeCode
        )
    }

    /// §4.3: every `.env` item the selection names, one variable per field (named by the
    /// `.env` key rules), plus each `--var NAME=ref`. One-time-code fields of `.env` items are
    /// skipped; one named with `--var` gives its current code. A name two items define is
    /// ambiguous.
    private func resolveRun(_ run: RunRequest, in catalog: VaultAccessCatalog) throws -> Resolved {
        let options = ResolutionOptions(includeArchived: run.includeArchived ?? false)
        let workspace = Self.workspaceSelector(run.workspace, run.noWorkspace)
        let environment = Self.environmentSelector(run.environment)
        let titles = run.items ?? []
        let selectsEnvItems = run.workspace != nil || run.noWorkspace == true || run.environment != nil || !titles.isEmpty

        var envItems: [CatalogItem] = []
        if selectsEnvItems {
            let candidates = catalog.resolver.candidates(workspace: workspace, environment: environment, options: options)
                .filter { catalog.entity($0.id)?.type == .envGroup }
            if titles.isEmpty {
                envItems = candidates
            } else {
                for title in titles {
                    let key = CatalogResolver.matchKey(title)
                    let matches = candidates.filter { CatalogResolver.matchKey($0.title) == key }
                    if matches.isEmpty {
                        throw ErrorResponseError(response: Self.resolutionResponse(.notFound(.item)))
                    }
                    if matches.count > 1 {
                        throw ErrorResponseError(response: Self.resolutionResponse(.ambiguous(.item, candidates: matches.map { ResolutionCandidate(itemID: $0.id) })))
                    }
                    if !envItems.contains(where: { $0.id == matches[0].id }) { envItems.append(matches[0]) }
                }
            }
        }

        var variables: [RunVariable] = []
        var definedBy: [String: UUID] = [:]
        var oneTimeCodeSources: Set<ItemFieldReference> = []
        for item in envItems {
            for field in item.fields where !field.isOneTimeCode {
                let name = CopyFormatter.safeEnvKey(field.key)
                if let other = definedBy[name] {
                    throw ErrorResponseError(response: ErrorResponse(
                        code: .ambiguous,
                        message: "\(name) is defined twice; choose the items with --item.",
                        candidates: [other, item.id].map { ResolutionCandidate(itemID: $0, fieldKey: nil).uri }
                    ))
                }
                definedBy[name] = item.id
                variables.append(RunVariable(name: name, source: ItemFieldReference(itemID: item.id, fieldKey: field.key), origin: .envItem))
            }
        }
        for request in run.variables ?? [] {
            let field = try resolveField(request.reference, includeArchived: options.includeArchived, in: catalog)
            // An explicit --var wins over a .env key of the same name.
            variables.removeAll { $0.name == request.name }
            variables.append(RunVariable(name: request.name, source: field.access.target, origin: .explicitVariable))
            if field.isOneTimeCode { oneTimeCodeSources.insert(field.access.target) }
        }
        var sourceTitles: [String] = []
        for item in envItems {
            let title = [item.title, item.environment?.title].compactMap { $0 }.joined(separator: " · ")
            if !sourceTitles.contains(title) { sourceTitles.append(title) }
        }
        let access = RunAccess(
            executablePath: run.executablePath,
            arguments: run.arguments,
            workingDirectory: run.workingDirectory,
            variables: variables,
            sourceTitles: sourceTitles,
            allowReserved: run.allowReserved ?? false,
            environmentDigest: run.environmentDigest,
            executable: run.executable
        )
        return .run(access, oneTimeCodeSources: oneTimeCodeSources)
    }

    // MARK: Serving

    private func serve(_ resolved: Resolved, context: IPCRequestContext, generation: UInt64) async -> ServerMessage {
        guard peerIsStillTheRequester(context) else { return Self.cancelledResponse }
        let catalog = VaultAccessCatalog(vault: vault)
        switch resolved {
        case let .list(filter, workspace, environment):
            let items = catalog.resolver.candidates(
                workspace: workspace,
                environment: environment,
                options: ResolutionOptions(includeArchived: filter.includeArchived)
            )
            return .list(ListResult(items: items.map { item in
                ItemSummary(
                    id: item.id,
                    title: item.title,
                    workspace: item.workspace,
                    environment: item.environment?.title,
                    isArchived: item.isArchived,
                    fields: item.fields.map {
                        FieldSummary(key: $0.key, label: $0.label, isSensitive: $0.isSensitive, isOneTimeCode: $0.isOneTimeCode)
                    }
                )
            }))

        case let .value(access, _, delivery):
            guard let value = readValue(access.target, in: catalog) else { return .error(Self.vanished) }
            defer { value.wipe() }
            let fieldKey = access.target.fieldKey ?? ""
            switch delivery {
            case .requester:
                return .value(ValueResult(itemID: access.target.itemID, fieldKey: fieldKey, value: value.string))
            case .clipboard:
                // The clipboard is a release in itself: the requester is checked once more
                // right before it, with no suspension point in between.
                guard context.isConnected(), peerIsStillTheRequester(context) else { return Self.cancelledResponse }
                clipboard.copy(value.string, label: access.fieldLabel)
                return .copied(CopyResult(itemID: access.target.itemID, fieldKey: fieldKey, clearAfterSeconds: Int(clipboardClearInterval())))
            }

        case let .run(access, _):
            // A reserved key inside a `.env` item is vault content: refused only now, after the
            // approval, so that a refusal before it cannot tell the requester the item resolved.
            if let denial = PolicyEngine.reservedEnvItemVariable(in: access) {
                return .error(Self.errorResponse(for: .deny(denial)))
            }
            var values: [VariableValue] = []
            for variable in access.variables {
                guard let value = readValue(variable.source, in: catalog) else { return .error(Self.vanished) }
                values.append(VariableValue(name: variable.name, value: value.string))
                value.wipe()
            }
            return .run(RunResult(variables: values.sorted { $0.name < $1.name }))

        case let .scan(request, blobs):
            return await scan(blobs, verb: request.verb, catalog: catalog, context: context, generation: generation)
        }
    }

    enum ScanOutcome: Sendable {
        case findings([SecretScanFinding])
        case tooMuchWork
        case cancelled
    }

    /// Where a line in the upload matched a stored secret. Never which secret: the item ID is
    /// the nil UUID, the title a generic phrase, the field empty. A pre-commit hook needs the
    /// file and line to act; naming the secret would let one approved upload of guesses learn
    /// which guess is which item's value.
    static let redactedFindingTitle = "a secret stored in PassStore"

    private func scan(_ blobs: [ScanBlob], verb: AccessVerb, catalog: VaultAccessCatalog, context: IPCRequestContext, generation: UInt64) async -> ServerMessage {
        // The secrets as they are now, taken on the main actor; the work happens elsewhere.
        let candidates = catalog.resolver.items.filter { !$0.isTrashed }.flatMap { item -> [SecretScanCandidate] in
            guard let entity = catalog.entity(item.id) else { return [] }
            return entity.fields.map {
                SecretScanCandidate(
                    itemID: item.id, itemTitle: item.title, fieldKey: $0.fieldKey,
                    fieldLabel: $0.labelSnapshot, value: $0.plainValue, isSensitive: $0.isSensitive
                )
            }
        }
        let needles = SecretScanner.needles(from: candidates)
        let inputs = blobs.map { SecretScanBlob(path: $0.path, data: $0.data) }
        let limit = scanWorkLimit
        let lineLimit = scanLineLimit
        let task = Task.detached(priority: .userInitiated) { () -> ScanOutcome in
            var work = 0
            var lines = 0
            for input in inputs where input.data.count <= SecretScanner.maximumFileBytes {
                work += SecretScanner.workUnits(of: input.data, needleCount: needles.count)
                lines += SecretScanner.lineCount(of: input.data)
                if work > limit || lines > lineLimit { return .tooMuchWork }
            }
            let report = SecretScanner.scan(blobs: inputs, needles: needles, isCancelled: { Task.isCancelled })
            return Task.isCancelled ? .cancelled : .findings(report.findings)
        }
        runningScans[context.connection] = task
        if cancelledConnections.contains(context.connection) || generation != eventGeneration { task.cancel() }
        let outcome = await task.value
        runningScans[context.connection] = nil

        guard generation == eventGeneration, isStillWanted(context),
              peerIsStillTheRequester(context)
        else { return Self.cancelledResponse }
        switch outcome {
        case .cancelled:
            return Self.cancelledResponse
        case .tooMuchWork:
            return .error(ErrorResponse(code: .malformedRequest, message: "Too much to check in one go; check fewer or smaller files."))
        case let .findings(findings):
            var seen: Set<String> = []
            var result: [ScanFinding] = []
            for finding in findings where seen.insert("\(finding.line)|\(finding.relativePath)").inserted {
                result.append(ScanFinding(
                    path: finding.relativePath, line: finding.line, itemID: Self.unknownItem,
                    itemTitle: Self.redactedFindingTitle, fieldKey: "", fieldLabel: ""
                ))
            }
            return .scan(ScanResult(findings: result))
        }
    }

    /// What the prompt adds for a resolved request.
    private static func extraLines(for resolved: Resolved) -> [String] {
        guard case let .scan(_, blobs) = resolved else { return [] }
        let bytes = blobs.reduce(0) { $0 + $1.data.count }
        let size = ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)
        return ["\(blobs.count) file\(blobs.count == 1 ? "" : "s"), \(size), checked against every stored secret"]
    }

    /// The references a request named, as typed, for a prompt about a request that did not
    /// resolve.
    private static func requestedLines(_ request: IPCRequest) -> [String] {
        switch request {
        case let .get(value), let .copy(value):
            return ["Requested: " + cappedText(literal(value.reference), limit: 300)]
        case let .run(run):
            var lines: [String] = []
            if run.workspace != nil || run.noWorkspace == true || run.environment != nil {
                let workspace = run.noWorkspace == true ? "-" : run.workspace ?? "any workspace"
                lines.append("Requested: .env items in " + cappedText(workspace, limit: 100) + " · " + cappedText(run.environment ?? "any environment", limit: 100))
            }
            for title in (run.items ?? []).prefix(20) {
                lines.append("Requested item: " + cappedText(title, limit: 200))
            }
            for variable in (run.variables ?? []).prefix(20) {
                lines.append("Requested: " + cappedText(variable.name, limit: 100) + "=" + cappedText(literal(variable.reference), limit: 200))
            }
            return lines
        default:
            return []
        }
    }

    static func cappedText(_ text: String, limit: Int) -> String {
        text.count > limit ? String(text.prefix(limit - 1)) + "…" : text
    }

    /// The field's value now, or the current code for a one-time-code field (the app's copy
    /// rule: never the seed). `nil` if the item or field is gone, or the code cannot be read.
    private func readValue(_ target: ItemFieldReference, in catalog: VaultAccessCatalog) -> SecretBuffer? {
        guard vault.isUnlocked, let item = catalog.entity(target.itemID), !item.isDeleted,
              let field = item.fields.first(where: { $0.fieldKey == target.fieldKey })
        else { return nil }
        guard field.kind == .totp else { return SecretBuffer(field.plainValue) }
        guard let configuration = try? OneTimeCodeParser.parse(field.plainValue) else { return nil }
        return SecretBuffer(OneTimeCodeGenerator.code(for: configuration, at: clock.now()))
    }

    // MARK: - SSH agent

    /// Whether SSH connection `ticket` may see the offered keys (§5: no approval while unlocked;
    /// while locked, the unlock flow first, and an empty list if it does not complete). Remote
    /// and headless origins, a locked screen and the rate limits refuse it as for the tool.
    func authorizeSSHIdentities(peer: PeerDescription, ticket: IPCConnectionID, isWanted: @escaping () -> Bool) async -> Bool {
        if !vault.isUnlocked {
            guard await waitForSSHUnlock(.sshIdentities, summary: "list the SSH keys PassStore offers", peer: peer, ticket: ticket, isWanted: isWanted)
            else { return false }
        }
        let decision = policy.evaluate(.sshIdentities, from: peer, environment: environment())
        log(AccessLogEntry(time: clock.now(), request: .sshIdentities, peer: peer, decision: decision))
        if case .allow = decision { return true }
        return false
    }

    /// Whether a sign request on SSH connection `ticket` may look up the key it names: the
    /// refusals that need no evaluation (another user, remote or headless origin, a locked
    /// screen, a blocked session) and, while the vault is locked, the unlock flow. Unlike
    /// `authorizeSSHIdentities` it is not a listing and uses no rate-limit budget, so a client
    /// listing in a loop cannot make signatures fail (security review of #62, M1); the
    /// signature itself is then decided in full by `authorizeSSHSignature`.
    func authorizeSSHKeyLookup(peer: PeerDescription, ticket: IPCConnectionID, isWanted: @escaping () -> Bool) async -> Bool {
        if let denial = policy.sshKeyLookupDenial(from: peer, environment: environment()) {
            log(AccessLogEntry(time: clock.now(), request: .sshIdentities, peer: peer, decision: .deny(denial)))
            return false
        }
        if !vault.isUnlocked {
            guard await waitForSSHUnlock(.sshIdentities, summary: "sign with an SSH key PassStore offers", peer: peer, ticket: ticket,
                                         evaluatesPolicy: false, isWanted: isWanted)
            else { return false }
        }
        return vault.isUnlocked && isWanted()
    }

    /// Whether SSH connection `ticket` may have this signature: the policy (forwarded agents,
    /// origins, windows), then the prompt with user presence. `allowsWindow` is the key's own
    /// setting (X6): without it, the prompt never offers a window. Nothing is signed unless this
    /// returns true, and it returns true only while the vault is unlocked and the connection
    /// is still open.
    func authorizeSSHSignature(
        _ access: SSHSignAccess,
        peer: PeerDescription,
        ticket: IPCConnectionID,
        extraLines: [String],
        allowsWindow: Bool,
        isWanted: @escaping () -> Bool
    ) async -> Bool {
        let request = AccessRequest.sshSign(access)
        if !vault.isUnlocked {
            let summary = Self.cappedText("sign with the SSH key \(ApprovalText.visible(access.keyName))", limit: Self.maximumSummaryLength)
            guard await waitForSSHUnlock(request, summary: summary, peer: peer, ticket: ticket, isWanted: isWanted) else { return false }
        }
        // A key that asks for every signature is never covered by a window, even one opened
        // while its setting allowed windows (security review of #62, M2).
        let decision = policy.evaluate(request, from: peer, environment: environment(), allowsWindow: allowsWindow)
        switch decision {
        case .allow:
            auditLog.record(AccessLogEntry(time: clock.now(), request: request, peer: peer, decision: decision))
            return vault.isUnlocked && isWanted()
        case .deny, .failOpen, .needsUnlock:
            log(AccessLogEntry(time: clock.now(), request: request, peer: peer, decision: decision))
            return false
        case let .needsApproval(prompt):
            func record(_ resolution: ApprovalResolution) {
                auditLog.record(AccessLogEntry(time: clock.now(), request: request, peer: peer, prompt: prompt, resolution: resolution))
            }
            guard isWanted() else {
                _ = policy.resolve(prompt, outcome: .cancelled)
                record(.refused(.cancelled))
                return false
            }
            let generation = eventGeneration
            guard let resolution = await approvals.requestApproval(prompt, for: ticket, extraLines: extraLines, allowsWindow: allowsWindow) else {
                _ = policy.resolve(prompt, outcome: .cancelled)
                auditLog.record(AccessLogEntry(time: clock.now(), verb: request.verb, outcome: .rateLimited, reason: "queueFull",
                                               targets: AccessLogEntry.Targets(request), requester: AccessLogEntry.Requester(peer)))
                return false
            }
            guard case .granted = resolution else {
                record(resolution)
                return false
            }
            guard generation == eventGeneration, vault.isUnlocked, isWanted() else {
                record(.refused(.expired))
                return false
            }
            record(resolution)
            onApprovedInteraction()
            return true
        }
    }

    /// The unlock flow for an SSH request made while the vault is locked. False if the policy
    /// refuses the request outright, or the vault stays locked. `evaluatesPolicy: false` is
    /// for a caller that already ran the checks it needs (`authorizeSSHKeyLookup`).
    private func waitForSSHUnlock(
        _ request: AccessRequest,
        summary: String,
        peer: PeerDescription,
        ticket: IPCConnectionID,
        evaluatesPolicy: Bool = true,
        isWanted: @escaping () -> Bool
    ) async -> Bool {
        if evaluatesPolicy {
            let decision = policy.evaluate(request, from: peer, environment: environment())
            switch decision {
            case .deny, .failOpen:
                log(AccessLogEntry(time: clock.now(), request: request, peer: peer, decision: decision))
                return false
            case let .needsApproval(prompt):
                // The prompt is built again once the vault is open.
                _ = policy.resolve(prompt, outcome: .cancelled)
            case .needsUnlock, .allow:
                break
            }
        }
        guard isWanted() else { return false }
        let generation = eventGeneration
        let model = UnlockRequestModel(id: ticket, summary: summary, requester: formatter.present(peer))
        let result = await approvals.waitForUnlock(model)
        if result == .unlocked, vault.isUnlocked, generation == eventGeneration, isWanted() { return true }
        let outcome: AccessOutcome = switch result {
        case .timedOut: .lockedTimeout
        case .denied: .denied
        case .unlocked, .cancelled, .expired: .cancelled
        }
        let reason: String = switch result {
        case .timedOut: "timeout"
        case .denied: "user"
        case .cancelled: "cancelled"
        case .unlocked, .expired: "expired"
        }
        auditLog.record(AccessLogEntry(
            time: clock.now(), verb: request.verb, outcome: outcome, reason: reason,
            targets: AccessLogEntry.Targets(request), requester: AccessLogEntry.Requester(peer)
        ))
        return false
    }

    // MARK: - Helpers

    private func environment() -> PolicyEnvironment {
        let session = sessionState()
        return PolicyEnvironment(
            isVaultLocked: !vault.isUnlocked,
            isConsoleSessionActive: session.isConsoleSessionActive,
            isScreenLocked: session.isScreenLocked
        )
    }

    static func listFilter(_ list: ListRequest) -> ListFilter {
        ListFilter(
            workspace: list.workspace,
            noWorkspace: list.noWorkspace ?? false,
            environment: list.environment,
            includeArchived: list.includeArchived ?? false
        )
    }

    /// The request was validated by the server (`MessageValidator`), so names are well formed.
    static func workspaceSelector(_ name: String?, _ none: Bool?) -> WorkspaceSelector {
        if none == true { return .none }
        return name.map { .named($0) } ?? .any
    }

    static func environmentSelector(_ name: String?) -> EnvironmentSelector {
        name.map { .named($0) } ?? .any
    }

    /// What the unlock panel says was asked for. Requester-supplied; the panel cleans it.
    static func summary(of request: IPCRequest) -> String {
        func describe(_ wire: WireReference) -> String {
            (try? wire.itemReference())?.description ?? "an item"
        }
        switch request {
        case .status: return "status"
        case .list: return "list item names"
        case let .get(value): return cappedText("get \(describe(value.reference))", limit: maximumSummaryLength)
        case let .copy(value): return cappedText("copy \(describe(value.reference))", limit: maximumSummaryLength)
        case let .run(run):
            let words = [ApprovalText.visible(run.executablePath)] + run.arguments.dropFirst().prefix(50).map(ApprovalText.visible)
            let more = run.arguments.count > 51 ? " …" : ""
            return cappedText("run " + words.joined(separator: " ") + more, limit: maximumSummaryLength)
        case let .scan(begin, blobs):
            if begin.mode == .staged, let repository = begin.repositoryPath {
                return cappedText("check the staged files of \(ApprovalText.visible(repository))", limit: maximumSummaryLength)
            }
            return "check \(blobs.count) files"
        }
    }

    /// The unlock panel shows the request's own words; this bounds them.
    static let maximumSummaryLength = 300

    /// Stands in for the item of a value request while the vault is locked.
    static let unknownItem = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    private static let vanished = ErrorResponse(code: .notFound, message: "The item or field is gone, or holds no readable one-time code.")

    private static let stagedScanSkipped = ServerMessage.error(ErrorResponse(
        code: .lockedTimeout, message: "PassStore is locked; the staged files were not checked."
    ))

    private static let cancelledResponse = ErrorResponse(
        code: .denied,
        message: "The request was cancelled: PassStore locked, the Mac went to sleep, or the request went away.",
        reason: DenialReason(rawValue: "cancelled")
    ).asMessage

    static func resolutionResponse(_ error: ResolutionError) -> ErrorResponse {
        switch error {
        case .notFound:
            ErrorResponse(code: .notFound, message: error.description)
        case let .ambiguous(_, candidates):
            ErrorResponse(code: .ambiguous, message: error.description, candidates: candidates.map(\.uri))
        }
    }

    static func errorResponse(for decision: PolicyDecision) -> ErrorResponse {
        switch decision {
        case let .deny(denial):
            ErrorResponse(code: .denied, message: denialMessage(denial), reason: denial.wireReason)
        case .failOpen:
            ErrorResponse(code: .lockedTimeout, message: "PassStore is locked.")
        default:
            ErrorResponse(code: .internalError, message: "Unexpected policy decision.")
        }
    }

    static func refusalResponse(_ reason: ApprovalResolution.RefusalReason) -> ErrorResponse {
        switch reason {
        case .user:
            ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user)
        case .timeout:
            ErrorResponse(code: .denied, message: "No answer in PassStore within two minutes.", reason: DenialReason(rawValue: "timeout"))
        case .cancelled, .expired:
            ErrorResponse(
                code: .denied,
                message: "The request was cancelled: PassStore locked, the Mac went to sleep, or the request went away.",
                reason: DenialReason(rawValue: "cancelled")
            )
        }
    }

    /// Why a request counts as headless, in words the tool prints: users of tmux, screen,
    /// iTerm2's session restoration or a self-built terminal must not be left guessing.
    static func headlessMessage(_ indicator: OriginIndicator) -> String {
        let at = indicator.executablePath.map { " (at \($0))" } ?? ""
        switch indicator.cause {
        case .unverifiedApplication?:
            return "PassStore answers only requests from a terminal or app it can verify; the app above this command is not signed by Apple or a developer team\(at). Ad-hoc-signed terminals (for example self-built ones) are not accepted."
        case .interpreter?:
            return "PassStore answers only requests from a terminal or app it can verify; the app above this command runs scripts\(at)."
        case .foreignHelper?:
            return "PassStore answers only requests from a terminal or app it can verify; a helper above this command is signed by someone other than its app\(at)."
        case .noRunningApplication?:
            return "PassStore answers only requests from a terminal or app it can verify: a signed app running as a regular app above this command. Scheduled jobs, and shells kept by tmux, screen or iTerm2's session restoration, run outside the terminal app, so they cannot be told apart from a background job and are not served."
        case nil:
            return "Requests from scheduled or background jobs are not served\(at)."
        }
    }

    static func denialMessage(_ denial: PolicyDenial) -> String {
        switch denial {
        case .otherUser: "The request came from another user."
        case .remoteOrigin: "Requests from remote sessions (SSH) are not served."
        case let .headlessOrigin(indicator): headlessMessage(indicator)
        case .originUndetermined: "PassStore could not tell where the request came from."
        case .consoleSessionInactive: "Another user's session is in front."
        case .screenLocked: "The screen is locked."
        case .sessionRateLimited: "Too many denied requests from this terminal; try again in a few minutes."
        case .globalRateLimited: "Too many requests; try again in a minute."
        case .forwardedAgent: "Forwarded agent connections are not served."
        case let .reservedVariableName(name): "\(name) is a reserved variable name; pass --allow-reserved to set it."
        case let .implicitVariable(name): "\(name) would come from an item that is not a .env file; name it with --var."
        case .vaultLockedStrictScan: "PassStore is locked."
        }
    }
}

private extension ErrorResponse {
    var asMessage: ServerMessage { .error(self) }
}
