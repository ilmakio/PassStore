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
///    with `--strict`, whether that fails the commit). Anything else waits for the person to
///    unlock PassStore themselves (an `awaitingUnlock` event, and the panel saying so); the
///    vault is never unlocked implicitly. No unlock within the timeout is `lockedTimeout`.
/// 2. **Resolution.** References are resolved against the vault's metadata. A reference that
///    does not resolve is reported only to a requester the policy would have let ask.
/// 3. **Policy.** Denied, covered by a window, or a prompt. A prompt (`awaitingApproval`) is
///    approved only with Touch ID, an Apple Watch, or, under D3, the login password.
/// 4. **Values** are read only now, from the vault as it is after the approval, into wipeable
///    buffers. A one-time-code field yields the current code, never its seed.
///
/// Every outcome is recorded as an `AccessLogEntry` (IDs, field keys, the requester, argv as
/// a digest; never a value).
@MainActor
final class VaultAccessService: IPCRequestHandling {
    let approvals: ApprovalCoordinator
    /// Runs after an approval: an approved prompt counts as activity for auto-lock, IPC traffic
    /// alone does not (§3.2).
    var onApprovedInteraction: () -> Void = {}

    private let vault: any VaultAccessReading
    private var policy: PolicyEngine
    private let auditLog: any AccessLogRecording
    private let clipboard: ClipboardService
    private let clipboardClearInterval: () -> TimeInterval
    private let sessionState: () -> SystemSessionState
    private let clock: any PolicyClock
    private let formatter: PeerDescriptionFormatter

    /// Connections whose requester went away before their request reached a wait.
    private var cancelledConnections: Set<IPCConnectionID> = []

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

    /// Ends every window and voids every prompt and unlock wait.
    func handle(_ event: PolicyEvent) {
        policy.handle(event)
        approvals.expireAll()
    }

    func vaultDidUnlock() {
        approvals.vaultDidUnlock()
    }

    /// Live windows, for Settings.
    func activeWindows() -> [ApprovalWindow] { policy.activeWindows() }

    func cancel(_ connection: IPCConnectionID) {
        // Recorded even before `handle` has started for this connection: the hang-up can
        // reach the main actor first. Connection IDs are never reused.
        cancelledConnections.insert(connection)
        approvals.cancel(connection)
    }

    // MARK: - Handling

    func handle(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage {
        let connection = context.connection
        defer { cancelledConnections.remove(connection) }
        let peer = context.peer

        if case .status = request {
            let decision = policy.evaluate(.status, from: peer, environment: environment())
            auditLog.record(AccessLogEntry(time: clock.now(), request: .status, peer: peer, decision: decision))
            guard case .allow = decision else { return .error(Self.errorResponse(for: decision)) }
            return .status(StatusResult(isLocked: !vault.isUnlocked))
        }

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
            auditLog.record(lockedEntry(placeholder, peer: peer, decision: decision))
            if case .failOpen = decision {
                return .error(ErrorResponse(code: .lockedTimeout, message: "PassStore is locked; the staged files were not checked."))
            }
            return .error(Self.errorResponse(for: decision))
        case let .needsApproval(prompt):
            // The real prompt is built once the vault can say what the request is about.
            _ = policy.resolve(prompt, outcome: .cancelled)
        case .needsUnlock, .allow:
            break
        }

        guard !cancelledConnections.contains(context.connection) else { return Self.cancelledResponse }
        context.sendEvent(.awaitingUnlock)
        let model = UnlockRequestModel(id: context.connection, summary: Self.summary(of: request), requester: formatter.present(peer))
        let result = await approvals.waitForUnlock(model)
        let outcome: AccessOutcome
        let reason: String?
        let response: ServerMessage
        switch result {
        case .unlocked:
            if vault.isUnlocked { return nil }
            outcome = .lockedTimeout
            reason = nil
            response = .error(ErrorResponse(code: .lockedTimeout, message: "PassStore was locked again before the request could be answered."))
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

    /// What the policy can be told about a request without the vault. Item names are unknown,
    /// so a value request names no item.
    static func lockedPlaceholder(for request: IPCRequest) -> AccessRequest {
        switch request {
        case .status:
            return .status
        case let .list(list):
            return .list(listFilter(list))
        case .get:
            return .get(ValueAccess(target: ItemFieldReference(itemID: Self.unknownItem), itemTitle: "", fieldLabel: ""))
        case .copy:
            return .copy(ValueAccess(target: ItemFieldReference(itemID: Self.unknownItem), itemTitle: "", fieldLabel: ""))
        case let .run(run):
            return .run(RunAccess(
                executablePath: run.executablePath,
                arguments: run.arguments,
                workingDirectory: run.workingDirectory,
                variables: [],
                allowReserved: run.allowReserved ?? false
            ))
        case let .scan(begin, _):
            if begin.mode == .staged, let repository = begin.repositoryPath {
                return .scanStaged(StagedScanAccess(repositoryPath: repository))
            }
            return .scanPaths
        }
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
            let error = rejection.response
            // A reference that does not resolve is reported only to a requester that could
            // have asked; anyone else learns nothing about what the vault holds.
            let decision = policy.evaluate(Self.lockedPlaceholder(for: request), from: peer, environment: environment())
            switch decision {
            case .deny:
                auditLog.record(lockedEntry(Self.lockedPlaceholder(for: request), peer: peer, decision: decision))
                return .error(Self.errorResponse(for: decision))
            case let .needsApproval(prompt):
                _ = policy.resolve(prompt, outcome: .cancelled)
            default:
                break
            }
            return .error(error)
        }

        let accessRequest = resolved.request
        let decision = policy.evaluate(accessRequest, from: peer, environment: environment())
        switch decision {
        case .allow:
            auditLog.record(AccessLogEntry(time: clock.now(), request: accessRequest, peer: peer, decision: decision))
            return serve(resolved, catalog: VaultAccessCatalog(vault: vault))
        case .deny, .failOpen, .needsUnlock:
            auditLog.record(AccessLogEntry(time: clock.now(), request: accessRequest, peer: peer, decision: decision))
            return .error(Self.errorResponse(for: decision))
        case let .needsApproval(prompt):
            guard !cancelledConnections.contains(context.connection) else {
                _ = policy.resolve(prompt, outcome: .cancelled)
                return Self.cancelledResponse
            }
            context.sendEvent(.awaitingApproval)
            guard let resolution = await approvals.requestApproval(prompt, for: context.connection) else {
                _ = policy.resolve(prompt, outcome: .cancelled)
                auditLog.record(AccessLogEntry(
                    time: clock.now(), verb: accessRequest.verb, outcome: .rateLimited, reason: "queueFull",
                    targets: AccessLogEntry.Targets(accessRequest), requester: AccessLogEntry.Requester(peer)
                ))
                return .error(ErrorResponse(code: .denied, message: "Too many requests are waiting in PassStore.", reason: .rateLimited))
            }
            auditLog.record(AccessLogEntry(time: clock.now(), request: accessRequest, peer: peer, prompt: prompt, resolution: resolution))
            switch resolution {
            case .granted:
                onApprovedInteraction()
                guard vault.isUnlocked else {
                    return .error(ErrorResponse(code: .lockedTimeout, message: "PassStore locked before the value could be read."))
                }
                return serve(resolved, catalog: VaultAccessCatalog(vault: vault))
            case let .refused(reason):
                return .error(Self.refusalResponse(reason))
            }
        }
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
            allowReserved: run.allowReserved ?? false
        )
        return .run(access, oneTimeCodeSources: oneTimeCodeSources)
    }

    // MARK: Serving

    private func serve(_ resolved: Resolved, catalog: VaultAccessCatalog) -> ServerMessage {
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
                clipboard.copy(value.string, label: access.fieldLabel)
                return .copied(CopyResult(itemID: access.target.itemID, fieldKey: fieldKey, clearAfterSeconds: Int(clipboardClearInterval())))
            }

        case let .run(access, _):
            var values: [VariableValue] = []
            for variable in access.variables {
                guard let value = readValue(variable.source, in: catalog) else { return .error(Self.vanished) }
                values.append(VariableValue(name: variable.name, value: value.string))
                value.wipe()
            }
            return .run(RunResult(variables: values.sorted { $0.name < $1.name }))

        case let .scan(_, blobs):
            let candidates = catalog.resolver.items.filter { !$0.isTrashed }.flatMap { item -> [SecretScanCandidate] in
                guard let entity = catalog.entity(item.id) else { return [] }
                return entity.fields.map {
                    SecretScanCandidate(
                        itemID: item.id, itemTitle: item.title, fieldKey: $0.fieldKey,
                        fieldLabel: $0.labelSnapshot, value: $0.plainValue, isSensitive: $0.isSensitive
                    )
                }
            }
            let report = SecretScanner.scan(
                blobs: blobs.map { SecretScanBlob(path: $0.path, data: $0.data) },
                needles: SecretScanner.needles(from: candidates)
            )
            return .scan(ScanResult(findings: report.findings.map {
                ScanFinding(path: $0.relativePath, line: $0.line, itemID: $0.itemID, itemTitle: $0.itemTitle,
                            fieldKey: $0.fieldKey, fieldLabel: $0.fieldLabel)
            }))
        }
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
        case let .get(value): return "get \(describe(value.reference))"
        case let .copy(value): return "copy \(describe(value.reference))"
        case let .run(run):
            let program = (run.executablePath as NSString).lastPathComponent
            return "run \(([program] + run.arguments.dropFirst()).joined(separator: " "))"
        case let .scan(begin, blobs):
            if begin.mode == .staged, let repository = begin.repositoryPath { return "check the staged files of \(repository)" }
            return "check \(blobs.count) files"
        }
    }

    /// Stands in for the item of a value request while the vault is locked.
    private static let unknownItem = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    private static let vanished = ErrorResponse(code: .notFound, message: "The item or field is gone, or holds no readable one-time code.")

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

    static func denialMessage(_ denial: PolicyDenial) -> String {
        switch denial {
        case .otherUser: "The request came from another user."
        case .remoteOrigin: "Requests from remote sessions (SSH) are not served."
        case .headlessOrigin: "Requests from scheduled or background jobs are not served."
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
