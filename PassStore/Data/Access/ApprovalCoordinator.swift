import Foundation
import Observation
import PassStoreIPC
import PassStorePolicy

// MARK: - What the panel shows

enum ApprovalChoice: Equatable, Sendable {
    case deny
    case allowOnce
    /// "Allow for N min in this terminal", where the prompt offers a window.
    case allowForWindow
}

/// One prompt on screen. The panel calls `choose(_:)`; an Allow then asks for Touch ID (or the
/// D3 fallback) before anything is approved.
@MainActor
@Observable
final class ApprovalRequestModel: Identifiable {
    enum Phase: Equatable {
        case waiting
        case authenticating
        /// Authentication did not succeed; the prompt stays up so it can be retried or denied.
        case failed(String)
    }

    let prompt: ApprovalPrompt
    /// What the app adds to the prompt: the reference exactly as typed when it did not resolve,
    /// the size of a scan upload.
    let extraLines: [String]
    /// False when the panel cannot show the whole request (a command too long to display) or
    /// the request did not resolve: then no window is offered, whatever the policy allows.
    let allowsWindow: Bool
    var phase: Phase = .waiting
    /// Other requests waiting behind this one. Each has its own prompt.
    var queuedBehind = 0
    @ObservationIgnored fileprivate var onChoice: ((ApprovalChoice) -> Void)?

    var id: PromptID { prompt.id }

    /// The "Allow for N min" option, when there is one to show: never for a command the panel
    /// cannot show whole without scrolling, cut, or with characters spelled out.
    var windowOffer: WindowOffer? {
        allowsWindow && !ApprovalText.withholdsWindow(prompt.subject) && !requiresScrollingToEnd ? prompt.windowOffer : nil
    }

    /// The command does not fit the panel without scrolling (`ApprovalText.commandFits`).
    var requiresScrollingToEnd: Bool {
        guard case let .run(run) = prompt.subject else { return false }
        return !ApprovalText.commandFits(ApprovalText.commandLines(run).lines)
    }

    /// Set by the panel once the end of the command has been scrolled into view.
    var hasSeenEndOfCommand = false

    /// Allow is enabled only once the whole command has been on screen.
    var canAllow: Bool { !requiresScrollingToEnd || hasSeenEndOfCommand }

    init(prompt: ApprovalPrompt, extraLines: [String] = [], allowsWindow: Bool = true) {
        self.prompt = prompt
        self.extraLines = extraLines
        self.allowsWindow = allowsWindow
    }

    func choose(_ choice: ApprovalChoice) {
        onChoice?(choice)
    }
}

/// A request that arrived while the vault was locked (§3.4). Nothing about the vault is known
/// yet, so it shows only what the requester sent and who it is. It is never unlocked
/// implicitly: the person opens PassStore and unlocks it, and the request then gets a normal
/// approval prompt.
@MainActor
@Observable
final class UnlockRequestModel: Identifiable {
    let id: IPCConnectionID
    /// What was asked, in the requester's words ("get ps://…", "run npm start").
    let summary: String
    let requester: PeerPresentation
    var othersWaiting = 0
    @ObservationIgnored fileprivate var onDeny: (() -> Void)?
    @ObservationIgnored fileprivate var onOpen: (() -> Void)?

    init(id: IPCConnectionID, summary: String, requester: PeerPresentation) {
        self.id = id
        self.summary = summary
        self.requester = requester
    }

    func deny() { onDeny?() }
    func openPassStore() { onOpen?() }
}

enum ApprovalPanelContent {
    case approval(ApprovalRequestModel)
    case unlock(UnlockRequestModel)
}

/// Shows (or, with `nil`, hides) the approval panel.
@MainActor
protocol ApprovalPresenting: AnyObject {
    func present(_ content: ApprovalPanelContent?)
}

// MARK: - Timers

@MainActor
protocol ApprovalTimerToken: AnyObject {
    func cancel()
}

/// Schedules the approval and unlock timeouts. Tests fire them by hand.
@MainActor
protocol ApprovalTimerScheduling: AnyObject {
    func schedule(after interval: TimeInterval, _ action: @escaping @MainActor () -> Void) -> any ApprovalTimerToken
}

@MainActor
final class RunLoopApprovalTimers: ApprovalTimerScheduling {
    private final class Token: ApprovalTimerToken {
        let timer: Timer
        init(_ timer: Timer) { self.timer = timer }
        func cancel() { timer.invalidate() }
    }

    func schedule(after interval: TimeInterval, _ action: @escaping @MainActor () -> Void) -> any ApprovalTimerToken {
        Token(CommonModesTimer.schedule(interval: interval, repeats: false, action: action))
    }
}

// MARK: - Coordinator

enum UnlockWaitResult: Equatable {
    case unlocked
    case denied
    case timedOut
    case cancelled
    case expired
}

/// One prompt at a time, first in first out, one prompt per request — identical requests are
/// never combined, so an approval serves only the requester its prompt names (`ApprovalQueue`);
/// a timeout per prompt; user presence before every approval; everything voided at once on
/// lock, sleep, screen lock or a session switch.
///
/// Also holds the requests that wait for the vault to be unlocked. An approval prompt always
/// takes the panel first; the oldest waiting unlock request is shown when there is none.
@MainActor
final class ApprovalCoordinator {
    /// §3.4: 120 s for an answer, and 120 s for an unlock.
    var approvalTimeout: TimeInterval = 120
    var unlockTimeout: TimeInterval = 120
    var allowsPasswordFallback: () -> Bool = { true }
    var openMainWindow: () -> Void = {}

    private let presenter: any ApprovalPresenting
    private let authenticator: any ApprovalAuthenticating
    private let timers: any ApprovalTimerScheduling
    /// The policy engine's verdict on an answered prompt. Called once per prompt shown.
    private let resolve: (ApprovalPrompt, ApprovalOutcome) -> ApprovalResolution

    /// Never coalesced: a prompt describes, and one approval serves, exactly one requester.
    private var queue = ApprovalQueue<IPCConnectionID>(coalescesIdenticalRequests: false)
    private var waiters: [IPCConnectionID: CheckedContinuation<ApprovalResolution?, Never>] = [:]
    private struct Pending {
        let prompt: ApprovalPrompt
        let extraLines: [String]
        let allowsWindow: Bool
    }

    private var pending: [IPCConnectionID: Pending] = [:]
    private var current: (model: ApprovalRequestModel, timer: (any ApprovalTimerToken)?)?

    private struct UnlockWait {
        let model: UnlockRequestModel
        let continuation: CheckedContinuation<UnlockWaitResult, Never>
        let timer: any ApprovalTimerToken
    }

    private var unlockWaits: [UnlockWait] = []

    init(
        presenter: any ApprovalPresenting,
        authenticator: any ApprovalAuthenticating,
        timers: any ApprovalTimerScheduling,
        resolve: @escaping (ApprovalPrompt, ApprovalOutcome) -> ApprovalResolution
    ) {
        self.presenter = presenter
        self.authenticator = authenticator
        self.timers = timers
        self.resolve = resolve
    }

    /// The prompt on screen, if any.
    var currentPrompt: ApprovalRequestModel? { current?.model }
    var pendingApprovalCount: Int { waiters.count }
    var pendingUnlockCount: Int { unlockWaits.count }

    // MARK: Approvals

    /// Waits for the answer to `prompt`, shown for `ticket`'s requester only. `nil` when the
    /// queue is full.
    func requestApproval(
        _ prompt: ApprovalPrompt,
        for ticket: IPCConnectionID,
        extraLines: [String] = [],
        allowsWindow: Bool = true
    ) async -> ApprovalResolution? {
        await withCheckedContinuation { continuation in
            guard waiters[ticket] == nil, let admission = queue.enqueue(prompt, ticket: ticket) else {
                continuation.resume(returning: nil)
                return
            }
            waiters[ticket] = continuation
            pending[ticket] = Pending(prompt: prompt, extraLines: extraLines, allowsWindow: allowsWindow)
            if case .present = admission {
                showCurrent()
            } else {
                refreshCounts()
            }
        }
    }

    /// The requester went away. Its prompt is withdrawn, and the hang-up counts toward the
    /// session's denial budget like a denial: otherwise a prober could send a request, see it
    /// reach a prompt, and leave without ever being counted.
    func cancel(_ ticket: IPCConnectionID) {
        if waiters[ticket] != nil {
            let withdrewCurrent = queue.withdraw(ticket)
            if let entry = pending[ticket] { _ = resolve(entry.prompt, .denied) }
            resume(ticket, with: .refused(.cancelled))
            if withdrewCurrent, let shown = current {
                current = nil
                shown.timer?.cancel()
                if shown.model.phase == .authenticating { authenticator.cancel() }
                showCurrent()
            } else {
                refreshCounts()
            }
        }
        if let index = unlockWaits.firstIndex(where: { $0.model.id == ticket }) {
            finishUnlockWait(at: index, with: .cancelled)
        }
    }

    /// Lock, sleep, screen lock, session switch, biometric change, quit: every prompt and every
    /// unlock wait ends now.
    func expireAll() {
        if let shown = current {
            shown.timer?.cancel()
            if shown.model.phase == .authenticating { authenticator.cancel() }
        }
        current = nil
        for ticket in queue.removeAll() {
            resume(ticket, with: .refused(.expired))
        }
        for ticket in Array(waiters.keys) {
            resume(ticket, with: .refused(.expired))
        }
        let waits = unlockWaits
        unlockWaits = []
        for wait in waits {
            wait.timer.cancel()
            wait.continuation.resume(returning: .expired)
        }
        presenter.present(nil)
    }

    private func showCurrent() {
        guard let prompt = queue.current else {
            current = nil
            presentUnlockHeadOrNothing()
            return
        }
        let ticket = pending.first { $0.value.prompt.id == prompt.id }?.value
        let model = ApprovalRequestModel(
            prompt: prompt,
            extraLines: ticket?.extraLines ?? [],
            allowsWindow: ticket?.allowsWindow ?? false
        )
        model.onChoice = { [weak self, weak model] choice in
            guard let self, let model else { return }
            self.choose(choice, on: model)
        }
        let timer = timers.schedule(after: approvalTimeout) { [weak self, weak model] in
            guard let self, let model, self.current?.model === model else { return }
            self.finishCurrent(.timedOut)
        }
        current = (model, timer)
        refreshCounts()
        presenter.present(.approval(model))
    }

    private func choose(_ choice: ApprovalChoice, on model: ApprovalRequestModel) {
        guard current?.model === model, model.phase != .authenticating else { return }
        guard choice != .deny else {
            finishCurrent(.denied)
            return
        }
        // The whole command must have been on screen before anything is allowed.
        guard model.canAllow else { return }
        let window = choice == .allowForWindow ? model.windowOffer : nil
        let outcome: ApprovalOutcome = window != nil ? .approvedForWindow : .approvedOnce
        model.phase = .authenticating
        let reason = Self.authenticationReason(for: model.prompt, window: window)
        let allowsFallback = allowsPasswordFallback()
        Task { [weak self] in
            guard let self else { return }
            let result = await self.authenticator.authenticate(reason: reason, allowsPasswordFallback: allowsFallback)
            guard self.current?.model === model else { return }
            switch result {
            case .success:
                self.finishCurrent(outcome)
            case .cancelled:
                model.phase = .waiting
            case let .failed(message), let .unavailable(message):
                model.phase = .failed(message)
            }
        }
    }

    private func finishCurrent(_ outcome: ApprovalOutcome) {
        guard let shown = current else { return }
        current = nil
        shown.timer?.cancel()
        let resolution = resolve(shown.model.prompt, outcome)
        let (answered, _) = queue.completeCurrent()
        for ticket in answered {
            resume(ticket, with: resolution)
        }
        showCurrent()
    }

    private func resume(_ ticket: IPCConnectionID, with resolution: ApprovalResolution?) {
        pending.removeValue(forKey: ticket)
        waiters.removeValue(forKey: ticket)?.resume(returning: resolution)
    }

    private func refreshCounts() {
        current?.model.queuedBehind = max(0, queue.count - 1)
        for (index, wait) in unlockWaits.enumerated() {
            wait.model.othersWaiting = unlockWaits.count - 1 - index
        }
    }

    /// The longest item or program text the system sheet gets.
    static let maximumReasonSubjectLength = 60

    /// What the Touch ID sheet says (LocalAuthentication prefixes it with "PassStore is trying
    /// to"): the verb and the item or program, rendered like the panel and capped, never the
    /// requester chain (whose names the requester controls), and "for 10 min in this
    /// terminal" when a window was chosen — so the finger approves what the sheet says even if
    /// the click that led to it was not the person's.
    static func authenticationReason(for prompt: ApprovalPrompt, window: WindowOffer?) -> String {
        func capped(_ text: String) -> String {
            let rendered = VisibleText.render(text).text
            return rendered.count > maximumReasonSubjectLength ? String(rendered.prefix(maximumReasonSubjectLength - 1)) + "…" : rendered
        }
        var reason: String
        switch prompt.subject {
        case let .value(access, .requester):
            reason = "give \(capped(access.fieldLabel)) of \(capped(access.itemTitle)) to a terminal command"
        case let .value(access, .clipboard):
            reason = "copy \(capped(access.fieldLabel)) of \(capped(access.itemTitle)) to the clipboard"
        case let .run(run):
            let count = run.variables.count
            reason = "give \(count) variable\(count == 1 ? "" : "s") to \(capped(run.programName))"
        case .metadata:
            reason = "list item names for a terminal command"
        case .stagedScan, .pathScan:
            reason = "check files for stored secrets"
        case .sshSign:
            reason = "sign with an SSH key"
        }
        if let window {
            // "Allow for 10 min in this terminal" → "for 10 min in this terminal".
            reason += ", " + window.label.replacingOccurrences(of: "Allow ", with: "")
        }
        return reason
    }

    // MARK: Waiting for an unlock

    func waitForUnlock(_ model: UnlockRequestModel) async -> UnlockWaitResult {
        await withCheckedContinuation { continuation in
            let id = model.id
            model.onDeny = { [weak self] in self?.finishUnlockWait(id, with: .denied) }
            model.onOpen = { [weak self] in self?.openMainWindow() }
            let timer = timers.schedule(after: unlockTimeout) { [weak self] in
                self?.finishUnlockWait(id, with: .timedOut)
            }
            unlockWaits.append(UnlockWait(model: model, continuation: continuation, timer: timer))
            refreshCounts()
            if current == nil { presentUnlockHeadOrNothing() }
        }
    }

    /// The vault was unlocked: every request waiting for it carries on.
    func vaultDidUnlock() {
        let waits = unlockWaits
        unlockWaits = []
        for wait in waits {
            wait.timer.cancel()
            wait.continuation.resume(returning: .unlocked)
        }
        if current == nil { presenter.present(nil) }
    }

    private func finishUnlockWait(_ id: IPCConnectionID, with result: UnlockWaitResult) {
        guard let index = unlockWaits.firstIndex(where: { $0.model.id == id }) else { return }
        finishUnlockWait(at: index, with: result)
    }

    private func finishUnlockWait(at index: Int, with result: UnlockWaitResult) {
        let wait = unlockWaits.remove(at: index)
        wait.timer.cancel()
        wait.continuation.resume(returning: result)
        refreshCounts()
        if current == nil { presentUnlockHeadOrNothing() }
    }

    private func presentUnlockHeadOrNothing() {
        if let head = unlockWaits.first {
            presenter.present(.unlock(head.model))
        } else {
            presenter.present(nil)
        }
    }
}
