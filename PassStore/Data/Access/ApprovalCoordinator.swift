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
    var phase: Phase = .waiting
    /// Other prompts waiting behind this one.
    var queuedBehind = 0
    @ObservationIgnored fileprivate var onChoice: ((ApprovalChoice) -> Void)?

    var id: PromptID { prompt.id }

    init(prompt: ApprovalPrompt) {
        self.prompt = prompt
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

/// One prompt at a time, first in first out, identical requests coalesced (`ApprovalQueue`);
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

    private var queue = ApprovalQueue<IPCConnectionID>()
    private var waiters: [IPCConnectionID: CheckedContinuation<ApprovalResolution?, Never>] = [:]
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

    /// Waits for the answer to `prompt`. `nil` when the queue is full.
    func requestApproval(_ prompt: ApprovalPrompt, for ticket: IPCConnectionID) async -> ApprovalResolution? {
        await withCheckedContinuation { continuation in
            guard waiters[ticket] == nil, let admission = queue.enqueue(prompt, ticket: ticket) else {
                continuation.resume(returning: nil)
                return
            }
            waiters[ticket] = continuation
            if case .present = admission {
                showCurrent()
            } else {
                refreshCounts()
            }
        }
    }

    /// The requester went away.
    func cancel(_ ticket: IPCConnectionID) {
        if waiters[ticket] != nil {
            let withdrewCurrent = queue.withdraw(ticket)
            resume(ticket, with: .refused(.cancelled))
            if withdrewCurrent, let shown = current {
                current = nil
                shown.timer?.cancel()
                if shown.model.phase == .authenticating { authenticator.cancel() }
                _ = resolve(shown.model.prompt, .cancelled)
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
        let model = ApprovalRequestModel(prompt: prompt)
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
        let outcome: ApprovalOutcome = choice == .allowForWindow && model.prompt.windowOffer != nil
            ? .approvedForWindow
            : .approvedOnce
        model.phase = .authenticating
        let reason = Self.authenticationReason(for: model.prompt)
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
        waiters.removeValue(forKey: ticket)?.resume(returning: resolution)
    }

    private func refreshCounts() {
        current?.model.queuedBehind = max(0, queue.count - 1)
        for (index, wait) in unlockWaits.enumerated() {
            wait.model.othersWaiting = unlockWaits.count - 1 - index
        }
    }

    /// "approve a request from passstore ← zsh ← Terminal": LocalAuthentication prefixes it
    /// with "PassStore is trying to".
    static func authenticationReason(for prompt: ApprovalPrompt) -> String {
        let chain = prompt.requester.requesterLine.components(separatedBy: " · ").first ?? ""
        let verb: String = switch prompt.verb {
        case .get: "give a value to"
        case .copy: "copy a value for"
        case .run: "give variables to"
        case .list, .completions: "list item names for"
        case .scanStaged, .scanPaths: "check files for"
        default: "answer"
        }
        return "\(verb) \(chain.isEmpty ? "a terminal request" : chain)"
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
