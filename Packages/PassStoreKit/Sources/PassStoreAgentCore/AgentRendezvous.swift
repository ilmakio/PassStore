import Foundation

/// The agent's decisions, without XPC or clocks: who gets the app's endpoint, when the app is
/// opened, and when a waiting tool is told the app is unavailable. `AgentService` feeds it
/// events and carries out the actions it returns, in order.
///
/// - **Registered app.** At most one registration at a time. While it lasts, another app
///   instance asking to register is refused (`alreadyRegistered`) and the registered one is
///   left alone: a second copy (`open -n`) can neither take the endpoint over nor make the two
///   instances replace each other in a loop. The registration ends when the app's connection
///   does; the other instance's next retry then gets it.
/// - **Tool request.** With a registration, the tool gets the endpoint at once. Without one, it
///   is told `appStarting`, waits up to `launchTimeout`, and the app is opened once for all
///   the tools waiting together (X4). A launch older than `launchTimeout` no longer counts as
///   running: a request after it opens the app again, even while earlier tools still wait.
///   The agent opens only its own bundle; nothing in a message names what to open.
/// - **Bounds.** At most `maximumWaiters` tools wait at once; one more is told `busy`. The
///   agent's SSH clients wait here too (`AgentService`), so they share this bound with tools.
///
/// Generic over the endpoint and the tool's key so tests can use plain values.
public struct AgentRendezvous<Endpoint, Tool: Hashable> {
    public struct Configuration: Sendable {
        public var launchTimeout: TimeInterval
        public var maximumWaiters: Int

        public init(launchTimeout: TimeInterval = 10, maximumWaiters: Int = 16) {
            precondition(launchTimeout > 0 && maximumWaiters > 0)
            self.launchTimeout = launchTimeout
            self.maximumWaiters = maximumWaiters
        }
    }

    public enum Action {
        /// Answer the tool `endpoint` with this endpoint attached; its exchange is over.
        case giveEndpoint(Tool, Endpoint)
        /// Tell the tool the app is being opened; it keeps waiting.
        case tellStarting(Tool)
        /// Tell the tool the app is unavailable; its exchange is over.
        case tellUnavailable(Tool, AgentAppUnavailable)
        /// Open the app in the background, then report `launchFinished` with this attempt.
        case openApp(attempt: UInt64)
        /// Call `deadlinePassed` at this time (or later).
        case wake(at: Date)
    }

    public enum RegistrationOutcome {
        /// The app is registered; carry out these actions.
        case accepted([Action])
        /// Another registration is alive: answer `refused(.alreadyRegistered)` and keep it.
        case alreadyRegistered
    }

    private struct Registration {
        var id: UInt64
        var endpoint: Endpoint
    }

    private struct Waiter {
        var tool: Tool
        var deadline: Date
    }

    public let configuration: Configuration
    private var registration: Registration?
    private var waiters: [Waiter] = []
    private var isOpeningApp = false
    /// When the current launch attempt started.
    private var launchStarted: Date?
    private var launchAttempt: UInt64 = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Whether the app has a registration now.
    public var isAppRegistered: Bool { registration != nil }
    /// The id of the current registration.
    public var registrationID: UInt64? { registration?.id }
    /// Tools waiting for the app.
    public var waitingToolCount: Int { waiters.count }
    /// Nothing registered, nobody waiting, nothing being opened: the agent may exit.
    public var isIdle: Bool { registration == nil && waiters.isEmpty && !isOpeningApp }

    // MARK: Events

    public mutating func appRegistered(id: UInt64, endpoint: Endpoint) -> RegistrationOutcome {
        if let registration, registration.id != id { return .alreadyRegistered }
        registration = Registration(id: id, endpoint: endpoint)
        isOpeningApp = false
        launchStarted = nil
        defer { waiters.removeAll() }
        return .accepted(waiters.map { .giveEndpoint($0.tool, endpoint) })
    }

    /// The connection of registration `id` ended. Stale ids (already replaced) change nothing.
    public mutating func appConnectionEnded(id: UInt64) {
        if registration?.id == id { registration = nil }
    }

    /// - Parameter opensApp: `false` for `endpointIfRunning`: without a registration the tool
    ///   is told `notRunning` at once, and nothing is opened or waited for.
    public mutating func toolRequested(_ tool: Tool, now: Date, opensApp: Bool = true) -> [Action] {
        if let registration { return [.giveEndpoint(tool, registration.endpoint)] }
        guard !waiters.contains(where: { $0.tool == tool }) else { return [] }
        guard opensApp else { return [.tellUnavailable(tool, .notRunning)] }
        guard waiters.count < configuration.maximumWaiters else { return [.tellUnavailable(tool, .busy)] }
        let deadline = now.addingTimeInterval(configuration.launchTimeout)
        waiters.append(Waiter(tool: tool, deadline: deadline))
        var actions: [Action] = [.tellStarting(tool)]
        // A launch that has had its whole timeout without the app registering (the app died
        // on the way, or never came up) is not waited on any longer, even if tools that came
        // later still wait: otherwise requests arriving less than `launchTimeout` apart would
        // keep it "running" forever and the app would never be opened again.
        let launchIsStale = launchStarted.map { now.timeIntervalSince($0) >= configuration.launchTimeout } ?? true
        if !isOpeningApp || launchIsStale {
            isOpeningApp = true
            launchStarted = now
            launchAttempt += 1
            actions.append(.openApp(attempt: launchAttempt))
        }
        actions.append(.wake(at: deadline))
        return actions
    }

    /// The tool hung up (or its connection was refused after its request).
    public mutating func toolGone(_ tool: Tool) {
        waiters.removeAll { $0.tool == tool }
    }

    /// The app was opened, or could not be. A failure tells every waiting tool at once; a
    /// success waits for the app to register. The result of an attempt that is no longer the
    /// current one (its tools timed out, or the app registered meanwhile) changes nothing.
    public mutating func launchFinished(attempt: UInt64, succeeded: Bool) -> [Action] {
        guard !succeeded, isOpeningApp, attempt == launchAttempt else { return [] }
        isOpeningApp = false
        launchStarted = nil
        defer { waiters.removeAll() }
        return waiters.map { .tellUnavailable($0.tool, .launchFailed) }
    }

    public mutating func deadlinePassed(now: Date) -> [Action] {
        let expired = waiters.filter { $0.deadline <= now }
        waiters.removeAll { $0.deadline <= now }
        // Once nobody waits, a later request opens the app again.
        if waiters.isEmpty {
            isOpeningApp = false
            launchStarted = nil
        }
        return expired.map { .tellUnavailable($0.tool, .timedOut) }
    }
}
