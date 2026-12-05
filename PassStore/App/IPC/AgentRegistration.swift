import Darwin
import Foundation
import PassStoreAgentCore
import PassStoreIPC
import ServiceManagement

/// What `SMAppService` reports about PassStore Agent, as far as registration cares.
nonisolated enum AgentServiceStatus: Equatable, Sendable {
    case notRegistered
    case enabled
    /// Registered, but the owner has turned it off in System Settings → General → Login Items
    /// (or has not allowed it yet).
    case requiresApproval
    case notFound
}

/// `SMAppService.agent(plistName:)`, behind a protocol so tests and CI never reach launchd.
/// Called off the main actor only: every call talks to launchd and can take seconds.
nonisolated protocol AgentServiceManaging: Sendable {
    var status: AgentServiceStatus { get }
    func register() throws
    /// Returns once launchd has removed the job and the running agent is gone: only then is it
    /// safe to register again (`SMAppService.unregister(completionHandler:)`).
    func unregister() async throws
}

/// Which of PassStore Agent's two launchd jobs is wanted. Both run the same program with the
/// same services; only one is ever registered.
nonisolated enum AgentJob: String, Sendable, CaseIterable {
    /// Terminal access only: started on demand by a lookup, exits when idle.
    case onDemand
    /// The SSH agent is on: started at login and kept running (`RunAtLoad`, `KeepAlive` after a
    /// failure), because `~/.passstore/agent.sock` must exist while the app is closed.
    case sshAgent

    var plistName: String {
        switch self {
        case .onDemand: PassStoreAgentNames.plistName
        case .sshAgent: PassStoreAgentNames.sshPlistName
        }
    }

    /// The job the flags ask for, or `nil` when both are off.
    static func wanted(terminalAccess: Bool, sshAgent: Bool) -> AgentJob? {
        sshAgent ? .sshAgent : terminalAccess ? .onDemand : nil
    }
}

/// The live registration of one of the plists in `Contents/Library/LaunchAgents`. Registering
/// shows macOS's "Background Items Added" notification: only a user turning terminal access or
/// the SSH agent on may cause it.
nonisolated final class LaunchAgentService: AgentServiceManaging, @unchecked Sendable {
    // `SMAppService` is not marked Sendable; this one is never mutated, and its calls are
    // requests to the system.
    private let service: SMAppService

    init(job: AgentJob) {
        service = SMAppService.agent(plistName: job.plistName)
    }

    var status: AgentServiceStatus {
        switch service.status {
        case .enabled: .enabled
        case .requiresApproval: .requiresApproval
        case .notRegistered: .notRegistered
        case .notFound: .notFound
        @unknown default: .notFound
        }
    }

    func register() throws { try service.register() }

    func unregister() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            service.unregister { error in
                if let error { continuation.resume(throwing: error) } else { continuation.resume() }
            }
        }
    }
}

/// Which copy of PassStore registered the agent, and which job: launchd runs the agent from
/// that bundle.
nonisolated struct AgentRegistrationRecord: Equatable, Sendable {
    /// `CFBundleVersion`.
    var build: String
    /// The app bundle's path, symbolic links resolved.
    var bundlePath: String
    /// How the copy is signed (anchor and team), so a differently signed bundle at the same
    /// path counts as another copy.
    var signing: String
    var job: AgentJob

    var dictionary: [String: String] { ["build": build, "bundlePath": bundlePath, "signing": signing, "job": job.rawValue] }

    init(build: String, bundlePath: String, signing: String, job: AgentJob = .onDemand) {
        self.build = build
        self.bundlePath = bundlePath
        self.signing = signing
        self.job = job
    }

    /// A record written before the SSH job existed has no `job`: it was the on-demand one.
    init?(_ dictionary: [String: Any]?) {
        guard let dictionary, let build = dictionary["build"] as? String, let bundlePath = dictionary["bundlePath"] as? String,
              let signing = dictionary["signing"] as? String
        else { return nil }
        let job = (dictionary["job"] as? String).map { AgentJob(rawValue: $0) } ?? .onDemand
        guard let job else { return nil }
        self.init(build: build, bundlePath: bundlePath, signing: signing, job: job)
    }

    /// The same copy of the app, whichever job it registered.
    func isSameCopy(as other: AgentRegistrationRecord) -> Bool {
        build == other.build && bundlePath == other.bundlePath && signing == other.signing
    }

    func with(job: AgentJob) -> AgentRegistrationRecord {
        var record = self
        record.job = job
        return record
    }

    /// This running app.
    static func current(bundle: Bundle = .main, identity: Observed<CodeIdentity>) -> AgentRegistrationRecord {
        let signing: String = switch identity {
        case let .observed(identity): "\(identity.anchor.rawValue):\(identity.teamIdentifier ?? "-")"
        default: "unknown"
        }
        return AgentRegistrationRecord(
            build: bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0",
            bundlePath: bundle.bundleURL.resolvingSymlinksInPath().path,
            signing: signing
        )
    }

    /// Whether the copy this record names is gone: no bundle at its path any more, or one that
    /// holds another build or is not PassStore (it was replaced). Anything that cannot be told
    /// (the sandbox refuses the path, the plist is unreadable) is *not* gone: another copy's
    /// registration is never taken over on a guess.
    static func copyIsGone(_ record: AgentRegistrationRecord) -> Bool {
        let plistPath = record.bundlePath + "/Contents/Info.plist"
        var info = stat()
        if stat(plistPath, &info) != 0 { return errno == ENOENT || errno == ENOTDIR }
        guard let data = FileManager.default.contents(atPath: plistPath),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { return false }
        return plist["CFBundleIdentifier"] as? String != PassStoreSigningIdentifier.app
            || plist["CFBundleVersion"] as? String != record.build
    }
}

/// Keeps PassStore Agent registered with launchd exactly while terminal access or the SSH agent
/// is on (X5), as the job the flags ask for (`AgentJob`).
///
/// - **Job.** Turning on asks launchd about the other job every time, whatever the record says
///   (a record can be lost, or written by another copy): if it is registered, it is
///   unregistered first, waiting until launchd is done, then this one is registered. The two
///   jobs declare the same services and never run together. Only a record naming the other job
///   as another copy's that is still there leaves it (and this job) to that copy.
/// - **On.** Registers if it is not registered. If it is, the copy that registered it is
///   remembered (build, bundle path, signing; `recordKey`), and it is re-registered (unregister,
///   wait until launchd is done, then register) only when that copy is this bundle at this path
///   in another version (an update, as `SMAppService` asks after the executable or the plist
///   changed), or when that copy is gone. A copy elsewhere that is still there keeps it: opening
///   an old or other copy (in Downloads, a Debug build) never moves the agent to that copy's
///   bundle (N2). Turning terminal access off and on again moves it on purpose.
/// - **Off.** Unregisters, but only if a copy of this app registered it: a user who never turned
///   terminal access on never has `ServiceManagement` asked anything.
/// - Nothing here runs unless terminal access is on or was on, so tests and CI never register.
/// - An actor: `ServiceManagement` is never called on the main thread (it can block for seconds,
///   and a background launch for the tool has ten).
actor AgentRegistration {
    enum State: Equatable, Sendable {
        case off
        /// Asking launchd; the answer comes off the main thread.
        case checking
        case enabled
        /// Registered, waiting for the owner in System Settings → General → Login Items.
        case requiresApproval
        /// Registered from another copy of PassStore that is still there; left to it.
        case registeredByAnotherCopy
        case failed(String)
    }

    enum Decision: Equatable, Sendable {
        case keep
        case register
        case reregister
        case leaveToOtherCopy
    }

    static let recordKey = "terminalAccess.agentRegistration"

    private(set) var state: State = .off
    private let makeService: @Sendable (AgentJob) -> any AgentServiceManaging
    private var madeServices: [AgentJob: any AgentServiceManaging] = [:]
    private let defaults: UserDefaults
    /// This copy; read (with a code-signing check) only when turning on.
    private let currentCopy: @Sendable () -> AgentRegistrationRecord
    private let copyIsGone: @Sendable (AgentRegistrationRecord) -> Bool

    init(
        service: @escaping @Sendable (AgentJob) -> any AgentServiceManaging,
        defaults: UserDefaults,
        current: @escaping @Sendable () -> AgentRegistrationRecord,
        copyIsGone: @escaping @Sendable (AgentRegistrationRecord) -> Bool = AgentRegistrationRecord.copyIsGone
    ) {
        self.makeService = service
        self.defaults = defaults
        self.currentCopy = current
        self.copyIsGone = copyIsGone
    }

    private func service(_ job: AgentJob) -> any AgentServiceManaging {
        if let made = madeServices[job] { return made }
        let service = makeService(job)
        madeServices[job] = service
        return service
    }

    private var recorded: AgentRegistrationRecord? {
        get { AgentRegistrationRecord(defaults.dictionary(forKey: Self.recordKey)) }
        set {
            if let newValue { defaults.set(newValue.dictionary, forKey: Self.recordKey) } else { defaults.removeObject(forKey: Self.recordKey) }
        }
    }

    /// What `turnOn` does, given launchd's status and the remembered copy.
    static func decide(
        status: AgentServiceStatus,
        recorded: AgentRegistrationRecord?,
        current: AgentRegistrationRecord,
        copyIsGone: (AgentRegistrationRecord) -> Bool
    ) -> Decision {
        switch status {
        case .notRegistered, .notFound: return .register
        case .enabled, .requiresApproval: break
        }
        // Registered by a copy that left no record: nothing says it is newer; take it.
        guard let recorded else { return .reregister }
        if recorded.isSameCopy(as: current) { return .keep }
        // The copy at this path is now this one: the registered one is gone (updated or
        // replaced), and launchd keeps the old registration's details until it is removed.
        if recorded.bundlePath == current.bundlePath { return .reregister }
        return copyIsGone(recorded) ? .reregister : .leaveToOtherCopy
    }

    @discardableResult
    func turnOn(_ job: AgentJob = .onDemand) async -> State {
        let current = currentCopy().with(job: job)
        for otherJob in AgentJob.allCases where otherJob != job {
            // Registered (by whichever copy): replace it, unless the record says another copy
            // that is still there holds it.
            let other = service(otherJob)
            let otherStatus = other.status
            if otherStatus == .enabled || otherStatus == .requiresApproval {
                if let recorded, recorded.job == otherJob,
                   Self.decide(status: otherStatus, recorded: recorded, current: current, copyIsGone: copyIsGone) == .leaveToOtherCopy {
                    state = .registeredByAnotherCopy
                    return state
                }
                do {
                    try await other.unregister()
                } catch {
                    state = .failed(Self.reason(for: error, removing: true))
                    return state
                }
            }
            if recorded?.job == otherJob { recorded = nil }
        }
        let service = service(job)
        let status = service.status
        let decision = Self.decide(status: status, recorded: recorded, current: current, copyIsGone: copyIsGone)
        switch decision {
        case .keep:
            state = status == .enabled ? .enabled : .requiresApproval
            return state
        case .leaveToOtherCopy:
            state = .registeredByAnotherCopy
            return state
        case .register, .reregister:
            break
        }
        do {
            // Wait until launchd has removed the old job before registering again: a register
            // right after an unregister can race with the removal.
            if decision == .reregister { try await service.unregister() }
            try service.register()
        } catch {
            state = service.status == .requiresApproval ? .requiresApproval : .failed(Self.reason(for: error, removing: false))
            if state == .requiresApproval { recorded = current }
            return state
        }
        recorded = current
        switch service.status {
        case .enabled: state = .enabled
        case .requiresApproval: state = .requiresApproval
        case .notRegistered, .notFound: state = .failed("macOS did not keep PassStore Agent registered.")
        }
        return state
    }

    /// What Settings says when `SMAppService` throws: a sentence that says what to do, not
    /// "The operation couldn’t be completed. Operation not permitted". macOS answers `EPERM`
    /// when it will not register this agent at all, for example when the agent is not
    /// sandboxed like the app ("SMAppService target executable must be sandboxed because the
    /// app is sandboxed"): a build or signing problem the owner fixes by reinstalling. A
    /// registration waiting for approval in Login Items is not a failure and never gets here.
    nonisolated static func reason(for error: any Error, removing: Bool) -> String {
        let reinstall = "Install PassStore again from its official download, then turn this on again."
        for error in Self.errorChain(error) {
            let serviceManagement = error.domain == SMAppServiceErrorDomain || error.domain == (kSMErrorDomainFramework as String)
            if (error.domain == NSPOSIXErrorDomain || serviceManagement) && error.code == Int(EPERM) {
                return "macOS did not allow PassStore Agent to run in the background (operation not permitted). "
                    + "This copy of PassStore may be damaged or signed incorrectly. " + reinstall
            }
            guard serviceManagement else { continue }
            switch error.code {
            case kSMErrorLaunchDeniedByUser:
                return "PassStore Agent is turned off in Login Items. Allow PassStore in System Settings › General › Login Items, then choose Check Again."
            case kSMErrorInvalidSignature, kSMErrorToolNotValid:
                return "macOS did not accept PassStore Agent’s signature. " + reinstall
            case kSMErrorJobPlistNotFound, kSMErrorInvalidPlist:
                return "This copy of PassStore is missing part of PassStore Agent. " + reinstall
            case kSMErrorServiceUnavailable:
                return "macOS’s background item service did not answer. Choose Check Again in a moment."
            default:
                continue
            }
        }
        let action = removing ? "remove" : "register"
        return "macOS could not \(action) PassStore Agent: \(error.localizedDescription)"
    }

    /// The error and the errors underneath it, outermost first.
    private nonisolated static func errorChain(_ error: any Error) -> [NSError] {
        var chain: [NSError] = []
        var next: NSError? = error as NSError
        while let current = next, chain.count < 8 {
            chain.append(current)
            next = current.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return chain
    }

    @discardableResult
    func turnOff() async -> State {
        guard let recorded else {
            state = .off
            return state
        }
        let service = service(recorded.job)
        switch service.status {
        case .enabled, .requiresApproval:
            do {
                try await service.unregister()
            } catch {
                state = .failed(Self.reason(for: error, removing: true))
                return state
            }
        case .notRegistered, .notFound:
            break
        }
        self.recorded = nil
        state = .off
        return state
    }
}
