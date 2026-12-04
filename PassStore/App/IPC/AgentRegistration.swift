import Foundation
import PassStoreAgentCore
import ServiceManagement

/// What `SMAppService` reports about PassStore Agent, as far as registration cares.
enum AgentServiceStatus: Equatable, Sendable {
    case notRegistered
    case enabled
    /// Registered, but the owner has turned it off in System Settings → General → Login Items
    /// (or has not allowed it yet).
    case requiresApproval
    case notFound
}

/// `SMAppService.agent(plistName:)`, behind a protocol so tests and CI never reach launchd.
@MainActor
protocol AgentServiceManaging: AnyObject {
    var status: AgentServiceStatus { get }
    func register() throws
    func unregister() throws
}

/// The live registration of `Contents/Library/LaunchAgents/app.makio.PassStore.agent.plist`.
/// Registering shows macOS's "Background Items Added" notification: only a user turning
/// terminal access on may cause it.
@MainActor
final class LaunchAgentService: AgentServiceManaging {
    private let service = SMAppService.agent(plistName: PassStoreAgentNames.plistName)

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
    func unregister() throws { try service.unregister() }
}

/// Keeps PassStore Agent registered with launchd exactly while terminal access is on (X5).
///
/// - **On.** Registers if it is not; re-registers (unregister, then register) when the build
///   that registered it is not this one, as `SMAppService` asks after the executable or the
///   plist changed (a Sparkle update). The build is remembered under `registeredBuildKey`.
/// - **Off.** Unregisters, but only if this app registered it: a user who never turned terminal
///   access on never has `ServiceManagement` asked anything.
/// - Nothing here runs unless terminal access is on or was on, so tests and CI never register.
@MainActor
final class AgentRegistration {
    enum State: Equatable, Sendable {
        case off
        case enabled
        /// Registered, waiting for the owner in System Settings → General → Login Items.
        case requiresApproval
        case failed(String)
    }

    static let registeredBuildKey = "terminalAccess.agentRegisteredBuild"

    private(set) var state: State = .off
    private let makeService: () -> any AgentServiceManaging
    private lazy var service: any AgentServiceManaging = makeService()
    private let defaults: UserDefaults
    private let build: String

    init(service: @escaping () -> any AgentServiceManaging, defaults: UserDefaults, build: String) {
        self.makeService = service
        self.defaults = defaults
        self.build = build
    }

    private var registeredBuild: String? {
        get { defaults.string(forKey: Self.registeredBuildKey) }
        set { defaults.set(newValue, forKey: Self.registeredBuildKey) }
    }

    @discardableResult
    func turnOn() -> State {
        let status = service.status
        let isRegistered = status == .enabled || status == .requiresApproval
        if isRegistered, registeredBuild == build {
            state = status == .enabled ? .enabled : .requiresApproval
            return state
        }
        do {
            // Another build registered it: launchd keeps the old registration's details until
            // it is removed.
            if isRegistered { try service.unregister() }
            try service.register()
        } catch {
            state = service.status == .requiresApproval ? .requiresApproval : .failed(error.localizedDescription)
            if state == .requiresApproval { registeredBuild = build }
            return state
        }
        registeredBuild = build
        switch service.status {
        case .enabled: state = .enabled
        case .requiresApproval: state = .requiresApproval
        case .notRegistered, .notFound: state = .failed("macOS did not keep PassStore Agent registered.")
        }
        return state
    }

    @discardableResult
    func turnOff() -> State {
        guard registeredBuild != nil else {
            state = .off
            return state
        }
        switch service.status {
        case .enabled, .requiresApproval:
            do {
                try service.unregister()
            } catch {
                state = .failed(error.localizedDescription)
                return state
            }
        case .notRegistered, .notFound:
            break
        }
        defaults.removeObject(forKey: Self.registeredBuildKey)
        state = .off
        return state
    }
}
