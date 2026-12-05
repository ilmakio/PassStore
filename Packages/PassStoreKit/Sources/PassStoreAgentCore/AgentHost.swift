import Foundation
import PassStoreIPC

/// The PassStore.app the agent lives in, found from the agent's own executable path once at
/// start. It is the only app the agent ever opens, and its `CFBundleVersion` is the agent's
/// build: read at start, so an agent left running across an update keeps reporting the build
/// it was started from.
public struct AgentHostApp: Hashable, Sendable {
    public let bundleURL: URL
    public let build: String

    public enum Failure: Error, Hashable, Sendable {
        /// The executable is not `<something>.app/Contents/Helpers/PassStoreAgent`.
        case notInAppBundle
        /// The bundle's Info.plist is missing, unreadable, or not PassStore's.
        case notPassStore
        case invalidBuild
    }

    /// - Parameter executablePath: the agent's own executable. Symbolic links are resolved
    ///   first, so a link elsewhere cannot make the agent open another bundle.
    public static func locate(executablePath: String) -> Result<AgentHostApp, Failure> {
        let executable = URL(fileURLWithPath: executablePath).resolvingSymlinksInPath().standardizedFileURL
        let suffix = PassStoreAgentNames.bundleProgram.split(separator: "/").map(String.init)
        let components = executable.pathComponents
        guard components.count > suffix.count + 1, Array(components.suffix(suffix.count)) == suffix else {
            return .failure(.notInAppBundle)
        }
        var bundle = executable
        for _ in suffix { bundle.deleteLastPathComponent() }
        guard bundle.pathExtension == "app" else { return .failure(.notInAppBundle) }
        guard let data = try? Data(contentsOf: bundle.appendingPathComponent("Contents/Info.plist")),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              plist["CFBundleIdentifier"] as? String == PassStoreSigningIdentifier.app
        else { return .failure(.notPassStore) }
        guard let build = plist["CFBundleVersion"] as? String, AgentProtocol.isValidBuild(build) else {
            return .failure(.invalidBuild)
        }
        return .success(AgentHostApp(bundleURL: bundle, build: build))
    }

    /// The `CFBundleVersion` the bundle holds on disk now, read again: after an update it is no
    /// longer `build`. `nil` when the bundle is gone, unreadable, or no longer PassStore.
    public func installedBuild() -> String? {
        guard let data = try? Data(contentsOf: bundleURL.appendingPathComponent("Contents/Info.plist")),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              plist["CFBundleIdentifier"] as? String == PassStoreSigningIdentifier.app,
              let build = plist["CFBundleVersion"] as? String, AgentProtocol.isValidBuild(build)
        else { return nil }
        return build
    }
}

/// The requirements the agent holds its peers to, derived from its own signature (X7): the app
/// and the tool, each by identifier and our team. A build without a verified team gets none,
/// and the agent then serves nothing. No argument, environment variable or setting can loosen
/// this.
public struct AgentPeerRequirements: Hashable, Sendable {
    public let app: XPCPeerCodeRequirement
    public let tool: XPCPeerCodeRequirement

    public enum Unavailable: Error, Hashable, Sendable {
        case needsSignedBuild
    }

    public static func resolve(ownIdentity: Observed<CodeIdentity>) -> Result<AgentPeerRequirements, Unavailable> {
        guard case let .success(app) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.app, ownIdentity: ownIdentity, developmentPin: nil
        ), case let .success(tool) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.cli, ownIdentity: ownIdentity, developmentPin: nil
        ), let appRequirement = try? XPCPeerCodeRequirement(app), let toolRequirement = try? XPCPeerCodeRequirement(tool)
        else { return .failure(.needsSignedBuild) }
        return .success(AgentPeerRequirements(app: appRequirement, tool: toolRequirement))
    }
}
