import PassStoreIPC

/// The fixed names of PassStore Agent. They derive from the app's bundle identifier and must
/// match `LaunchAgents/app.makio.PassStore.agent.plist`, which the app's tests check.
public enum PassStoreAgentNames {
    /// The launchd label, and the agent's signing identifier.
    public static let label = PassStoreSigningIdentifier.agent
    /// The plist in `Contents/Library/LaunchAgents`, as `SMAppService.agent(plistName:)` takes it.
    public static let plistName = label + ".plist"
    /// The agent's executable, relative to the app bundle (`BundleProgram`).
    public static let bundleProgram = "Contents/Helpers/PassStoreAgent"
    /// The app registers its endpoint here. Peers must be the app.
    public static let appService = label + ".app"
    /// The tool asks for the app's endpoint here. Peers must be the `passstore` tool.
    public static let toolService = label + ".cli"
    /// The launch argument with which the agent opens the app: no window, no activation.
    public static let backgroundRequestArgument = "--background-request"
}
