import PassStoreIPC

/// The fixed names of PassStore Agent. They derive from the app's bundle identifier and must
/// match the plists in `LaunchAgents/`, which the app's tests check.
public enum PassStoreAgentNames {
    /// The launchd label of the on-demand job (terminal access only), and the agent's signing
    /// identifier.
    public static let label = PassStoreSigningIdentifier.agent
    /// The plist in `Contents/Library/LaunchAgents`, as `SMAppService.agent(plistName:)` takes it.
    public static let plistName = label + ".plist"
    /// The launchd label of the job registered while the SSH agent is on: the same program and
    /// services, started at login and kept running, because its socket must exist while the
    /// app is closed. Only one of the two jobs is ever registered.
    public static let sshLabel = label + ".ssh"
    public static let sshPlistName = sshLabel + ".plist"
    /// The agent's executable, relative to the app bundle (`BundleProgram`).
    public static let bundleProgram = "Contents/Helpers/PassStoreAgent"
    /// The app registers here. Peers must be the app.
    public static let appService = label + ".app"
    /// The tool asks for the app's endpoint here. Peers must be the `passstore` tool.
    public static let toolService = label + ".cli"
    /// The launch argument that opens the app without its window, for a launch from the command
    /// line. PassStore Agent is sandboxed, and LaunchServices drops the arguments of a sandboxed
    /// caller: the agent marks its launches with `BackgroundRequestEvent` instead.
    public static let backgroundRequestArgument = "--background-request"
    /// The argument the SSH job's plist starts the agent with: serve the SSH socket, and never
    /// exit while idle.
    public static let sshAgentArgument = "--ssh-agent"
    /// `~/.passstore`, the folder of the SSH socket (X3): outside any container, short, no space.
    public static let socketDirectoryName = ".passstore"
    /// `~/.passstore/agent.sock`.
    public static let socketName = "agent.sock"
}
