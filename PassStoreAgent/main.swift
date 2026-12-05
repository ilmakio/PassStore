// PassStore Agent, the LaunchAgent embedded at Contents/Helpers/PassStoreAgent and registered
// by the app with `SMAppService.agent` while terminal access or the SSH agent is on. It serves
// two Mach services and hands the `passstore` tool the endpoint the app registered
// (rendezvous); with `--ssh-agent` it also serves ~/.passstore/agent.sock and relays SSH agent
// requests to the app. It holds no secret and links no vault code: its logic is PassStoreKit's
// `PassStoreAgentCore`.
import Darwin
import Dispatch
import Foundation
import os
import PassStoreAgentCore
import PassStoreIPC

private let log = Logger(subsystem: PassStoreAgentNames.label, category: "agent")

// A configuration that cannot work exits with success. The terminal-only plist has no
// `KeepAlive` and no `RunAtLoad`: launchd starts that job only on demand, when the app or the
// tool looks up one of its services. The SSH plist keeps its job alive only after a failure
// (`KeepAlive {SuccessfulExit: false}`), so none of these exits ever turns into a restart loop.
func exitQuietly(_ message: String) -> Never {
    log.error("\(message, privacy: .public)")
    exit(EXIT_SUCCESS)
}

guard let executable = Bundle.main.executablePath else { exitQuietly("cannot find its own executable") }
let host: AgentHostApp
switch AgentHostApp.locate(executablePath: executable) {
case let .success(value): host = value
case let .failure(reason): exitQuietly("not inside PassStore.app (\(reason))")
}

// X7: requirements come from this agent's own team signature, or there are none.
let requirements: AgentPeerRequirements
switch AgentPeerRequirements.resolve(ownIdentity: CodeSigning.ownIdentity()) {
case let .success(value): requirements = value
case .failure: exitQuietly("needs a signed build; serving nothing")
}

// Only the SSH job's plist passes this argument: serve the socket and never exit while idle.
let servesSSH = CommandLine.arguments.dropFirst().contains(PassStoreAgentNames.sshAgentArgument)
var sshSocket: SSHSocketServer.Configuration?
if servesSSH {
    guard let socket = SSHSocketServer.Configuration.userDefault() else { exitQuietly("cannot find this user's home folder") }
    sshSocket = socket
}

/// The service, for `onOtherBuild` (which is handed to the service's own initializer). Set
/// before the service starts, read on the main queue.
final class StartedService: @unchecked Sendable {
    var service: AgentService?
}
let started = StartedService()

let service = AgentService(
    configuration: .init(
        appRequirement: requirements.app,
        toolRequirement: requirements.tool,
        build: host.build,
        idleExitAfter: servesSSH ? nil : 60,
        sshSocket: sshSocket
    ),
    launcher: WorkspaceAppLauncher(appURL: host.bundleURL),
    installedBuild: { host.installedBuild() },
    onIdle: { exit(EXIT_SUCCESS) },
    // Called on the service's own queue, which `stop` waits on: stop and exit from the main
    // queue. The SSH job exits with a failure so launchd starts the installed agent at once
    // (its `KeepAlive` restarts only after one) and the socket comes back.
    onOtherBuild: {
        DispatchQueue.main.async {
            log.notice("this agent's bundle was updated; exiting so launchd starts the installed agent")
            started.service?.stop()
            exit(AgentTermination.exitStatusForOtherBuild(servesSSH: servesSSH))
        }
    },
    onListenerFailed: { service in exitQuietly("launchd did not hand over \(service)") },
    onSSHSocketFailed: { error in
        // Terminal access still works; ssh gets no agent at this path and says so.
        log.error("cannot serve the SSH socket: \(error.description, privacy: .public)")
    }
)

// Turning the SSH agent off unregisters this job; launchd then sends SIGTERM. Remove the socket
// before going, so nothing is left at the path for ssh to try.
let termination = AgentTermination.onSIGTERM(queue: .main) {
    service.stop()
    exit(EXIT_SUCCESS)
}

started.service = service
service.start()
log.info("serving build \(host.build, privacy: .public)\(servesSSH ? " with the SSH socket" : "", privacy: .public)")
dispatchMain()
