// PassStore Agent, the LaunchAgent embedded at Contents/Helpers/PassStoreAgent and registered
// by the app with `SMAppService.agent` while terminal access is on. It serves two Mach services
// and hands the `passstore` tool the endpoint the app registered (rendezvous). It holds no
// secret and links no vault code: its logic is PassStoreKit's `PassStoreAgentCore`.
import Darwin
import Foundation
import os
import PassStoreAgentCore
import PassStoreIPC

private let log = Logger(subsystem: PassStoreAgentNames.label, category: "agent")

// A configuration that cannot work exits. The plist has no `KeepAlive` and no `RunAtLoad`:
// launchd starts the agent only on demand, when the app or the tool looks up one of its
// services, so an exit (idle, refusal, crash) is never followed by a restart loop.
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

let service = AgentService(
    configuration: .init(appRequirement: requirements.app, toolRequirement: requirements.tool, build: host.build),
    launcher: WorkspaceAppLauncher(appURL: host.bundleURL),
    installedBuild: { host.installedBuild() },
    onIdle: { exit(EXIT_SUCCESS) },
    onOtherBuild: { exitQuietly("this agent's bundle was updated; exiting so launchd starts the installed agent") },
    onListenerFailed: { service in exitQuietly("launchd did not hand over \(service)") }
)
service.start()
log.info("serving build \(host.build, privacy: .public)")
dispatchMain()
