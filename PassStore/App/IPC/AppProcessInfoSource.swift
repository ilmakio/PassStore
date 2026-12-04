import AppKit
import Darwin
import Foundation
import PassStoreIPC

/// `SystemProcessInfoSource` plus what only the app registry knows: whether a process is
/// running as a GUI app, from which bundle, since when (`NSRunningApplication`). The
/// classifier uses it to tell a running app from its binary run as a tool, or an interpreter
/// that happens to live in an app bundle.
nonisolated struct AppProcessInfoSource: ProcessInfoSource {
    private let system = SystemProcessInfoSource()

    func executablePath(of token: PeerAuditToken) -> Observed<String> { system.executablePath(of: token) }
    func codeIdentity(of token: PeerAuditToken) -> Observed<CodeIdentity> { system.codeIdentity(of: token) }
    func processRecord(pid: pid_t) -> Observed<ProcessRecord> { system.processRecord(pid: pid) }
    func executablePath(pid: pid_t) -> Observed<String> { system.executablePath(pid: pid) }
    func workingDirectory(pid: pid_t) -> Observed<String> { system.workingDirectory(pid: pid) }
    func codeIdentity(pid: pid_t) -> Observed<CodeIdentity> { system.codeIdentity(pid: pid) }

    /// A pid the registry does not know is observed as "not a GUI app" (that is a fact, not a
    /// failure). Read on the main thread, where AppKit keeps the registry current.
    func applicationFacts(pid: pid_t) -> Observed<ApplicationFacts> {
        let read = {
            MainActor.assumeIsolated { () -> ApplicationFacts in
                guard let app = NSRunningApplication(processIdentifier: pid) else {
                    return ApplicationFacts(isRegularApplication: false, bundlePath: nil, launchTime: nil)
                }
                let launch = app.launchDate.map { date -> ProcessStartTime in
                    let seconds = max(0, date.timeIntervalSince1970)
                    return ProcessStartTime(seconds: UInt64(seconds), microseconds: UInt64((seconds - floor(seconds)) * 1_000_000))
                }
                return ApplicationFacts(
                    isRegularApplication: app.activationPolicy == .regular,
                    // The real path, as `proc_pidpath` reports it (`/private/var/…` for a
                    // translocated app): `standardizedFileURL` would strip `/private`.
                    bundlePath: app.bundleURL.map { realPath($0.path) },
                    launchTime: launch
                )
            }
        }
        return .observed(Thread.isMainThread ? read() : DispatchQueue.main.sync(execute: read))
    }

    private func realPath(_ path: String) -> String {
        guard let resolved = realpath(path, nil) else { return path }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}
