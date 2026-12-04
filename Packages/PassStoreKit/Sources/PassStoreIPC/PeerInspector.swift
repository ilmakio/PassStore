import Darwin
import Foundation

/// Where `PeerInspector` gets its facts. `SystemProcessInfoSource` asks the kernel; tests use
/// fakes to describe any ancestry (remote, headless, exited parents) without spawning it.
public protocol ProcessInfoSource: Sendable {
    /// The path of the image the token names. Fails once that image is gone (exit or `exec`).
    func executablePath(of token: PeerAuditToken) -> Observed<String>
    /// The signing identity of the image the token names.
    func codeIdentity(of token: PeerAuditToken) -> Observed<CodeIdentity>
    /// Keyed by pid only.
    func processRecord(pid: pid_t) -> Observed<ProcessRecord>
    /// Keyed by pid only.
    func executablePath(pid: pid_t) -> Observed<String>
    /// Keyed by pid only.
    func workingDirectory(pid: pid_t) -> Observed<String>
    /// Keyed by pid only: the inspector brackets it with start-time reads.
    func codeIdentity(pid: pid_t) -> Observed<CodeIdentity>
}

extension ProcessInfoSource {
    /// Sources that cannot look code up by pid report nothing, so no ancestor counts as a
    /// verified app.
    public func codeIdentity(pid: pid_t) -> Observed<CodeIdentity> { .notDetermined(.notInspected) }

    /// Keyed by pid only, bracketed like `codeIdentity(pid:)`. Sources without access to the
    /// app registry report nothing, so no ancestor counts as a running GUI app.
    public func applicationFacts(pid: pid_t) -> Observed<ApplicationFacts> { .notDetermined(.notInspected) }
}

/// Describes the process at the other end of a socket from its audit token.
///
/// ## What is checked
///
/// - pid, pid version and euid come from the token and are facts.
/// - The executable path and the code identity are read *through the token*, so they cannot
///   describe another program.
/// - Start time, controlling terminal and working directory are only available by pid. They
///   are read between two token checks; if the token stops resolving in between, the
///   process exited or exec'd and those facts are reported as `changedDuringInspection`.
/// - Ancestors carry no token. Each parent is read by pid twice; it is accepted only if it
///   started no later than its child and its start time did not change between the reads.
///   Otherwise the chain ends with `.parentExited` rather than naming whatever now holds the
///   pid.
public struct PeerInspector: Sendable {
    public var source: any ProcessInfoSource
    /// Bounds the ancestor walk. Real chains are short (`ssh ← git ← zsh ← login ← Terminal ←
    /// launchd`); the bound only stops pathological or adversarial ones.
    public var maximumAncestorDepth: Int

    public init(source: any ProcessInfoSource = SystemProcessInfoSource(), maximumAncestorDepth: Int = 32) {
        self.source = source
        self.maximumAncestorDepth = max(1, maximumAncestorDepth)
    }

    /// Captures the peer token of a connected socket and describes it.
    public func describePeer(ofSocket descriptor: Int32) throws(PeerTokenError) -> (token: PeerAuditToken, description: PeerDescription) {
        let token = try PeerAuditToken.ofPeer(socket: descriptor)
        return (token, describe(token))
    }

    public func describe(_ token: PeerAuditToken) -> PeerDescription {
        let pid = token.pid
        let path = source.executablePath(of: token)
        let identity = source.codeIdentity(of: token)

        // By-pid reads, bracketed by the token-keyed path lookups above and below.
        var record = source.processRecord(pid: pid)
        var workingDirectory = source.workingDirectory(pid: pid)
        let pathAfter = source.executablePath(of: token)

        switch (path, pathAfter) {
        case (.observed, .observed):
            break
        case (.observed, .notDetermined):
            record = .notDetermined(.changedDuringInspection)
            workingDirectory = .notDetermined(.changedDuringInspection)
        case let (.notDetermined(failure), _):
            // Without a token check there is no way to tell whether the by-pid reads describe
            // the requester or a later process with its pid.
            let reason: ProbeFailure = failure == .processExited ? .processExited : .notInspected
            record = .notDetermined(reason)
            workingDirectory = .notDetermined(reason)
        }

        var ancestors: [AncestorProcess] = []
        var end: AncestryEnd
        switch record {
        case let .notDetermined(failure):
            end = .failed(failure)
        case let .observed(peerRecord):
            (ancestors, end) = walkAncestors(from: peerRecord)
        }

        return PeerDescription(
            pid: pid,
            pidVersion: token.pidVersion,
            euid: token.euid,
            executablePath: path,
            codeIdentity: identity,
            startTime: record.map(\.startTime),
            terminal: record.map(\.terminal),
            workingDirectory: workingDirectory,
            ancestors: ancestors,
            ancestryEnd: end
        )
    }

    private func walkAncestors(from peer: ProcessRecord) -> ([AncestorProcess], AncestryEnd) {
        var ancestors: [AncestorProcess] = []
        var child = peer
        var seen: Set<pid_t> = [peer.pid]
        while true {
            if child.pid == 1 { return (ancestors, .reachedLaunchd) }
            guard ancestors.count < maximumAncestorDepth else { return (ancestors, .depthLimit) }
            let parentPID = child.parentPID
            // A process whose parent is the kernel (pid 0) other than launchd should not exist;
            // a repeated pid means the table changed under us.
            guard parentPID > 0, !seen.contains(parentPID) else { return (ancestors, .parentExited) }
            seen.insert(parentPID)

            let first: ProcessRecord
            switch source.processRecord(pid: parentPID) {
            case let .observed(value): first = value
            case .notDetermined(.processExited): return (ancestors, .parentExited)
            case let .notDetermined(failure): return (ancestors, .failed(failure))
            }
            guard first.pid == parentPID, first.startTime <= child.startTime else {
                return (ancestors, .parentExited)
            }
            let path = source.executablePath(pid: parentPID)
            // Only an app's main executable is worth the code lookup: it decides whether the
            // request counts as coming from that app.
            let isApp = path.value.map(OriginClassifier.isApplicationMainExecutable) == true
            let identity: Observed<CodeIdentity> = isApp ? source.codeIdentity(pid: parentPID) : .notDetermined(.notInspected)
            let application: Observed<ApplicationFacts> = isApp ? source.applicationFacts(pid: parentPID) : .notDetermined(.notInspected)
            guard case let .observed(second) = source.processRecord(pid: parentPID),
                  second.startTime == first.startTime
            else { return (ancestors, .parentExited) }

            ancestors.append(AncestorProcess(
                pid: parentPID, executablePath: path, startTime: first.startTime, terminal: first.terminal,
                codeIdentity: identity, application: application
            ))
            child = first
        }
    }
}

/// Reads facts from the kernel with `libproc` and the Security framework.
public struct SystemProcessInfoSource: ProcessInfoSource {
    public init() {}

    public func executablePath(of token: PeerAuditToken) -> Observed<String> {
        var auditToken = token.auditToken
        var buffer = [CChar](repeating: 0, count: Self.pathBufferSize)
        let length = proc_pidpath_audittoken(&auditToken, &buffer, UInt32(buffer.count))
        guard length > 0 else { return .notDetermined(ProbeFailure(errno: errno)) }
        return .observed(Self.string(from: buffer))
    }

    public func codeIdentity(of token: PeerAuditToken) -> Observed<CodeIdentity> {
        CodeSigning.identity(of: token)
    }

    public func codeIdentity(pid: pid_t) -> Observed<CodeIdentity> {
        CodeSigning.identity(ofPID: pid)
    }

    /// `proc_pidinfo(PROC_PIDTBSDINFO)`, falling back to `sysctl(KERN_PROC_PID)` when it is
    /// refused. On macOS 27.2 (unsandboxed) `PROC_PIDTBSDINFO` returns `EPERM` for processes of
    /// other users, such as launchd and the root-owned `login` between Terminal and the shell,
    /// while the `sysctl` returns the same fields for them.
    public func processRecord(pid: pid_t) -> Observed<ProcessRecord> {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let result = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        if result == size {
            return .observed(ProcessRecord(
                pid: pid_t(bitPattern: info.pbi_pid),
                parentPID: pid_t(bitPattern: info.pbi_ppid),
                uid: info.pbi_uid,
                startTime: ProcessStartTime(seconds: info.pbi_start_tvsec, microseconds: info.pbi_start_tvusec),
                terminal: Self.terminal(device: info.e_tdev, hasControllingTerminal: info.pbi_flags & UInt32(PROC_FLAG_CONTROLT) != 0)
            ))
        }
        let failure = result == 0 ? ProbeFailure(errno: errno) : .systemError(errno: EIO)
        guard failure == .permissionDenied else { return .notDetermined(failure) }
        return kernelProcessRecord(pid: pid) ?? .notDetermined(failure)
    }

    /// `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID)`.
    func kernelProcessRecord(pid: pid_t) -> Observed<ProcessRecord>? {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 else { return nil }
        // A pid with no process gives an empty result rather than an error.
        guard size == MemoryLayout<kinfo_proc>.size, info.kp_proc.p_pid == pid else { return .notDetermined(.processExited) }
        let start = info.kp_proc.p_starttime
        guard start.tv_sec >= 0, start.tv_usec >= 0 else { return nil }
        return .observed(ProcessRecord(
            pid: pid,
            parentPID: info.kp_eproc.e_ppid,
            uid: info.kp_eproc.e_ucred.cr_uid,
            startTime: ProcessStartTime(seconds: UInt64(start.tv_sec), microseconds: UInt64(start.tv_usec)),
            terminal: Self.terminal(device: UInt32(bitPattern: info.kp_eproc.e_tdev), hasControllingTerminal: info.kp_proc.p_flag & P_CONTROLT != 0)
        ))
    }

    static func terminal(device: UInt32, hasControllingTerminal: Bool) -> ControllingTerminal {
        // `e_tdev` is `NODEV` (all ones) without a terminal.
        guard hasControllingTerminal, device != UInt32.max else { return .none }
        return .device(device, name: deviceName(device))
    }

    public func executablePath(pid: pid_t) -> Observed<String> {
        var buffer = [CChar](repeating: 0, count: Self.pathBufferSize)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return .notDetermined(ProbeFailure(errno: errno)) }
        return .observed(Self.string(from: buffer))
    }

    public func workingDirectory(pid: pid_t) -> Observed<String> {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        let result = proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size)
        guard result == size else {
            return .notDetermined(result == 0 ? ProbeFailure(errno: errno) : .systemError(errno: EIO))
        }
        let path = withUnsafeBytes(of: &info.pvi_cdir.vip_path) { raw in
            String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self)
        }
        guard !path.isEmpty else { return .notDetermined(.systemError(errno: ENOENT)) }
        return .observed(path)
    }

    /// `PROC_PIDPATHINFO_MAXSIZE` (`4 * MAXPATHLEN`), which Swift does not import.
    static let pathBufferSize = 4 * Int(MAXPATHLEN)

    static func deviceName(_ device: UInt32) -> String? {
        guard let name = devname(dev_t(bitPattern: device), mode_t(S_IFCHR)) else { return nil }
        let value = String(cString: name)
        return value.isEmpty || value == "??" ? nil : value
    }

    private static func string(from buffer: [CChar]) -> String {
        buffer.withUnsafeBufferPointer { pointer in
            String(decoding: UnsafeRawBufferPointer(pointer).prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
