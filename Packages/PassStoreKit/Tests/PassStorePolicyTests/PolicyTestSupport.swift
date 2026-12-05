import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Synchronization

final class ManualClock: PolicyClock {
    private let current: Mutex<Date>

    init(_ start: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
        current = Mutex(start)
    }

    func now() -> Date { current.withLock { $0 } }

    func advance(_ seconds: TimeInterval) {
        current.withLock { $0 = $0.addingTimeInterval(seconds) }
    }
}

/// A tiny seeded generator so property-style tests are reproducible.
struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

let itemA = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!
let itemB = UUID(uuidString: "6BA7B810-9DAD-11D1-80B4-00C04FD430C8")!
let keyItem = UUID(uuidString: "00000000-0000-4000-8000-000000000001")!

enum Peers {
    static let start = ProcessStartTime(seconds: 1_800_000_000, microseconds: 0)
    static let launchd = AncestorProcess(pid: 1, executablePath: .observed("/sbin/launchd"), startTime: ProcessStartTime(seconds: 1, microseconds: 0), terminal: .none)

    static func ancestor(_ pid: pid_t, _ path: String, terminal: ControllingTerminal = .none, offset: UInt64, verified: Bool = true, running: Bool = true) -> AncestorProcess {
        let startTime = ProcessStartTime(seconds: start.seconds - offset, microseconds: 0)
        return AncestorProcess(
            pid: pid, executablePath: .observed(path), startTime: startTime, terminal: terminal,
            codeIdentity: appIdentity(for: path, verified: verified),
            application: appFacts(for: path, startTime: startTime, running: running)
        )
    }

    /// What a signed app reports. App-shaped ancestors get it unless `verified` is false (a
    /// fake `.app` someone put in a cache folder).
    /// What the app registry reports: a regular app launched from its own bundle when the
    /// process started, unless `running` is false (its binary run as a tool, or a helper).
    static func appFacts(for path: String, startTime: ProcessStartTime, running: Bool) -> Observed<ApplicationFacts> {
        guard running, let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path) else { return .notDetermined(.notInspected) }
        return .observed(ApplicationFacts(isRegularApplication: true, bundlePath: bundle, launchTime: startTime))
    }

    static func appIdentity(for path: String, verified: Bool) -> Observed<CodeIdentity> {
        guard OriginClassifier.isApplicationMainExecutable(path) else { return .notDetermined(.notInspected) }
        let isApple = path.hasPrefix("/System/")
        return .observed(CodeIdentity(
            signingIdentifier: isApple ? "com.apple.Terminal" : "com.example.app",
            teamIdentifier: isApple || !verified ? nil : "ABCDE12345",
            validityError: nil,
            anchor: verified ? (isApple ? .apple : .developerTeam) : .adHoc,
            isPlatformBinary: isApple, isHardenedRuntime: true, cdhash: Data(count: 20)
        ))
    }


    static func make(
        path: String = "/Applications/PassStore.app/Contents/Helpers/passstore",
        terminal: ControllingTerminal,
        ancestors: [AncestorProcess],
        euid: uid_t = getuid(),
        identity: Observed<CodeIdentity> = .observed(CodeIdentity(
            signingIdentifier: "app.makio.PassStore.cli", teamIdentifier: "ABCDE12345", validityError: nil,
            anchor: .developerTeam, isPlatformBinary: false, isHardenedRuntime: true, cdhash: Data(count: 20)
        ))
    ) -> PeerDescription {
        PeerDescription(
            pid: 900, pidVersion: 7, euid: euid,
            executablePath: .observed(path), codeIdentity: identity,
            startTime: .observed(start), terminal: .observed(terminal),
            workingDirectory: .observed("/Users/example/code/api"),
            ancestors: ancestors, ancestryEnd: .reachedLaunchd
        )
    }

    /// passstore ← zsh ← login ← Terminal, on tty `device`, `login` with pid `loginPID`.
    static func terminal(device: UInt32 = 0x1000003, loginPID: pid_t = 700, path: String = "/Applications/PassStore.app/Contents/Helpers/passstore") -> PeerDescription {
        let tty = ControllingTerminal.device(device, name: "ttys\(device & 0xFF)")
        return make(path: path, terminal: tty, ancestors: [
            ancestor(800, "/bin/zsh", terminal: tty, offset: 10),
            ancestor(loginPID, "/usr/bin/login", terminal: tty, offset: 11),
            ancestor(500, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", offset: 5000),
            launchd,
        ])
    }

    /// ssh ← git ← zsh ← login ← Terminal.
    static let ssh = terminal(path: "/usr/bin/ssh")

    /// ssh-keygen (git commit signing) ← git ← zsh ← login ← Terminal.
    static let sshKeygen = terminal(path: "/usr/bin/ssh-keygen")

    static let ide = make(terminal: .none, ancestors: [
        ancestor(800, "/usr/bin/git", offset: 1),
        ancestor(520, "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", offset: 6000),
        launchd,
    ])

    static let remote = make(terminal: .device(0x1000009, name: "ttys009"), ancestors: [
        ancestor(800, "/bin/zsh", terminal: .device(0x1000009, name: "ttys009"), offset: 1),
        ancestor(700, "/usr/libexec/sshd-session", offset: 2),
        launchd,
    ])

    static let cron = make(terminal: .none, ancestors: [ancestor(800, "/bin/sh", offset: 1), ancestor(700, "/usr/sbin/cron", offset: 2), launchd])
    static let launchAgent = make(terminal: .none, ancestors: [ancestor(800, "/bin/sh", offset: 1), launchd])
    static let undetermined = PeerDescription(
        pid: 900, pidVersion: 7, euid: getuid(), executablePath: .observed("/usr/bin/ssh"), codeIdentity: .notDetermined(.notInspected),
        startTime: .observed(start), terminal: .observed(.device(0x1000003, name: "ttys003")), workingDirectory: .observed("/tmp"),
        ancestors: [ancestor(800, "/bin/zsh", terminal: .device(0x1000003, name: "ttys003"), offset: 1)], ancestryEnd: .parentExited
    )
}

enum Requests {
    static let get = AccessRequest.get(ValueAccess(target: ItemFieldReference(itemID: itemA, fieldKey: "password"), itemTitle: "GitHub", fieldLabel: "Password"))
    static let copy = AccessRequest.copy(ValueAccess(target: ItemFieldReference(itemID: itemA, fieldKey: "password"), itemTitle: "GitHub", fieldLabel: "Password"))
    static let list = AccessRequest.list(ListFilter(workspace: "Work", environment: "Prod"))
    static let completions = AccessRequest.completions(ListFilter(workspace: "Work", environment: "Prod"))
    static let scanStaged = AccessRequest.scanStaged(StagedScanAccess(repositoryPath: "/Users/example/code/api"))
    static let scanPaths = AccessRequest.scanPaths

    static func runAccess(
        arguments: [String] = ["api-server", "start"],
        executable: String = "/opt/homebrew/bin/api-server",
        cwd: String = "/Users/example/code/api",
        variables: [RunVariable] = [
            RunVariable(name: "STRIPE_KEY", source: ItemFieldReference(itemID: itemA), origin: .envItem),
            RunVariable(name: "DATABASE_URL", source: ItemFieldReference(itemID: itemA), origin: .envItem),
        ],
        allowReserved: Bool = false,
        environment: [String] = ["HOME=/Users/example", "TERM=xterm-256color"],
        file: ExecutableIdentity? = Requests.programFile
    ) -> RunAccess {
        RunAccess(executablePath: executable, arguments: arguments, workingDirectory: cwd, variables: variables,
                  sourceTitles: ["api · Prod"], allowReserved: allowReserved,
                  environmentDigest: EnvironmentDigest.digest(of: environment), executable: file)
    }

    /// A compiled program (not a script), as the tool reports it.
    static let programFile = ExecutableIdentity(
        device: 16_777_230, inode: 4_242_424, size: 1_048_576, modifiedSeconds: 1_790_000_000, modifiedNanoseconds: 0,
        changedSeconds: 1_790_000_000, changedNanoseconds: 0, mode: 0o100755, owner: 501, flags: 0,
        cdhash: Data(repeating: 0xAB, count: 20), isScript: false, writableByUser: true
    )

    static func run(
        arguments: [String] = ["api-server", "start"],
        executable: String = "/opt/homebrew/bin/api-server",
        cwd: String = "/Users/example/code/api",
        variables: [RunVariable]? = nil,
        allowReserved: Bool = false
    ) -> AccessRequest {
        if let variables {
            return .run(runAccess(arguments: arguments, executable: executable, cwd: cwd, variables: variables, allowReserved: allowReserved))
        }
        return .run(runAccess(arguments: arguments, executable: executable, cwd: cwd, allowReserved: allowReserved))
    }

    static func sshAuth(hostKey: String? = "SHA256:hostkey1", key: String = "SHA256:key1", forwarding: SSHForwarding = .notForwarded, hostName: String? = "github.com") -> AccessRequest {
        .sshSign(SSHSignAccess(keyFingerprint: key, keyItemID: keyItem, keyName: "GitHub (work)",
                               purpose: .authentication(user: "git", hostKeyFingerprint: hostKey, hostName: hostName), forwarding: forwarding))
    }

    static func sshSignature(namespace: String = "git", forwarding: SSHForwarding = .notForwarded) -> AccessRequest {
        .sshSign(SSHSignAccess(keyFingerprint: "SHA256:key1", keyItemID: keyItem, keyName: "GitHub (work)",
                               purpose: .signature(namespace: namespace), forwarding: forwarding))
    }

    static let sshUnrecognized = AccessRequest.sshSign(SSHSignAccess(keyFingerprint: "SHA256:key1", keyItemID: keyItem, keyName: "GitHub (work)",
                                                                      purpose: .unrecognized(byteCount: 77), forwarding: .notForwarded))

    /// Every kind of request, with whether D4 allows a window for it.
    static let all: [(String, AccessRequest, WindowKind?)] = [
        ("get", get, nil),
        ("copy", copy, nil),
        ("list", list, .metadata),
        ("completions", completions, .metadata),
        ("run", run(), .run),
        ("scanStaged", scanStaged, nil),
        ("scanPaths", scanPaths, nil),
        ("sshAuth", sshAuth(), .sshSign),
        ("sshAuthNoHostKey", sshAuth(hostKey: nil), nil),
        ("sshSignature", sshSignature(), .sshSign),
        ("sshUnrecognized", sshUnrecognized, nil),
        ("sshAuthForwardingUnknown", sshAuth(forwarding: .unknown), .sshSign),
    ]
}

extension PolicyEnvironment {
    static let unlocked = PolicyEnvironment(isVaultLocked: false)
    static let locked = PolicyEnvironment(isVaultLocked: true)
}

extension PolicyDecision {
    var prompt: ApprovalPrompt? {
        if case let .needsApproval(prompt) = self { return prompt }
        return nil
    }

    var windowID: WindowID? {
        if case let .allow(.window(id)) = self { return id }
        return nil
    }

    var denial: PolicyDenial? {
        if case let .deny(denial) = self { return denial }
        return nil
    }
}
