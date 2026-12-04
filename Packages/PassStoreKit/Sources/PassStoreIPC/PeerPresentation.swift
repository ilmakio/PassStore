import Darwin
import Foundation

/// The requester as the approval prompt shows it. Every line is either a kernel fact or says
/// plainly that it is a claim or unknown, and every name the requester controls (file names,
/// paths, the working directory) goes through `VisibleText.render`, so a binary named
/// `zsh ← login ← Terminal` reads as one quoted name, not as a chain.
public struct PeerPresentation: Hashable, Sendable {
    /// `passstore ← zsh ← login ← Terminal · ttys003 · ~/code/api`: the requester first, then
    /// its ancestors up to the app, then the terminal and the working directory. Long chains
    /// show "… N more processes …" in the middle (`collapsedProcesses`), never cut between the
    /// requester and the app.
    public var requesterLine: String
    /// What the requester's code signature says, worded by how far it can be believed.
    public var identityLine: String
    /// Full paths and every fact that could not be determined, one statement per line.
    public var details: [String]
    /// The processes between the requester and the app, requester first, as shown.
    public var processes: [ProcessLine]
    /// The middle of a long chain, folded away in `requesterLine` and `processes`; for a
    /// disclosure.
    public var collapsedProcesses: [ProcessLine]
    /// The running GUI app the request is attributed to: shown apart from anything the
    /// requester named.
    public var application: ApplicationLine?

    public init(
        requesterLine: String, identityLine: String, details: [String],
        processes: [ProcessLine] = [], collapsedProcesses: [ProcessLine] = [], application: ApplicationLine? = nil
    ) {
        self.requesterLine = requesterLine
        self.identityLine = identityLine
        self.details = details
        self.processes = processes
        self.collapsedProcesses = collapsedProcesses
        self.application = application
    }

    public struct ProcessLine: Hashable, Sendable {
        /// The file name, rendered.
        public var name: String
        /// The full path, rendered (`~` for the home folder), or why it is unknown.
        public var path: String
        public var pid: pid_t

        public init(name: String, path: String, pid: pid_t) {
            self.name = name
            self.path = path
            self.pid = pid
        }
    }

    public struct ApplicationLine: Hashable, Sendable {
        /// The bundle's name without `.app`, rendered.
        public var name: String
        /// The bundle path, rendered.
        public var bundlePath: String
        /// Who signed it (`identityLine` of its code identity).
        public var signer: String
        public var pid: pid_t

        public init(name: String, bundlePath: String, signer: String, pid: pid_t) {
            self.name = name
            self.bundlePath = bundlePath
            self.signer = signer
            self.pid = pid
        }
    }
}

/// Turns a `PeerDescription` into prompt text (§2.4). Never presents an unverified item as a
/// fact: unattested signing identifiers read "claims to be", missing facts read "could not be
/// determined", and a parent whose pid was reused reads "(parent exited)".
public struct PeerDescriptionFormatter: Sendable {
    /// Abbreviated to `~` in paths. Pass the user's real home, not the container's.
    public var homeDirectory: String?
    /// Processes shown in the requester chain before its middle is folded.
    public var maximumChainLength: Int

    public init(homeDirectory: String? = nil, maximumChainLength: Int = 6) {
        self.homeDirectory = homeDirectory
        self.maximumChainLength = max(3, maximumChainLength)
    }

    public func present(_ peer: PeerDescription) -> PeerPresentation {
        var details: [String] = []

        // The chain from the requester up to (not including) the app it is attributed to.
        var chain: [PeerPresentation.ProcessLine] = [processLine(peer.executablePath, pid: peer.pid)]
        var application: PeerPresentation.ApplicationLine?
        var stopNote: String?
        var reachedEnd = false
        for ancestor in peer.ancestors {
            if ancestor.pid == 1 {
                reachedEnd = true
                break
            }
            if let path = ancestor.executablePath.value, let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path) {
                if !ancestor.isVerifiedApplication || OriginClassifier.isInterpreter(path) {
                    var line = processLine(ancestor.executablePath, pid: ancestor.pid)
                    line.name = "unverified app " + render(OriginClassifier.fileName(bundle))
                    chain.append(line)
                    stopNote = "Not a verified app: \(render(abbreviate(bundle))) (pid \(ancestor.pid)). \(identityLine(ancestor.codeIdentity))"
                    reachedEnd = true
                    break
                }
                if ancestor.isRunningGUIApplication {
                    let name = String(OriginClassifier.fileName(bundle).dropLast(4))
                    application = PeerPresentation.ApplicationLine(
                        name: render(name), bundlePath: render(abbreviate(bundle)),
                        signer: identityLine(ancestor.codeIdentity), pid: ancestor.pid
                    )
                    reachedEnd = true
                    break
                }
            }
            // Helpers inside an app, an app's binary not running as the app, ordinary
            // processes: by their own file name and path.
            chain.append(processLine(ancestor.executablePath, pid: ancestor.pid))
        }
        if !reachedEnd {
            switch peer.ancestryEnd {
            case .reachedLaunchd: break
            case .parentExited: stopNote = "(parent exited)"
            case .depthLimit: stopNote = "(more ancestors not read)"
            case let .failed(failure): stopNote = "(parent could not be determined: \(failure.explanation))"
            }
        }

        // Fold the middle of a long chain; keep the requester and the process next to the app.
        var shown = chain
        var collapsed: [PeerPresentation.ProcessLine] = []
        if chain.count > maximumChainLength {
            let head = maximumChainLength - 2
            shown = Array(chain.prefix(head)) + [chain[chain.count - 1]]
            collapsed = Array(chain[head..<(chain.count - 1)])
        }
        var names = shown.map(\.name)
        if !collapsed.isEmpty {
            names.insert("… \(collapsed.count) more process\(collapsed.count == 1 ? "" : "es") …", at: names.count - 1)
        }
        if let application { names.append(application.name) }
        if let stopNote, application == nil, stopNote.hasPrefix("(") { names.append(stopNote) }

        var parts = [names.joined(separator: " ← ")]
        switch peer.terminal {
        case let .observed(.device(_, name?)): parts.append(render(name))
        case .observed(.device(_, nil)): parts.append("unnamed terminal")
        case .observed(.none): parts.append("no terminal")
        case let .notDetermined(failure):
            parts.append("terminal unknown")
            details.append("The terminal could not be determined (\(failure.explanation)).")
        }
        switch peer.workingDirectory {
        case let .observed(path): parts.append(render(abbreviate(path)))
        case let .notDetermined(failure):
            details.append("The working directory could not be determined (\(failure.explanation)).")
        }

        // Every process with its full path, the folded ones included.
        var processDetails: [String] = []
        switch peer.executablePath {
        case .observed: processDetails.append("Requester: \(chain[0].path) (pid \(peer.pid))")
        case let .notDetermined(failure):
            processDetails.append("The requester's executable could not be determined (\(failure.explanation)); pid \(peer.pid).")
        }
        for line in chain.dropFirst() {
            processDetails.append("Parent: \(line.path) (pid \(line.pid))")
        }
        if let application {
            processDetails.append("App: \(application.bundlePath) (pid \(application.pid)). \(application.signer)")
        } else if let stopNote, !stopNote.hasPrefix("(") {
            processDetails.append(stopNote)
        } else {
            processDetails.append("No running, signed app was found above the requester.")
        }

        return PeerPresentation(
            requesterLine: parts.joined(separator: " · "),
            identityLine: identityLine(peer.codeIdentity),
            details: processDetails + details,
            processes: shown,
            collapsedProcesses: collapsed,
            application: application
        )
    }

    private func processLine(_ path: Observed<String>, pid: pid_t) -> PeerPresentation.ProcessLine {
        guard case let .observed(value) = path else {
            return PeerPresentation.ProcessLine(name: "unknown process (pid \(pid))", path: "unknown path", pid: pid)
        }
        return PeerPresentation.ProcessLine(
            name: render(OriginClassifier.fileName(value)), path: render(abbreviate(value)), pid: pid
        )
    }

    private func render(_ text: String) -> String {
        VisibleText.render(text).text
    }

    public func identityLine(_ identity: Observed<CodeIdentity>) -> String {
        guard case let .observed(code) = identity else {
            return "Code signature could not be checked (\(identity.failure?.explanation ?? "unknown"))."
        }
        let claimed = code.signingIdentifier.map { "“\($0)”" } ?? "no identifier"
        guard code.isSignatureValid else {
            return "Code signature is not valid; claims to be \(claimed)."
        }
        switch code.anchor {
        case .apple:
            let kind = code.isPlatformBinary ? "Apple-signed, part of macOS" : "Apple-signed"
            return "\(kind) (\(code.signingIdentifier ?? "no identifier"))."
        case .developerTeam:
            return "Signed by developer team \(code.teamIdentifier ?? "?") as \(code.signingIdentifier ?? "no identifier")."
        case .adHoc:
            return "Ad-hoc signed (no developer identity); claims to be \(claimed)."
        case .unverified:
            if let team = code.teamIdentifier {
                return "Signature not issued by Apple; claims to be \(claimed) from team \(team)."
            }
            return "Signature not issued by Apple; claims to be \(claimed)."
        }
    }

    /// The bundle name for an app's main executable, otherwise the file name. The full path is
    /// in `details`.
    public func displayName(_ path: Observed<String>, pid: pid_t) -> String {
        guard case let .observed(path) = path else { return "unknown process (pid \(pid))" }
        if let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path) {
            let name = OriginClassifier.fileName(bundle)
            return String(name.dropLast(4))
        }
        return OriginClassifier.fileName(path)
    }

    public func abbreviate(_ path: String) -> String {
        guard var home = homeDirectory, !home.isEmpty else { return path }
        while home.count > 1, home.hasSuffix("/") { home.removeLast() }
        if path == home { return "~" }
        if path.hasPrefix(home + "/") { return "~" + path.dropFirst(home.count) }
        return path
    }
}
