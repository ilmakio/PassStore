import Darwin
import Foundation

/// The requester as the approval prompt shows it. Every line is either a kernel fact or says
/// plainly that it is a claim or unknown.
public struct PeerPresentation: Hashable, Sendable {
    /// `ssh ← git ← zsh ← iTerm2 · ttys003 · ~/code/api`: the requester first, then its
    /// ancestors up to the nearest app, then the terminal and the working directory.
    public var requesterLine: String
    /// What the code signature says, worded by how far it can be believed.
    public var identityLine: String
    /// Full paths and every fact that could not be determined, one statement per line.
    public var details: [String]

    public init(requesterLine: String, identityLine: String, details: [String]) {
        self.requesterLine = requesterLine
        self.identityLine = identityLine
        self.details = details
    }
}

/// Turns a `PeerDescription` into prompt text (§2.4). Never presents an unverified item as a
/// fact: unattested signing identifiers read "claims to be", missing facts read "could not be
/// determined", and a parent whose pid was reused reads "(parent exited)".
public struct PeerDescriptionFormatter: Sendable {
    /// Abbreviated to `~` in paths. Pass the user's real home, not the container's.
    public var homeDirectory: String?
    /// Processes shown in the requester chain before it is cut with `…`.
    public var maximumChainLength: Int

    public init(homeDirectory: String? = nil, maximumChainLength: Int = 6) {
        self.homeDirectory = homeDirectory
        self.maximumChainLength = max(2, maximumChainLength)
    }

    public func present(_ peer: PeerDescription) -> PeerPresentation {
        var details: [String] = []

        // Requester chain.
        var chain: [String] = [displayName(peer.executablePath, pid: peer.pid)]
        var reachedApp = false
        var appDetail: String?
        var cut = false
        for ancestor in peer.ancestors {
            if ancestor.pid == 1 { break }
            if chain.count == maximumChainLength {
                cut = true
                break
            }
            if let path = ancestor.executablePath.value, let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path) {
                if !ancestor.isVerifiedApplication || OriginClassifier.isInterpreter(path) {
                    // Not an app the request can be attributed to: say what it is and stop.
                    chain.append("unverified app at \(abbreviate(bundle))")
                    appDetail = "Not a verified app: \(abbreviate(bundle)) (pid \(ancestor.pid)). \(identityLine(ancestor.codeIdentity))"
                    reachedApp = true
                    break
                }
                if ancestor.isRunningGUIApplication {
                    // The app the request is attributed to: its full path and who signed it, and
                    // its friendly name only because the signature and the running app back it.
                    chain.append(displayName(ancestor.executablePath, pid: ancestor.pid))
                    appDetail = "App: \(abbreviate(bundle)) (pid \(ancestor.pid)). \(identityLine(ancestor.codeIdentity))"
                    reachedApp = true
                    break
                }
                // A helper inside an app, or an app's binary not running as the app: by file name.
                chain.append(OriginClassifier.fileName(path))
                continue
            }
            chain.append(displayName(ancestor.executablePath, pid: ancestor.pid))
        }
        if !reachedApp, !cut {
            switch peer.ancestryEnd {
            case .reachedLaunchd: break
            case .parentExited: chain.append("(parent exited)")
            case .depthLimit: cut = true
            case let .failed(failure): chain.append("(parent could not be determined: \(failure.explanation))")
            }
        }
        if cut { chain.append("…") }

        var parts = [chain.joined(separator: " ← ")]
        switch peer.terminal {
        case let .observed(.device(_, name?)): parts.append(name)
        case .observed(.device(_, nil)): parts.append("unnamed terminal")
        case .observed(.none): parts.append("no terminal")
        case let .notDetermined(failure):
            parts.append("terminal unknown")
            details.append("The terminal could not be determined (\(failure.explanation)).")
        }
        switch peer.workingDirectory {
        case let .observed(path): parts.append(abbreviate(path))
        case let .notDetermined(failure):
            details.append("The working directory could not be determined (\(failure.explanation)).")
        }

        // Paths.
        switch peer.executablePath {
        case let .observed(path): details.insert("Requester: \(abbreviate(path)) (pid \(peer.pid))", at: 0)
        case let .notDetermined(failure):
            details.insert("The requester's executable could not be determined (\(failure.explanation)); pid \(peer.pid).", at: 0)
        }

        details.insert(appDetail ?? "No running, signed app was found above the requester.", at: 1)

        return PeerPresentation(
            requesterLine: parts.joined(separator: " · "),
            identityLine: identityLine(peer.codeIdentity),
            details: details
        )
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
