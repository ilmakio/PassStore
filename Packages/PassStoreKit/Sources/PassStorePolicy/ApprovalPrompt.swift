import Foundation
import PassStoreIPC

public struct PromptID: RawRepresentable, Hashable, Sendable {
    public var rawValue: UInt64
    public init(rawValue: UInt64) { self.rawValue = rawValue }
}

/// How `get`/`copy` deliver the value.
public enum ValueDelivery: String, Hashable, Sendable {
    /// `get`: the value goes to the requester.
    case requester
    /// `copy`: the app copies it; the value never leaves the app.
    case clipboard
}

/// What the request asks for, as the prompt shows it.
public enum PromptSubject: Hashable, Sendable {
    case value(ValueAccess, delivery: ValueDelivery)
    case run(RunAccess)
    case metadata(ListFilter, isCompletion: Bool)
    case stagedScan(repositoryPath: String)
    case pathScan
    case sshSign(SSHSignAccess)
}

/// Facts the prompt must state alongside the headline.
public enum PromptNote: String, Hashable, Sendable {
    /// `run`: other processes of this user can read the child's environment (§4.6).
    case environmentReadableBySameUser
    /// SSH: the client never bound the session, so forwarding cannot be ruled out.
    case forwardingUnknown
    /// SSH: the data is not userauth or SSHSIG; approve per request only.
    case unrecognizedData
    /// A terminal with no app above it (a tmux or screen server, or a reparented process).
    case terminalWithoutApplication
    /// The requester's code signature is not attested (ad-hoc, invalid, or unknown).
    case requesterNotAttested
}

/// The "Allow for N min in this terminal" option.
public struct WindowOffer: Hashable, Sendable {
    public var scope: WindowScope
    public var duration: TimeInterval
    public var maximumUses: Int?

    /// "Allow for 10 min in this terminal" / "…in this app".
    public var label: String {
        let minutes = max(1, Int((duration / 60).rounded(.down)))
        let place: String
        switch scope.session.kind {
        case .terminal: place = "in this terminal"
        case .application: place = "in this app"
        }
        let time = minutes >= 60 && minutes % 60 == 0 ? "\(minutes / 60) h" : "\(minutes) min"
        return "Allow for \(time) \(place)"
    }
}

/// Identical requests from one session waiting at the same time share one prompt (§3.6).
public struct PromptCoalescingKey: Hashable, Sendable {
    public var session: SessionAnchor
    public var request: AccessRequest
}

/// Everything the approval panel shows, and what the engine needs back to resolve it.
public struct ApprovalPrompt: Hashable, Sendable {
    public let id: PromptID
    public let verb: AccessVerb
    public let subject: PromptSubject
    public let requester: PeerPresentation
    public let origin: PeerOrigin
    /// One authentication both unlocks and approves (§3.4).
    public let requiresUnlock: Bool
    /// `nil` where D4 allows no window, or windows are off.
    public let windowOffer: WindowOffer?
    public let notes: [PromptNote]
    public let coalescingKey: PromptCoalescingKey
    /// Lock/sleep generation the prompt belongs to. An event in between voids it.
    let epoch: UInt64

    init(
        id: PromptID, verb: AccessVerb, subject: PromptSubject, requester: PeerPresentation, origin: PeerOrigin,
        requiresUnlock: Bool, windowOffer: WindowOffer?, notes: [PromptNote], coalescingKey: PromptCoalescingKey, epoch: UInt64
    ) {
        self.id = id
        self.verb = verb
        self.subject = subject
        self.requester = requester
        self.origin = origin
        self.requiresUnlock = requiresUnlock
        self.windowOffer = windowOffer
        self.notes = notes
        self.coalescingKey = coalescingKey
        self.epoch = epoch
    }

    /// The session rate limits apply to.
    public var session: SessionAnchor { coalescingKey.session }

    /// The question, worded as in §3.3. Requester-supplied text (argv, paths, SSH user and
    /// namespace) has control and bidirectional-formatting characters replaced.
    public var headline: String { PromptText.headline(for: subject) }
}

enum PromptText {
    static func headline(for subject: PromptSubject) -> String {
        switch subject {
        case let .value(access, .requester):
            return "Give \(quote(access.fieldLabel)) of \(quote(access.itemTitle)) to the requester?"
        case let .value(access, .clipboard):
            return "Copy \(quote(access.fieldLabel)) of \(quote(access.itemTitle)) to the clipboard?"
        case let .run(run):
            let count = run.variables.count
            let variables = count == 1 ? "1 variable" : "\(count) variables"
            var text = "Allow \(commandLine(run)) (\(clean(run.executablePath))) to receive \(variables)"
            if !run.sourceTitles.isEmpty { text += " from \(run.sourceTitles.joined(separator: ", "))" }
            return text + "?"
        case let .metadata(filter, isCompletion):
            let action = isCompletion ? "Allow completing item names" : "Allow listing item names"
            return "\(action) \(scope(filter))?"
        case let .stagedScan(repository):
            return "Allow checking the staged files of \(clean(repository)) for vault secrets?"
        case .pathScan:
            return "Allow checking files for vault secrets?"
        case let .sshSign(access):
            let key = "\(quote(access.keyName)) (\(access.keyFingerprint))"
            let suffix: String
            switch access.forwarding {
            case .notForwarded: suffix = " · not forwarded"
            case .unknown: suffix = " · forwarding unknown"
            case .forwarded: suffix = " · forwarded"
            }
            switch access.purpose {
            case let .authentication(user, hostKey, hostName):
                let host: String
                switch (hostKey, hostName) {
                case let (key?, name?): host = "host key \(key) (\(quote(name)), named by you)"
                case let (key?, nil): host = "host key \(key) (not named yet)"
                case (nil, _): host = "an unidentified host"
                }
                return "Sign in as \(quote(clean(user))) with \(key) to \(host)\(suffix)?"
            case let .signature(namespace):
                return "Create a \(quote(clean(namespace))) signature (SSHSIG namespace \(quote(clean(namespace)))) with \(key)\(suffix)?"
            case let .unrecognized(byteCount):
                return "Sign \(byteCount) bytes of unrecognised data with \(key)\(suffix)?"
            }
        }
    }

    static func scope(_ filter: ListFilter) -> String {
        let workspace = filter.noWorkspace ? "items without a workspace" : filter.workspace.map { "workspace \(quote($0))" } ?? "all workspaces"
        let environment = filter.environment.map { " · \($0)" } ?? ""
        return "in \(workspace)\(environment)" + (filter.includeArchived ? ", archived included" : "")
    }

    /// `npm start`: the program name, then the arguments, shell-quoted where needed and
    /// shortened to 160 characters.
    static func commandLine(_ run: RunAccess) -> String {
        let words = [run.programName] + run.arguments.dropFirst()
        let text = words.map { shellQuote(clean($0)) }.joined(separator: " ")
        return text.count > 160 ? String(text.prefix(159)) + "…" : text
    }

    static func shellQuote(_ word: String) -> String {
        let plain = word.unicodeScalars.allSatisfy { scalar in
            CharacterSet.alphanumerics.contains(scalar) || "-_./:=@%+,".unicodeScalars.contains(scalar)
        }
        if plain, !word.isEmpty { return word }
        return "'" + word.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    static func quote(_ text: String) -> String { "“\(text)”" }

    /// Replaces control and formatting characters (including bidirectional overrides), which a
    /// requester could use to make the prompt read differently from what it asks.
    static func clean(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: "\u{FFFD}"
            default: scalar
            }
        }))
    }
}
