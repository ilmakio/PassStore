import PassStoreIPC

/// Why the tool stops early: the exit code and what to print on stderr. Never carries a value.
public struct CLIFailure: Error, Hashable, Sendable {
    public var exitCode: ExitCode
    /// One line, without the `passstore: ` prefix.
    public var message: String
    /// Further lines (candidates, hints), printed as they are.
    public var details: [String]
    /// Why the request was refused, when the app said (`denied`), or `.timeout` when nobody
    /// answered in time. Decisions use this, never the message text.
    public var reason: DenialReason?

    public init(_ exitCode: ExitCode, _ message: String, details: [String] = [], reason: DenialReason? = nil) {
        self.exitCode = exitCode
        self.message = message
        self.details = details
        self.reason = reason
    }

    /// A usage error, with a pointer to the verb's help.
    public static func usage(_ message: String, verb: String? = nil) -> CLIFailure {
        let topic = verb.map { "passstore help \($0)" } ?? "passstore help"
        return CLIFailure(.usage, message, details: ["Run '\(topic)' for usage."])
    }

    /// What the tool says, and how it exits, when the app answers with an error.
    ///
    /// The app's message is shown (cleaned of control characters, since it ends up on a
    /// terminal), prefixed with what kind of refusal it is. Codes and denial reasons this build
    /// does not know still map to an exit code: unknown codes are internal errors, unknown
    /// denial reasons are denials.
    public static func from(_ response: ErrorResponse) -> CLIFailure {
        let text = TerminalText.clean(response.message, limit: 500)
        let exitCode = response.exitCode
        switch response.code {
        case .denied:
            let prefix: String
            switch response.reason {
            case DenialReason.user?: return CLIFailure(exitCode, text.isEmpty ? "Denied in PassStore." : text, reason: .user)
            case DenialReason.timeout?: prefix = "Timed out"
            case DenialReason.cancelled?: prefix = "Cancelled"
            case DenialReason.remote?: prefix = "Denied (remote or background session)"
            case DenialReason.policy?: prefix = "Denied by policy"
            case DenialReason.rateLimited?: prefix = "Rate limited"
            default: prefix = "Denied"
            }
            return CLIFailure(exitCode, "\(prefix): \(text)", reason: response.reason)
        case .lockedTimeout:
            return CLIFailure(exitCode, "Locked: \(text)", details: ["Unlock PassStore, then run the command again."])
        case .ambiguous:
            let candidates = response.candidates.prefix(50).map { TerminalText.clean($0, limit: 200) }
            var details = candidates.map { "  \($0)" }
            if response.candidates.count > candidates.count {
                details.append("  … and \(response.candidates.count - candidates.count) more")
            }
            details.append("Name one of them with its ps://id/ reference.")
            return CLIFailure(exitCode, "Ambiguous: \(text)", details: details)
        case .notFound:
            return CLIFailure(exitCode, "Not found: \(text)")
        case .invalidReference:
            return CLIFailure(exitCode, "Invalid reference: \(text)")
        case .incompatibleVersion, .unavailable:
            return CLIFailure(exitCode, text)
        case .unsupportedRequest:
            return CLIFailure(exitCode, "This PassStore does not serve that request. Update PassStore. (\(text))")
        case .malformedRequest:
            return CLIFailure(exitCode, "PassStore rejected the request: \(text)")
        case .internalError:
            return CLIFailure(exitCode, "PassStore reported an internal error: \(text)")
        default:
            let code = TerminalText.clean(response.code.rawValue, limit: 60)
            return CLIFailure(exitCode, "PassStore reported an error (\(code)): \(text)")
        }
    }

    /// The lines for stderr.
    public var lines: [String] {
        ["passstore: \(message)"] + details
    }
}

extension DenialReason {
    /// The app ran out of time waiting for an answer in the approval panel (two minutes).
    public static let timeout: DenialReason = "timeout"
    /// The app cancelled the request: it locked, the Mac slept, or the request went away.
    public static let cancelled: DenialReason = "cancelled"
}
