import PassStoreRefs

/// The `passstore` tool's exit status. Shared by the app, which picks the code an error maps
/// to, and the tool, which exits with it.
///
/// For `run`, these codes apply only when the child never started. Once it has, the child's
/// own status is the tool's status.
public enum ExitCode: Int32, CaseIterable, Hashable, Sendable {
    case success = 0
    case internalError = 1
    /// Usage error or malformed reference.
    case usage = 2
    case notFound = 3
    /// Several candidates; they are printed on stderr.
    case ambiguous = 4
    /// Denied by the user, by policy, because the request came from a remote session, or by
    /// rate limiting.
    case denied = 5
    /// The vault was locked and was not unlocked in time.
    case lockedTimeout = 6
    /// The app is unavailable or speaks an incompatible protocol version.
    case appUnavailable = 7
    /// Refused to print a value to a terminal.
    case refusedTTY = 8
    /// `scan` found secrets.
    case secretsFound = 10
}

extension ExitCode {
    public init(_ error: ReferenceSyntaxError) {
        self = .usage
    }

    public init(_ error: ResolutionError) {
        switch error {
        case .notFound: self = .notFound
        case .ambiguous: self = .ambiguous
        }
    }
}
