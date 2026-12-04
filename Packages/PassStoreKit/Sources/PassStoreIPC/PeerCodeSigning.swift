import Darwin
import Foundation
import Security

/// Bundle and signing identifiers of PassStore's own code.
public enum PassStoreSigningIdentifier {
    public static let app = "app.makio.PassStore"
    /// The `passstore` command-line tool.
    public static let cli = "app.makio.PassStore.cli"
    /// PassStore Agent, the LaunchAgent that hands the tool the app's endpoint.
    public static let agent = "app.makio.PassStore.agent"
}

/// The code a peer on `cli.sock` must be (app checks tool), or the listener must be (tool
/// checks app).
public enum PeerCodeRequirement: Hashable, Sendable {
    /// `identifier "<signingIdentifier>" and anchor apple generic and certificate
    /// leaf[subject.OU] = "<teamIdentifier>"`. The normal case for any signed build, including a
    /// fork signed with its own team.
    case teamAndIdentifier(teamIdentifier: String, signingIdentifier: String)
    /// `cdhash H"<hex>"`: exactly one build of the tool, for unsigned and ad-hoc local builds
    /// and tests. It is never derived automatically: a caller must opt in with
    /// `DevelopmentPin`, and the app does so only in DEBUG builds.
    case developmentCDHash(Data)

    /// A validated team requirement. Team identifiers are ten upper-case letters or digits;
    /// signing identifiers are reverse-DNS. Anything else is refused rather than escaped into
    /// the requirement language.
    public static func team(_ teamIdentifier: String, signingIdentifier: String) throws(PeerRequirementError) -> PeerCodeRequirement {
        guard isValidTeamIdentifier(teamIdentifier) else { throw .invalidTeamIdentifier }
        guard !signingIdentifier.isEmpty, signingIdentifier.utf8.count <= 255,
              signingIdentifier.utf8.allSatisfy({
                  (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2E || $0 == 0x2D
              })
        else { throw .invalidSigningIdentifier }
        return .teamAndIdentifier(teamIdentifier: teamIdentifier, signingIdentifier: signingIdentifier)
    }

    /// Ten upper-case ASCII letters or digits.
    public static func isValidTeamIdentifier(_ value: String) -> Bool {
        value.utf8.count == 10 && value.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) }
    }

    /// The requirement in Apple's code requirement language.
    public var requirementText: String {
        switch self {
        case let .teamAndIdentifier(team, identifier):
            "identifier \"\(identifier)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        case let .developmentCDHash(hash):
            "cdhash H\"\(hash.map { String(format: "%02x", $0) }.joined())\""
        }
    }

    /// Added to the team requirement by release builds of the app: the peer must be signed with
    /// a Developer ID Application certificate (not a development certificate) and must not
    /// carry `get-task-allow`, which lets any same-user process attach to it and drive it.
    public static let releaseDistributionClause =
        "certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        + " and !(entitlement[\"com.apple.security.get-task-allow\"] exists)"

    public var isDevelopment: Bool {
        if case .developmentCDHash = self { return true }
        return false
    }
}

public enum PeerRequirementError: Error, Hashable, Sendable {
    case invalidTeamIdentifier
    case invalidSigningIdentifier
    case invalidCDHash
    /// `SecRequirementCreateWithString` refused the text.
    case unparsableRequirement(status: Int32)
}

/// An explicit opt-in to accept one unsigned or ad-hoc build of the peer, by cdhash. Its only
/// purpose is local development and tests (CI builds are unsigned).
public struct DevelopmentPin: Hashable, Sendable {
    public let cdhash: Data

    /// SHA-1 or SHA-256 code directory hashes are 20 bytes (the requirement language compares
    /// the first 20 bytes).
    public init(cdhash: Data) throws(PeerRequirementError) {
        guard cdhash.count == 20 else { throw .invalidCDHash }
        self.cdhash = cdhash
    }

    /// The cdhash of the code at `path` on disk (`kSecCodeInfoUnique`).
    ///
    /// Meant for single-architecture builds, which local and test builds are. For a universal
    /// binary Security picks a slice that need not be the one the kernel runs (on arm64,
    /// `arm64e` versus `arm64e.x1`), and the pin then does not match: it fails closed.
    public static func ofCode(atPath path: String) throws(PeerRequirementError) -> DevelopmentPin {
        var staticCode: SecStaticCode?
        let status = SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &staticCode)
        guard status == errSecSuccess, let staticCode else { throw .unparsableRequirement(status: status) }
        var info: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        guard infoStatus == errSecSuccess, let hash = (info as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
        else { throw .unparsableRequirement(status: infoStatus) }
        return try DevelopmentPin(cdhash: hash)
    }
}

/// How a server (or client) decides which requirement to hold its peer to.
public enum PeerRequirementPolicy {
    public enum Unavailable: Error, Hashable, Sendable {
        /// This build has no verified team, and no development pin was given: the socket must
        /// stay off ("needs a signed build").
        case needsSignedBuild
    }

    /// The requirement for a peer with `peerSigningIdentifier`, derived from our own signature.
    ///
    /// - A build signed by a verified team holds the peer to the same team, whatever `pin` says:
    ///   a development pin never weakens a signed build.
    /// - A build without a verified team uses `pin` if, and only if, one was given.
    /// - Otherwise the result is `.needsSignedBuild`. Nothing is accepted silently.
    public static func requirement(
        forPeer peerSigningIdentifier: String,
        ownIdentity: Observed<CodeIdentity>,
        developmentPin pin: DevelopmentPin?
    ) -> Result<PeerCodeRequirement, Unavailable> {
        if let own = ownIdentity.value, own.isSignatureValid, own.anchor == .developerTeam, let team = own.teamIdentifier,
           let requirement = try? PeerCodeRequirement.team(team, signingIdentifier: peerSigningIdentifier) {
            return .success(requirement)
        }
        if let pin { return .success(.developmentCDHash(pin.cdhash)) }
        return .failure(.needsSignedBuild)
    }
}

/// The result of holding a peer to a `PeerCodeRequirement`.
public enum PeerRequirementResult: Hashable, Sendable {
    case satisfied
    case rejected(PeerRejection)

    public var isSatisfied: Bool { self == .satisfied }
}

public enum PeerRejection: Hashable, Sendable {
    /// The peer runs as another user.
    case wrongUser(euid: uid_t)
    /// The token no longer names a running image (it exited or exec'd).
    case processGone
    /// The peer's code could not be looked up from its token.
    case codeUnavailable(status: Int32)
    /// The requirement text did not compile.
    case invalidRequirement(status: Int32)
    /// The code is valid but is not the required code, or its signature is broken.
    case requirementNotSatisfied(status: Int32)
}

/// Code-signing checks over audit tokens.
public enum CodeSigning {
    /// `errSecCSNoSuchCode`, and the POSIX `ESRCH` status Security returns for an exited pid.
    static let processGoneStatuses: Set<OSStatus> = [errSecCSNoSuchCode, OSStatus(100_000 + ESRCH)]

    /// Checks that the process the token names runs as `expectedUID` and satisfies
    /// `requirement`. Uses `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)`, so the
    /// check is about that image and not about whatever holds its pid now.
    public static func check(
        _ token: PeerAuditToken,
        satisfies requirement: PeerCodeRequirement,
        expectedUID: uid_t = getuid()
    ) -> PeerRequirementResult {
        check(token, satisfiesRequirementText: requirement.requirementText, expectedUID: expectedUID)
    }

    /// Like `check(_:satisfies:expectedUID:)`, for a requirement written out in the code
    /// requirement language (for example a team requirement plus
    /// `PeerCodeRequirement.releaseDistributionClause`).
    public static func check(
        _ token: PeerAuditToken,
        satisfiesRequirementText text: String,
        expectedUID: uid_t = getuid()
    ) -> PeerRequirementResult {
        guard token.euid == expectedUID else { return .rejected(.wrongUser(euid: token.euid)) }
        var compiled: SecRequirement?
        let compileStatus = SecRequirementCreateWithString(text as CFString, [], &compiled)
        guard compileStatus == errSecSuccess, let compiled else { return .rejected(.invalidRequirement(status: compileStatus)) }
        let code: SecCode
        switch guest(for: token) {
        case let .success(value): code = value
        case let .failure(error):
            return .rejected(processGoneStatuses.contains(error.status) ? .processGone : .codeUnavailable(status: error.status))
        }
        let status = SecCodeCheckValidity(code, [], compiled)
        if status == errSecSuccess { return .satisfied }
        if processGoneStatuses.contains(status) { return .rejected(.processGone) }
        return .rejected(.requirementNotSatisfied(status: status))
    }

    /// The signing identity of the image the token names.
    public static func identity(of token: PeerAuditToken) -> Observed<CodeIdentity> {
        switch guest(for: token) {
        case let .success(code): identity(of: code)
        case let .failure(error):
            .notDetermined(processGoneStatuses.contains(error.status) ? .processExited : .securityError(status: error.status))
        }
    }

    /// The signing identity of whatever process holds `pid` now. Keyed by pid only: callers
    /// bracket it with start-time reads (`PeerInspector` does, for app ancestors).
    public static func identity(ofPID pid: pid_t) -> Observed<CodeIdentity> {
        var code: SecCode?
        let attributes = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        let status = SecCodeCopyGuestWithAttributes(nil, attributes, [], &code)
        guard status == errSecSuccess, let code else {
            return .notDetermined(processGoneStatuses.contains(status) ? .processExited : .securityError(status: status))
        }
        return identity(of: code)
    }

    /// This process's own signing identity.
    public static func ownIdentity() -> Observed<CodeIdentity> {
        var code: SecCode?
        let status = SecCodeCopySelf([], &code)
        guard status == errSecSuccess, let code else { return .notDetermined(.securityError(status: status)) }
        return identity(of: code)
    }

    private struct SecurityStatus: Error {
        var status: OSStatus
    }

    private static func guest(for token: PeerAuditToken) -> Result<SecCode, SecurityStatus> {
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: token.data] as CFDictionary
        let status = SecCodeCopyGuestWithAttributes(nil, attributes, [], &code)
        guard status == errSecSuccess, let code else { return .failure(SecurityStatus(status: status == errSecSuccess ? errSecCSNoSuchCode : status)) }
        return .success(code)
    }

    // Kernel code-signing status bits (`kern/cs_blobs.h`).
    static let csRuntime: UInt32 = 0x0001_0000
    static let csPlatformBinary: UInt32 = 0x0400_0000

    private static func identity(of code: SecCode) -> Observed<CodeIdentity> {
        var info: CFDictionary?
        // A SecCode is accepted wherever a SecStaticCode is (both are CF types); with a SecCode
        // the dynamic status word is available.
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        let infoStatus = SecCodeCopySigningInformation(unsafeBitCast(code, to: SecStaticCode.self), flags, &info)
        if processGoneStatuses.contains(infoStatus) { return .notDetermined(.processExited) }
        guard infoStatus == errSecSuccess, let dictionary = info as? [String: Any] else {
            return .notDetermined(.securityError(status: infoStatus))
        }
        let validity = SecCodeCheckValidity(code, [], nil)
        if processGoneStatuses.contains(validity) { return .notDetermined(.processExited) }

        let identifier = dictionary[kSecCodeInfoIdentifier as String] as? String
        let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
        let staticFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let dynamicStatus = (dictionary[kSecCodeInfoStatus as String] as? NSNumber)?.uint32Value
        let isPlatform = dictionary[kSecCodeInfoPlatformIdentifier as String] != nil
            || (dynamicStatus.map { $0 & csPlatformBinary != 0 } ?? false)
        let isHardened = dynamicStatus.map { $0 & csRuntime != 0 } ?? (staticFlags & SecCodeSignatureFlags.runtime.rawValue != 0)

        let anchor: CodeAnchor
        if satisfies(code, "anchor apple") {
            anchor = .apple
        } else if let team, PeerCodeRequirement.isValidTeamIdentifier(team),
                  satisfies(code, "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\"") {
            anchor = .developerTeam
        } else if staticFlags & SecCodeSignatureFlags.adhoc.rawValue != 0 {
            anchor = .adHoc
        } else {
            anchor = .unverified
        }

        return .observed(CodeIdentity(
            signingIdentifier: identifier,
            teamIdentifier: team,
            validityError: validity == errSecSuccess ? nil : validity,
            anchor: anchor,
            isPlatformBinary: isPlatform,
            isHardenedRuntime: isHardened,
            cdhash: dictionary[kSecCodeInfoUnique as String] as? Data
        ))
    }

    private static func satisfies(_ code: SecCode, _ text: String) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }
}
