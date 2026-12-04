import Foundation
import PassStoreIPC

/// How the tool decides that the process listening on `cli.sock` is PassStore (§2.2, the
/// tool's side of the mutual check).
///
/// - A tool signed by a developer team holds the listener to `identifier "app.makio.PassStore"`
///   signed by the *same* team. A release build of the tool also requires what the app requires
///   of the tool: a Developer ID Application signature
///   (`PeerCodeRequirement.releaseDistributionClause`), no `get-task-allow`, and the hardened
///   runtime. A development pin never weakens any of this.
/// - An unsigned or ad-hoc tool cannot know which team to expect. It refuses to connect unless
///   a DEBUG build is given an explicit development pin (`PASSSTORE_DEV_APP_CDHASH`), and then it
///   warns on every connection that the app's signature is not verified.
///
/// The check runs at connect and again after every message received (`Session`), through a
/// `PeerBinding`: a process cannot pass it once and then hand the socket to another.
public enum ServerTrust: Hashable, Sendable {
    /// `distribution`: the release clause and the hardened runtime are required too.
    case verified(PeerCodeRequirement, distribution: Bool)
    case development(PeerCodeRequirement)
    case unverifiable(String)

    public var requirement: PeerCodeRequirement? {
        switch self {
        case let .verified(requirement, _), let .development(requirement): requirement
        case .unverifiable: nil
        }
    }

    /// Holds the process `token` names to this trust.
    public func check(_ token: PeerAuditToken) -> PeerRequirementResult {
        switch self {
        case .unverifiable:
            return .rejected(.invalidRequirement(status: errSecCSReqFailed))
        case let .development(requirement), let .verified(requirement, false):
            return CodeSigning.check(token, satisfies: requirement)
        case let .verified(requirement, true):
            let text = requirement.requirementText + " and " + PeerCodeRequirement.releaseDistributionClause
            let result = CodeSigning.check(token, satisfiesRequirementText: text)
            guard result.isSatisfied else { return result }
            guard CodeSigning.identity(of: token).value?.isHardenedRuntime == true else {
                return .rejected(.requirementNotSatisfied(status: errSecCSReqFailed))
            }
            return .satisfied
        }
    }

    /// One line for `status`.
    public var summary: String {
        switch self {
        case let .verified(.teamAndIdentifier(team, _), distribution):
            distribution
                ? "verified: PassStore signed with Developer ID by team \(team), hardened, not debuggable"
                : "verified: PassStore signed by team \(team) (development build of passstore)"
        case .verified: "verified"
        case .development: "NOT verified: unsigned development build, PassStore pinned by cdhash"
        case .unverifiable: "cannot be verified: this passstore is not signed"
        }
    }

    public static let developmentWarning = "unsigned development build: PassStore is identified by a pinned cdhash, its signature is NOT verified."

    public static func resolve(
        ownIdentity: Observed<CodeIdentity>,
        pinSetting: String?,
        enclosingAppBundle: String?,
        requireDistribution: Bool = !BuildInfo.isDevelopmentBuild
    ) -> ServerTrust {
        var pin: DevelopmentPin?
        if let pinSetting {
            switch developmentPin(pinSetting, enclosingAppBundle: enclosingAppBundle) {
            case let .success(value): pin = value
            case let .failure(message): return .unverifiable(message.text)
            }
        }
        switch PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.app,
            ownIdentity: ownIdentity,
            developmentPin: pin
        ) {
        case let .success(requirement):
            return requirement.isDevelopment ? .development(requirement) : .verified(requirement, distribution: requireDistribution)
        case .failure:
            var message = "This passstore is not signed by a developer team, so it cannot verify that the process on cli.sock is PassStore. Use the passstore inside a signed PassStore.app."
            if BuildInfo.isDevelopmentBuild {
                message += " (Development: set PASSSTORE_DEV_APP_CDHASH to the app's cdhash, or to 'bundle'.)"
            }
            return .unverifiable(message)
        }
    }

    static func developmentPin(_ setting: String, enclosingAppBundle: String?) -> Result<DevelopmentPin, Message> {
        if setting == "bundle" {
            guard let enclosingAppBundle else {
                return .failure(Message("PASSSTORE_DEV_APP_CDHASH=bundle needs a passstore inside PassStore.app."))
            }
            guard let pin = try? DevelopmentPin.ofCode(atPath: enclosingAppBundle) else {
                return .failure(Message("Could not read the code signature of \(enclosingAppBundle)."))
            }
            return .success(pin)
        }
        guard let data = hexData(setting), let pin = try? DevelopmentPin(cdhash: data) else {
            return .failure(Message("PASSSTORE_DEV_APP_CDHASH must be 40 hexadecimal digits, or 'bundle'."))
        }
        return .success(pin)
    }

    struct Message: Error, Hashable {
        let text: String
        init(_ text: String) { self.text = text }
    }

    static func hexData(_ text: String) -> Data? {
        let bytes = Array(text.utf8)
        guard bytes.count.isMultiple(of: 2), !bytes.isEmpty else { return nil }
        var data = Data()
        var index = 0
        while index < bytes.count {
            guard let high = hexValue(bytes[index]), let low = hexValue(bytes[index + 1]) else { return nil }
            data.append(high << 4 | low)
            index += 2
        }
        return data
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: byte - 0x30
        case 0x41...0x46: byte - 0x41 + 10
        case 0x61...0x66: byte - 0x61 + 10
        default: nil
        }
    }
}
