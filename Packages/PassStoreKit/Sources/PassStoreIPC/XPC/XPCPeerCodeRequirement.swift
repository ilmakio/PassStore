import Darwin
import Foundation
import Security
import XPC

/// What the other end of an XPC connection must be. XPC checks the code requirement on every
/// message it delivers, against the audit token of the process that sent that message, and
/// drops messages that fail it before any handler sees them
/// (`xpc_connection_set_peer_code_signing_requirement`).
///
/// The Swift `XPC.XPCPeerRequirement` of macOS 26 cannot express a requirement string (our
/// Developer ID clause, a cdhash pin), so the C API is used.
///
/// Only team requirements can be built at run time. A cdhash pin exists for tests alone
/// (`developmentPin(cdhash:)`, SPI): no runtime path can accept an unsigned build.
public struct XPCPeerCodeRequirement: Hashable, Sendable {
    public let code: PeerCodeRequirement
    /// Whether `text` carries `PeerCodeRequirement.releaseDistributionClause` (Developer ID
    /// leaf, no `get-task-allow`) and the peer must run under the hardened runtime, which the
    /// requirement language cannot express and is checked on the first message instead.
    public let requiresDistributionSigning: Bool
    /// The requirement in the code requirement language, exactly as handed to XPC.
    public let text: String

    /// A team requirement. Distribution signing is required when this process is itself
    /// signed with a Developer ID certificate, whatever the caller asks: a release build can
    /// never be talked into accepting a development-signed or debuggable peer. A caller may
    /// also require it in other builds.
    ///
    /// Throws `.developmentPinNotAllowed` for a `.developmentCDHash`.
    public init(_ code: PeerCodeRequirement, requiresDistributionSigning: Bool = false) throws(XPCTransportError) {
        guard !code.isDevelopment else { throw .developmentPinNotAllowed }
        let distribution = requiresDistributionSigning || Self.isOwnSignatureDeveloperID
        try self.init(
            code: code,
            text: distribution ? code.requirementText + " and " + PeerCodeRequirement.releaseDistributionClause : code.requirementText,
            requiresDistributionSigning: distribution
        )
    }

    /// A pin of exactly one build, by its 20-byte code directory hash. For tests only: the
    /// test process cannot satisfy any team requirement.
    @_spi(Testing)
    public static func developmentPin(cdhash: Data) throws(XPCTransportError) -> XPCPeerCodeRequirement {
        let code = PeerCodeRequirement.developmentCDHash(cdhash)
        return try XPCPeerCodeRequirement(code: code, text: code.requirementText, requiresDistributionSigning: false)
    }

    /// Takes the parts as given, only compiling `text`. Tests use it for combinations the
    /// public initialisers never build (a pin that also demands the hardened runtime).
    init(code: PeerCodeRequirement, text: String, requiresDistributionSigning: Bool) throws(XPCTransportError) {
        var compiled: SecRequirement?
        let status = SecRequirementCreateWithString(text as CFString, [], &compiled)
        guard status == errSecSuccess, compiled != nil else { throw .invalidRequirement(status: status) }
        self.code = code
        self.requiresDistributionSigning = requiresDistributionSigning
        self.text = text
    }

    /// Whether this process is signed with a Developer ID Application certificate, read from
    /// its own signature once.
    static let isOwnSignatureDeveloperID: Bool = {
        var me: SecCode?
        var requirement: SecRequirement?
        let text = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
            + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me,
              SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement
        else { return false }
        return SecCodeCheckValidity(me, [], requirement) == errSecSuccess
    }()

    /// Sets the requirement on a connection that has not been activated yet. XPC allows this
    /// once per connection. A failure leaves the connection unusable: the caller must cancel it.
    func apply(to connection: xpc_connection_t) throws(XPCTransportError) {
        let result = text.withCString { xpc_connection_set_peer_code_signing_requirement(connection, $0) }
        guard result == 0 else { throw .requirementNotApplied(errno: result) }
    }

    /// The checks the requirement language cannot express, made on the first message from a
    /// peer (which has already satisfied `text`): the hardened runtime for distribution builds.
    func admitsSender(of message: xpc_object_t) -> Bool {
        guard requiresDistributionSigning else { return true }
        var code: SecCode?
        guard SecCodeCreateWithXPCMessage(message, [], &code) == errSecSuccess, let code else { return false }
        var information: CFDictionary?
        // A SecCode is accepted wherever a SecStaticCode is; with one, the kernel's status word
        // of the running process is available (`CS_RUNTIME`, 0x10000).
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
        guard SecCodeCopySigningInformation(unsafeBitCast(code, to: SecStaticCode.self), flags, &information) == errSecSuccess,
              let status = ((information as? [String: Any])?[kSecCodeInfoStatus as String] as? NSNumber)?.uint32Value
        else { return false }
        return status & Self.csRuntime != 0
    }

    static let csRuntime: UInt32 = 0x0001_0000
}

public enum XPCTransportError: Error, Hashable, Sendable, CustomStringConvertible {
    /// `SecRequirementCreateWithString` refused the requirement text.
    case invalidRequirement(status: OSStatus)
    /// A cdhash pin was passed where only team requirements are accepted.
    case developmentPinNotAllowed
    /// `xpc_connection_set_peer_code_signing_requirement` returned this error.
    case requirementNotApplied(errno: Int32)
    /// An endpoint was asked of a listener for a named Mach service.
    case notAnonymous
    /// The client already sent its opening message and has heard nothing from the server yet,
    /// so the server has not proven its identity: nothing more may be sent (see
    /// `XPCMessageClient`).
    case serverNotYetVerified
    /// The client's one exchange is over (`XPCMessageClient.SendPolicy.singleExchange`); open
    /// a new client to send again.
    case exchangeComplete
    /// The connection is closed.
    case closed
    /// The payload is larger than the connection allows.
    case messageTooLarge(length: Int, limit: Int)

    public var description: String {
        switch self {
        case let .invalidRequirement(status): "The code requirement could not be compiled (\(status))."
        case .developmentPinNotAllowed: "A development cdhash pin cannot be used here."
        case let .requirementNotApplied(value): "XPC refused the code requirement (\(value))."
        case .notAnonymous: "Only an anonymous listener has an endpoint."
        case .serverNotYetVerified: "PassStore has not answered yet, so nothing more can be sent."
        case .exchangeComplete: "This connection carries one exchange only."
        case .closed: "The connection is closed."
        case let .messageTooLarge(length, limit): "A message of \(length) bytes exceeds the limit of \(limit)."
        }
    }
}
