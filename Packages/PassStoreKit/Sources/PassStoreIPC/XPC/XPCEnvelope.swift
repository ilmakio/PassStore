import Foundation
import XPC

/// One message on a PassStore XPC link: a dictionary with the envelope version and the payload
/// bytes (the same JSON `MessageCodec` writes), and on the links that hand over a listener
/// (the agent's rendezvous) one optional third key holding an XPC endpoint. Anything else is
/// refused whole, so no field outside the payload and that endpoint can carry meaning.
///
/// A receiver accepts an endpoint only if it asked for one (`allowsEndpoint`); otherwise an
/// envelope with three keys is refused like any other unexpected key.
public enum XPCEnvelope {
    public static let version: Int64 = 1
    static let versionKey = "v"
    static let payloadKey = "p"
    static let endpointKey = "e"

    public static func message(carrying payload: [UInt8], endpoint: XPCListenerEndpoint? = nil) -> xpc_object_t {
        let message = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_int64(message, versionKey, version)
        payload.withUnsafeBytes { bytes in
            xpc_dictionary_set_data(message, payloadKey, bytes.baseAddress ?? UnsafeRawPointer(bitPattern: 1)!, bytes.count)
        }
        if let endpoint {
            xpc_dictionary_set_value(message, endpointKey, endpoint.object)
        }
        return message
    }

    /// The payload of `message`, if it is a well-formed envelope of 1 to `maximumBytes` bytes
    /// that carries no endpoint.
    public static func payload(of message: xpc_object_t, maximumBytes: Int) -> Result<[UInt8], XPCEnvelopeError> {
        contents(of: message, maximumBytes: maximumBytes, allowsEndpoint: false).map(\.payload)
    }

    /// The payload and, if `allowsEndpoint` and the envelope carries one, the endpoint.
    public static func contents(
        of message: xpc_object_t,
        maximumBytes: Int,
        allowsEndpoint: Bool
    ) -> Result<XPCEnvelopeContents, XPCEnvelopeError> {
        guard xpc_get_type(message) == XPC_TYPE_DICTIONARY else { return .failure(.notADictionary) }
        let count = xpc_dictionary_get_count(message)
        var endpoint: XPCListenerEndpoint?
        switch count {
        case 2:
            break
        case 3 where allowsEndpoint:
            guard let value = xpc_dictionary_get_value(message, endpointKey) else { return .failure(.unexpectedKeys) }
            guard xpc_get_type(value) == XPC_TYPE_ENDPOINT else { return .failure(.invalidEndpoint) }
            endpoint = XPCListenerEndpoint(object: value)
        default:
            return .failure(.unexpectedKeys)
        }
        guard let version = xpc_dictionary_get_value(message, versionKey), xpc_get_type(version) == XPC_TYPE_INT64,
              xpc_int64_get_value(version) == Self.version
        else { return .failure(.unsupportedVersion) }
        guard let data = xpc_dictionary_get_value(message, payloadKey), xpc_get_type(data) == XPC_TYPE_DATA else {
            return .failure(.missingPayload)
        }
        let length = xpc_data_get_length(data)
        guard length > 0 else { return .failure(.emptyPayload) }
        guard length <= maximumBytes else { return .failure(.payloadTooLarge(length: length, limit: maximumBytes)) }
        guard let bytes = xpc_data_get_bytes_ptr(data) else { return .failure(.missingPayload) }
        return .success(XPCEnvelopeContents(payload: Array(UnsafeRawBufferPointer(start: bytes, count: length)), endpoint: endpoint))
    }
}

/// What a well-formed envelope carried.
public struct XPCEnvelopeContents: Sendable {
    public var payload: [UInt8]
    /// Present only where the receiver allows endpoints and the sender attached one.
    public var endpoint: XPCListenerEndpoint?
}

public enum XPCEnvelopeError: Error, Hashable, Sendable {
    case notADictionary
    case unexpectedKeys
    case unsupportedVersion
    case missingPayload
    case emptyPayload
    case payloadTooLarge(length: Int, limit: Int)
    /// The third key was present but did not hold an XPC endpoint.
    case invalidEndpoint
}
