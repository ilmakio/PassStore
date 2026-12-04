import Foundation
import XPC

/// One message on a PassStore XPC connection: a dictionary with exactly two keys, the envelope
/// version and the payload bytes (the same JSON `MessageCodec` writes). Anything else is
/// refused whole, so no field outside the payload can carry meaning.
public enum XPCEnvelope {
    public static let version: Int64 = 1
    static let versionKey = "v"
    static let payloadKey = "p"

    public static func message(carrying payload: [UInt8]) -> xpc_object_t {
        let message = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_int64(message, versionKey, version)
        payload.withUnsafeBytes { bytes in
            xpc_dictionary_set_data(message, payloadKey, bytes.baseAddress ?? UnsafeRawPointer(bitPattern: 1)!, bytes.count)
        }
        return message
    }

    /// The payload of `message`, if it is a well-formed envelope of 1 to `maximumBytes` bytes.
    public static func payload(of message: xpc_object_t, maximumBytes: Int) -> Result<[UInt8], XPCEnvelopeError> {
        guard xpc_get_type(message) == XPC_TYPE_DICTIONARY else { return .failure(.notADictionary) }
        guard xpc_dictionary_get_count(message) == 2 else { return .failure(.unexpectedKeys) }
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
        return .success(Array(UnsafeRawBufferPointer(start: bytes, count: length)))
    }
}

public enum XPCEnvelopeError: Error, Hashable, Sendable {
    case notADictionary
    case unexpectedKeys
    case unsupportedVersion
    case missingPayload
    case emptyPayload
    case payloadTooLarge(length: Int, limit: Int)
}
