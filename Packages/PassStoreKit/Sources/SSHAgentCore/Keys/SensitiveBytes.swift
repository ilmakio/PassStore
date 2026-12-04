import Darwin

/// Secret bytes in memory this type owns, zeroed with `memset_s` (which the compiler may not
/// elide) when the last reference goes away.
///
/// Swift arrays can be copied behind your back and their old storage is freed without being
/// cleared, so private key material is moved into this type as early as possible and arrays
/// that held it are cleared with `wipe(_:)`. This is best effort: CryptoKit and Security keep
/// their own copies, which they manage.
final class SensitiveBytes: @unchecked Sendable {
    // Immutable after `init`, so sharing across threads is safe.
    private let storage: UnsafeMutableRawBufferPointer

    init(_ bytes: some Collection<UInt8>) {
        storage = .allocate(byteCount: max(bytes.count, 1), alignment: 1)
        storage.initializeMemory(as: UInt8.self, repeating: 0)
        _ = UnsafeMutableRawBufferPointer(rebasing: storage[0..<bytes.count]).initializeMemory(as: UInt8.self, from: bytes)
        count = bytes.count
    }

    let count: Int

    func withUnsafeBytes<Result, Failure: Error>(
        _ body: (UnsafeRawBufferPointer) throws(Failure) -> Result
    ) throws(Failure) -> Result {
        try body(UnsafeRawBufferPointer(rebasing: storage[0..<count]))
    }

    /// A copy as an array, for APIs that need one. The caller wipes it.
    func copyBytes() -> [UInt8] {
        withUnsafeBytes { Array($0) }
    }

    deinit {
        if let base = storage.baseAddress {
            _ = memset_s(base, storage.count, 0, storage.count)
        }
        storage.deallocate()
    }
}

/// Zeroes an array's storage in place, then empties it.
func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
        if let base = buffer.baseAddress {
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
    }
    bytes.removeAll()
}

/// Constant-time equality for byte strings of equal length (length itself is not secret).
func constantTimeEqual(_ lhs: some Collection<UInt8>, _ rhs: some Collection<UInt8>) -> Bool {
    guard lhs.count == rhs.count else { return false }
    var difference: UInt8 = 0
    for (left, right) in zip(lhs, rhs) { difference |= left ^ right }
    return difference == 0
}
