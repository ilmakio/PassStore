import CryptoKit
import Foundation
@testable import SSHAgentCore
import Synchronization
import Testing

/// Ed25519 and P-256 keys made in memory, so these tests run without OpenSSH installed.
private func memoryKeys() throws -> (ed25519: SSHPrivateKey, p256: SSHPrivateKey) {
    (
        try SSHPrivateKey(ed25519Seed: Array(Curve25519.Signing.PrivateKey().rawRepresentation)),
        try SSHPrivateKey(ecdsa: .ecdsaP256, scalar: Array(P256.Signing.PrivateKey().rawRepresentation))
    )
}

private func makeConnection(
    _ keys: [SSHPrivateKey], approver: RecordingApprover, identityLimit: Int = AgentLimits.defaultIdentityLimit
) -> (AgentConnection, FakeKeySource) {
    let source = FakeKeySource(keys)
    let dispatcher = AgentDispatcher(keys: source, approver: approver, identityLimit: identityLimit)
    return (AgentConnection(id: AgentConnectionID(7), dispatcher: dispatcher), source)
}

private func signRequest(_ key: SSHPublicKey, _ data: [UInt8], flags: AgentSignFlags = []) -> [UInt8] {
    AgentRequest.sign(AgentSignRequest(keyBlob: key.blob, data: data, flags: flags)).encoded
}

@Suite("Dispatcher")
struct DispatcherTests {
    @Test func signsOnlyAfterApproval() async throws {
        let (key, _) = try memoryKeys()
        let approver = RecordingApprover(.allow)
        var (connection, source) = makeConnection([key], approver: approver)
        let data = Wire.sshsigSignedData(namespace: "git", message: Array("commit".utf8))
        let (replies, close) = await connection.send(signRequest(key.publicKey, data))
        #expect(close == nil)
        guard case let .signature(blob) = try #require(replies.first) else {
            Issue.record("expected a signature")
            return
        }
        #expect(key.publicKey.isValidSignature(blob, for: data))
        let asked = try #require(approver.requests.first)
        #expect(asked.algorithm == .ed25519)
        #expect(asked.forwarding == .unknown)
        #expect(asked.destination == .unknown)
        guard case let .sshSignature(payload) = asked.payload else {
            Issue.record("expected SSHSIG")
            return
        }
        #expect(payload.namespace == "git")
        #expect(source.fetched == [key.publicKey])
    }

    /// Security review of #62, M1: the key lookup in front of a signature is not a listing.
    /// A source whose listing is used up (a client listing in a loop) still finds the key a
    /// sign request names, and listing is never asked for on the sign path.
    @Test func signingLooksUpKeysApartFromListing() async throws {
        let (key, _) = try memoryKeys()
        let approver = RecordingApprover(.allow)
        let source = ListingExhaustedKeySource(key)
        var connection = AgentConnection(id: AgentConnectionID(7), dispatcher: AgentDispatcher(keys: source, approver: approver))
        let data = Wire.sshsigSignedData(namespace: "git", message: Array("commit".utf8))
        let (replies, _) = await connection.send(signRequest(key.publicKey, data))
        guard case .signature? = replies.first else {
            Issue.record("expected a signature, got \(replies)")
            return
        }
        #expect(source.listings.withLock { $0 } == 0)
        #expect(source.lookups.withLock { $0 } == 1)
        #expect(approver.requests.count == 1)
    }

    @Test func deniedApprovalNeverTouchesTheKey() async throws {
        let (key, _) = try memoryKeys()
        let approver = RecordingApprover(.deny)
        var (connection, source) = makeConnection([key], approver: approver)
        let (replies, _) = await connection.send(signRequest(key.publicKey, [1, 2, 3]))
        #expect(replies == [.failure])
        #expect(approver.requests.count == 1)
        #expect(approver.requests.first?.payload == .unknown(byteCount: 3))
        #expect(source.fetched.isEmpty)
    }

    @Test func sha1RSAIsRefusedBeforeAsking() async throws {
        guard OpenSSHTools.available else { return }
        let key = try TestKeys.key("rsa-2048").privateKey()
        let approver = RecordingApprover(.allow)
        var (connection, source) = makeConnection([key], approver: approver)
        // flags 0 asks for `ssh-rsa` (SHA-1).
        #expect(await connection.send(signRequest(key.publicKey, [1])).replies == [.failure])
        // Unknown flag bits are refused too.
        #expect(await connection.send(signRequest(key.publicKey, [1], flags: [.rsaSHA2_512, .reservedLegacy])).replies == [.failure])
        #expect(approver.requests.isEmpty)
        #expect(source.fetched.isEmpty)
        // SHA-2 is signed.
        let (replies, _) = await connection.send(signRequest(key.publicKey, [1], flags: .rsaSHA2_256))
        guard case let .signature(blob) = try #require(replies.first) else {
            Issue.record("expected a signature")
            return
        }
        #expect(try SSHPublicKey.parseSignatureBlob(blob).0 == .rsaSHA256)
        #expect(key.publicKey.isValidSignature(blob, for: [1]))
    }

    @Test func unknownKeyIsRefused() async throws {
        let (key, other) = try memoryKeys()
        let approver = RecordingApprover(.allow)
        var (connection, _) = makeConnection([key], approver: approver)
        #expect(await connection.send(signRequest(other.publicKey, [1])).replies == [.failure])
        // A blob that is not a key at all.
        let garbage = AgentRequest.sign(AgentSignRequest(keyBlob: [0, 0, 0, 1, 0x41], data: [1], flags: [])).encoded
        #expect(await connection.send(garbage).replies == [.failure])
        #expect(approver.requests.isEmpty)
    }

    /// Keys are managed in the app: every key-management request gets FAILURE, the connection
    /// stays usable, and nothing reaches the key source or approver.
    @Test(arguments: [17, 18, 19, 20, 21, 22, 23, 25, 26, 1, 2, 9, 24, 240, 255] as [UInt8])
    func managementRequestsAreRefused(_ type: UInt8) async throws {
        let (key, _) = try memoryKeys()
        let approver = RecordingApprover(.allow)
        var (connection, source) = makeConnection([key], approver: approver)
        // An ADD_IDENTITY-shaped body (type name and a fake private key), never parsed.
        let body = [type] + Wire.string(Array("ssh-ed25519".utf8)) + Wire.string([UInt8](repeating: 7, count: 32))
        let (replies, close) = await connection.send(body)
        #expect(replies == [.failure])
        #expect(close == nil)
        #expect(await connection.send([AgentMessageType.requestIdentities.rawValue]).replies.count == 1)
        #expect(approver.requests.isEmpty)
        #expect(source.fetched.isEmpty)
    }

    @Test func unknownExtensionGetsPlainFailure() async throws {
        var (connection, _) = makeConnection([], approver: RecordingApprover(.allow))
        #expect(await connection.send(Wire.extensionRequest("restrict-destination-v00@openssh.com", [1, 2])).replies == [.failure])
        // `query` with contents is malformed.
        #expect(await connection.send(Wire.extensionRequest("query", [0])).close != nil)
    }

    @Test func identitiesAreFilteredDeduplicatedAndCapped() async throws {
        var keys: [SSHPrivateKey] = []
        for _ in 0..<7 { keys.append(try memoryKeys().ed25519) }
        var entries = keys.map { (AgentIdentity(publicKey: $0.publicKey, comment: "k"), Optional($0)) }
        entries.insert(entries[0], at: 1) // duplicate
        if OpenSSHTools.available {
            let small = try TestKeys.key("rsa-1024").publicKey()
            entries.insert((AgentIdentity(publicKey: small, comment: "small"), nil), at: 0)
        }
        let dispatcher = AgentDispatcher(keys: FakeKeySource(entries), approver: RecordingApprover(.allow))
        var connection = AgentConnection(id: AgentConnectionID(1), dispatcher: dispatcher)
        let (replies, _) = await connection.send([AgentMessageType.requestIdentities.rawValue])
        #expect(replies == [.identities(keys.prefix(5).map { AgentIdentity(publicKey: $0.publicKey, comment: "k") })])
        // A key past the cap can still sign when named directly.
        let approver = RecordingApprover(.allow)
        var direct = AgentConnection(id: AgentConnectionID(2), dispatcher: AgentDispatcher(keys: FakeKeySource(entries), approver: approver))
        guard case .signature = try #require(await direct.send(signRequest(keys[6].publicKey, [1])).replies.first) else {
            Issue.record("expected a signature")
            return
        }
    }

    @Test func keySourceReturningAnotherKeyIsRefused() async throws {
        let (key, other) = try memoryKeys()
        let source = FakeKeySource([(AgentIdentity(publicKey: key.publicKey, comment: ""), other)])
        var connection = AgentConnection(id: AgentConnectionID(1), dispatcher: AgentDispatcher(keys: source, approver: RecordingApprover(.allow)))
        #expect(await connection.send(signRequest(key.publicKey, [1])).replies == [.failure])
    }
}

@Suite("Session binding and forwarding")
struct SessionBindingTests {
    private let sessionID = Array(SHA256.hash(data: [1, 2, 3]))

    private func bind(_ host: TestHostKey, sessionID: [UInt8]? = nil, forwarding: Bool, signature: [UInt8]? = nil) -> [UInt8] {
        let sid = sessionID ?? self.sessionID
        return Wire.sessionBind(hostKey: host.blob, sessionID: sid, signature: signature ?? host.sign(sid), forwarding: forwarding)
    }

    @Test func authenticationBindingVerifiesTheDestination() async throws {
        let (key, _) = try memoryKeys()
        let host = TestHostKey()
        let approver = RecordingApprover(.allow)
        var (connection, _) = makeConnection([key], approver: approver)
        #expect(await connection.send(bind(host, forwarding: false)).replies == [.success])
        #expect(connection.bindings.forwarding == .notForwarded)

        // Plain publickey userauth for the bound session: destination is the verified host key.
        let data = Wire.userauth(sessionID: sessionID, user: "git", key: key.publicKey)
        guard case .signature = try #require(await connection.send(signRequest(key.publicKey, data)).replies.first) else {
            Issue.record("expected a signature")
            return
        }
        let asked = try #require(approver.requests.last)
        #expect(asked.destination == .verified(host.publicKey))
        #expect(asked.forwarding == .notForwarded)
        guard case let .userAuthentication(userauth) = asked.payload else {
            Issue.record("expected userauth")
            return
        }
        #expect(userauth.user == "git")
        #expect(userauth.method == .publicKey)
        #expect(userauth.hostKey == nil)
    }

    @Test func userauthForAnotherSessionOrHostIsRefused() async throws {
        let (key, _) = try memoryKeys()
        let host = TestHostKey()
        let approver = RecordingApprover(.allow)
        var (connection, _) = makeConnection([key], approver: approver)
        _ = await connection.send(bind(host, forwarding: false))
        let otherSession = Wire.userauth(sessionID: [9, 9, 9], user: "git", key: key.publicKey)
        #expect(await connection.send(signRequest(key.publicKey, otherSession)).replies == [.failure])
        let otherHost = Wire.userauth(sessionID: sessionID, user: "git", key: key.publicKey, hostKey: TestHostKey().blob)
        #expect(await connection.send(signRequest(key.publicKey, otherHost)).replies == [.failure])
        #expect(approver.requests.isEmpty)
    }

    @Test func unboundHostBoundUserauthIsOnlyAClaim() async throws {
        let (key, _) = try memoryKeys()
        let host = TestHostKey()
        let approver = RecordingApprover(.deny)
        var (connection, _) = makeConnection([key], approver: approver)
        let data = Wire.userauth(sessionID: sessionID, user: "deploy", key: key.publicKey, hostKey: host.blob)
        _ = await connection.send(signRequest(key.publicKey, data))
        let asked = try #require(approver.requests.first)
        #expect(asked.destination == .claimed(try SSHKeyBlob(host.blob)))
        #expect(asked.forwarding == .unknown)
    }

    @Test func forwardedConnectionRefusesEverything() async throws {
        let (key, _) = try memoryKeys()
        let approver = RecordingApprover(.allow)
        var (connection, source) = makeConnection([key], approver: approver)
        #expect(await connection.send(bind(TestHostKey(), forwarding: true)).replies == [.success])
        #expect(connection.bindings.forwarding == .forwarded)
        #expect(await connection.send([AgentMessageType.requestIdentities.rawValue]).replies == [.identities([])])
        #expect(await connection.send(signRequest(key.publicKey, [1])).replies == [.failure])
        #expect(approver.requests.isEmpty)
        #expect(source.fetched.isEmpty)
    }

    /// Claiming forwarding counts even when the binding itself is refused (fail closed).
    @Test(arguments: ["bad signature", "unsupported host key", "empty session"])
    func forwardingClaimCountsEvenWhenBindingFails(_ variant: String) async throws {
        let (key, _) = try memoryKeys()
        var (connection, _) = makeConnection([key], approver: RecordingApprover(.allow))
        let host = TestHostKey()
        let message: [UInt8] = switch variant {
        case "bad signature": bind(host, forwarding: true, signature: host.sign([0]))
        case "unsupported host key": Wire.sessionBind(
            hostKey: Wire.string(Array("ssh-mldsa44-ed25519@openssh.com".utf8)) + Wire.string([1]),
            sessionID: sessionID, signature: [], forwarding: true)
        default: bind(host, sessionID: [], forwarding: true)
        }
        #expect(await connection.send(message).replies == [.extensionFailure])
        #expect(connection.bindings.forwarding == .forwarded)
        #expect(await connection.send(signRequest(key.publicKey, [1])).replies == [.failure])
    }

    @Test func failedAuthenticationBindingLeavesForwardingUnknown() async throws {
        let (key, _) = try memoryKeys()
        let approver = RecordingApprover(.allow)
        var (connection, _) = makeConnection([key], approver: approver)
        let host = TestHostKey()
        #expect(await connection.send(bind(host, forwarding: false, signature: TestHostKey().sign(sessionID))).replies == [.extensionFailure])
        #expect(connection.bindings.forwarding == .unknown)
        #expect(connection.bindings.bindAttempted)
        _ = await connection.send(signRequest(key.publicKey, [1]))
        #expect(approver.requests.first?.forwarding == .unknown)
    }

    /// OpenSSH's rules: no binding after an authentication binding; repeated identical
    /// forwarding hops are fine; a session id bound to another key is refused; at most 16.
    @Test func bindingRules() throws {
        let host = TestHostKey()
        var state = SessionBindingState()
        func contents(_ host: TestHostKey, _ sid: [UInt8], _ forwarding: Bool) -> [UInt8] {
            SSHWireWriter.build {
                $0.writeString(host.blob)
                $0.writeString(sid)
                $0.writeString(host.sign(sid))
                $0.writeBool(forwarding)
            }
        }
        #expect(try state.bind(contents(host, [1], true)).get().isForwarding)
        #expect(try state.bind(contents(host, [1], true)).get().sessionID == [1]) // duplicate: accepted
        #expect(state.bindings.count == 1)
        #expect(try state.bind(contents(TestHostKey(), [1], true)) == .failure(.sessionIDBoundToDifferentKey))
        for index in 2...16 { _ = try state.bind(contents(host, [UInt8(index)], true)).get() }
        #expect(state.bindings.count == 16)
        #expect(try state.bind(contents(host, [17], true)) == .failure(.tooManyBindings))

        var auth = SessionBindingState()
        _ = try auth.bind(contents(host, [1], false)).get()
        #expect(try auth.bind(contents(host, [1], false)) == .failure(.alreadyBoundForAuthentication))
        #expect(try auth.bind(contents(host, [2], true)) == .failure(.alreadyBoundForAuthentication))
        #expect(try auth.bind(contents(host, [UInt8](repeating: 1, count: 129), false)) == .failure(.invalidSessionID))
    }

    /// Security review of #62, Low 2: a client that keeps sending refused bindings (each may
    /// cost a signature verification) is cut off after a few; the refusal itself is answered.
    @Test func repeatedRefusedBindingsCloseTheConnection() async throws {
        var (connection, _) = makeConnection([], approver: RecordingApprover(.allow))
        let host = TestHostKey()
        let refused = bind(host, forwarding: false, signature: TestHostKey().sign(sessionID))
        for _ in 0..<AgentLimits.maximumRefusedBindings {
            let (replies, close) = await connection.send(refused)
            #expect(replies == [.extensionFailure])
            #expect(close == nil)
        }
        let (replies, close) = await connection.send(refused)
        #expect(replies == [.extensionFailure])
        #expect(close == .tooManyRefusedBindings)
    }

    /// Low 2: an RSA public exponent above 2^32 is refused, so a host key cannot make each
    /// verification a huge modular exponentiation.
    @Test func anRSAExponentAboveTwoToThe32IsRefused() throws {
        let modulus = [0xC1] + [UInt8](repeating: 0x5A, count: 254) + [0x01]
        func blob(exponent: [UInt8]) -> [UInt8] {
            SSHWireWriter.build {
                $0.writeString("ssh-rsa")
                $0.writeMPInt(unsigned: exponent)
                $0.writeMPInt(unsigned: modulus)
            }
        }
        #expect((try? SSHPublicKey(blob: blob(exponent: [0x01, 0x00, 0x01]))) != nil)
        #expect((try? SSHPublicKey(blob: blob(exponent: [0xFF, 0xFF, 0xFF, 0xFF]))) != nil)
        #expect((try? SSHPublicKey(blob: blob(exponent: [0x01, 0x00, 0x00, 0x00, 0x01]))) == nil)
        #expect((try? SSHPublicKey(blob: blob(exponent: [0x7F] + [UInt8](repeating: 0xFF, count: 200)))) == nil)
    }

    @Test func malformedBindingCloses() async throws {
        var (connection, _) = makeConnection([], approver: RecordingApprover(.allow))
        let host = TestHostKey()
        let full = bind(host, forwarding: false)
        #expect(await connection.send(Array(full.dropLast())).close != nil)
        var trailing = makeConnection([], approver: RecordingApprover(.allow)).0
        #expect(await trailing.send(full + [0]).close != nil)
    }
}

/// Lists nothing, as when the listing cap is used up, but finds keys for signing.
private final class ListingExhaustedKeySource: AgentKeySource {
    let key: SSHPrivateKey
    let listings = Mutex(0)
    let lookups = Mutex(0)

    init(_ key: SSHPrivateKey) {
        self.key = key
    }

    func identities(for connection: AgentConnectionID) async -> [AgentIdentity] {
        listings.withLock { $0 += 1 }
        return []
    }

    func signingIdentities(for connection: AgentConnectionID) async -> [AgentIdentity] {
        lookups.withLock { $0 += 1 }
        return [AgentIdentity(publicKey: key.publicKey, comment: "lookup")]
    }

    func privateKey(for identity: AgentIdentity, connection: AgentConnectionID) async throws -> SSHPrivateKey { key }
}

@Suite("Signed payload classification")
struct SignedPayloadTests {
    @Test func userauthVariants() throws {
        let (key, other) = try memoryKeys()
        let sid = [UInt8](repeating: 0xAB, count: 32)
        let host = TestHostKey()

        guard case let .userAuthentication(plain) = SignedPayload.classify(Wire.userauth(sessionID: sid, user: "git", key: key.publicKey), signingKey: key.publicKey) else {
            Issue.record("plain userauth not recognised")
            return
        }
        #expect(plain.method == .publicKey && plain.hostKey == nil && plain.sessionID == sid)

        let hostBound = Wire.userauth(sessionID: sid, user: "git", key: key.publicKey, hostKey: host.blob)
        guard case let .userAuthentication(bound) = SignedPayload.classify(hostBound, signingKey: key.publicKey) else {
            Issue.record("host-bound userauth not recognised")
            return
        }
        #expect(bound.method == .publicKeyHostBound)
        #expect(bound.hostKey?.fingerprint == host.publicKey.fingerprint)

        // Not userauth (so only "N bytes"): key mismatch, algorithm of another type, another
        // service, trailing data, empty session id, a user name with control characters.
        let rejected: [[UInt8]] = [
            Wire.userauth(sessionID: sid, user: "git", key: other.publicKey),
            Wire.userauth(sessionID: sid, user: "git", key: key.publicKey, algorithm: "ecdsa-sha2-nistp256"),
            Wire.userauth(sessionID: sid, user: "git", key: key.publicKey) + [0],
            Wire.userauth(sessionID: [], user: "git", key: key.publicKey),
            Wire.userauth(sessionID: sid, user: "git\u{1B}[2J", key: key.publicKey),
            Array(Wire.userauth(sessionID: sid, user: "git", key: key.publicKey).dropLast()),
        ]
        for data in rejected {
            #expect(SignedPayload.classify(data, signingKey: key.publicKey) == .unknown(byteCount: data.count))
        }
        var service = Wire.userauth(sessionID: sid, user: "git", key: key.publicKey)
        let index = service.firstRange(of: Array("ssh-connection".utf8))!.lowerBound
        service[index] = UInt8(ascii: "x")
        #expect(SignedPayload.classify(service, signingKey: key.publicKey) == .unknown(byteCount: service.count))
    }

    @Test func rsaUserauthAcceptsEveryRSAAlgorithmName() throws {
        guard OpenSSHTools.available else { return }
        let key = try TestKeys.key("rsa-2048").publicKey()
        for name in ["rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"] {
            let data = Wire.userauth(sessionID: [1], user: "u", key: key, algorithm: name)
            guard case let .userAuthentication(payload) = SignedPayload.classify(data, signingKey: key) else {
                Issue.record("\(name) not recognised")
                continue
            }
            #expect(payload.algorithm == name)
        }
    }

    @Test func sshsigVariants() throws {
        let (key, _) = try memoryKeys()
        let message = Array("hello".utf8)
        guard case let .sshSignature(sha256) = SignedPayload.classify(Wire.sshsigSignedData(namespace: "file", message: message, hash: "sha256"), signingKey: key.publicKey) else {
            Issue.record("sha256 SSHSIG not recognised")
            return
        }
        #expect(sha256.hashAlgorithm == "sha256")
        #expect(sha256.messageHash == Array(SHA256.hash(data: message)))

        let rejected: [[UInt8]] = [
            Wire.sshsigSignedData(namespace: "", message: message),
            Wire.sshsigSignedData(namespace: "git", message: message) + [0],
            Array("SSHSIG".utf8) + SSHWireWriter.build {
                $0.writeString("git")
                $0.writeString([UInt8]())
                $0.writeString("md5")
                $0.writeString([UInt8](repeating: 0, count: 16))
            },
            Array("SSHSIG".utf8) + SSHWireWriter.build {
                $0.writeString("git")
                $0.writeString([UInt8]())
                $0.writeString("sha512")
                $0.writeString([UInt8](repeating: 0, count: 32)) // wrong length for sha512
            },
            Array("SSHSIF".utf8),
        ]
        for data in rejected {
            #expect(SignedPayload.classify(data, signingKey: key.publicKey) == .unknown(byteCount: data.count))
        }
    }
}
