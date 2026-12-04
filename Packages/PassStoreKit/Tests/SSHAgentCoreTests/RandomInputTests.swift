@testable import SSHAgentCore
import Testing

/// Seeded random and mutated inputs against every parser: nothing may crash, and the agent
/// connection never buffers more than one maximum-size message.
@Suite("Random input")
struct RandomInputTests {
    private func randomBytes(_ count: Int, _ generator: inout SplitMix64) -> [UInt8] {
        (0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) }
    }

    /// Mutations of real captured messages: flip, insert, delete, truncate.
    private func mutate(_ bytes: [UInt8], _ generator: inout SplitMix64) -> [UInt8] {
        var result = bytes
        for _ in 0..<Int.random(in: 1...4, using: &generator) {
            guard !result.isEmpty else { break }
            let index = Int.random(in: 0..<result.count, using: &generator)
            switch Int.random(in: 0..<4, using: &generator) {
            case 0: result[index] ^= UInt8.random(in: 1...255, using: &generator)
            case 1: result.insert(UInt8.random(in: 0...255, using: &generator), at: index)
            case 2: result.remove(at: index)
            default: result = Array(result[..<index])
            }
        }
        return result
    }

    @Test func parsersSurviveRandomAndMutatedInput() throws {
        var generator = SplitMix64(seed: 0x5EED_A9E7)
        var corpus: [[UInt8]] = []
        for file in GoldenTrafficTests.files {
            for (request, reply) in try Golden.conversation(file) { corpus += [request, reply] }
        }
        let signingKey = try Golden.manifestKey("ed25519").key
        let userauthData: [UInt8] = try {
            guard case let .sign(sign) = try AgentRequest.parse(try Golden.conversation("ssh-userauth.agent")[2].request) else { return [] }
            return sign.data
        }()
        corpus.append(userauthData)

        var classified = 0
        for round in 0..<100_000 {
            let input: [UInt8] = round % 2 == 0
                ? mutate(corpus[round / 2 % corpus.count], &generator)
                : [UInt8.random(in: 0...29, using: &generator)] + randomBytes(Int.random(in: 0...64, using: &generator), &generator)
            _ = try? AgentRequest.parse(input)
            _ = try? AgentResponse.parse(input)
            _ = try? SSHPublicKey(blob: input)
            _ = try? OpenSSHPrivateKeyParser.parse(binary: OpenSSHPrivateKeyParser.magic + input)
            var bindings = SessionBindingState()
            _ = try? bindings.bind(input)
            if case .userAuthentication = SignedPayload.classify(input, signingKey: signingKey) { classified += 1 }
        }
        // Only the unmodified sample (and the rare harmless mutation) classifies as userauth.
        #expect(classified < 1000)
    }

    @Test func connectionBufferIsBounded() async throws {
        var generator = SplitMix64(seed: 42)
        var connection = AgentConnection(id: AgentConnectionID(1), dispatcher: AgentDispatcher(keys: FakeKeySource([]), approver: RecordingApprover(.deny)))
        for _ in 0..<2000 {
            let chunk = randomBytes(Int.random(in: 1...512, using: &generator), &generator)
            if await connection.receive(chunk).close != nil { break }
        }
        #expect(connection.closeReason != nil) // random lengths are almost all over the limit
    }
}
