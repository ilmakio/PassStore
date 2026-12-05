import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing

private let goldenDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Golden")
private let recording = ProcessInfo.processInfo.environment["PASSSTOREKIT_RECORD_GOLDENS"] != nil
private let time = Date(timeIntervalSince1970: 1_800_000_123.456)

private func encode(_ entry: AccessLogEntry) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(entry)
}

private func decode(_ json: String) throws -> AccessLogEntry {
    try JSONDecoder().decode(AccessLogEntry.self, from: Data(json.utf8))
}

/// Entries built the way the server will build them, from real engine decisions.
enum LogSamples {
    static func entries() throws -> [(String, AccessLogEntry)] {
        var policy = PolicyEngine(clock: ManualClock())
        var result: [(String, AccessLogEntry)] = []

        let run = Requests.run(arguments: ["api-server", "start", "--token=not-in-the-log"])
        let runPrompt = try #require(policy.evaluate(run, from: Peers.terminal(), environment: .unlocked).prompt)
        let opened = policy.resolve(runPrompt, outcome: .approvedForWindow)
        result.append(("run-window-opened", AccessLogEntry(time: time, request: run, peer: Peers.terminal(), prompt: runPrompt, resolution: opened)))
        let covered = policy.evaluate(run, from: Peers.terminal(), environment: .unlocked)
        result.append(("run-window-used", AccessLogEntry(time: time, request: run, peer: Peers.terminal(), decision: covered)))

        let sign = Requests.sshAuth()
        let signPrompt = try #require(policy.evaluate(sign, from: Peers.ssh, environment: .unlocked).prompt)
        result.append(("ssh-denied", AccessLogEntry(time: time, request: sign, peer: Peers.ssh, prompt: signPrompt,
                                                     resolution: policy.resolve(signPrompt, outcome: .denied))))

        let remote = policy.evaluate(Requests.list, from: Peers.remote, environment: .unlocked)
        result.append(("list-remote", AccessLogEntry(time: time, request: Requests.list, peer: Peers.remote, decision: remote)))

        let gone = PeerDescription(
            pid: 4321, pidVersion: 9, euid: 501, executablePath: .notDetermined(.processExited), codeIdentity: .notDetermined(.processExited),
            startTime: .notDetermined(.processExited), terminal: .notDetermined(.processExited), workingDirectory: .notDetermined(.processExited),
            ancestors: [], ancestryEnd: .failed(.processExited)
        )
        let getPrompt = try #require(policy.evaluate(Requests.get, from: Peers.terminal(), environment: .locked).prompt)
        result.append(("get-locked-timeout", AccessLogEntry(time: time, request: Requests.get, peer: gone, prompt: getPrompt,
                                                            resolution: policy.resolve(getPrompt, outcome: .timedOut))))

        let skipped = policy.evaluate(Requests.scanStaged, from: Peers.terminal(), environment: .locked)
        result.append(("scan-skipped-locked", AccessLogEntry(time: time, request: Requests.scanStaged, peer: Peers.terminal(), decision: skipped)))
        return result
    }
}

@Suite("Access log entries")
struct AccessLogEntryTests {
    @Test func goldenEncodings() throws {
        for (name, entry) in try LogSamples.entries() {
            let bytes = try encode(entry)
            let url = goldenDirectory.appendingPathComponent("access-log-\(name).json")
            if recording { try bytes.write(to: url) }
            let golden = try Data(contentsOf: url)
            #expect(bytes == golden, "\(name): encoding changed:\n\(String(decoding: bytes, as: UTF8.self))")
            #expect(try JSONDecoder().decode(AccessLogEntry.self, from: golden) == entry, "\(name)")
        }
    }

    @Test func outcomes() throws {
        let entries = Dictionary(uniqueKeysWithValues: try LogSamples.entries())
        #expect(entries["run-window-opened"]?.outcome == .approvedWindow)
        #expect(entries["run-window-opened"]?.window == .init(id: 1, opened: true))
        #expect(entries["run-window-used"]?.outcome == .approvedWindow)
        #expect(entries["run-window-used"]?.window == .init(id: 1, opened: false))
        #expect(entries["ssh-denied"]?.outcome == .denied)
        #expect(entries["ssh-denied"]?.reason == "user")
        #expect(entries["list-remote"]?.outcome == .remoteDenied)
        #expect(entries["list-remote"]?.reason == "remoteOrigin")
        #expect(entries["get-locked-timeout"]?.outcome == .lockedTimeout)
        #expect(entries["scan-skipped-locked"]?.outcome == .skippedLocked)
    }

    @Test func neverRecordsArgvOrValues() throws {
        for (name, entry) in try LogSamples.entries() {
            let text = String(decoding: try encode(entry), as: UTF8.self)
            #expect(!text.contains("not-in-the-log"), "\(name)")
            #expect(!text.contains("\"start\""), "\(name)")
        }
        let run = try #require(try LogSamples.entries().first { $0.0 == "run-window-opened" }?.1)
        #expect(run.targets.program == "api-server")
        #expect(run.targets.argumentsDigest == RunAccess.digest(of: ["api-server", "start", "--token=not-in-the-log"]))
    }

    @Test func forwardCompatibleDecode() throws {
        let entry = try decode("""
        {"v":2,"time":1800000000000,"verb":"sshAddKey","outcome":"approvedByWatch","newTopLevel":{"x":[1,2]},
         "targets":{"items":[{"item":"3F2504E0-4F89-11D3-9A0C-0305E82C3301","field":"password","weight":3}],"forwarding":"relayed","extra":true},
         "requester":{"pid":12,"signature":"developerTeam","origin":"satellite","future":"yes"}}
        """)
        #expect(entry.version == 2)
        #expect(entry.verb.rawValue == "sshAddKey")
        #expect(entry.outcome.rawValue == "approvedByWatch")
        #expect(entry.targets.items == [ItemFieldReference(itemID: itemA, fieldKey: "password")])
        #expect(entry.targets.forwarding == .unknown)
        #expect(entry.requester.pid == 12)
        #expect(entry.requester.path == nil)
        #expect(entry.requester.ancestors.isEmpty)
        #expect(entry.requester.ancestryEnd == "unknown")
        #expect(entry.requester.origin == "satellite")
        #expect(entry.time == Date(timeIntervalSince1970: 1_800_000_000))

        // The oldest possible shape: no targets, minimal requester.
        let minimal = try decode(#"{"time":0,"verb":"get","outcome":"denied","requester":{}}"#)
        #expect(minimal.version == 1)
        #expect(minimal.targets == AccessLogEntry.Targets())
        #expect(minimal.requester.signature == "unknown")
        #expect(minimal.requester.origin == "undetermined")
    }

    @Test func requiredFieldsAreRequired() {
        for json in [#"{"verb":"get","outcome":"denied","requester":{}}"#, #"{"time":0,"outcome":"denied","requester":{}}"#, #"{"time":0,"verb":"get","outcome":"denied"}"#] {
            #expect(throws: DecodingError.self) { try decode(json) }
        }
    }

    @Test func entriesAreBounded() throws {
        let long = String(repeating: "é", count: 5000)
        let items = (0..<1000).map { _ in ItemFieldReference(itemID: UUID(), fieldKey: long) }
        let entry = AccessLogEntry(
            time: time, verb: AccessVerb(rawValue: long), outcome: AccessOutcome(rawValue: long), reason: long,
            window: .init(id: .max, opened: true),
            targets: AccessLogEntry.Targets(items: items, program: long, argumentsDigest: long, filter: ListFilter(workspace: long, environment: long),
                                            repository: long, keyFingerprint: long, hostKeyFingerprint: long, sshUser: long, namespace: long,
                                            unrecognizedBytes: .max, forwarding: .unknown),
            requester: AccessLogEntry.Requester(pid: .max, path: long, ancestors: Array(repeating: long, count: 50), ancestryEnd: long, terminal: long,
                                                workingDirectory: long, signingIdentifier: long, teamIdentifier: long, signature: long, origin: long)
        )
        #expect(entry.targets.items.count == AccessLogEntry.Bounds.maximumItems)
        #expect(entry.targets.omittedItems == 1000 - AccessLogEntry.Bounds.maximumItems)
        #expect(entry.requester.ancestors.count == AccessLogEntry.Bounds.maximumAncestors)
        #expect(entry.requester.ancestryEnd == "truncated")
        #expect(entry.requester.path!.utf8.count <= AccessLogEntry.Bounds.maximumStringBytes)
        #expect(entry.requester.path!.hasSuffix("…"))
        #expect(entry.verb.rawValue.utf8.count <= 64)
        let encoded = try encode(entry)
        #expect(encoded.count < AccessLogEntry.Bounds.maximumEncodedBytes)

        // A bloated entry from a damaged vault is bounded on decode too.
        let bloated = #"{"time":0,"verb":"get","outcome":"denied","requester":{"path":"\#(long)","ancestors":\#(String(decoding: try JSONEncoder().encode(Array(repeating: long, count: 40)), as: UTF8.self))}}"#
        let decoded = try decode(bloated)
        #expect(decoded.requester.path!.utf8.count <= AccessLogEntry.Bounds.maximumStringBytes)
        #expect(decoded.requester.ancestors.count == AccessLogEntry.Bounds.maximumAncestors)
        #expect(try encode(decoded).count < AccessLogEntry.Bounds.maximumEncodedBytes)
    }

    @Test(arguments: [("abc", 3, "abc"), ("abcd", 3, "…"), ("abcdef", 5, "ab…"), ("ééé", 5, "é…"), ("👍🏽👍🏽", 12, "👍🏽…")])
    func truncationKeepsCharactersWhole(_ value: String, _ limit: Int, _ expected: String) {
        #expect(AccessLogEntryProbe.truncated(value, limit: limit) == expected)
    }
}

/// Reaches the internal truncation through its observable effect: a reason of `limit` bytes.
enum AccessLogEntryProbe {
    static func truncated(_ value: String, limit: Int) -> String {
        // Pad so the reason only exceeds the real limit when `value` exceeds `limit`.
        let padding = String(repeating: "x", count: AccessLogEntry.Bounds.maximumStringBytes - limit)
        let entry = AccessLogEntry(time: Date(), verb: .get, outcome: .denied, reason: padding + value, targets: .init(),
                                   requester: .init(pid: 1, path: nil, ancestors: [], ancestryEnd: "", terminal: nil, workingDirectory: nil,
                                                    signingIdentifier: nil, teamIdentifier: nil, signature: "", origin: ""))
        return String(entry.reason!.dropFirst(padding.count))
    }
}
