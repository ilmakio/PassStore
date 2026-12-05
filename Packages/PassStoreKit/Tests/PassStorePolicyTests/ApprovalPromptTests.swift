import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing

private func prompt(_ request: AccessRequest, from peer: PeerDescription = Peers.terminal(), environment: PolicyEnvironment = .unlocked) throws -> ApprovalPrompt {
    var policy = PolicyEngine(formatter: PeerDescriptionFormatter(homeDirectory: "/Users/example"), clock: ManualClock())
    return try #require(policy.evaluate(request, from: peer, environment: environment).prompt)
}

@Suite("Approval prompt content")
struct ApprovalPromptTests {
    @Test func run() throws {
        let variables = (1...12).map { RunVariable(name: "VAR_\($0)", source: ItemFieldReference(itemID: itemA), origin: .envItem) }
        let value = try prompt(Requests.run(variables: variables))
        #expect(value.headline == "Allow api-server start (/opt/homebrew/bin/api-server) to receive 12 variables from api · Prod?")
        #expect(value.requester.requesterLine == "passstore ← zsh ← login ← Terminal · ttys3 · ~/code/api")
        #expect(value.requester.identityLine == "Signed by developer team ABCDE12345 as app.makio.PassStore.cli.")
        #expect(value.notes == [.environmentReadableBySameUser])
        #expect(value.windowOffer?.label == "Allow for 10 min in this terminal")
        #expect(value.verb == .run)
        guard case let .run(access) = value.subject else { Issue.record("subject"); return }
        #expect(access.variables.map(\.name) == variables.map(\.name))
    }

    @Test func argumentsAreQuotedAndCleaned() throws {
        let value = try prompt(Requests.run(arguments: ["api-server", "run", "a b", "it's", "x\u{202E}gnp.exe", ""], variables: [
            RunVariable(name: "A", source: ItemFieldReference(itemID: itemA), origin: .envItem),
        ]))
        #expect(value.headline == "Allow api-server run 'a b' 'it'\\''s' 'x\u{FFFD}gnp.exe' '' (/opt/homebrew/bin/api-server) to receive 1 variable from api · Prod?")
    }

    @Test func longCommandLinesAreShortened() throws {
        let value = try prompt(Requests.run(arguments: ["api-server"] + Array(repeating: "argument", count: 100)))
        let command = value.headline.dropFirst("Allow ".count).prefix { $0 != "(" }
        #expect(command.count <= 161)
        #expect(command.hasSuffix("… "))
    }

    @Test func values() throws {
        #expect(try prompt(Requests.get).headline == "Give “Password” of “GitHub” to the requester?")
        #expect(try prompt(Requests.copy).headline == "Copy “Password” of “GitHub” to the clipboard?")
        #expect(try prompt(Requests.get).windowOffer == nil)
    }

    @Test func metadataAndScans() throws {
        #expect(try prompt(Requests.list).headline == "Allow listing item names in workspace “Work” · Prod?")
        #expect(try prompt(.list(ListFilter())).headline == "Allow listing item names in all workspaces?")
        #expect(try prompt(.completions(ListFilter(noWorkspace: true, includeArchived: true))).headline
            == "Allow completing item names in items without a workspace, archived included?")
        #expect(try prompt(Requests.list).windowOffer?.label == "Allow for 15 min in this terminal")
        #expect(try prompt(Requests.scanStaged).headline == "Allow checking the staged files of /Users/example/code/api for vault secrets?")
        #expect(try prompt(Requests.scanStaged, from: Peers.ide).windowOffer == nil)
        #expect(try prompt(Requests.scanPaths).headline == "Allow checking files for vault secrets?")
    }

    @Test func ssh() throws {
        let named = try prompt(Requests.sshAuth(), from: Peers.ssh)
        #expect(named.headline == "Sign in as “git” with “GitHub (work)” (SHA256:key1) to host key SHA256:hostkey1 (“github.com”, named by you) · not forwarded?")
        #expect(named.notes.isEmpty)
        #expect(named.requester.requesterLine.hasPrefix("ssh ← zsh"))

        let unnamed = try prompt(Requests.sshAuth(forwarding: .unknown, hostName: nil), from: Peers.ssh)
        #expect(unnamed.headline == "Sign in as “git” with “GitHub (work)” (SHA256:key1) to host key SHA256:hostkey1 (not named yet) · forwarding unknown?")
        #expect(unnamed.notes == [.forwardingUnknown])

        #expect(try prompt(Requests.sshAuth(hostKey: nil), from: Peers.ssh).headline
            == "Sign in as “git” with “GitHub (work)” (SHA256:key1) to an unidentified host · not forwarded?")
        #expect(try prompt(Requests.sshSignature(), from: Peers.ssh).headline
            == "Create a “git” signature (SSHSIG namespace “git”) with “GitHub (work)” (SHA256:key1) · not forwarded?")
        let unrecognized = try prompt(Requests.sshUnrecognized, from: Peers.ssh)
        #expect(unrecognized.headline == "Sign 77 bytes of unrecognised data with “GitHub (work)” (SHA256:key1) · not forwarded?")
        #expect(unrecognized.notes == [.unrecognizedData])
        #expect(unrecognized.windowOffer == nil)
    }

    @Test func requesterControlledTextIsCleaned() throws {
        let request = AccessRequest.sshSign(SSHSignAccess(keyFingerprint: "SHA256:key1", keyItemID: keyItem, keyName: "GitHub (work)",
                                                          purpose: .authentication(user: "git\u{202E}\n", hostKeyFingerprint: nil, hostName: nil), forwarding: .notForwarded))
        #expect(try prompt(request, from: Peers.ssh).headline.contains("“git\u{FFFD}\u{FFFD}”"))
    }

    @Test func notesForUnusualRequesters() throws {
        let adHoc = Peers.make(terminal: .device(0x1000003, name: "ttys003"), ancestors: [
            Peers.ancestor(800, "/bin/zsh", terminal: .device(0x1000003, name: "ttys003"), offset: 1),
            Peers.ancestor(500, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", offset: 5000),
            Peers.launchd,
        ], identity: .observed(CodeIdentity(signingIdentifier: "passstore", teamIdentifier: nil, validityError: nil, anchor: .adHoc,
                                            isPlatformBinary: false, isHardenedRuntime: false, cdhash: Data(count: 20))))
        let value = try prompt(Requests.list, from: adHoc)
        #expect(value.notes == [.requesterNotAttested])
        #expect(value.requester.identityLine == "Ad-hoc signed (no developer identity); claims to be “passstore”.")
    }

    @Test func promptsWhileLockedSayTheyUnlock() throws {
        #expect(try prompt(Requests.get, environment: .locked).requiresUnlock)
        #expect(try !prompt(Requests.get).requiresUnlock)
    }

    @Test func argumentDigestSeparatesArguments() {
        #expect(RunAccess.digest(of: ["a b"]) != RunAccess.digest(of: ["a", "b"]))
        #expect(RunAccess.digest(of: ["ab", ""]) != RunAccess.digest(of: ["a", "b"]))
        #expect(RunAccess.digest(of: []) == "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        // Each argument is a big-endian UInt32 byte length, then its UTF-8 bytes.
        #expect(RunAccess.digest(of: ["a"]) == "sha256:72ff6b02949dad95006c343e3db3150090d3afb49f6bbdb92fdc17607997a85c")
        #expect(RunAccess.digest(of: ["npm", "start"]) == "sha256:6258a6e3c41bd0feec04e6adcc321a618710d9e5ef943b90ba2fd8e4e7800bde")
    }
}

@Suite("Approval queue")
struct ApprovalQueueTests {
    private func prompts() throws -> (ApprovalPrompt, ApprovalPrompt, ApprovalPrompt) {
        var policy = PolicyEngine(clock: ManualClock())
        let first = try #require(policy.evaluate(Requests.get, from: Peers.terminal(), environment: .unlocked).prompt)
        let duplicate = try #require(policy.evaluate(Requests.get, from: Peers.terminal(), environment: .unlocked).prompt)
        let other = try #require(policy.evaluate(Requests.list, from: Peers.terminal(), environment: .unlocked).prompt)
        return (first, duplicate, other)
    }

    /// The default: one prompt per request, even an identical one from the same terminal.
    @Test func identicalRequestsAreNotMergedByDefault() throws {
        let (first, duplicate, _) = try prompts()
        var queue = ApprovalQueue<Int>()
        do { let result = queue.enqueue(first, ticket: 1); #expect(result == .present) }
        do { let result = queue.enqueue(duplicate, ticket: 2); #expect(result == .queued(position: 1)) }
        #expect(queue.completeCurrent().answered == [1])
        #expect(queue.current?.id == duplicate.id)
        #expect(queue.completeCurrent().answered == [2])
    }

    @Test func fifoWithCoalescing() throws {
        let (first, duplicate, other) = try prompts()
        #expect(first.id != duplicate.id)
        #expect(first.coalescingKey == duplicate.coalescingKey)
        var queue = ApprovalQueue<Int>(coalescesIdenticalRequests: true)
        do { let result = queue.enqueue(first, ticket: 1); #expect(result == .present) }
        do { let result = queue.enqueue(other, ticket: 2); #expect(result == .queued(position: 1)) }
        do { let result = queue.enqueue(duplicate, ticket: 3); #expect(result == .joined(first.id)) }
        #expect(queue.count == 2)
        #expect(queue.current?.id == first.id)
        let done = queue.completeCurrent()
        #expect(done.answered == [1, 3])
        #expect(done.next?.id == other.id)
        do { let result = queue.completeCurrent(); #expect(result.answered == [2]) }
        #expect(queue.isEmpty)
        do { let result = queue.completeCurrent(); #expect(result.answered.isEmpty) }
    }

    @Test func sameRequestFromAnotherSessionIsNotCoalesced() throws {
        var policy = PolicyEngine(clock: ManualClock())
        let here = try #require(policy.evaluate(Requests.get, from: Peers.terminal(), environment: .unlocked).prompt)
        let there = try #require(policy.evaluate(Requests.get, from: Peers.terminal(device: 0x1000004), environment: .unlocked).prompt)
        var queue = ApprovalQueue<Int>()
        do { let result = queue.enqueue(here, ticket: 1); #expect(result == .present) }
        do { let result = queue.enqueue(there, ticket: 2); #expect(result == .queued(position: 1)) }
    }

    @Test func withdrawingAndCapacity() throws {
        let (first, duplicate, other) = try prompts()
        var queue = ApprovalQueue<Int>(capacity: 2, coalescesIdenticalRequests: true)
        _ = queue.enqueue(first, ticket: 1)
        _ = queue.enqueue(duplicate, ticket: 2)
        _ = queue.enqueue(other, ticket: 3)
        var policy = PolicyEngine(clock: ManualClock())
        let third = try #require(policy.evaluate(Requests.scanPaths, from: Peers.terminal(), environment: .unlocked).prompt)
        do { let result = queue.enqueue(third, ticket: 4); #expect(result == nil) }
        // One of two waiters leaves: the prompt stays.
        do { let result = queue.withdraw(1); #expect(!result) }
        #expect(queue.current?.id == first.id)
        // The last waiter leaves: the prompt on screen is withdrawn.
        do { let result = queue.withdraw(2); #expect(result) }
        #expect(queue.current?.id == other.id)
        do { let result = queue.withdraw(99); #expect(!result) }
        do { let result = queue.removeAll(); #expect(result == [3]) }
        #expect(queue.isEmpty)
    }
}
