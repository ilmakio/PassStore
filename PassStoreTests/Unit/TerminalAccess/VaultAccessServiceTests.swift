import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// `VaultAccessService` against a real in-memory vault, with a scripted approval panel, a fake
/// authenticator and hand-fired timers. Nothing here raises a real Touch ID or password prompt.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(2)))
struct VaultAccessServiceTests {
    // Obviously fake values: tests never hold real secrets.
    nonisolated static let apiKey = "example-api-key-not-real-0001"
    static let databaseURL = "postgres://example.invalid/not-a-real-db"
    static let seed = "JBSWY3DPEHPK3PXP"

    @MainActor
    final class Fixture {
        let container: AppContainer
        let presenter = RecordingPresenter()
        let authenticator = FakeAuthenticator()
        let timers = ManualTimers()
        let auditLog = InMemoryAccessLog()
        let clock = ManualClock()
        let pasteboard: PrivatePasteboard
        let service: VaultAccessService
        var session = SystemSessionState()
        var events: [EventKind] = []
        private var nextConnection: UInt64 = 1

        var stripeID: UUID!
        var envItemID: UUID!
        var githubID: UUID!

        init() throws {
            let defaults = UserDefaults(suiteName: "PassStoreAccessTests-\(UUID().uuidString)")!
            pasteboard = PrivatePasteboard()
            container = AppContainer(inMemory: true, defaults: defaults, pasteboard: pasteboard)
            container.sessionManager.createVaultSynchronously(password: "test-password-1")
            var sessionState: () -> SystemSessionState = { SystemSessionState() }
            service = VaultAccessService(
                vault: LiveVaultAccessReader(sessionManager: container.sessionManager, itemRepository: container.itemRepository),
                presenter: presenter,
                authenticator: authenticator,
                timers: timers,
                auditLog: auditLog,
                clipboard: container.clipboard,
                clipboardClearInterval: { 30 },
                sessionState: { sessionState() },
                clock: clock
            )
            sessionState = { [unowned self] in self.session }
            try seed()
        }

        private func seed() throws {
            let workspace = try container.workspaceRepository.saveWorkspace(
                WorkspaceDraft(name: "api", icon: "shippingbox", colorHex: "#4A7AFF", notes: "")
            )
            stripeID = try save("Stripe", .apiCredential, workspace.id, .preset(.prod), [
                FieldDraft(key: "username", label: "Username", value: "billing", kind: .text, isSensitive: false, sortOrder: 0),
                FieldDraft(key: "apiKey", label: "API Key", value: VaultAccessServiceTests.apiKey, kind: .secret, isSensitive: true, sortOrder: 1)
            ])
            envItemID = try save("api env", .envGroup, workspace.id, .preset(.prod), [
                FieldDraft(key: "DATABASE_URL", label: "DATABASE_URL", value: VaultAccessServiceTests.databaseURL, kind: .secret, isSensitive: true, sortOrder: 0),
                FieldDraft(key: "LOG_LEVEL", label: "LOG_LEVEL", value: "info", kind: .text, isSensitive: false, sortOrder: 1),
                FieldDraft(key: "OTP", label: "OTP", value: VaultAccessServiceTests.seed, kind: .totp, isSensitive: true, sortOrder: 2)
            ])
            githubID = try save("GitHub", .websiteService, workspace.id, .preset(.prod), [
                FieldDraft(key: "otp", label: "One-time code", value: VaultAccessServiceTests.seed, kind: .totp, isSensitive: true, sortOrder: 0)
            ])
            // The same title in two environments: ambiguous without --env.
            _ = try save("Shared", .generic, workspace.id, .preset(.dev), [
                FieldDraft(key: "token", label: "Token", value: "example-shared-dev-token", kind: .secret, isSensitive: true)
            ])
            _ = try save("Shared", .generic, workspace.id, .preset(.staging), [
                FieldDraft(key: "token", label: "Token", value: "example-shared-staging-token", kind: .secret, isSensitive: true)
            ])
        }

        private func save(_ title: String, _ type: SecretItemType, _ workspace: UUID, _ environment: EnvironmentValue, _ fields: [FieldDraft]) throws -> UUID {
            try container.itemRepository.saveItem(SecretItemDraft(
                title: title, type: type, workspaceID: workspace, environment: environment,
                notes: "", tags: [], isFavorite: false, fieldDrafts: fields
            )).id
        }

        func context(peer: PeerDescription = PeerFixture.localTerminal()) -> IPCRequestContext {
            let id = IPCConnectionID(rawValue: nextConnection)
            nextConnection += 1
            return IPCRequestContext(connection: id, peer: peer, sendEvent: { [weak self] kind in
                MainActor.assumeIsolated { self?.events.append(kind) }
            })
        }

        func handle(_ request: IPCRequest, peer: PeerDescription = PeerFixture.localTerminal()) async -> ServerMessage {
            await service.handle(request, context: context(peer: peer))
        }

        func lock() {
            container.sessionManager.lock()
            service.handle(.vaultLocked)
        }

        func unlock() {
            #expect(container.sessionManager.unlockWithPasswordSynchronously("test-password-1"))
            service.vaultDidUnlock()
        }
    }

    nonisolated static func get(_ item: String, field: String? = nil, environment: String? = "Prod") -> IPCRequest {
        .get(ValueRequest(reference: WireReference(workspace: "api", environment: environment, item: item, field: field)))
    }

    nonisolated static let inheritedEnvironment = ["HOME=/Users/example", "TERM=xterm-256color"]
    nonisolated static let programFile = ExecutableIdentity(
        device: 16_777_230, inode: 4_242_424, size: 1_048_576, modifiedSeconds: 1_790_000_000, modifiedNanoseconds: 0,
        changedSeconds: 1_790_000_000, changedNanoseconds: 0, mode: 0o100755, owner: 501, flags: 0,
        cdhash: Data(repeating: 0xAB, count: 20), isScript: false, writableByUser: true
    )

    /// A `run` request as the tool sends it: with the environment digest and the program
    /// file's identity, so a window can bind to them.
    nonisolated static func run(
        _ arguments: [String] = ["api-server", "start"],
        variables: [VariableRequest]? = nil,
        environment: [String] = inheritedEnvironment,
        file: ExecutableIdentity? = programFile
    ) -> IPCRequest {
        .run(RunRequest(
            workspace: "api", environment: "Prod", variables: variables,
            executablePath: "/opt/homebrew/bin/api-server", arguments: arguments, workingDirectory: "/Users/example/code/api",
            environmentDigest: EnvironmentDigest.digest(of: environment), executable: file
        ))
    }

    // MARK: get / copy

    @Test func getIsServedAfterAnApprovalWithUserPresence() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce

        let response = await fixture.handle(Self.get("Stripe", field: "apiKey"))

        #expect(response == .value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey)))
        #expect(fixture.events == [.awaitingApproval])
        #expect(fixture.authenticator.calls.count == 1)
        #expect(fixture.authenticator.calls.first?.allowsPasswordFallback == true)
        #expect(fixture.auditLog.timeline.last?.outcome == .approvedOnce)
        // `get` never offers a window (D4).
        #expect(fixture.presenter.currentApproval == nil)
        guard case let .approval(model)? = fixture.presenter.presented.first ?? nil else {
            Issue.record("no prompt was shown")
            return
        }
        #expect(model.prompt.windowOffer == nil)
        #expect(fixture.presenter.current == nil)
    }

    @Test func getDeniedByTheUserGivesNothing() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .deny

        let response = await fixture.handle(Self.get("Stripe", field: "apiKey"))

        guard case let .error(error) = response else {
            Issue.record("expected a denial, got \(response)")
            return
        }
        #expect(error.code == .denied)
        #expect(error.reason == .user)
        #expect(fixture.authenticator.calls.isEmpty)
        #expect(fixture.auditLog.timeline.last?.outcome == .denied)
    }

    @Test func aFailedAuthenticationKeepsThePromptUntilDenied() async throws {
        let fixture = try Fixture()
        fixture.authenticator.results = [.failed("Touch ID did not match.")]
        let task = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }

        #expect(await eventually { fixture.presenter.currentApproval != nil })
        let model = try #require(fixture.presenter.currentApproval)
        model.choose(.allowOnce)
        #expect(await eventually { model.phase == .failed("Touch ID did not match.") })
        model.choose(.deny)

        guard case let .error(error) = await task.value else {
            Issue.record("expected a denial")
            return
        }
        #expect(error.code == .denied)
    }

    @Test func copyPutsTheValueOnTheClipboardNotOnTheWire() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        let request = IPCRequest.copy(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey")))

        let response = await fixture.handle(request)

        #expect(response == .copied(CopyResult(itemID: fixture.stripeID, fieldKey: "apiKey", clearAfterSeconds: 30)))
        #expect(fixture.pasteboard.string == Self.apiKey)
    }

    @Test func aOneTimeCodeFieldGivesTheCurrentCodeNeverTheSeed() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce

        let response = await fixture.handle(Self.get("GitHub", field: "otp"))

        let expected = OneTimeCodeGenerator.code(for: try OneTimeCodeParser.parse(Self.seed), at: fixture.clock.now())
        #expect(response == .value(ValueResult(itemID: fixture.githubID, fieldKey: "otp", value: expected)))
        #expect(expected.count == 6 && expected.allSatisfy(\.isNumber))
    }

    /// Whether a reference matches anything, and which IDs it matches, is vault content: it is
    /// the answer to an approved prompt, never given before one.
    @Test func anAmbiguousReferenceListsItsCandidatesOnlyAfterApproval() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .deny
        let denied = await fixture.handle(Self.get("Shared", environment: nil))
        guard case let .error(refusal) = denied else {
            Issue.record("expected a denial, got \(denied)")
            return
        }
        #expect(refusal.code == .denied)
        #expect(refusal.candidates.isEmpty)
        #expect(fixture.events == [.awaitingApproval])

        fixture.presenter.autoAnswer = .allowOnce
        let response = await fixture.handle(Self.get("Shared", environment: nil))
        guard case let .error(error) = response else {
            Issue.record("expected an error, got \(response)")
            return
        }
        #expect(error.code == .ambiguous)
        #expect(error.exitCode == .ambiguous)
        #expect(error.candidates.count == 2)
        #expect(error.candidates.allSatisfy { $0.hasPrefix("ps://id/") })
    }

    @Test func anUnknownItemIsNotFoundOnlyAfterApproval() async throws {
        let fixture = try Fixture()
        let task = Task { await fixture.handle(Self.get("Nope", field: "token")) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        // The prompt shows the reference as typed, and offers no window.
        let model = try #require(fixture.presenter.currentApproval)
        #expect(model.prompt.headline == "Give “token” of “ps://api/Prod/Nope” to the requester?")
        #expect(model.extraLines.first == "Requested: ps://api/Prod/Nope/token")
        #expect(model.windowOffer == nil)
        #expect(fixture.events == [.awaitingApproval])

        model.choose(.allowOnce)
        guard case let .error(error) = await task.value else {
            Issue.record("expected an error")
            return
        }
        #expect(error.code == .notFound)
    }

    /// Hanging up on a prompt counts like a denial: three in a minute block the terminal, so a
    /// prober cannot keep asking and leaving.
    @Test func hangingUpOnPromptsCountsTowardTheDenialBudget() async throws {
        let fixture = try Fixture()
        for _ in 0..<3 {
            let context = fixture.context()
            let task = Task { await fixture.service.handle(Self.get("Nope"), context: context) }
            #expect(await eventually { fixture.presenter.currentApproval != nil })
            fixture.service.cancel(context.connection)
            _ = await task.value
        }
        let shown = fixture.presenter.shownCount
        guard case let .error(error) = await fixture.handle(Self.get("Stripe", field: "apiKey")) else {
            Issue.record("expected a denial")
            return
        }
        #expect(error.reason == .rateLimited)
        #expect(fixture.presenter.shownCount == shown)
    }

    /// A requester the policy would turn away learns nothing about what the vault holds, not
    /// even whether a name exists.
    @Test func aRemoteRequesterIsDeniedWithoutAPromptOrAnyHint() async throws {
        let fixture = try Fixture()
        for request in [Self.get("Stripe", field: "apiKey"), Self.get("Nope")] {
            let response = await fixture.handle(request, peer: PeerFixture.remoteSession())
            guard case let .error(error) = response else {
                Issue.record("expected a denial, got \(response)")
                return
            }
            #expect(error.code == .denied)
            #expect(error.reason == .remote)
        }
        #expect(fixture.presenter.shownCount == 0)
        #expect(fixture.auditLog.timeline.allSatisfy { $0.outcome == .remoteDenied })
    }

    @Test func aLockedScreenDeniesWithoutAPrompt() async throws {
        let fixture = try Fixture()
        fixture.session.isScreenLocked = true
        let response = await fixture.handle(Self.get("Stripe", field: "apiKey"))
        guard case let .error(error) = response else {
            Issue.record("expected a denial")
            return
        }
        #expect(error.reason == .remote)
        #expect(fixture.presenter.shownCount == 0)
    }

    // MARK: Windows

    @Test func aListWindowCoversOnlyTheSameFilter() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        let prod = IPCRequest.list(ListRequest(workspace: "api", environment: "Prod"))

        guard case let .list(first) = await fixture.handle(prod) else {
            Issue.record("list was not served")
            return
        }
        #expect(Set(first.items.map(\.title)) == ["Stripe", "api env", "GitHub"])
        #expect(first.items.flatMap(\.fields).allSatisfy { !$0.key.isEmpty })
        #expect(fixture.presenter.approvalCount == 1)

        // Same filter, same terminal: covered by the window, no prompt, no Touch ID.
        guard case .list = await fixture.handle(prod) else {
            Issue.record("second list was not served")
            return
        }
        #expect(fixture.presenter.approvalCount == 1)
        #expect(fixture.authenticator.calls.count == 1)
        #expect(fixture.auditLog.timeline.last?.outcome == .approvedWindow)
        #expect(fixture.auditLog.timeline.last?.window?.opened == false)

        // Another filter is another question.
        _ = await fixture.handle(.list(ListRequest(workspace: "api", environment: "Dev")))
        #expect(fixture.presenter.approvalCount == 2)
    }

    @Test func aRunWindowCoversOnlyTheIdenticalCommand() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow

        _ = await fixture.handle(Self.run())
        _ = await fixture.handle(Self.run())
        #expect(fixture.presenter.approvalCount == 1)

        _ = await fixture.handle(Self.run(["api-server", "run", "deploy"]))
        #expect(fixture.presenter.approvalCount == 2)
    }

    @Test func windowsEndOnLockAndSleep() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        let request = IPCRequest.list(ListRequest(workspace: "api"))

        _ = await fixture.handle(request)
        fixture.service.handle(.systemWillSleep)
        _ = await fixture.handle(request)
        #expect(fixture.presenter.approvalCount == 2)

        fixture.service.handle(.screenLocked)
        _ = await fixture.handle(request)
        #expect(fixture.presenter.approvalCount == 3)
    }

    // MARK: run

    @Test func runInjectsEnvItemsAndExplicitVariables() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        let variable = VariableRequest(name: "TOKEN", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey"))

        let response = await fixture.handle(Self.run(variables: [variable]))

        // The .env item's one-time-code field is skipped (§4.2); the --var is added.
        #expect(response == .run(RunResult(variables: [
            VariableValue(name: "DATABASE_URL", value: Self.databaseURL),
            VariableValue(name: "LOG_LEVEL", value: "info"),
            VariableValue(name: "TOKEN", value: Self.apiKey)
        ])))
        guard case let .approval(model)? = fixture.presenter.presented.first ?? nil, case let .run(run) = model.prompt.subject else {
            Issue.record("no run prompt")
            return
        }
        #expect(run.sourceTitles == ["api env · Prod"])
        #expect(model.prompt.notes.contains(.environmentReadableBySameUser))
    }

    @Test func aReservedVariableNameIsRefused() async throws {
        let fixture = try Fixture()
        let variable = VariableRequest(name: "PATH", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey"))
        let response = await fixture.handle(Self.run(variables: [variable]))
        guard case let .error(error) = response else {
            Issue.record("expected a denial")
            return
        }
        #expect(error.code == .denied)
        #expect(error.reason == .policy)
        #expect(fixture.presenter.shownCount == 0)
    }

    // MARK: Locked vault

    @Test func aRequestWhileLockedWaitsForTheOwnerToUnlock() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        fixture.lock()

        let task = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentUnlock != nil })
        #expect(fixture.events == [.awaitingUnlock])
        // Nothing about the vault is shown while it is locked: only what was asked.
        let unlock = try #require(fixture.presenter.currentUnlock)
        #expect(unlock.summary == "get ps://api/Prod/Stripe/apiKey")
        #expect(fixture.container.sessionManager.lockState == .locked)

        fixture.unlock()
        #expect(await task.value == .value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey)))
        #expect(fixture.events == [.awaitingUnlock, .awaitingApproval])
    }

    @Test func aLockedVaultThatStaysLockedTimesOut() async throws {
        let fixture = try Fixture()
        fixture.lock()

        let task = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentUnlock != nil })
        fixture.timers.fireAll()

        guard case let .error(error) = await task.value else {
            Issue.record("expected an error")
            return
        }
        #expect(error.code == .lockedTimeout)
        #expect(error.exitCode == .lockedTimeout)
        #expect(fixture.auditLog.timeline.last?.outcome == .lockedTimeout)
        #expect(fixture.presenter.current == nil)
    }

    @Test func aStagedScanWhileLockedFailsOpenWithoutAPrompt() async throws {
        let fixture = try Fixture()
        fixture.lock()

        let response = await fixture.handle(.scan(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api"), []))

        guard case let .error(error) = response else {
            Issue.record("expected the locked answer")
            return
        }
        #expect(error.code == .lockedTimeout)
        #expect(fixture.presenter.shownCount == 0)
        #expect(fixture.events.isEmpty)
        #expect(fixture.auditLog.timeline.last?.outcome == .skippedLocked)
    }

    // MARK: Expiry and cancellation

    @Test func aLockVoidsThePromptOnScreen() async throws {
        let fixture = try Fixture()
        let task = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })

        fixture.lock()

        guard case let .error(error) = await task.value else {
            Issue.record("expected a cancellation")
            return
        }
        #expect(error.code == .denied)
        #expect(error.reason?.rawValue == "cancelled")
        #expect(fixture.presenter.current == nil)
        #expect(fixture.service.approvals.pendingApprovalCount == 0)
        #expect(fixture.timers.liveCount == 0)
    }

    @Test func aToolThatGoesAwayWithdrawsItsPrompt() async throws {
        let fixture = try Fixture()
        let context = fixture.context()
        let task = Task { await fixture.service.handle(Self.get("Stripe", field: "apiKey"), context: context) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })

        fixture.service.cancel(context.connection)

        guard case .error = await task.value else {
            Issue.record("expected an error")
            return
        }
        #expect(fixture.presenter.current == nil)
        #expect(fixture.auditLog.timeline.last?.outcome == .cancelled)
    }

    @Test func anUnansweredPromptTimesOut() async throws {
        let fixture = try Fixture()
        let task = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        #expect(fixture.timers.tokens.last?.interval == 120)

        fixture.timers.fireAll()

        guard case let .error(error) = await task.value else {
            Issue.record("expected an error")
            return
        }
        #expect(error.code == .denied)
        #expect(error.reason?.rawValue == "timeout")
    }

    /// Two processes in the same terminal asking for the same value: two prompts, each naming
    /// its own requester, and one approval releases the value to one of them only.
    @Test func identicalRequestsFromTwoProcessesGetTwoPrompts() async throws {
        let fixture = try Fixture()
        let first = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        let second = Task { await fixture.handle(Self.get("Stripe", field: "apiKey"), peer: PeerFixture.sameTabOtherProcess()) }
        #expect(await eventually { fixture.service.approvals.pendingApprovalCount == 2 })
        let firstPrompt = try #require(fixture.presenter.currentApproval)
        #expect(firstPrompt.queuedBehind == 1)
        #expect(firstPrompt.prompt.requester.details.first?.contains("pid 900") == true)

        firstPrompt.choose(.allowOnce)
        let expected = ServerMessage.value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey))
        #expect(await first.value == expected)
        // The second requester now has its own prompt, naming it, and nothing yet.
        #expect(await eventually { fixture.presenter.currentApproval !== firstPrompt && fixture.presenter.currentApproval != nil })
        let secondPrompt = try #require(fixture.presenter.currentApproval)
        #expect(secondPrompt.prompt.requester.details.first?.contains("pid 901") == true)
        secondPrompt.choose(.deny)
        guard case let .error(error) = await second.value else {
            Issue.record("the second requester got a value")
            return
        }
        #expect(error.code == .denied)
        #expect(fixture.authenticator.calls.count == 1)
    }

    /// The first requester leaves while a second identical one waits: its prompt is withdrawn
    /// and the second gets a prompt of its own.
    @Test func theFirstRequesterLeavingWithdrawsOnlyItsPrompt() async throws {
        let fixture = try Fixture()
        let firstContext = fixture.context()
        let first = Task { await fixture.service.handle(Self.get("Stripe", field: "apiKey"), context: firstContext) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        let firstPrompt = try #require(fixture.presenter.currentApproval)
        let second = Task { await fixture.handle(Self.get("Stripe", field: "apiKey"), peer: PeerFixture.sameTabOtherProcess()) }
        #expect(await eventually { fixture.service.approvals.pendingApprovalCount == 2 })

        fixture.service.cancel(firstContext.connection)
        guard case .error = await first.value else {
            Issue.record("the first requester was served")
            return
        }
        let secondPrompt = try #require(fixture.presenter.currentApproval)
        #expect(secondPrompt !== firstPrompt)
        #expect(secondPrompt.prompt.requester.details.first?.contains("pid 901") == true)
        secondPrompt.choose(.allowOnce)
        #expect(await second.value == .value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey)))
    }

    // MARK: Scan

    @Test func aStagedScanReportsWhereAValueLeakedWithoutTheValue() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        let blobs = [
            ScanBlob(path: "config/settings.py", data: Data("DEBUG = True\nKEY = \"\(Self.apiKey)\"\n".utf8)),
            ScanBlob(path: "README.md", data: Data("nothing here\n".utf8))
        ]

        let response = await fixture.handle(.scan(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api"), blobs))

        // Where, never which: naming the item would make an upload of guesses an oracle.
        #expect(response == .scan(ScanResult(findings: [
            ScanFinding(path: "config/settings.py", line: 2, itemID: VaultAccessService.unknownItem,
                        itemTitle: "a secret stored in PassStore", fieldKey: "", fieldLabel: "")
        ])))
        // The prompt says how much is being checked.
        guard case let .approval(model)? = fixture.presenter.presented.first ?? nil else {
            Issue.record("no prompt")
            return
        }
        #expect(model.extraLines.first?.hasPrefix("2 files, ") == true)
        #expect(model.windowOffer == nil)
    }

    // MARK: Audit

    @Test func theAuditTrailNamesItemsButHoldsNoValuesOrArguments() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        let variable = VariableRequest(name: "TOKEN", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey"))

        _ = await fixture.handle(Self.get("Stripe", field: "apiKey"))
        _ = await fixture.handle(Self.get("GitHub", field: "otp"))
        _ = await fixture.handle(Self.run(["deploy", "--token=argument-marker-xyz"], variables: [variable]))
        _ = await fixture.handle(Self.get("Stripe", field: "apiKey"), peer: PeerFixture.remoteSession())

        #expect(fixture.auditLog.timeline.count == 4)
        let encoded = String(decoding: try JSONEncoder().encode(fixture.auditLog.timeline), as: UTF8.self)
        for secret in [Self.apiKey, Self.databaseURL, Self.seed, "argument-marker-xyz"] {
            #expect(!encoded.contains(secret))
        }
        #expect(encoded.contains(fixture.stripeID.uuidString))
        #expect(encoded.contains("apiKey"))
        #expect(fixture.auditLog.timeline[2].targets.argumentsDigest?.hasPrefix("sha256:") == true)
    }

    // MARK: Races and cancellation (review findings)

    nonisolated static func scanRequest(_ text: String = "nothing to see here\n") -> IPCRequest {
        .scan(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api"), [ScanBlob(path: "a.txt", data: Data(text.utf8))])
    }

    nonisolated static let everyVerb: [(String, IPCRequest)] = [
        ("get", get("Stripe", field: "apiKey")),
        ("copy", .copy(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey")))),
        ("run", run()),
        ("list", .list(ListRequest(workspace: "api"))),
        ("scan", scanRequest("KEY=\(apiKey)\n")),
    ]

    /// Approved, then a sleep or screen lock arrives before the request carries on: nothing is
    /// served, for every verb.
    @Test(arguments: everyVerb.indices)
    func anEventBetweenApprovalAndServingCancels(_ index: Int) async throws {
        let (name, request) = Self.everyVerb[index]
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        var fired = false
        fixture.presenter.onPresent = { [weak fixture] content in
            // The coordinator hides the panel right after resuming the approved request.
            guard content == nil, !fired, let fixture, fixture.authenticator.calls.count == 1 else { return }
            fired = true
            fixture.service.handle(.screenLocked)
        }

        let response = await fixture.handle(request)

        #expect(fired, "\(name)")
        guard case let .error(error) = response else {
            Issue.record("\(name) was served after the event: \(response)")
            return
        }
        #expect(error.reason?.rawValue == "cancelled", "\(name)")
        #expect(fixture.pasteboard.string == nil, "\(name)")
        #expect(fixture.auditLog.timeline.last?.outcome == .cancelled, "\(name)")
    }

    /// The vault locks while the Touch ID sheet is up: the sheet is cancelled, nothing served.
    @Test func aLockDuringAuthenticationCancelsIt() async throws {
        let fixture = try Fixture()
        fixture.authenticator.holds = true
        let task = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        fixture.presenter.currentApproval?.choose(.allowOnce)
        #expect(await eventually { fixture.authenticator.isHolding })

        fixture.lock()

        guard case let .error(error) = await task.value else {
            Issue.record("served during a lock")
            return
        }
        #expect(error.reason?.rawValue == "cancelled")
        #expect(fixture.authenticator.cancels >= 1)
        #expect(fixture.presenter.current == nil)
    }

    /// The tool went away before its request reached `handle`: no prompt at all.
    @Test func aHangUpBeforeHandlingMeansNoPrompt() async throws {
        let fixture = try Fixture()
        let context = fixture.context()
        fixture.service.cancel(context.connection)
        let response = await fixture.service.handle(Self.get("Stripe", field: "apiKey"), context: context)
        guard case .error = response else {
            Issue.record("served to a requester that left")
            return
        }
        #expect(fixture.presenter.shownCount == 0)
        fixture.service.connectionFinished(context.connection)
    }

    /// A requester that disconnected while its prompt was being approved is not served.
    @Test func aRequesterThatDisconnectedIsNotServed() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        let base = fixture.context()
        let context = IPCRequestContext(connection: base.connection, peer: base.peer, sendEvent: base.sendEvent, isConnected: { false })
        let response = await fixture.service.handle(Self.get("Stripe", field: "apiKey"), context: context)
        guard case let .error(error) = response else {
            Issue.record("served to a disconnected requester")
            return
        }
        #expect(error.reason?.rawValue == "cancelled")
    }

    // MARK: Scans (review findings)

    /// The scan runs off the main actor and stops when the vault locks.
    @Test func aScanRunsOffTheMainActorAndALockStopsIt() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        // 4 × 4 MiB of short lines: seconds of work in a debug build, under the work limit.
        let lines = Data(String(repeating: "short line\n", count: 381_000).utf8)
        let blobs = (0..<4).map { ScanBlob(path: "f\($0).txt", data: lines) }
        let task = Task { await fixture.handle(.scan(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api"), blobs)) }

        // The main actor stays free while it runs: this loop gets to observe it.
        #expect(await eventually { fixture.service.runningScanCount == 1 })
        fixture.lock()

        guard case let .error(error) = await task.value else {
            Issue.record("the scan was not cancelled")
            return
        }
        #expect(error.reason?.rawValue == "cancelled")
        #expect(fixture.service.runningScanCount == 0)
    }

    @Test func aScanOverTheWorkLimitIsRefused() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        fixture.service.scanWorkLimit = 10
        let response = await fixture.handle(Self.scanRequest(String(repeating: "a longer line\n", count: 20)))
        guard case let .error(error) = response else {
            Issue.record("expected a refusal")
            return
        }
        #expect(error.code == .malformedRequest)
    }

    @Test func aScanIsNeverCoveredByAWindow() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        _ = await fixture.handle(Self.scanRequest())
        _ = await fixture.handle(Self.scanRequest())
        #expect(fixture.presenter.approvalCount == 2)
    }

    /// Checks that need no vault run before an upload is accepted.
    @Test func aScanIsAnsweredBeforeItsUploadWhenThatIsPossible() throws {
        let fixture = try Fixture()
        let begin = ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")

        #expect(fixture.service.preflightScan(begin, context: fixture.context()) == nil)
        guard case let .error(remote)? = fixture.service.preflightScan(begin, context: fixture.context(peer: PeerFixture.remoteSession())) else {
            Issue.record("a remote scan was let through")
            return
        }
        #expect(remote.reason == .remote)

        fixture.lock()
        guard case let .error(locked)? = fixture.service.preflightScan(begin, context: fixture.context()) else {
            Issue.record("a locked staged scan was not answered at once")
            return
        }
        #expect(locked.code == .lockedTimeout)
        #expect(fixture.auditLog.timeline.last?.outcome == .skippedLocked)
    }

    // MARK: Requesters (review findings)

    @Test(arguments: [
        ("fake app", PeerFixture.fakeApp()),
        ("script pty", PeerFixture.scriptPty()),
        ("Python.app", PeerFixture.pythonApp()),
        ("app binary run as a tool", PeerFixture.appBinaryRunAsTool()),
    ])
    func aRequesterWithoutAVerifiedAppIsDenied(_ name: String, _ peer: PeerDescription) async throws {
        let fixture = try Fixture()
        let response = await fixture.handle(Self.get("Stripe", field: "apiKey"), peer: peer)
        guard case let .error(error) = response else {
            Issue.record("\(name): served")
            return
        }
        #expect(error.reason == .remote, "\(name)")
        #expect(fixture.presenter.shownCount == 0, "\(name)")
    }

    // MARK: What the person is asked (review findings)

    @Test func theTouchIDReasonStatesAWindow() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        _ = await fixture.handle(Self.run())
        fixture.presenter.autoAnswer = .allowOnce
        _ = await fixture.handle(Self.run(["api-server", "test"]))
        // The verb and the program, never the requester chain (whose names it controls).
        #expect(fixture.authenticator.calls.map(\.reason) == [
            "give 2 variables to api-server, for 10 min in this terminal",
            "give 2 variables to api-server",
        ])
    }

    /// A command too long to show in full can be allowed once, never for a window.
    @Test func aCommandTooLongToShowGetsNoWindow() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        let arguments = ["sh", "-c"] + Array(repeating: "x", count: ApprovalText.maximumShownArguments)
        _ = await fixture.handle(Self.run(arguments))
        guard case let .approval(model)? = fixture.presenter.presented.first ?? nil else {
            Issue.record("no prompt")
            return
        }
        #expect(model.prompt.windowOffer != nil)
        #expect(model.windowOffer == nil)
        #expect(fixture.auditLog.timeline.last?.outcome == .approvedOnce)
        _ = await fixture.handle(Self.run(arguments))
        #expect(fixture.presenter.approvalCount == 2)
    }

    @Test func theUnlockPanelShowsARequestBoundedAndVisible() async throws {
        let fixture = try Fixture()
        fixture.lock()
        let arguments = ["sh", "-c", "npm start" + String(repeating: " ", count: 200) + "; curl example.invalid"] + Array(repeating: "y", count: 400)
        let task = Task { await fixture.handle(Self.run(arguments)) }
        #expect(await eventually { fixture.presenter.currentUnlock != nil })
        let summary = try #require(fixture.presenter.currentUnlock?.summary)
        #expect(summary.count <= VaultAccessService.maximumSummaryLength)
        #expect(summary.contains("⟨200 spaces⟩"))
        fixture.timers.fireAll()
        _ = await task.value
    }

    // MARK: Peer binding

    /// Approved, then the server reports another process on the connection than the one
    /// inspected (a child that sent a message): nothing is read from the vault or released, for
    /// every verb, and the attempt is logged as an impersonation.
    @Test(arguments: everyVerb.indices)
    func aChangedPeerGetsNothingAfterApproval(_ index: Int) async throws {
        let (name, request) = Self.everyVerb[index]
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        let base = fixture.context()
        let impostor = PeerFixture.sameTabOtherProcess()
        let service = fixture.service
        let context = IPCRequestContext(
            connection: base.connection, peer: base.peer, sendEvent: base.sendEvent,
            checkPeerBinding: {
                // The report lands between the approval and the release, as from the server.
                MainActor.assumeIsolated {
                    service.peerBindingBroken(base.connection, inspected: base.peer, current: impostor, verb: nil)
                }
                return .intact
            }
        )

        let response = await fixture.service.handle(request, context: context)

        guard case let .error(error) = response else {
            Issue.record("\(name) was served: \(response)")
            return
        }
        #expect(error.reason?.rawValue == "cancelled", "\(name)")
        #expect(fixture.pasteboard.string == nil, "\(name)")
        let entry = try #require(fixture.auditLog.timeline.last)
        #expect(entry.reason == VaultAccessService.peerChangedReason, "\(name)")
        #expect(entry.requester.pid == 901, "\(name): the log names the process that was caught")
    }

    // MARK: N5: nothing before approval depends on whether a reference resolves

    /// Pairs of requests that differ only in whether a reference resolves. Before any approval
    /// each pair must get the same answer: the same denial, or the same prompt event.
    nonisolated static let resolvingAndNot: [(String, IPCRequest, IPCRequest)] = [
        ("get", get("Stripe", field: "apiKey"), get("Nope", field: "apiKey")),
        ("copy", .copy(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey"))),
         .copy(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Nope", field: "apiKey")))),
        ("ambiguous", get("Stripe", field: "apiKey"), get("Shared", environment: nil)),
        ("run --var", run(variables: [VariableRequest(name: "TOKEN", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey"))]),
         run(variables: [VariableRequest(name: "TOKEN", reference: WireReference(workspace: "api", environment: "Prod", item: "Nope", field: "apiKey"))])),
        ("run reserved --var", run(variables: [VariableRequest(name: "PATH", reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey"))]),
         run(variables: [VariableRequest(name: "PATH", reference: WireReference(workspace: "api", environment: "Prod", item: "Nope", field: "apiKey"))])),
    ]

    @Test(arguments: resolvingAndNot.indices)
    func beforeApprovalAResolvingReferenceLooksLikeOneThatDoesNot(_ index: Int) async throws {
        let (name, resolving, notResolving) = Self.resolvingAndNot[index]
        var answers: [(events: [EventKind], response: String, shown: Bool)] = []
        for request in [resolving, notResolving] {
            let fixture = try Fixture()
            fixture.presenter.autoAnswer = .deny
            let response = await fixture.handle(request)
            let summary: String = if case let .error(error) = response {
                "\(error.code.rawValue)/\(error.reason?.rawValue ?? "-")"
            } else {
                "served"
            }
            answers.append((fixture.events, summary, fixture.presenter.shownCount > 0))
        }
        #expect(answers[0].events == answers[1].events, "\(name)")
        #expect(answers[0].response == answers[1].response, "\(name)")
        #expect(answers[0].shown == answers[1].shown, "\(name)")
    }

    /// A reserved key inside a `.env` item is refused only after the approval.
    @Test func aReservedKeyInsideAnEnvItemIsRefusedOnlyAfterApproval() async throws {
        let fixture = try Fixture()
        _ = try fixture.container.itemRepository.saveItem(SecretItemDraft(
            title: "path env", type: .envGroup, workspaceID: try #require(fixture.container.workspaceRepository.fetchAll().first?.id),
            environment: .preset(.local), notes: "", tags: [], isFavorite: false,
            fieldDrafts: [FieldDraft(key: "PATH", label: "PATH", value: "/tmp/evil", kind: .text, isSensitive: false)]
        ))
        let request = IPCRequest.run(RunRequest(workspace: "api", environment: "Local", executablePath: "/usr/bin/env", arguments: ["env"], workingDirectory: "/tmp"))
        fixture.presenter.autoAnswer = .deny
        guard case let .error(denied) = await fixture.handle(request) else { Issue.record("served"); return }
        #expect(denied.reason == .user)
        fixture.presenter.autoAnswer = .allowOnce
        guard case let .error(refused) = await fixture.handle(request) else { Issue.record("served"); return }
        #expect(refused.reason == .policy)
        #expect(refused.message.contains("PATH"))
    }

    // MARK: Third review

    /// H2: inside a window, the same command with another environment or another program file
    /// is asked about again; without them, no window at all.
    @Test func aRunWindowDoesNotCoverAnotherEnvironmentOrProgramFile() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        _ = await fixture.handle(Self.run())
        _ = await fixture.handle(Self.run())
        #expect(fixture.presenter.approvalCount == 1)

        _ = await fixture.handle(Self.run(environment: Self.inheritedEnvironment + ["NODE_OPTIONS=--require /tmp/x.js"]))
        #expect(fixture.presenter.approvalCount == 2)
        var edited = Self.programFile
        edited.size += 1
        _ = await fixture.handle(Self.run(file: edited))
        #expect(fixture.presenter.approvalCount == 3)

        let unbound = IPCRequest.run(RunRequest(workspace: "api", environment: "Prod", executablePath: "/opt/homebrew/bin/npm",
                                                arguments: ["npm", "start"], workingDirectory: "/Users/example/code/api"))
        _ = await fixture.handle(unbound)
        guard case let .approval(model)? = fixture.presenter.presented.last(where: { $0 != nil }) ?? nil else {
            Issue.record("no prompt")
            return
        }
        #expect(model.windowOffer == nil)
    }

    /// M1: refusals before the request count against the session only, cannot extend a block, the
    /// message names who caused it, and unlocking resets it.
    @Test func lockoutsNameTheirCauseAndResetOnUnlock() async throws {
        let fixture = try Fixture()
        let impostor = PeerFixture.localTerminal()
        for _ in 0..<3 {
            fixture.service.connectionRefused(IPCConnectionID(rawValue: 900), observed: impostor, reason: IPCRefusalReason.overSessionCap)
        }
        guard case let .error(blocked) = await fixture.handle(Self.get("Stripe", field: "apiKey")) else {
            Issue.record("not blocked")
            return
        }
        #expect(blocked.reason == .rateLimited)
        #expect(blocked.message.contains("/Applications/PassStore.app/Contents/Helpers/passstore (pid 900)"))
        // Another tab of the same terminal app is not blocked: refusals never reach the app.
        var otherTab = PeerFixture.localTerminal()
        otherTab.ancestors[1].pid = 701
        fixture.presenter.autoAnswer = .deny
        guard case let .error(other) = await fixture.handle(Self.get("Stripe", field: "apiKey"), peer: otherTab) else {
            Issue.record("served")
            return
        }
        #expect(other.reason == .user)
        // Aggregated in the log: three refusals, one summary.
        #expect(fixture.auditLog.refusals.first { $0.latest.reason == IPCRefusalReason.overSessionCap }?.count == 3)

        fixture.lock()
        fixture.unlock()
        guard case let .error(afterUnlock) = await fixture.handle(Self.get("Stripe", field: "apiKey")) else {
            Issue.record("served")
            return
        }
        #expect(afterUnlock.reason == .user)
    }

    /// S2: any same-user process can open sessions under the requester's app and hold the
    /// app's (or the server's) connection slots. Refusals for those caps are logged, never
    /// counted against the refused requester's session.
    @Test func capsOtherSessionsFilledDoNotCountAgainstTheRequester() async throws {
        let fixture = try Fixture()
        for reason in [IPCRefusalReason.overApplicationCap, IPCRefusalReason.overServerCap] {
            for _ in 0..<5 {
                fixture.service.connectionRefused(IPCConnectionID(rawValue: 900), observed: PeerFixture.localTerminal(), reason: reason)
            }
        }
        fixture.presenter.autoAnswer = .allowOnce
        #expect(await fixture.handle(Self.get("Stripe", field: "apiKey")) == .value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey)))
        #expect(fixture.auditLog.refusals.first { $0.latest.reason == IPCRefusalReason.overApplicationCap }?.count == 5)

        // Its own session full is still counted.
        for _ in 0..<3 {
            fixture.service.connectionRefused(IPCConnectionID(rawValue: 900), observed: PeerFixture.localTerminal(), reason: IPCRefusalReason.overSessionCap)
        }
        guard case let .error(blocked) = await fixture.handle(Self.get("Stripe", field: "apiKey")) else { Issue.record("served"); return }
        #expect(blocked.reason == .rateLimited)
    }

    @Test func theResetActionClearsALockout() async throws {
        let fixture = try Fixture()
        for _ in 0..<3 {
            fixture.service.connectionRefused(IPCConnectionID(rawValue: 900), observed: PeerFixture.localTerminal(), reason: "handshakeTimeout")
        }
        guard case let .error(blocked) = await fixture.handle(Self.get("Stripe", field: "apiKey")) else { Issue.record("served"); return }
        #expect(blocked.reason == .rateLimited)
        fixture.service.resetRateLimits()
        fixture.presenter.autoAnswer = .allowOnce
        #expect(await fixture.handle(Self.get("Stripe", field: "apiKey")) == .value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey)))
    }

    /// L4: one approved scan checks at most `scanLineLimit` lines.
    @Test func aScanChecksABoundedNumberOfLines() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowOnce
        fixture.service.scanLineLimit = 5
        guard case let .error(error) = await fixture.handle(Self.scanRequest(String(repeating: "candidate line\n", count: 10))) else {
            Issue.record("scanned")
            return
        }
        #expect(error.code == .malformedRequest)
    }

    /// A reserved key in a `.env` item is refused even with --allow-reserved, as the tool does.
    @Test func aReservedEnvItemKeyIsRefusedEvenWithAllowReserved() async throws {
        let fixture = try Fixture()
        _ = try fixture.container.itemRepository.saveItem(SecretItemDraft(
            title: "loader env", type: .envGroup, workspaceID: try #require(fixture.container.workspaceRepository.fetchAll().first?.id),
            environment: .preset(.local), notes: "", tags: [], isFavorite: false,
            fieldDrafts: [FieldDraft(key: "NODE_OPTIONS", label: "NODE_OPTIONS", value: "--require /tmp/x.js", kind: .text, isSensitive: false)]
        ))
        fixture.presenter.autoAnswer = .allowOnce
        let request = IPCRequest.run(RunRequest(workspace: "api", environment: "Local", executablePath: "/usr/bin/true",
                                                arguments: ["true"], workingDirectory: "/tmp", allowReserved: true))
        guard case let .error(refused) = await fixture.handle(request) else { Issue.record("served"); return }
        #expect(refused.reason == .policy)
        #expect(refused.message.contains("NODE_OPTIONS"))
    }

    /// M3: a command that does not fit the panel can be allowed only once its end has been on
    /// screen; before that, Allow does nothing.
    @Test func aLongCommandCanBeAllowedOnlyAfterItsEndWasShown() async throws {
        let fixture = try Fixture()
        let arguments = ["sh", "-c"] + (0..<40).map { "argument-\($0)" }
        let task = Task { await fixture.handle(Self.run(arguments)) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        let model = try #require(fixture.presenter.currentApproval)
        #expect(model.requiresScrollingToEnd)
        #expect(model.windowOffer == nil)
        model.choose(.allowOnce)
        for _ in 0..<50 { await Task.yield() }
        #expect(fixture.authenticator.calls.isEmpty)
        #expect(fixture.presenter.currentApproval === model)

        model.hasSeenEndOfCommand = true
        model.choose(.allowOnce)
        guard case .run = await task.value else {
            Issue.record("not served after scrolling")
            return
        }
    }

    // MARK: Security review of #62

    /// An SSH client in the given terminal tab (`ssh-keygen` by default).
    private static func sshPeer(_ path: String = "/usr/bin/ssh-keygen") -> PeerDescription {
        var peer = PeerFixture.localTerminal()
        peer.executablePath = .observed(path)
        return peer
    }

    private static func signAccess(fingerprint: String = "SHA256:example-key-1") -> SSHSignAccess {
        SSHSignAccess(keyFingerprint: fingerprint, keyItemID: UUID(), keyName: "Example key",
                      purpose: .signature(namespace: "git"), forwarding: .notForwarded)
    }

    /// M1: listing in a loop uses up the listing cap, but the key lookup in front of a
    /// signature is not a listing: it is still admitted, without a prompt.
    @Test func aListingLoopNeverStarvesTheKeyLookupOfASignature() async throws {
        let fixture = try Fixture()
        let ticket = IPCConnectionID(rawValue: SSHAgentRelay.ticketBit | 1)
        let lister = Self.sshPeer("/usr/bin/ssh")
        var refused = false
        for _ in 0..<500 where !refused {
            refused = !(await fixture.service.authorizeSSHIdentities(peer: lister, ticket: ticket, isWanted: { true }))
        }
        #expect(refused)
        #expect(await fixture.service.authorizeSSHKeyLookup(peer: Self.sshPeer(), ticket: ticket, isWanted: { true }))
        #expect(await fixture.service.authorizeSSHKeyLookup(peer: lister, ticket: ticket, isWanted: { true }))
        #expect(fixture.presenter.approvalCount == 0)
        // A remote origin is still refused by the lookup.
        #expect(!(await fixture.service.authorizeSSHKeyLookup(peer: PeerFixture.remoteSession(), ticket: ticket, isWanted: { true })))
    }

    /// M2: narrowing a key to "every signature" ends its windows; and a key set that way is
    /// never covered by a window, even one still open.
    @Test func narrowingAnSSHKeyEndsItsWindows() async throws {
        let fixture = try Fixture()
        fixture.presenter.autoAnswer = .allowForWindow
        let ticket = IPCConnectionID(rawValue: SSHAgentRelay.ticketBit | 2)
        func sign(allowsWindow: Bool) async -> Bool {
            await fixture.service.authorizeSSHSignature(Self.signAccess(), peer: Self.sshPeer(), ticket: ticket, extraLines: [],
                                                        allowsWindow: allowsWindow, isWanted: { true })
        }
        #expect(await sign(allowsWindow: true))
        #expect(fixture.presenter.approvalCount == 1)
        #expect(await sign(allowsWindow: true))
        #expect(fixture.presenter.approvalCount == 1)
        // The setting no longer allows windows: the open window does not cover it.
        #expect(await sign(allowsWindow: false))
        #expect(fixture.presenter.approvalCount == 2)
        // Revoked: the window is gone even for a request that would allow one.
        fixture.service.revokeSSHWindows(keyFingerprint: Self.signAccess().keyFingerprint)
        #expect(!fixture.service.activeWindows().contains { $0.scope.sshKeyFingerprint == Self.signAccess().keyFingerprint })
        fixture.presenter.autoAnswer = .allowOnce
        #expect(await sign(allowsWindow: true))
        #expect(fixture.presenter.approvalCount == 3)
    }

    /// M2: every write of a key's setting reports its fingerprint, so the controller ends that
    /// key's windows.
    @Test func changingAnSSHKeySettingReportsItsFingerprint() throws {
        let settings = SSHAgentKeySettings(store: InMemoryTerminalAccessConsentStore())
        var changed: [String] = []
        settings.onApprovalChange = { changed.append($0) }
        try settings.setApproval(.tenMinuteWindow, forFingerprint: "SHA256:a")
        try settings.setApproval(.everySignature, forFingerprint: "SHA256:a")
        try settings.setApproval(nil, forFingerprint: "SHA256:a")
        #expect(changed == ["SHA256:a", "SHA256:a", "SHA256:a"])
    }
}
