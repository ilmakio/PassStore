import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// `VaultAccessService` against a real in-memory vault, with a scripted approval panel, a fake
/// authenticator and hand-fired timers. Nothing here raises a real Touch ID or password prompt.
@MainActor
@Suite(.serialized)
struct VaultAccessServiceTests {
    // Obviously fake values: tests never hold real secrets.
    static let apiKey = "example-api-key-not-real-0001"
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

    static func get(_ item: String, field: String? = nil, environment: String? = "Prod") -> IPCRequest {
        .get(ValueRequest(reference: WireReference(workspace: "api", environment: environment, item: item, field: field)))
    }

    static func run(_ arguments: [String] = ["npm", "start"], variables: [VariableRequest]? = nil) -> IPCRequest {
        .run(RunRequest(
            workspace: "api", environment: "Prod", variables: variables,
            executablePath: "/opt/homebrew/bin/npm", arguments: arguments, workingDirectory: "/Users/example/code/api"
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
        #expect(fixture.auditLog.entries.last?.outcome == .approvedOnce)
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
        #expect(fixture.auditLog.entries.last?.outcome == .denied)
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

    @Test func anAmbiguousReferenceListsItsCandidates() async throws {
        let fixture = try Fixture()

        let response = await fixture.handle(Self.get("Shared", environment: nil))

        guard case let .error(error) = response else {
            Issue.record("expected an error, got \(response)")
            return
        }
        #expect(error.code == .ambiguous)
        #expect(error.exitCode == .ambiguous)
        #expect(error.candidates.count == 2)
        #expect(error.candidates.allSatisfy { $0.hasPrefix("ps://id/") })
        #expect(fixture.presenter.shownCount == 0)
    }

    @Test func anUnknownItemIsNotFound() async throws {
        let fixture = try Fixture()
        let response = await fixture.handle(Self.get("Nope"))
        guard case let .error(error) = response else {
            Issue.record("expected an error, got \(response)")
            return
        }
        #expect(error.code == .notFound)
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
        #expect(fixture.auditLog.entries.allSatisfy { $0.outcome == .remoteDenied })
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
        #expect(fixture.auditLog.entries.last?.outcome == .approvedWindow)
        #expect(fixture.auditLog.entries.last?.window?.opened == false)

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

        _ = await fixture.handle(Self.run(["npm", "run", "deploy"]))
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
        #expect(fixture.auditLog.entries.last?.outcome == .lockedTimeout)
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
        #expect(fixture.auditLog.entries.last?.outcome == .skippedLocked)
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
        #expect(fixture.auditLog.entries.last?.outcome == .cancelled)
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

    @Test func identicalWaitingRequestsShareOnePrompt() async throws {
        let fixture = try Fixture()
        let first = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.presenter.currentApproval != nil })
        let second = Task { await fixture.handle(Self.get("Stripe", field: "apiKey")) }
        #expect(await eventually { fixture.service.approvals.pendingApprovalCount == 2 })
        #expect(fixture.presenter.approvalCount == 1)

        fixture.presenter.currentApproval?.choose(.allowOnce)
        let expected = ServerMessage.value(ValueResult(itemID: fixture.stripeID, fieldKey: "apiKey", value: Self.apiKey))
        #expect(await first.value == expected)
        #expect(await second.value == expected)
        #expect(fixture.authenticator.calls.count == 1)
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

        #expect(response == .scan(ScanResult(findings: [
            ScanFinding(path: "config/settings.py", line: 2, itemID: fixture.stripeID, itemTitle: "Stripe", fieldKey: "apiKey", fieldLabel: "API Key")
        ])))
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

        #expect(fixture.auditLog.entries.count == 4)
        let encoded = String(decoding: try JSONEncoder().encode(fixture.auditLog.entries), as: UTF8.self)
        for secret in [Self.apiKey, Self.databaseURL, Self.seed, "argument-marker-xyz"] {
            #expect(!encoded.contains(secret))
        }
        #expect(encoded.contains(fixture.stripeID.uuidString))
        #expect(encoded.contains("apiKey"))
        #expect(fixture.auditLog.entries[2].targets.argumentsDigest?.hasPrefix("sha256:") == true)
    }
}
