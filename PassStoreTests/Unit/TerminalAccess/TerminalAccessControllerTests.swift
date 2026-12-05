import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// The flag, the app lifecycle and the lock hooks, end to end through a real socket.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct TerminalAccessControllerTests {
    @MainActor
    final class Fixture {
        let container: AppContainer
        let directory: TemporarySocketDirectory
        let presenter = RecordingPresenter()
        let controller: TerminalAccessController

        init(setup: Result<TerminalAccessSetup, TerminalAccessUnavailable>? = nil) throws {
            let defaults = UserDefaults(suiteName: "PassStoreTerminalAccessTests-\(UUID().uuidString)")!
            container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())
            container.sessionManager.createVaultSynchronously(password: "test-password-1")
            directory = try TemporarySocketDirectory()
            let ownHash = try #require(CodeSigning.ownIdentity().value?.cdhash)
            let resolved = try setup ?? .success(TerminalAccessSetup(socketPath: directory.socketPath, requirement: .developmentCDHash(ownHash)))
            let presenter = self.presenter
            controller = TerminalAccessController(
                settings: container.settings,
                sessionManager: container.sessionManager,
                itemRepository: container.itemRepository,
                clipboard: container.clipboard,
                makeSetup: { resolved },
                makePresenter: { presenter },
                makeAuthenticator: { FakeAuthenticator() },
                describer: FixedDescriber(),
                readSessionState: { SystemSessionState() },
                consent: InMemoryTerminalAccessConsentStore(TerminalAccessConsent(confirmedFeatures: [.terminalAccess]))
            )
            // The container's own lock hook drives the container's controller; this one is
            // driven by the same hook the app installs.
            let previous = container.sessionManager.onLock
            container.sessionManager.onLock = { [weak controller] in
                previous?()
                controller?.vaultDidLock()
            }
        }

        var socketExists: Bool {
            guard let path = try? directory.socketPath.path else { return false }
            var status = stat()
            return lstat(path, &status) == 0
        }

        deinit { directory.remove() }
    }

    @Test func withTheFlagOffThereIsNoSocket() throws {
        let fixture = try Fixture()
        #expect(!fixture.container.settings.terminalAccessEnabled)
        fixture.controller.activate()
        #expect(fixture.controller.status == .off)
        #expect(fixture.controller.server == nil)
        #expect(!fixture.socketExists)
    }

    @Test func theFlagStartsAndStopsTheServer() async throws {
        let fixture = try Fixture()
        fixture.controller.activate()

        fixture.container.settings.terminalAccessEnabled = true
        #expect(await eventually { fixture.controller.server != nil })
        #expect(fixture.controller.status == .listening(path: try fixture.directory.socketPath.path))
        #expect(fixture.socketExists)

        fixture.container.settings.terminalAccessEnabled = false
        #expect(await eventually { fixture.controller.server == nil })
        #expect(fixture.controller.status == .off)
        #expect(!fixture.socketExists)
    }

    @Test func quittingRemovesTheSocket() throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        #expect(fixture.socketExists)
        fixture.controller.shutdown()
        #expect(!fixture.socketExists)
    }

    @Test func anUnsignedBuildWithoutAPinStaysOff() throws {
        let adHoc = CodeIdentity(
            signingIdentifier: "app.makio.PassStore", teamIdentifier: nil, validityError: nil,
            anchor: .adHoc, isPlatformBinary: false, isHardenedRuntime: false, cdhash: nil
        )
        let fixture = try Fixture(setup: TerminalAccessSetupResolver.resolve(
            ownIdentity: .observed(adHoc), developmentPin: nil, sandboxContainerData: "/tmp", developmentSocketDirectory: nil
        ))
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        #expect(fixture.controller.status == .unavailable(TerminalAccessUnavailable.needsSignedBuild.description))
        #expect(fixture.controller.server == nil)
    }

    @Test func resettingSettingsTurnsTerminalAccessOff() async throws {
        let fixture = try Fixture()
        fixture.controller.activate()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.container.settings.terminalAccessAllowsPasswordFallback = false
        #expect(await eventually { fixture.controller.server != nil })

        fixture.container.settings.resetToDefaults()
        #expect(fixture.container.settings.terminalAccessAllowsPasswordFallback)
        #expect(await eventually { fixture.controller.server == nil })
        #expect(!fixture.socketExists)
        // Not part of a backup: it opens a door on this Mac only.
        #expect(!String(describing: fixture.container.settings.makeSettingsSnapshot()).contains("terminalAccess"))
    }

    /// A request waiting for its approval when the vault locks: the prompt goes away, the
    /// connection is closed and the tool hears nothing more.
    @Test func lockingClosesConnectionsAndVoidsPrompts() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        let server = try #require(fixture.controller.server)

        let listing = try TestIPCClient(path: try fixture.directory.socketPath)
        try listing.hello()
        try listing.send(.list(ListRequest()))
        _ = await listing.receive()
        #expect(await listing.receive() == .message(.event(Event(kind: .awaitingApproval))))
        #expect(fixture.presenter.currentApproval != nil)

        fixture.container.sessionManager.lock()

        let rest = await listing.receiveAll()
        #expect(rest.allSatisfy { if case .error = $0 { true } else { false } })
        #expect(fixture.presenter.current == nil)
        #expect(fixture.controller.service?.approvals.pendingApprovalCount == 0)
        #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
    }
}
