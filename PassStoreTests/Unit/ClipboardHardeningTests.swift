import AppKit
import Foundation
import Testing
@testable import PassStore

/// Records the options each copy asks for — a pasteboard does not report them back — while the
/// data itself goes to a private, uniquely named pasteboard. Never the system clipboard: these
/// tests run on a Mac somebody is using.
@MainActor
private final class RecordingPasteboard: SecretPasteboard {
    let backing = NSPasteboard.withUniqueName()
    private(set) var preparedOptions: [NSPasteboard.ContentsOptions] = []

    var changeCount: Int { backing.changeCount }

    func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int {
        preparedOptions.append(options)
        return backing.prepareForNewContents(with: options)
    }

    func clearContents() -> Int { backing.clearContents() }

    func setData(_ data: Data?, forType dataType: NSPasteboard.PasteboardType) -> Bool {
        backing.setData(data, forType: dataType)
    }

    func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool {
        backing.setString(string, forType: dataType)
    }

    /// Another app writing to the clipboard after PassStore did.
    func simulateForeignWrite(_ string: String) {
        backing.clearContents()
        backing.setString(string, forType: .string)
    }

    var string: String? { backing.string(forType: .string) }

    isolated deinit {
        backing.releaseGlobally()
    }
}

private func runLoopContains(_ timer: Timer, mode: RunLoop.Mode) -> Bool {
    CFRunLoopContainsTimer(
        CFRunLoopGetMain(),
        unsafeBitCast(timer, to: CFRunLoopTimer.self),
        CFRunLoopMode(mode.rawValue as CFString)
    )
}

/// Menu tracking (the menu bar extra) and modal panels run the main loop in these modes.
private let nonDefaultModes: [RunLoop.Mode] = [.eventTracking, .modalPanel]

@MainActor
struct ClipboardHardeningTests {

    private func makeContainer(_ pasteboard: RecordingPasteboard, label: String = #function) -> AppContainer {
        let defaults = UserDefaults(suiteName: "ClipboardHardening-\(label)-\(UUID().uuidString)")!
        let container = AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore(),
            pasteboard: pasteboard
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        return container
    }

    // MARK: - What a copy puts on the pasteboard

    /// Universal Clipboard ignores the nspasteboard.org markers; only `.currentHostOnly` keeps a
    /// copied secret from turning up on the owner's iPhone, where no auto-clear ever reaches it.
    @Test func aCopyStaysOnThisMacAndIsMarkedConcealedAndTransient() {
        let pasteboard = RecordingPasteboard()
        let settings = AppSettingsStore(defaults: UserDefaults(suiteName: "ClipboardHardening-\(UUID().uuidString)")!)
        let clipboard = ClipboardService(settings: settings, pasteboard: pasteboard)

        clipboard.copy("example-token-value", label: "Token")

        #expect(pasteboard.preparedOptions == [.currentHostOnly])
        let types = pasteboard.backing.types ?? []
        #expect(types.contains(ClipboardService.concealedType))
        #expect(types.contains(ClipboardService.transientType))
        #expect(pasteboard.string == "example-token-value")
        clipboard.resetSessionState()
    }

    /// The auto-clear used `Timer.scheduledTimer`, which only fires in the default mode: with a
    /// menu or a modal panel open the secret stayed on the clipboard past its clear time.
    @Test func theClipboardClearFiresWhileAMenuOrModalPanelIsOpen() throws {
        let pasteboard = RecordingPasteboard()
        let settings = AppSettingsStore(defaults: UserDefaults(suiteName: "ClipboardHardening-\(UUID().uuidString)")!)
        let clipboard = ClipboardService(settings: settings, pasteboard: pasteboard)

        clipboard.copy("example-token-value", label: "Token")
        let timer = try #require(clipboard.timer)
        for mode in [RunLoop.Mode.default] + nonDefaultModes {
            #expect(runLoopContains(timer, mode: mode), "clipboard clear not scheduled in \(mode.rawValue)")
        }
        clipboard.resetSessionState()
    }

    /// The check above can tell the difference: a plain scheduled timer is missing from them.
    @Test func aDefaultModeTimerIsNotRegisteredForMenuTracking() {
        let timer = Timer.scheduledTimer(withTimeInterval: 3_600, repeats: false) { _ in }
        defer { timer.invalidate() }
        #expect(runLoopContains(timer, mode: .default))
        #expect(!runLoopContains(timer, mode: .eventTracking))
    }

    // MARK: - Quitting

    /// The clear timer dies with the process, so a secret copied just before quitting used to
    /// stay on the clipboard indefinitely.
    @Test func quittingClearsASecretPassStoreLeftOnTheClipboard() {
        let pasteboard = RecordingPasteboard()
        let container = makeContainer(pasteboard)

        container.clipboard.copy("example-token-value", label: "Token")
        container.prepareForTermination()

        #expect(pasteboard.string == nil)
        #expect(container.clipboard.lastCopiedDescription.isEmpty)
    }

    /// Whatever the owner copied from another app since is theirs, and quitting leaves it alone.
    @Test func quittingLeavesSomethingCopiedFromAnotherAppAlone() {
        let pasteboard = RecordingPasteboard()
        let container = makeContainer(pasteboard)

        container.clipboard.copy("example-token-value", label: "Token")
        pasteboard.simulateForeignWrite("something else")
        container.prepareForTermination()

        #expect(pasteboard.string == "something else")
    }

    // MARK: - Auto-lock

    /// An open menu bar menu used to hold the vault open past its auto-lock time.
    @Test func theIdleCheckFiresWhileAMenuOrModalPanelIsOpen() throws {
        let container = makeContainer(RecordingPasteboard())
        let timer = try #require(container.sessionManager.timer)
        for mode in [RunLoop.Mode.default] + nonDefaultModes {
            #expect(runLoopContains(timer, mode: mode), "idle check not scheduled in \(mode.rawValue)")
        }
    }

    /// The check compares timestamps rather than counting ticks, so the first check after a stall
    /// locks straight away.
    @Test func anIdleCheckPastTheDeadlineLocksAtOnce() {
        let container = makeContainer(RecordingPasteboard())
        let session = container.sessionManager
        session.touchInteraction()
        let interval = container.settings.autoLockInterval

        session.lockIfIdle(now: .now.advanced(by: .seconds(interval - 30)))
        #expect(session.lockState == .unlocked)

        session.lockIfIdle(now: .now.advanced(by: .seconds(interval + 1)))
        #expect(session.lockState == .locked)
    }

    // MARK: - Menu bar

    private func favourite(_ title: String, fields: [FieldDraft], in viewModel: VaultViewModel) throws -> SecretItemEntity {
        var draft = SecretItemDraft.empty
        draft.title = title
        draft.isFavorite = true
        draft.fieldDrafts = fields
        viewModel.saveItem(draft)
        return try #require(viewModel.items.first { $0.title == title })
    }

    /// The menu used to capture each field's plaintext when it was built. Its rows now carry
    /// only what they show.
    @Test func menuBarRowsHoldNoValues() throws {
        let container = makeContainer(RecordingPasteboard())
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        let item = try favourite("Deploy key", fields: [
            FieldDraft(key: "token", label: "Token", value: "example-token-value", kind: .secret, isSensitive: true, isMasked: true, sortOrder: 0)
        ], in: viewModel)

        let entries = menu.quickFieldEntries(for: item)
        #expect(entries.map(\.label) == ["Token"])
        for entry in entries {
            for child in Mirror(reflecting: entry).children {
                #expect((child.value as? String) != "example-token-value")
            }
        }
    }

    /// A menu left open across a lock could still copy the secret it had captured.
    @Test func aMenuBarCopyAfterALockDoesNothing() throws {
        let pasteboard = RecordingPasteboard()
        let container = makeContainer(pasteboard)
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        let item = try favourite("Deploy key", fields: [
            FieldDraft(key: "token", label: "Token", value: "example-token-value", kind: .secret, isSensitive: true, isMasked: true, sortOrder: 0)
        ], in: viewModel)
        let entry = try #require(menu.quickFieldEntries(for: item).first)

        // Built while unlocked, as the menu is; the click lands after the lock.
        container.sessionManager.lock()
        let changeCount = pasteboard.changeCount
        menu.copy(fieldID: entry.id, fromItemID: item.id)

        #expect(pasteboard.changeCount == changeCount)
        #expect(pasteboard.string == nil)
    }

    @Test func aMenuBarCopyWhileUnlockedCopiesTheValue() throws {
        let pasteboard = RecordingPasteboard()
        let container = makeContainer(pasteboard)
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        let item = try favourite("Deploy key", fields: [
            FieldDraft(key: "token", label: "Token", value: "example-token-value", kind: .secret, isSensitive: true, isMasked: true, sortOrder: 0)
        ], in: viewModel)
        let entry = try #require(menu.quickFieldEntries(for: item).first)

        menu.copy(fieldID: entry.id, fromItemID: item.id)

        #expect(pasteboard.string == "example-token-value")
        #expect(pasteboard.preparedOptions == [.currentHostOnly])
        container.clipboard.resetSessionState()
    }

    /// Going through the id-based path must not lose the one-time-code rule: the digits, never
    /// the seed.
    @Test func aMenuBarCopyOfAOneTimeCodeYieldsTheDigits() throws {
        let pasteboard = RecordingPasteboard()
        let container = makeContainer(pasteboard)
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        let seed = "JBSWY3DPEHPK3PXP"
        let item = try favourite("Console", fields: [
            FieldDraft(key: "twofactor", label: "Two-factor", value: seed, kind: .totp, isSensitive: true, isMasked: true, sortOrder: 0)
        ], in: viewModel)
        let entry = try #require(menu.quickFieldEntries(for: item).first)
        #expect(entry.kind == .totp)

        menu.copy(fieldID: entry.id, fromItemID: item.id)

        let copied = try #require(pasteboard.string)
        #expect(copied != seed)
        #expect(copied.count == 6)
        #expect(copied.allSatisfy { $0.isNumber })
        container.clipboard.resetSessionState()
    }
}
