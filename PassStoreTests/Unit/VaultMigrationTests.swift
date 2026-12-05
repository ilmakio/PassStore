import CryptoKit
import Foundation
import Testing
@testable import PassStore

/// The upgrade from format 1 (design §7): when it runs (§7.1), what it writes (§7.2), what the
/// folder looks like after, and what 2.0 does with the folders PassStore 1.4.x can leave (§7.3).
@MainActor
struct VaultMigrationTests {
    typealias V2 = VaultFormatV2
    typealias F = MigrationFixtures

    // MARK: §7.1 When

    @Test func aPasswordUnlockUpgradesAVaultOnlyThisMacWrote() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let original = try #require(F.file("vault.package", in: fileSystem))
        let v1Counter = try F.reference(fileSystem).loadMetadata().writeCounter
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))

        #expect(app.manager.unlockWithPasswordSynchronously(F.password))

        #expect(app.manager.capabilities.format == .format2)
        #expect(app.manager.access == .readWrite)
        #expect(app.manager.formatUpgradeOffer == nil)
        #expect(app.manager.lastErrorMessage == nil)
        #expect(F.titles(app) == ["Alpha", "Beta"])
        #expect(app.manager.hasPreUpgradeCopy)
        // M1: the format 1 package, byte for byte. M4: the stub. M5: no mirror.
        #expect(F.file("vault.package.pre-v2", in: fileSystem) == original)
        let stub = try #require(F.stub(in: fileSystem))
        #expect(F.names(in: fileSystem) == ["vault.v2", "vault.package", "vault.package.pre-v2"])
        // F₂: the vaultID both Macs would derive, generation c₁ + 1, the migration record.
        let header = try F.header(in: fileSystem)
        #expect(header.vaultID == (try V2.vaultID(fromV1Key: try F.formatV1Key(of: original))))
        #expect(stub.vaultID == header.vaultID)
        #expect(header.generation == UInt64(v1Counter) + 1)
        #expect(header.keyEpoch == 1)
        #expect(header.migratedFrom == V2.MigrationRecord(
            v1WriteCounter: UInt64(v1Counter),
            v1PackageDigest: Data(SHA256.hash(data: original)),
            migrationEpoch: 1
        ))
        // A new vault key (decision 3): the format 1 key opens nothing but the pre-v2 copy.
        let opened = try V2Fixtures.openWithPassword(try #require(F.file("vault.v2", in: fileSystem)), password: F.password)
        defer { opened.key.wipe() }
        let v2Key = try opened.key.withUnsafeKeyMaterial { Data($0) }
        #expect(v2Key != (try F.formatV1Key(of: original)))

        // Saving and reopening works, with no alarm.
        try F.save("Gamma", in: app)
        app.manager.lock()
        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(again.manager.pendingVersionDecision == nil)
        #expect(F.titles(again) == ["Alpha", "Beta", "Gamma"])
    }

    @Test func aVaultAnotherCopyOfPassStoreWroteIsOnlyOfferedOnce() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites, install: F.otherMac))
        let defaults = suites.fresh("app")
        let app = F.makeApp(fileSystem, defaults: defaults)

        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.capabilities.format == .format1)
        #expect(app.manager.formatUpgradeOffer == .askOnce)
        #expect(F.file("vault.v2", in: fileSystem) == nil)
        #expect(app.manager.canUpgradeVaultFormat)
        // The gate says where the upgrade is.
        let notice = try #require(app.manager.capabilities.unavailableNotice(for: .keyPairs))
        #expect(notice.title == "Key Pairs Need the New Vault Format")
        #expect(notice.reason.hasSuffix("Upgrade it in Settings › Data."))

        app.manager.declineFormatUpgrade()
        #expect(app.manager.formatUpgradeOffer == nil)
        app.manager.lock()
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.formatUpgradeOffer == nil)
        #expect(app.manager.capabilities.format == .format1)

        // Settings › Data still upgrades it, with the master password.
        await #expect(throws: VaultCryptoError.incorrectPassword) {
            try await app.manager.upgradeVaultFormat(password: "not-the-password")
        }
        #expect(F.file("vault.v2", in: fileSystem) == nil)
        // The wrong password counted as a guess; forget it rather than wait out the delay.
        app.defaults.removeObject(forKey: "security.failedPasswordAttempts")
        app.defaults.removeObject(forKey: "security.lastFailedAttemptAt")
        app.manager.reloadLockoutStateForTests()
        try await app.manager.upgradeVaultFormat(password: F.password)
        #expect(app.manager.capabilities.format == .format2)
        #expect(F.titles(app) == ["Alpha", "Beta"])
        #expect(F.stub(in: fileSystem) != nil)
    }

    @Test func aVaultInAFolderTheOwnerChoseIsAskedAbout() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"), managed: false)
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.formatUpgradeOffer == .askOnce)
        #expect(app.manager.capabilities.format == .format1)
    }

    @Test func withoutTheFlagNothingIsUpgradedOrOffered() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let before = fileSystem.files(in: F.folder)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app", writesV2: false))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.formatUpgradeOffer == nil)
        #expect(!app.manager.canUpgradeVaultFormat)
        #expect(fileSystem.files(in: F.folder) == before)
        let notice = try #require(app.manager.capabilities.unavailableNotice(for: .sharing))
        #expect(!notice.reason.contains("Settings"))
    }

    @Test func touchIDAsksForThePasswordInsteadOfUpgrading() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites)
        let fileSystem = SimulatedVaultFileSystem(volume)
        let keys = InMemoryVaultKeyStore(isBiometricHardwareAvailable: true)
        // Touch ID on in format 1: one password unlock without the flag stores K₁.
        let setup = F.makeApp(fileSystem, defaults: suites.fresh("setup", writesV2: false), keys: keys)
        setup.settings.biometricsEnabled = true
        #expect(setup.manager.unlockWithPasswordSynchronously(F.password))
        setup.manager.lock()
        let defaults = suites.fresh("app", inheriting: setup.defaults)
        let app = F.makeApp(fileSystem, defaults: defaults, keys: keys)

        #expect(await app.manager.unlockWithBiometrics())
        #expect(app.manager.formatUpgradeOffer == .needsPassword)
        #expect(app.manager.capabilities.format == .format1)

        try await app.manager.upgradeVaultFormat(password: F.password)
        #expect(app.manager.capabilities.format == .format2)
        // M6: the format 1 item, which holds K₁, is gone; the new key is stored for Touch ID.
        #expect(throws: (any Error).self) { try keys.readVaultKey(prompt: "") }
        #expect(keys.formatV2KeyCount == 1)
    }

    @Test func aFormatOneCopyOfAVaultThisMacOpenedInFormatTwoIsNotUpgradedByItself() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites)
        let fileSystem = SimulatedVaultFileSystem(volume)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("first"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        app.manager.lock()

        // The format 1 copy is put back in place of the upgraded vault.
        let restored = SimulatedVaultFileSystem(volume)
        let again = F.makeApp(restored, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(again.manager.capabilities.format == .format1)
        // P3 (§5.2): read-only, nothing written, until the owner chooses this version.
        #expect(again.manager.formatUpgradeOffer == .olderCopy)
        #expect(again.manager.access == .olderFormatCopy)
        #expect(VaultFormatUpgradeOffer.olderCopy.message.contains("already opened this vault in the PassStore 2 format"))
        #expect(F.file("vault.v2", in: restored) == nil)
        let untouched = restored.files(in: F.folder)
        #expect(throws: VaultCryptoError.self) { try F.save("Not yet", in: again) }
        #expect(restored.files(in: F.folder) == untouched)

        again.manager.useOlderFormatCopy()
        #expect(again.manager.formatUpgradeOffer == nil)
        #expect(again.manager.access == .readWrite)
        try F.save("Chosen", in: again)
        #expect(F.titles(again) == ["Alpha", "Beta", "Chosen"])
        #expect(F.file("vault.v2", in: restored) == nil)
    }

    // MARK: §7.2 What

    @Test func theUndoCopyOfTheLastImportIsCarriedOver() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites, rollback: true))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.capabilities.format == .format2)
        #expect(F.names(in: fileSystem) == ["vault.v2", "vault.package", "vault.package.pre-v2", "vault.v2.rollback"])
        #expect(app.manager.rollbackCopyDate() != nil)

        try app.manager.restoreRollbackCopy()
        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.titles(again) == ["Alpha"])
    }

    @Test func aMirrorOnlyVaultIsUpgradedAndItsMirrorRemoved() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        // A 1.1.1 vault: only the mirror pair.
        try fileSystem.removeItem(at: F.folder.appendingPathComponent("vault.package"))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.capabilities.format == .format2)
        #expect(F.names(in: fileSystem) == ["vault.v2", "vault.package", "vault.package.pre-v2"])
        // The pre-v2 copy is a package 1.4.x opens.
        let preV2 = SimulatedVaultFileSystem()
        preV2.seed(try #require(F.file("vault.package.pre-v2", in: fileSystem)), at: F.folder.appendingPathComponent("vault.package"))
        let session = try V140Reference.Session(store: F.reference(preV2), password: F.password)
        #expect(Set(session.snapshot.items.map(\.title)) == ["Alpha", "Beta"])
    }

    @Test func anUpgradeRefusesAVaultAnotherMacChangedSinceItWasRead() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites, install: F.otherMac))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        // PassStore 1.4 on another Mac saves meanwhile.
        let other = try V140Reference.Session(store: F.reference(fileSystem), password: F.password)
        try other.save()

        await #expect(throws: VaultCryptoError.vaultChangedElsewhere) {
            try await app.manager.upgradeVaultFormat(password: F.password)
        }
        #expect(app.manager.capabilities.format == .format1)
        #expect(app.manager.hasForeignChange)
        #expect(F.file("vault.v2", in: fileSystem) == nil)
        #expect(F.file("vault.package.pre-v2", in: fileSystem) == nil)
    }

    @Test func twoMacsUpgradingAtOnceKeepTheFirstUpgrade() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites, install: F.otherMac)
        // Mac A upgrades its copy of the folder; its `vault.v2` arrives here before this Mac's M3.
        let elsewhere = SimulatedVaultFileSystem(volume)
        let macA = F.makeApp(elsewhere, defaults: suites.fresh("a"), install: F.otherMac)
        #expect(macA.manager.unlockWithPasswordSynchronously(F.password))
        let upgradedElsewhere = try #require(F.file("vault.v2", in: elsewhere))

        let fileSystem = SimulatedVaultFileSystem(volume)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("b"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.formatUpgradeOffer == .askOnce)
        fileSystem.seed(upgradedElsewhere, at: F.folder.appendingPathComponent("vault.v2"))

        await #expect(throws: VaultCryptoError.vaultUpgradedElsewhere) {
            try await app.manager.upgradeVaultFormat(password: F.password)
        }
        #expect(app.manager.lockState == .locked)
        #expect(F.file("vault.v2", in: fileSystem) == upgradedElsewhere)
        #expect(F.file("vault.v2.rollback.pending", in: fileSystem) == nil)
        // Both Macs derived the same vaultID, and the password opens Mac A's upgrade.
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.capabilities.format == .format2)
        #expect(F.titles(app) == ["Alpha", "Beta"])
        #expect(F.stub(in: fileSystem) != nil)
    }

    // MARK: Decision 7: the pre-upgrade copy

    @Test func thePreUpgradeCopyGoesWithTheFirstPasswordChangeOrFromSettings() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites)
        let fileSystem = SimulatedVaultFileSystem(volume)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        try await app.manager.changeMasterPassword(current: F.password, to: "a-new-master-password")
        #expect(F.file("vault.package.pre-v2", in: fileSystem) == nil)
        #expect(!app.manager.hasPreUpgradeCopy)

        let second = SimulatedVaultFileSystem(volume)
        let other = F.makeApp(second, defaults: suites.fresh("other"))
        #expect(other.manager.unlockWithPasswordSynchronously(F.password))
        #expect(other.manager.hasPreUpgradeCopy)
        try other.manager.removePreUpgradeCopy()
        #expect(!other.manager.hasPreUpgradeCopy)
        #expect(F.file("vault.package.pre-v2", in: second) == nil)
    }

    // MARK: §7.3 and §7.4: what PassStore 1.4.x can leave, and what 2.0 does with it

    @Test func passStore140FindsAnUpgradedVaultAndRefusesIt() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        let reference = F.reference(fileSystem)
        #expect(reference.hasVault())
        #expect(throws: VaultCryptoError.unsupportedVaultVersion) {
            _ = try V140Reference.Session(store: reference, password: F.password)
        }
        #expect(throws: VaultCryptoError.unsupportedVaultVersion) {
            try V140Reference.Session.unlockWithTouchID(store: reference)
        }
        #expect(VaultCryptoError.unsupportedVaultVersion.errorDescription == "This vault was created by a newer PassStore version. Update PassStore before opening it.")
    }

    @Test func keepMyVersionInAnOpenPassStore140IsSetAsideAndReported() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        // PassStore 1.4 had the vault open when 2.0 upgraded it.
        let old = try V140Reference.Session(store: F.reference(fileSystem), password: F.password)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        try F.save("After the upgrade", in: app)
        app.manager.lock()
        let upgraded = try #require(F.file("vault.v2", in: fileSystem))

        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try old.save() }
        #expect(throws: VaultCryptoError.unsupportedVaultVersion) { try old.useOtherVersion() }
        try old.keepMyVersion()
        #expect(F.file("vault.v2", in: fileSystem) == upgraded)
        #expect(F.stub(in: fileSystem) == nil)

        // P4: the package 1.4 wrote is set aside, the stub comes back, and the owner is told.
        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.titles(again) == ["Alpha", "Beta", "After the upgrade"])
        #expect(again.manager.lastErrorMessage?.contains("PassStore 1.x on another Mac saved changes") == true)
        #expect(F.stub(in: fileSystem) != nil)
        let setAside = F.names(in: fileSystem).filter(VaultArtifacts.isSetAsideCopy)
        #expect(setAside.count == 1)
        #expect(F.file("vault.v2", in: fileSystem) == upgraded)
        // The mirror 1.4 wrote with it goes too: the stub is what 1.x reads now.
        #expect(F.file("vault.meta", in: fileSystem) == nil)
    }

    @Test func eraseAndMoveInPassStore140LeaveTheUpgradedVaultAlone() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        app.manager.lock()
        let upgraded = try #require(F.file("vault.v2", in: fileSystem))
        #expect(!V140Reference.formatV1Names.contains("vault.v2"))

        try F.reference(fileSystem).erase()
        #expect(F.file("vault.v2", in: fileSystem) == upgraded)
        #expect(F.file("vault.package", in: fileSystem) == nil)
        // 2.0 opens it and writes the stub again.
        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.stub(in: fileSystem) != nil)
    }

    @Test func restoringTheFormatOneUndoCopyIsNotPossibleAfterTheUpgrade() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites, rollback: true))
        let old = try V140Reference.Session(store: F.reference(fileSystem), password: F.password)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        // M5 removed `vault.rollback`, which 1.4's "Restore previous vault" would write over the stub.
        #expect(throws: (any Error).self) { try old.restoreRollbackCopy() }
        #expect(F.stub(in: fileSystem) != nil)
    }

    // MARK: PR 53 review: what 1.x writes after the upgrade, shared names, Touch ID

    /// The mirror and the rollback copy of a different format 1 vault, as PassStore 1.1.1 (or 1.4
    /// after an erase) leaves them: another K₁, a counter no higher than this vault's.
    private static func anotherFormatOneVault(in suites: F.Suites) throws -> SimulatedVaultFileSystem {
        SimulatedVaultFileSystem(try F.formatV1Vault(in: suites, rollback: true))
    }

    /// The index of the step that commits the upgrade: the exclusive rename onto `vault.v2`.
    private static func isCommit(_ step: SimulatedVaultFileSystem.Step) -> Bool {
        step.kind == .renameExclusively && step.destination?.hasSuffix("/vault.v2") == true
    }

    /// S1: 1.1.1 offers setup once M5 removed the mirror, and the vault created there is a mirror
    /// pair. It is set aside and reported, never removed.
    @Test func aVaultPassStore111CreatesAfterTheUpgradeIsSetAsideNotRemoved() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        app.manager.lock()
        #expect(F.file("vault.meta", in: fileSystem) == nil)

        let other = try Self.anotherFormatOneVault(in: suites)
        let meta = try #require(F.file("vault.meta", in: other))
        let enc = try #require(F.file("vault.enc", in: other))
        fileSystem.seed(meta, at: F.folder.appendingPathComponent("vault.meta"))
        fileSystem.seed(enc, at: F.folder.appendingPathComponent("vault.enc"))

        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(again.manager.capabilities.format == .format2)
        #expect(F.file("vault.meta", in: fileSystem) == nil)
        #expect(again.manager.lastErrorMessage?.contains("PassStore 1.x on another Mac saved changes") == true)
        let names = F.names(in: fileSystem)
        let keptMeta = try #require(names.first { $0.hasPrefix("vault.meta.1x-") })
        let keptEnc = try #require(names.first { $0.hasPrefix("vault.enc.1x-") })
        #expect(VaultArtifacts.isSetAsideCopy(keptMeta) && VaultArtifacts.isSetAsideCopy(keptEnc))
        #expect(F.file(keptMeta, in: fileSystem) == meta)
        #expect(F.file(keptEnc, in: fileSystem) == enc)
        // Idempotent: the next unlock finds nothing more to report.
        again.manager.lock()
        let third = F.makeApp(fileSystem, defaults: suites.fresh("third", inheriting: again.defaults))
        #expect(third.manager.unlockWithPasswordSynchronously(F.password))
        #expect(third.manager.lastErrorMessage == nil)
    }

    /// S1, the rollback copy: one PassStore 1.x took after the upgrade (another key) is set aside.
    @Test func aRollbackCopyPassStore1xTookAfterTheUpgradeIsSetAside() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        app.manager.lock()
        let rollback = try #require(F.file("vault.rollback", in: try Self.anotherFormatOneVault(in: suites)))
        fileSystem.seed(rollback, at: F.folder.appendingPathComponent("vault.rollback"))

        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.file("vault.rollback", in: fileSystem) == nil)
        let kept = try #require(F.names(in: fileSystem).first { $0.hasPrefix("vault.rollback.1x-") })
        #expect(F.file(kept, in: fileSystem) == rollback)
        #expect(again.manager.lastErrorMessage?.contains(kept) == true)
    }

    /// N1: another Mac used Touch ID with format 1; its Keychain item holds K₁, which still opens
    /// the pre-v2 copy. Its first unlock of the upgraded vault removes it, and says so when it
    /// cannot.
    @Test func anotherMacsFormatOneTouchIDItemGoesAtItsFirstUnlockInFormatTwo() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let otherKeys = InMemoryVaultKeyStore(isBiometricHardwareAvailable: true)
        let setup = F.makeApp(fileSystem, defaults: suites.fresh("other-setup", writesV2: false), install: F.otherMac, keys: otherKeys)
        setup.settings.biometricsEnabled = true
        #expect(setup.manager.unlockWithPasswordSynchronously(F.password))
        setup.manager.lock()
        #expect((try? otherKeys.readVaultKey(prompt: "")) != nil)

        // This Mac upgrades (asked first when the other Mac's write is the last one).
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        if app.manager.formatUpgradeOffer == .askOnce { try await app.manager.upgradeVaultFormat(password: F.password) }
        #expect(app.manager.capabilities.format == .format2)

        // The other Mac, now with the flag on: the Keychain refuses twice, then lets go.
        otherKeys.failingVaultKeyDeletions = 2
        let other = F.makeApp(fileSystem, defaults: suites.fresh("other", inheriting: setup.defaults), install: F.otherMac, keys: otherKeys)
        #expect(other.manager.unlockWithPasswordSynchronously(F.password))
        #expect(other.manager.capabilities.format == .format2)
        #expect(other.manager.lastErrorMessage?.contains("Touch ID item of this vault's older format could not be removed") == true)
        #expect((try? otherKeys.readVaultKey(prompt: "")) != nil)
        other.manager.lock()
        #expect(other.manager.unlockWithPasswordSynchronously(F.password))
        #expect(throws: (any Error).self) { try otherKeys.readVaultKey(prompt: "") }
    }

    /// N1, the same Mac: the upgrade died between its commit (M3) and M6. The next unlock
    /// finishes it and removes the format 1 Touch ID item.
    @Test func aCrashBetweenTheCommitAndTouchIDLeavesNoFormatOneItem() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let keys = InMemoryVaultKeyStore(isBiometricHardwareAvailable: true)
        let volume = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let setup = F.makeApp(volume, defaults: suites.fresh("setup", writesV2: false), keys: keys)
        setup.settings.biometricsEnabled = true
        #expect(setup.manager.unlockWithPasswordSynchronously(F.password))
        setup.manager.lock()
        let initial = volume.snapshot
        var k1 = try keys.readVaultKey(prompt: "")
        defer { VaultCryptoService.overwrite(&k1) }

        let dryRun = SimulatedVaultFileSystem(initial)
        #expect(F.makeApp(dryRun, defaults: suites.fresh("dry", inheriting: setup.defaults)).manager.unlockWithPasswordSynchronously(F.password))
        let commit = try #require(dryRun.steps.first(where: Self.isCommit))

        let crashing = SimulatedVaultFileSystem(initial, interruption: .processDeath(afterStep: commit.index))
        let live = suites.fresh("live", inheriting: setup.defaults)
        _ = F.makeApp(crashing, defaults: live, keys: keys).manager.unlockWithPasswordSynchronously(F.password)
        #expect(crashing.hasCrashed)
        // The simulated process goes on after the file system stopped; the real one would not
        // have reached M6. The Keychain is as it was.
        try keys.saveVaultKey(k1, requireBiometrics: true)

        let restarted = SimulatedVaultFileSystem(try #require(crashing.restartedStates.first))
        let app = F.makeApp(restarted, defaults: suites.fresh("restarted", inheriting: live), keys: keys)
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.capabilities.format == .format2)
        #expect(throws: (any Error).self) { try keys.readVaultKey(prompt: "") }
    }

    /// N2: a save of this session while Argon2id runs is not a change elsewhere, and is not lost.
    @Test(.timeLimit(.minutes(3))) func aSaveDuringTheUpgradeStopsItWithoutAConflict() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites, install: F.otherMac))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.formatUpgradeOffer == .askOnce)

        // The upgrade suspends at Argon2id with the session busy; the owner saves meanwhile.
        // `Task.immediate` returns only once the upgrade has reached that suspension, and it cannot
        // go on until this test suspends, so the save lands inside the window every time.
        let upgrade = Task.immediate { try await app.manager.upgradeVaultFormat(password: F.password) }
        #expect(app.manager.isBusy)
        try F.save("Saved meanwhile", in: app)
        await #expect(throws: VaultCryptoError.vaultChangedDuringUpgrade) { try await upgrade.value }

        #expect(!app.manager.hasForeignChange)
        #expect(app.manager.capabilities.format == .format1)
        #expect(F.file("vault.v2", in: fileSystem) == nil)
        #expect(F.titles(app) == ["Alpha", "Beta", "Saved meanwhile"])
        // The next attempt starts from the saved vault.
        try await app.manager.upgradeVaultFormat(password: F.password)
        #expect(app.manager.capabilities.format == .format2)
        #expect(F.titles(app) == ["Alpha", "Beta", "Saved meanwhile"])
    }

    /// N3: the staged rollback name is shared. Losing the race to another Mac must not delete the
    /// copy that Mac staged, and the next unlock puts it in place.
    @Test func anUpgradeThatLosesTheRaceLeavesTheOtherMacsStagedCopy() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites, install: F.otherMac, rollback: true)
        // Mac A upgrades its copy of the folder; its staged copy is taken just before its commit.
        let elsewhere = SimulatedVaultFileSystem(volume)
        var theirPending: Data?
        elsewhere.beforeStep = { [unowned elsewhere] step in
            if Self.isCommit(step) { theirPending = F.file("vault.v2.rollback.pending", in: elsewhere) }
        }
        let macA = F.makeApp(elsewhere, defaults: suites.fresh("a"), install: F.otherMac)
        #expect(macA.manager.unlockWithPasswordSynchronously(F.password))
        elsewhere.beforeStep = nil
        let theirs = try #require(F.file("vault.v2", in: elsewhere))
        let staged = try #require(theirPending)

        // Both of Mac A's files arrive here between this Mac's M2 and its commit.
        let fileSystem = SimulatedVaultFileSystem(volume)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("b"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        fileSystem.beforeStep = { [unowned fileSystem] step in
            guard Self.isCommit(step) else { return }
            fileSystem.seed(theirs, at: F.folder.appendingPathComponent("vault.v2"))
            fileSystem.seed(staged, at: F.folder.appendingPathComponent("vault.v2.rollback.pending"))
        }
        await #expect(throws: VaultCryptoError.vaultUpgradedElsewhere) {
            try await app.manager.upgradeVaultFormat(password: F.password)
        }
        fileSystem.beforeStep = nil
        #expect(F.file("vault.v2.rollback.pending", in: fileSystem) == staged)

        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        let header = try F.header(in: fileSystem)
        #expect(F.file("vault.v2.rollback", in: fileSystem).flatMap { try? V2.Container.parse($0).preamble.keyID } == header.keyID)
        try app.manager.restoreRollbackCopy()
        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.titles(again) == ["Alpha"])
    }

    /// N3: a staged copy under another key that replaced this upgrade's between its commit and
    /// the promotion is not put in place as this vault's undo copy; the upgrade's own is.
    @Test func anUpgradePromotesOnlyItsOwnStagedCopy() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites, rollback: true)
        let elsewhere = SimulatedVaultFileSystem(volume)
        var foreign: Data?
        elsewhere.beforeStep = { [unowned elsewhere] step in
            if Self.isCommit(step) { foreign = F.file("vault.v2.rollback.pending", in: elsewhere) }
        }
        #expect(F.makeApp(elsewhere, defaults: suites.fresh("a")).manager.unlockWithPasswordSynchronously(F.password))
        let staged = try #require(foreign)

        let fileSystem = SimulatedVaultFileSystem(volume)
        var committed = false
        var replaced = false
        fileSystem.beforeStep = { [unowned fileSystem] step in
            if Self.isCommit(step) { committed = true; return }
            guard committed, !replaced else { return }
            replaced = true
            fileSystem.seed(staged, at: F.folder.appendingPathComponent("vault.v2.rollback.pending"))
        }
        let app = F.makeApp(fileSystem, defaults: suites.fresh("b"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        fileSystem.beforeStep = nil
        #expect(replaced)
        #expect(app.manager.capabilities.format == .format2)
        let header = try F.header(in: fileSystem)
        #expect(F.file("vault.v2.rollback", in: fileSystem).flatMap { try? V2.Container.parse($0).preamble.keyID } == header.keyID)
        try app.manager.restoreRollbackCopy()
        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.titles(again) == ["Alpha"])
    }

    /// N3: a format 1 session does not remove another Mac's upgrade in progress (its staged copy,
    /// before its `vault.v2` arrives); an old one is abandoned and goes.
    @Test func aFormatOneUnlockLeavesAFreshStagedCopyAlone() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites).withLiveClock())
        let pending = F.folder.appendingPathComponent("vault.v2.rollback.pending")
        try fileSystem.writeDurably(Data("another Mac's staged copy".utf8), to: pending)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app", writesV2: false))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.file("vault.v2.rollback.pending", in: fileSystem) != nil)
        app.manager.lock()

        let later = SimulatedVaultFileSystem(fileSystem.snapshot.aged(by: 3_600))
        let again = F.makeApp(later, defaults: suites.fresh("again", writesV2: false))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.file("vault.v2.rollback.pending", in: later) == nil)
    }

    /// N4: an upgrade that fails before its commit does not leave the pre-v2 copy behind.
    @Test func aFailedUpgradeLeavesNoPreUpgradeCopy() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let volume = try F.formatV1Vault(in: suites, install: F.otherMac)
        let dryRun = SimulatedVaultFileSystem(volume)
        let probe = F.makeApp(dryRun, defaults: suites.fresh("dry"))
        #expect(probe.manager.unlockWithPasswordSynchronously(F.password))
        try await probe.manager.upgradeVaultFormat(password: F.password)
        let commit = try #require(dryRun.steps.first(where: Self.isCommit))

        let fileSystem = SimulatedVaultFileSystem(volume, interruption: .failure(atStep: commit.index))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        await #expect(throws: (any Error).self) { try await app.manager.upgradeVaultFormat(password: F.password) }
        #expect(app.manager.lockState == .unlocked)
        #expect(app.manager.capabilities.format == .format1)
        #expect(F.file("vault.v2", in: fileSystem) == nil)
        #expect(F.file("vault.package.pre-v2", in: fileSystem) == nil)
        #expect(F.titles(app) == ["Alpha", "Beta"])
    }

    /// N5: a rollback copy no read will ever return (a directory in its place) does not stop every
    /// upgrade: it is dropped, and the owner is told.
    @Test func aRollbackCopyThatCanNeverBeReadDoesNotBlockTheUpgrade() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        try fileSystem.createDirectory(at: F.folder.appendingPathComponent("vault.rollback"), permissions: 0o700)
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        #expect(app.manager.capabilities.format == .format2)
        #expect(app.manager.lastErrorMessage?.contains("could not be carried over") == true)
        #expect(F.titles(app) == ["Alpha", "Beta"])
    }

    /// F3: an interrupted format 1 write (a whole package under K₁) goes at the next unlock in
    /// format 2, not only at the one that finishes an upgrade.
    @Test func anOldFormatOneTemporaryFileGoesAtTheNextUnlock() throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try F.formatV1Vault(in: suites))
        let app = F.makeApp(fileSystem, defaults: suites.fresh("app"))
        #expect(app.manager.unlockWithPasswordSynchronously(F.password))
        app.manager.lock()
        let leftover = ".vault.package.\(UUID().uuidString).tmp"
        fileSystem.seed(try #require(F.file("vault.package.pre-v2", in: fileSystem)), at: F.folder.appendingPathComponent(leftover))

        let again = F.makeApp(fileSystem, defaults: suites.fresh("again", inheriting: app.defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password))
        #expect(F.file(leftover, in: fileSystem) == nil)
    }

    // MARK: F3 (PR 50 review): a build that does not write format 2

    @Test func aFormatTwoVaultOpenedWithoutTheFlagDoesNotAskToUpdatePassStore() {
        let error = VaultCryptoError.vaultIsReadOnly(featureName: "vault format 2", minimumAppVersion: "2.0")
        #expect(error.errorDescription?.contains("update PassStore") == false)
        #expect(error.errorDescription?.contains("PassStore 2 format") == true)
        let newer = VaultCryptoError.vaultIsReadOnly(featureName: "pq-sharing", minimumAppVersion: "2.3")
        #expect(newer.errorDescription?.contains("update PassStore") == true)
        let notice = VaultCapabilities(format: .format2, access: .formatV2WritingOff).unavailableNotice(for: .sharing)
        #expect(notice?.errorDescription?.contains("update PassStore") == false)
    }
}
