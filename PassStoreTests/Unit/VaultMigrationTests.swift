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
        #expect(again.manager.formatUpgradeOffer == nil)
        #expect(again.manager.lastErrorMessage?.contains("already opened this vault in the PassStore 2 format") == true)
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
