import CryptoKit
import Foundation

/// The names of every file a vault folder can hold, in either format.
///
/// One list, used by relocation (what to copy), erase (what to delete) and the "folder already
/// holds vault files" check. A name missing here is a file that a move leaves behind and an erase
/// does not remove.
nonisolated enum VaultArtifacts {
    // Format 1.
    static let package = "vault.package"
    static let mirrorMetadata = "vault.meta"
    static let mirrorEnvelope = "vault.enc"
    static let rollbackPackage = "vault.rollback"
    static let rollbackMirrorMetadata = "vault.meta.rollback"
    static let rollbackMirrorEnvelope = "vault.enc.rollback"

    // Format 2. `vault.package` then holds the stub (`VaultFormatV2.Stub`).
    static let formatV2 = "vault.v2"
    static let formatV2Rollback = "vault.v2.rollback"
    /// The rollback copy staged under a new key; exists only during a rotation or migration.
    static let formatV2RollbackPending = "vault.v2.rollback.pending"
    /// The last format 1 package, kept after an upgrade.
    static let preV2Copy = "vault.package.pre-v2"
    /// `vault.package.1x-<UTC yyyyMMdd-HHmmss>`: a format 1 package written by PassStore 1.x after
    /// the upgrade, moved aside. Never deleted automatically.
    static let setAsidePrefix = "vault.package.1x-"
    /// The infix of every set-aside name: `<format 1 name>.1x-<UTC yyyyMMdd-HHmmss>`. Besides the
    /// package, 1.x can leave a mirror (1.1.1 creates a new vault there once the upgrade removed
    /// the old mirror) or a rollback copy; those are set aside under their own names the same way.
    static let setAsideInfix = ".1x-"
    /// The format 1 names a set-aside copy can carry, longest first so a prefix test is unambiguous.
    static let setAsideBaseNames: [String] = [
        rollbackMirrorMetadata, rollbackMirrorEnvelope, rollbackPackage, package, mirrorMetadata, mirrorEnvelope,
    ]

    /// Every fixed name, in copy order: the files that make up a vault first.
    static let fixedNames: [String] = [
        package,
        mirrorMetadata,
        mirrorEnvelope,
        rollbackPackage,
        rollbackMirrorMetadata,
        rollbackMirrorEnvelope,
        formatV2,
        formatV2Rollback,
        formatV2RollbackPending,
        preV2Copy
    ]

    /// `<format 1 name>.1x-yyyyMMdd-HHmmss`, exactly (`vault.package.1x-…`, `vault.meta.1x-…`, …).
    static func isSetAsideCopy(_ name: String) -> Bool {
        guard let base = setAsideBaseNames.first(where: { name.hasPrefix($0 + setAsideInfix) }) else { return false }
        let stamp = Array(name.utf8.dropFirst(base.utf8.count + setAsideInfix.utf8.count))
        guard stamp.count == 15, stamp[8] == UInt8(ascii: "-") else { return false }
        return stamp.enumerated().allSatisfy { index, byte in
            index == 8 || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
        }
    }

    /// `.vault.*.tmp`: an interrupted write of either format (`.vault.v2.<uuid>.tmp` included).
    static func isTemporaryFile(_ name: String) -> Bool {
        name.hasPrefix(".vault.") && name.hasSuffix(".tmp")
    }

    /// Exactly the name `prepareTemporaryFile` gives a write of a format 2 file (`vault.v2`, its
    /// rollback copy or the staged one): `.<name>.<UUID>.tmp`. The only temporary files a format
    /// 2 session removes by itself.
    static func isFormatV2TemporaryFile(_ name: String) -> Bool {
        temporaryFileBase(name).map { [formatV2, formatV2Rollback, formatV2RollbackPending].contains($0) } ?? false
    }

    /// The same for a write of a format 1 file (`.vault.package.<UUID>.tmp`, …) or of the pre-v2
    /// copy: what an upgraded vault's session removes once old.
    static func isFormatV1TemporaryFile(_ name: String) -> Bool {
        temporaryFileBase(name).map {
            [package, mirrorMetadata, mirrorEnvelope, rollbackPackage, rollbackMirrorMetadata, rollbackMirrorEnvelope, preV2Copy].contains($0)
        } ?? false
    }

    /// `<name>` of `.<name>.<UUID>.tmp`, or nil for any other name.
    private static func temporaryFileBase(_ name: String) -> String? {
        guard name.hasPrefix("."), name.hasSuffix(".tmp") else { return nil }
        let inner = name.dropFirst().dropLast(4)
        guard let dot = inner.lastIndex(of: "."), UUID(uuidString: String(inner[inner.index(after: dot)...])) != nil else {
            return nil
        }
        return String(inner[..<dot])
    }

    /// A vault file of either format, not counting temporary files.
    static func isArtifact(_ name: String) -> Bool {
        fixedNames.contains(name) || isSetAsideCopy(name)
    }

    /// The artifacts among `names`, fixed names in copy order, then set-aside copies sorted.
    static func artifacts(among names: [String]) -> [String] {
        let present = Set(names)
        return fixedNames.filter(present.contains) + names.filter(isSetAsideCopy).sorted()
    }
}

/// A store that can tell what format its folder holds and read a format 2 vault file. Only the
/// file-backed store is one; a store that is not holds format 1 by definition.
protocol FormatV2VaultSource: AnyObject {
    /// Classifies the folder the store points at, keeping the parsed `vault.v2` so the bytes
    /// that were classified are the bytes that get opened.
    func inspectFolder() -> VaultFolderInspection
    /// A classifier for the folder the store points at. A full inspection reads all of
    /// `vault.v2`, so the session runs it off the main actor with this.
    func folderClassifier() -> VaultFolderClassifier
    /// The unauthenticated preamble of `vault.v2`, from its first bytes only, or nil when there
    /// is no readable `vault.v2`. Cheap enough for the lock screen's Touch ID button.
    func formatV2Preamble() -> VaultFormatV2.Preamble?
    /// True when `vault.package` is the stub and `vault.v2` is missing (P5). Reads at most the
    /// stub, so the lock screen can ask.
    func formatV2DataFileIsMissing() -> Bool

    // Writing (design §3). Each write is durable: temporary file, flush, rename, folder flush.

    /// `vault.v2` parsed as far as its header, from its first bytes only: what a save compares
    /// with the version it is based on (S1). Nil when there is no `vault.v2`; throws when there
    /// is one that is not a readable vault file, which is never treated as missing.
    func readFormatV2Header() throws -> VaultFormatV2.Container?
    /// All of `vault.v2`, parsed but not authenticated. Nil when there is none.
    func readFormatV2Container() throws -> VaultFormatV2.Container?
    /// Replaces `vault.v2` (S2, the commit of a save). `creating`: the caller saw no `vault.v2`
    /// (a new vault, "Save It Again"); the rename is exclusive, and a file that appeared since
    /// is not written over (`VaultFileSystemError.destinationExists`).
    func writeFormatV2Vault(_ bytes: Data, creating: Bool) throws
    /// Replaces `vault.package` with the 1.x stub, provided it still holds `expected`, read again
    /// just before the write: a format 1 package that PassStore 1.x wrote meanwhile is never
    /// written over. When `expected` is `.absent` the rename is exclusive as well. Throws
    /// `vaultChangedElsewhere` and writes nothing when the package changed.
    func writeFormatV2Stub(_ bytes: Data, replacing expected: VaultFolderPackageState) throws

    // The rollback copy (design §2.1, §4). Same container, rollback magic, no password slot.

    /// When `vault.v2.rollback` was taken (its header's `savedAt`, unauthenticated), for display
    /// only. Nil when there is none, or it does not parse.
    func formatV2RollbackDate() -> Date?
    /// Writes `vault.v2.rollback`, or the copy staged during a rotation (`pending`).
    func writeFormatV2Rollback(_ bytes: Data, pending: Bool) throws
    /// R5: the staged copy replaces `vault.v2.rollback`, then the folder is flushed.
    func promotePendingFormatV2Rollback() throws
    /// A full flush of the folder. True once everything renamed or removed in it before is
    /// durable, and on a volume that cannot flush a folder at all, where nothing more certain is
    /// coming (as for `writeDurably`); false only when the flush failed. What may only follow a
    /// commit (R5, R7, removing a restored copy) waits for true.
    func synchronizeFormatV2Folder() -> Bool
    func removeFormatV2Rollback(pending: Bool) throws
    /// After `vault.v2` with `header` (authenticated) was opened by a session that writes: what
    /// an interrupted rotation or write left behind (§4 recovery, R7). Needs no key, so it can
    /// run again after any crash with the same result. Best effort.
    func tidyFormatV2Folder(openedWith header: VaultFormatV2.Header)

    // The upgrade from format 1 (design §7, `VaultMigration.swift`).

    /// True while the vault is in the app's own folder rather than one the owner chose (§7.1).
    var isInManagedFolder: Bool { get }
    /// `vault.package` exactly as it is on disk, or nil when there is none.
    func readFormatV1PackageBytes() throws -> Data?
    /// M1: `vault.package.pre-v2`, replaced if a failed upgrade left one.
    func writePreV2Copy(_ bytes: Data) throws
    /// True when `vault.package.pre-v2` is in the folder.
    func hasPreV2Copy() -> Bool
    /// Removes `vault.package.pre-v2` (Settings, or once it opens with a retired password).
    func removePreV2Copy() throws
    /// P4: moves `vault.package` to `vault.package.1x-<stamp>`, provided it still holds
    /// `expected` (a format 1 package or something unrecognisable, never the stub). Exclusive:
    /// a set-aside copy is never written over.
    func setAsideFormatV1Package(expected: VaultFolderPackageState, at date: Date) throws -> VaultSetAsidePackage
    /// M5, at every read-write open of a format 2 vault whose `vault.package` is its stub: the
    /// 1.1.1 mirror and the format 1 rollback copy. Each is removed only when it holds nothing
    /// that is not kept elsewhere: the vault the upgrade was based on (B₁, the pre-v2 copy checked
    /// against `header.migratedFrom`) or a package set aside in this open (`alsoKept`). Anything
    /// else PassStore 1.x wrote since (a vault 1.1.1 created once the mirror was gone, a rollback
    /// copy 1.4 took) is set aside as `<name>.1x-<stamp>` and returned (P4). Files that do not
    /// decode open nowhere and are removed. Also old format 1 temporary files (`.vault.package.*`
    /// interrupted writes). Removals wait for a successful folder flush. Best effort, idempotent.
    func settleFormatV1Leftovers(
        openedWith header: VaultFormatV2.Header,
        alsoKept: [VaultSetAsidePackage],
        at date: Date
    ) -> [VaultSetAsidePackage]
    /// True when `vault.v2.rollback.pending` is a staged copy under `header`'s key. The name is
    /// shared by every Mac that upgrades or rotates the vault: one staged under another key is
    /// another Mac's, and neither promoted nor removed as this session's.
    func pendingFormatV2RollbackIsUnder(_ header: VaultFormatV2.Header) -> Bool
}

nonisolated struct VaultFolderInspection: Sendable {
    let classification: VaultFolderClassification
    /// The parsed `vault.v2` when the classification is `.formatV2`.
    let container: VaultFormatV2.Container?
}

/// What a vault folder holds, from its file names and the unauthenticated parts of its files
/// (design §7.3). Nothing here decrypts or writes. The classification decides which reader opens
/// the folder; every decision about the vault's *contents* waits until a file has been
/// authenticated.
nonisolated enum VaultFolderClassification: Equatable, Sendable {
    /// No vault: setup. `strayArtifacts` are vault files that do not make up a vault on their
    /// own (a lone rollback copy, half of the 1.1.1 mirror, a pre-v2 copy) and must not be
    /// adopted or overwritten by a vault moved in.
    case empty(strayArtifacts: [String])
    /// A format 1 vault. Opened exactly as before format 2 existed.
    case formatV1(VaultFolderV1Layout)
    /// `vault.v2` is present and parses. It is the vault, whatever `vault.package` holds.
    case formatV2(VaultFolderV2State)
    /// `vault.package` is the stub but `vault.v2` is missing (P5): the folder is still syncing,
    /// or the file was lost. Never re-migrated or opened from anything else.
    case formatV2DataMissing(stubVaultID: Data)
    /// `vault.v2` is present but does not parse. An error, and **never** a fall-back to the
    /// format 1 package beside it.
    case formatV2Unreadable(VaultFormatV2Error)
}

nonisolated enum VaultFolderV1Layout: Equatable, Sendable {
    /// `vault.package`, with or without the 1.1.1 mirror beside it.
    case package
    /// Only `vault.meta` + `vault.enc`: a 1.1.1 vault.
    case mirrorOnly
}

nonisolated struct VaultFolderV2State: Equatable, Sendable {
    /// From `vault.v2`'s header, **not authenticated**: enough to find the Touch ID item and the
    /// local record, nothing to base a decision on.
    let vaultID: Data
    let keyEpoch: UInt32
    let keyID: Data
    let package: VaultFolderPackageState
    /// Other files in the folder with the vault magic and the same vaultID: copies a sync service
    /// made of `vault.v2` when two Macs wrote it at once ("vault 2.v2", "vault (conflicted copy).v2").
    /// Offered for review and merge; never opened automatically. Sorted by name.
    let conflictCopies: [String]
    /// A staged rollback copy from an interrupted rotation or migration.
    let hasPendingRollback: Bool
}

/// What `vault.package` holds next to a `vault.v2`.
nonisolated enum VaultFolderPackageState: Equatable, Sendable {
    case absent
    /// The format 2 stub, naming this vaultID (or, if a stub was copied in, another).
    case stub(vaultID: Data)
    /// A format 1 package: either the one this vault was migrated from (the upgrade did not
    /// finish) or one PassStore 1.x wrote after the upgrade (P4). Told apart by comparing the
    /// digest with the authenticated `migratedFrom` record (`resolve(against:)`).
    case formatV1(sha256: Data)
    /// Neither: unreadable, too large or not JSON.
    case unrecognised
}

/// What to do about `vault.package` once `vault.v2` has been authenticated (design §7.3).
nonisolated enum VaultFolderPackageAction: Equatable, Sendable {
    /// The stub for this vault: nothing.
    case none
    /// No stub, or a stub for another vault: write this vault's stub.
    case rewriteStub
    /// The format 1 package this vault was migrated from: finish the upgrade (M4–M5).
    case finishMigration
    /// A format 1 package written after the upgrade, or something unrecognisable: set it aside
    /// and tell the owner (P4).
    case setAsideForeignPackage
}

nonisolated extension VaultFolderPackageState {
    /// Uses the **authenticated** header of the opened `vault.v2`.
    func resolve(against header: VaultFormatV2.Header) -> VaultFolderPackageAction {
        switch self {
        case .absent:
            return .rewriteStub
        case let .stub(vaultID):
            return vaultID == header.vaultID ? .none : .rewriteStub
        case let .formatV1(digest):
            if let migratedFrom = header.migratedFrom, migratedFrom.v1PackageDigest == digest {
                return .finishMigration
            }
            return .setAsideForeignPackage
        case .unrecognised:
            return .setAsideForeignPackage
        }
    }
}

/// Classifies a folder through a `VaultFileSystem`, reading as little as it can: names, the stub
/// (at most 64 KiB), each candidate copy's header (at most 64 KiB each, at most
/// `maximumConflictCandidates` of them), and `vault.v2` itself.
nonisolated struct VaultFolderClassifier {
    /// Upper bound on the files read while looking for conflict copies, so a folder full of
    /// look-alike names cannot make classification read without end.
    static let maximumConflictCandidates = 32
    /// Enough for the prefix, the largest header, the nonce and the tag.
    static let headerProbeLength = VaultFormatV2.prefixLength + VaultFormatV2.headerLengthRange.upperBound
        + VaultFormatV2.nonceLength + VaultFormatV2.tagLength

    let fileSystem: VaultFileSystem
    let directory: URL

    func classify() -> VaultFolderClassification {
        inspect().classification
    }

    func inspect() -> VaultFolderInspection {
        let names = listedNames()
        let present = Set(names)
        let package = present.contains(VaultArtifacts.package) ? readStubIfAny() : nil

        if present.contains(VaultArtifacts.formatV2) {
            let container: VaultFormatV2.Container
            do {
                container = try readVaultContainer()
            } catch let error as VaultFormatV2Error {
                return VaultFolderInspection(classification: .formatV2Unreadable(error), container: nil)
            } catch {
                return VaultFolderInspection(classification: .formatV2Unreadable(.malformed(.truncated)), container: nil)
            }
            guard container.kind == .vault else {
                return VaultFolderInspection(classification: .formatV2Unreadable(.wrongFileKind), container: nil)
            }
            let preamble = container.preamble
            let packageState: VaultFolderPackageState
            if !present.contains(VaultArtifacts.package) {
                packageState = .absent
            } else if let package {
                packageState = .stub(vaultID: package.vaultID)
            } else if let digest = packageDigest() {
                packageState = .formatV1(sha256: digest)
            } else {
                packageState = .unrecognised
            }
            let state = VaultFolderV2State(
                vaultID: preamble.vaultID,
                keyEpoch: preamble.keyEpoch,
                keyID: preamble.keyID,
                package: packageState,
                conflictCopies: conflictCopies(among: names, vaultID: preamble.vaultID),
                hasPendingRollback: present.contains(VaultArtifacts.formatV2RollbackPending)
            )
            return VaultFolderInspection(classification: .formatV2(state), container: container)
        }

        let classification: VaultFolderClassification
        if let package {
            classification = .formatV2DataMissing(stubVaultID: package.vaultID)
        } else if present.contains(VaultArtifacts.package) {
            // The same rule `FileEncryptedVaultStore.hasVault` has always applied to format 1.
            classification = .formatV1(.package)
        } else if present.contains(VaultArtifacts.mirrorMetadata), present.contains(VaultArtifacts.mirrorEnvelope) {
            classification = .formatV1(.mirrorOnly)
        } else {
            classification = .empty(strayArtifacts: VaultArtifacts.artifacts(among: names))
        }
        return VaultFolderInspection(classification: classification, container: nil)
    }

    /// The preamble of `vault.v2` from its first bytes, or nil.
    func probeFormatV2Preamble() -> VaultFormatV2.Preamble? {
        let url = directory.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false)
        guard fileSystem.fileExists(at: url) else { return nil }
        return probeVaultHeader(at: url)
    }

    /// `vault.v2` parsed as far as its header, from its first `headerProbeLength` bytes. Nil
    /// when there is no entry by that name; throws when there is one that is not a readable
    /// vault file (a link, a FIFO, a rollback copy, something truncated or newer), and when the
    /// entry cannot even be looked at (`EIO`, `EACCES`, …): that is never "missing".
    func readFormatV2Header() throws -> VaultFormatV2.Container? {
        let url = directory.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false)
        guard try fileSystem.entryStatus(at: url) != nil else { return nil }
        let data = try fileSystem.readData(at: url, upToCount: Self.headerProbeLength)
        if let container = Self.vaultHeader(fromPrefix: data) { return container }
        // Not the start of a vault file: say why, the way reading all of it would.
        let parsed = try VaultFormatV2.Container.parse(data)
        throw parsed.kind == .vault ? VaultFormatV2Error.malformed(.truncated) : VaultFormatV2Error.wrongFileKind
    }

    /// P5: `vault.package` is the stub and there is no `vault.v2` beside it.
    func dataFileIsMissing() -> Bool {
        let url = directory.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false)
        // Missing only when `lstat` says so; one that fails is not "missing".
        do {
            guard try fileSystem.entryStatus(at: url) == nil else { return false }
        } catch {
            return false
        }
        return readStubIfAny() != nil
    }

    /// What `vault.package` holds right now, read again: the same rules as `inspect()`. A
    /// package that cannot be looked at throws rather than reading as absent.
    func readPackageState() throws -> VaultFolderPackageState {
        let url = directory.appendingPathComponent(VaultArtifacts.package, isDirectory: false)
        guard try fileSystem.entryStatus(at: url) != nil else { return .absent }
        if let stub = readStubIfAny() { return .stub(vaultID: stub.vaultID) }
        if let digest = packageDigest() { return .formatV1(sha256: digest) }
        return .unrecognised
    }

    /// `vault.v2`, read with the same 256 MiB cap as every vault file and parsed. Structurally
    /// valid, not authenticated.
    func readVaultContainer() throws -> VaultFormatV2.Container {
        let url = directory.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false)
        let data = try fileSystem.readData(at: url, upToCount: VaultFormatV2.maximumFileLength + 1)
        return try VaultFormatV2.Container.parse(data)
    }

    /// `vault.v2.rollback` (or the staged copy), read with the same cap and parsed: structurally
    /// valid, not authenticated. Nil only when there is no entry by that name; a file that is not
    /// a rollback copy is an error.
    func readRollbackContainer(pending: Bool) throws -> VaultFormatV2.Container? {
        let url = directory.appendingPathComponent(Self.rollbackName(pending: pending), isDirectory: false)
        guard try fileSystem.entryStatus(at: url) != nil else { return nil }
        let container = try VaultFormatV2.Container.parse(
            try fileSystem.readData(at: url, upToCount: VaultFormatV2.maximumFileLength + 1)
        )
        guard container.kind == .rollback else { throw VaultFormatV2Error.wrongFileKind }
        return container
    }

    /// The unauthenticated preamble of a rollback copy, from its first bytes only, or nil.
    func probeRollbackPreamble(pending: Bool) -> VaultFormatV2.Preamble? {
        let url = directory.appendingPathComponent(Self.rollbackName(pending: pending), isDirectory: false)
        guard let data = try? fileSystem.readData(at: url, upToCount: Self.headerProbeLength) else { return nil }
        return Self.header(fromPrefix: data, kind: .rollback)?.preamble
    }

    /// The header of a rollback copy as far as its first bytes go: unauthenticated, for display
    /// only (when it was taken). Nil when there is none or it does not parse.
    func probeRollbackHeader(pending: Bool) -> VaultFormatV2.Header? {
        let url = directory.appendingPathComponent(Self.rollbackName(pending: pending), isDirectory: false)
        guard let data = try? fileSystem.readData(at: url, upToCount: Self.headerProbeLength) else { return nil }
        return try? Self.header(fromPrefix: data, kind: .rollback)?.decodeHeaderBeforeAuthentication()
    }

    /// The unauthenticated preamble of any format 2 file in the folder by that name, a vault file
    /// or a rollback copy (a temporary one included), from its first bytes only, or nil.
    func probePreamble(ofFileNamed name: String) -> VaultFormatV2.Preamble? {
        let url = directory.appendingPathComponent(name, isDirectory: false)
        guard let data = try? fileSystem.readData(at: url, upToCount: Self.headerProbeLength) else { return nil }
        return (Self.header(fromPrefix: data, kind: .vault) ?? Self.header(fromPrefix: data, kind: .rollback))?.preamble
    }

    static func rollbackName(pending: Bool) -> String {
        pending ? VaultArtifacts.formatV2RollbackPending : VaultArtifacts.formatV2Rollback
    }

    // MARK: Private

    /// The folder's entries. A folder that can be searched but not listed (execute permission
    /// without read) would otherwise look empty, and a format 1 `vault.package` beside a good
    /// `vault.v2` would open read-write (§7.3 forbids that fall-back). Then only the fixed names
    /// are looked up one by one; conflict copies and set-aside copies cannot be found that way.
    private func listedNames() -> [String] {
        if let names = try? fileSystem.contentsOfDirectory(at: directory) { return names }
        return VaultArtifacts.fixedNames.filter { name in
            fileSystem.linkStatus(at: directory.appendingPathComponent(name, isDirectory: false)) != nil
        }
    }

    private func readStubIfAny() -> VaultFormatV2.Stub? {
        let url = directory.appendingPathComponent(VaultArtifacts.package, isDirectory: false)
        guard let data = try? fileSystem.readData(at: url, upToCount: VaultFormatV2.Stub.maximumLength + 1),
              data.count <= VaultFormatV2.Stub.maximumLength else { return nil }
        return VaultFormatV2.Stub.decode(data)
    }

    /// SHA-256 of a `vault.package` that decodes as a format 1 package, or nil.
    private func packageDigest() -> Data? {
        let url = directory.appendingPathComponent(VaultArtifacts.package, isDirectory: false)
        guard let data = try? fileSystem.readData(at: url, upToCount: VaultFormatV2.maximumFileLength + 1),
              data.count <= VaultFormatV2.maximumFileLength,
              (try? JSONDecoder.vaultDecoder.decode(FormatV1PackageProbe.self, from: data)) != nil else { return nil }
        return Data(SHA256.hash(data: data))
    }

    /// The members every format 1 package has, and nothing else.
    private struct FormatV1PackageProbe: Decodable {
        let metadata: VaultMetadata
        let envelope: VaultEnvelope
    }

    /// Only the first `maximumConflictCandidates` candidate names, in sorted order, are read. So
    /// 32 files with names that sort earlier ("vault 0…") can hide a real conflict copy. That is
    /// accepted: whoever can put files in the folder can just as well delete the copy.
    private func conflictCopies(among names: [String], vaultID: Data) -> [String] {
        let candidates = names
            .filter(Self.isConflictCandidate)
            .sorted()
            .prefix(Self.maximumConflictCandidates)
        return candidates.filter { name in
            // `readData` refuses anything but a regular file, links included.
            guard let preamble = probeVaultHeader(at: directory.appendingPathComponent(name, isDirectory: false)) else {
                return false
            }
            return preamble.vaultID == vaultID
        }
    }

    /// A name a sync service could have given a copy of `vault.v2`: not one of ours, not
    /// hidden, and starting with "vault".
    static func isConflictCandidate(_ name: String) -> Bool {
        !VaultArtifacts.isArtifact(name)
            && !name.hasPrefix(".")
            && name.lowercased().hasPrefix("vault")
    }

    /// The preamble of a vault-magic file, from its first `headerProbeLength` bytes only.
    private func probeVaultHeader(at url: URL) -> VaultFormatV2.Preamble? {
        guard let data = try? fileSystem.readData(at: url, upToCount: Self.headerProbeLength) else { return nil }
        return Self.vaultPreamble(fromPrefix: data)
    }

    /// Parses a file's first bytes as far as the header. The ciphertext is cut off, which the
    /// parser accepts (it only needs the nonce and tag lengths to be present), and nothing beyond
    /// the preamble is used.
    static func vaultPreamble(fromPrefix data: Data) -> VaultFormatV2.Preamble? {
        vaultHeader(fromPrefix: data)?.preamble
    }

    /// The same, keeping the parsed header: its `headerBytes` are the file's, exactly. The
    /// ciphertext and tag of the result are not the file's and must not be used.
    static func vaultHeader(fromPrefix data: Data) -> VaultFormatV2.Container? {
        header(fromPrefix: data, kind: .vault)
    }

    /// The same for a file of `kind`.
    static func header(fromPrefix data: Data, kind: VaultFormatV2.FileKind) -> VaultFormatV2.Container? {
        guard VaultFormatV2.kind(of: data) == kind, data.count >= VaultFormatV2.prefixLength else { return nil }
        let bytes = [UInt8](data.prefix(VaultFormatV2.prefixLength))
        let headerLength = Int(bytes[12]) << 24 | Int(bytes[13]) << 16 | Int(bytes[14]) << 8 | Int(bytes[15])
        guard VaultFormatV2.headerLengthRange.contains(headerLength) else { return nil }
        let needed = VaultFormatV2.prefixLength + headerLength + VaultFormatV2.nonceLength + VaultFormatV2.tagLength
        guard data.count >= needed,
              let container = try? VaultFormatV2.Container.parse(data.prefix(needed)) else { return nil }
        return container
    }
}
