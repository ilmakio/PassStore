# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.4.x   | Yes       |
| < 1.4   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in PassStore, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, email **feedback@makio.app** with:

- A description of the vulnerability
- Steps to reproduce the issue
- Any potential impact assessment

You should receive a response within 48 hours. We will work with you to understand and address the issue before any public disclosure.

## How PassStore protects data (summary)

The canonical **user-facing** security write-up (threat model, session, clipboard, updates) is **[passstore.makio.app/security](https://passstore.makio.app/security)**. The bullets below are the in-repo technical summary aligned with the source.

**Cryptography (at rest)**

- **Vault payload:** AES-256-GCM (Apple CryptoKit). Vault snapshot is JSON, then encrypted with a random 256-bit vault key.
- **Password → vault key:** Argon2id via libsodium (swift-sodium): 16-byte salt, opsLimit `3`, memLimit 256 MiB. Legacy vaults use PBKDF2-HMAC-SHA256 (600 000 iterations); on first successful unlock they are re-wrapped with Argon2id automatically.
- **No custom ciphers.**

**Key hierarchy (short)**

- Master password never encrypts item data directly: KDF → derived key → AES-GCM unwraps a random **vault key** → that key AES-GCM-encrypts the vault JSON.

**On-disk artifacts (vault format 1, PassStore 1.x and vaults not yet upgraded)**

- **`vault.package`:** authoritative atomic package containing the wrapped vault key metadata and encrypted vault envelope.
- **`vault.meta` / `vault.enc`:** owner-only compatibility mirrors for older PassStore versions; current builds never fall back to them while `vault.package` exists, even if the package is corrupt.
- **`vault.rollback`:** owner-only atomic recovery package created before a destructive restore. The vault and rollback settings remain AES-256-GCM encrypted; pre-release 1.2 rollback files with legacy plaintext settings are read only for recovery and are never newly written.
- **Master password change:** every file the change needs is prepared and flushed to disk before anything is replaced; the new wrapper takes effect with the rename of `vault.package`, and `vault.rollback` and `vault.meta` are brought in line around it (pre-release rollback formats are converted). If the rollback copy cannot be updated, for example because the disk is full, the password is not changed and nothing on disk is. If PassStore is interrupted during a change, the rollback copy may hold the new password, or a temporary copy of it the old one, until the next unlock removes or realigns it — a sync client may upload such a file in the meantime. Restoring a rollback copy first checks that it decrypts with the vault key, and keeps the current master password. The vault key itself is not rotated.
**Vault format 2 (PassStore 2.0)**

New vaults are created in format 2, and a format 1 vault is upgraded after a password unlock (see Upgrade below). The specification is the comment at the top of `PassStore/Data/Security/VaultFormatV2.swift`.

- **Files.** `vault.v2` holds the vault: a binary header of tagged records (vault ID, key epoch, key ID, write generation, writer ID, save time, feature list, a per-write salt and the key slots), then one AES-256-GCM ciphertext. `vault.v2.rollback` is the undo copy taken before an import. `vault.package` becomes a stub that PassStore 1.x decodes and refuses with "This vault was created by a newer PassStore version", so 1.x never mistakes the folder for an empty one; it holds no data. The 1.1.1 mirror (`vault.meta` / `vault.enc`) is not written for format 2.
- **Key schedule.** The master password (Unicode NFC, UTF-8) goes through Argon2id (3 passes, 256 MiB by default and as the floor; a file may ask for at most 16 passes, 1 GiB and a quarter of the Mac's memory) to a key-encryption key. HKDF-SHA256 derives from it, under separate labels bound to the slot's context (vault ID, epoch, key ID, slot index and KDF parameters), a wrapping key and a 32-byte key commitment. The wrapping key AES-GCM-wraps the random 256-bit vault key; the commitment is compared in constant time first, so a forged slot cannot open under several candidate passwords. The vault key is never a cipher key itself: each write draws a fresh 32-byte salt and HKDF derives a one-time payload key from it (another label for the rollback copy), so every key encrypts one message.
- **What is authenticated.** The AEAD associated data is the file's header bytes exactly as stored, key slots included, so changing any record, the write counter, the feature list or a slot makes the file fail to open. Before decryption only the KDF parameters (within the limits above), the key ID (for Touch ID) and the folder classification use the header. A save never runs Argon2id: the slot is copied unchanged.
- **Key slots.** A file holds 1–8 slots that each wrap the same vault key; 2.0 writes one password slot. Unknown slot types and unknown non-critical header records are kept on save; an unknown critical record or feature level 2 is refused, level 1 opens read-only.
- **Rollback and fork detection.** Each Mac remembers, in its own preferences and per vault ID, the last version it accepted (epoch, key ID, generation and recent write identities). An authenticated file older than that, or a different file at the same generation, is shown to the owner before anything is written ("This vault is older than the one this Mac last opened", "This vault changed somewhere else"); accepting a file from an older key epoch requires a new master password. Before every save the on-disk header is compared with the session's, and a save never replaces a file with a higher epoch or a different key at the same epoch, so an out-of-date Mac cannot bring a retired key back.
- **Rotation.** Every master password change, and Rotate Vault Key… (Settings › General, under the master password), generates a new vault key under a new epoch. The rollback copy is re-sealed under the new key or dropped (the owner is told). The new key is written first to `vault.v2.rollback.pending` and then `vault.v2`; the rename of `vault.v2` is the commit, and an interrupted change is completed or undone at the next open by comparing the plaintext key IDs, with no key needed. Old copies of the folder, sync history and Time Machine snapshots do not open the vault written after a rotation, but they keep their own contents, including previous values and their rollback copy.
- **Touch ID.** The vault key is stored per vault (account `v2:<vault ID>`) in the data protection keychain with `biometryCurrentSet`; whether Touch ID is on is per Mac, not in the shared file. The lock screen offers Touch ID only when the key ID recorded on this Mac matches the file's, so after a rotation on another Mac it asks for the password instead.
- **Upgrade (migration).** Upgrading needs the password. It is automatic when the vault is in the app's own folder and was last written by this Mac; otherwise PassStore asks once ("Upgrade" / "Not Now") and keeps the offer in Settings › Data. The upgrade generates a new vault key, so an old password that still opened the format 1 file does not open the format 2 one. Sequence: copy the format 1 package to `vault.package.pre-v2`, write the rollback copy, write `vault.v2` exclusively (the commit; if another Mac upgraded first, that vault is opened instead), replace `vault.package` with the stub only if it is still the file the upgrade read, then remove the format 1 rollback files and the mirror. Every step is recovered at the next open. A vault that stays format 1 is written as before and cannot use sharing or Key Pair items, which 1.x would discard.
- **Pre-v2 copy.** `vault.package.pre-v2` is the vault as it was before the upgrade, encrypted under the old key and password. It is removed after the first key rotation following the upgrade (a password change or Rotate Vault Key…), or from Settings › Data.
- **`1x-*` set-asides.** A format 1 file that PassStore 1.x writes into the folder after the upgrade (for example "Keep My Version" in a session that was already open) is never deleted: it is moved to `vault.package.1x-<UTC timestamp>` (or the matching mirror or rollback name), `vault.package` gets the stub back, and the owner is told after the next unlock that those changes are not in the vault. Set-aside files open with the password they were written under and are never removed automatically.
- **Back to 1.x.** There is no in-place downgrade. File › Export for PassStore 1.x… writes a `.pstore` backup that 1.4 restores, with Key Pair items and templates converted to Generic Secrets (same fields and values) and the sharing key and contacts left out; the sheet lists what is lost before the export.
- **Not protected.** Detection of older copies is relative to what this Mac has seen: the first open on a Mac trusts what it finds, and a replay newer than this Mac's record is indistinguishable from progress. Anyone who can write the folder can still delete or corrupt files, or block saves. File sizes, write times, the generation, epoch count, key ID and writer IDs are readable in the clear. A rotation does not reach earlier copies, the pre-v2 copy, set-aside files or `.pstore` backups. Same-user malware on an unlocked Mac is out of scope.

- Custom tag and environment ordering is stored inside the encrypted vault, not in `UserDefaults`; plaintext keys written by pre-release 1.2 builds are migrated and removed after a successful unlock.

**Encrypted backup (`.pstore`)**

- Format v3: random export key encrypts the backup JSON; your export password wraps that key using the same Argon2id + AES-GCM pattern as the live vault (`ExportService` in `VaultTransfer.swift`).

**Keychain and Touch ID**

- When biometric unlock is enabled, a copy of the vault key is stored in the macOS Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `biometryCurrentSet` (LocalAuthentication). If biometrics are disabled, that Keychain item is removed.

**On disk**

- Default location: `~/Library/Application Support/app.makio.PassStore/` (or the app bundle id), directory `0700`; vault, compatibility mirrors and rollback files are `0600` and use atomic replacement. A folder you choose for the vault is set to `0700` on a best-effort basis; the files in it are still `0600`.

**Previous values (1.2.0)**

- Replacing a secret keeps the value it replaced, capped at 10 versions per field, inside the same encrypted payload as everything else. This is opt-out (Settings → Data), purgeable per item and vault-wide, and cleared from memory on lock along with the live values. It does mean a rotated secret stays recoverable from the vault until purged — rotate *and* purge if a value was leaked.

**Linked files (1.2.0)**

- An item may store an app-scoped security bookmark to the `.env` it mirrors. The bookmark grants PassStore access to that one file. PassStore reads linked files when you open their status or bring the app to the front (if the setting is enabled), and releases access immediately afterwards. It writes only after you press **Write** and confirm any conflict; no file is watched continuously. Generated values are quoted and shell expansion characters are escaped before writing.

**Global shortcut**

- ⌘⌥P is registered with the window server (`RegisterEventHotKey`). PassStore does not request Accessibility permission and does not observe keystrokes outside its own windows. Before 1.2.0 it installed a global `NSEvent` monitor, which required Accessibility and delivered every keystroke from every application to the app.

**Sharing (after 1.4.0)**

- A share is sealed for one recipient with RFC 9180 HPKE in base mode, using CryptoKit's X-Wing suite (ML-KEM-768 + X25519 KEM, HKDF-SHA256, AES-256-GCM). The HPKE `info` binds the format version, suite and recipient key id; the whole header, including the encapsulated key and the ciphertext length, is the AEAD associated data. The plaintext is padded to a multiple of 1 KiB. Format: `PassStore/Domain/Sharing/SealedShareFormat.swift`.
- Base-mode HPKE only proves the sender knew the recipient's public key, which is public. Authorship comes from an optional ML-DSA-65 signature over the header and the payload, placed inside the ciphertext (sign-then-encrypt): an eavesdropper cannot see who sent the share or replace the signature, and because the signed header names the recipient and the encapsulated key, a recipient cannot re-encrypt a signed share for someone else and keep the signature valid. A share marked as signed whose signature does not verify is rejected, never treated as anonymous. Every opening failure surfaces as one error.
- The recipient key id is in the clear, so a share reveals whom it is addressed to (as a fingerprint prefix), but not who sent it or its exact size.
- An anonymous share is confidential but unauthenticated: anyone holding your public key could have made it. A verified contact's signed share updates an existing item in place only if that contact is the item's recorded origin, or, for an item with no recorded origin, after you confirm that item. Every other incoming item that collides with an existing one is added as a separate copy (`PassStore/Presentation/ViewModels/SharingImportPlan.swift`).
- Your sharing identity (X-Wing and ML-DSA-65 private keys) and your contacts are stored inside the encrypted vault, not in the Keychain or `UserDefaults`.

**Key pair items (after 1.4.0)**

- Key pairs are generated with CryptoKit: Ed25519, ML-DSA-65/87, ML-KEM-768/1024 and X-Wing (`PassStore/Domain/Generators/KeyPairGenerators.swift`). The private key is a vault field like any other secret. The app states each algorithm's limits: Ed25519 is not post-quantum; GitHub and GitLab do not accept ML-DSA keys for SSH; ML-KEM and X-Wing cannot sign, so they cannot be login keys; X-Wing is still an Internet-Draft with no standard key file format.
- Saving a private key to a file writes it `0600` and warns that the file is outside the vault's protection.

**Clipboard and session**

- A copied value is written with `NSPasteboard.ContentsOptions.currentHostOnly`, so it is not offered to Universal Clipboard, and carries the `org.nspasteboard.ConcealedType` and `TransientType` markers that clipboard managers honour by convention. It is cleared after the chosen interval, on lock, and on quit, in each case only if the clipboard still holds what PassStore put there. Secret values are not selectable as text, so ⌘C cannot bypass these rules.
- The auto-lock check and the clipboard clear run in the run loop's common modes, so they keep firing while a menu or a modal panel is open. Idle time is measured on the continuous clock: it counts sleep, and changing the system clock does not extend a session.
- The menu bar extra resolves a value by id at the moment of the click and refuses once the vault is locked; it holds no field values.

**Memory**

- Password bytes used in Argon2id and PBKDF2 paths are zeroed after derivation where the code controls the buffer; the in-memory vault key, all decrypted item/workspace/template strings, private sidebar metadata, previous values, decrypted import previews and undo snapshots are cleared on lock. Swift `String` passwords cannot be reliably zeroed (platform limitation).

**Network**

- Vault operations do not transmit vault data. Direct-download builds use [Sparkle](https://sparkle-project.org/) to fetch an update feed once a day (see `Info.plist`); that is unrelated to encrypting or syncing secrets. Settings › General › Software Updates turns the automatic check off; Check Now still works. A scheduled check that finds an update shows a notice in the app rather than opening Sparkle's window, except for critical updates.
- Shares travel however you send them; PassStore itself does not upload them anywhere.

**Post-quantum**

- **Stored secrets use symmetric cryptography only.** The vault key is a random 256-bit key; it is wrapped by a key derived from the master password with Argon2id (PBKDF2-HMAC-SHA256 for legacy vaults until their first unlock), and the vault and the wrapped key are encrypted with AES-256-GCM (`PassStore/Data/Security/VaultPersistence.swift`). `.pstore` backups follow the same pattern with their own random key and export password (`PassStore/Data/ImportExport/VaultTransfer.swift`). There is no public-key exchange in this path, so there is nothing to record now and decrypt later with a quantum computer. Grover's algorithm roughly halves the effective strength of a symmetric key, leaving a 256-bit key at roughly 128 bits. Protection still depends on the master password and the export password: a weak password is as easy to guess with or without a quantum computer.
- **The Touch ID copy of the vault key** is the same symmetric key, stored in the Keychain under biometric access control (`PassStore/Data/Storage/SecretStores.swift`).
- **Not post-quantum:** Sparkle verifies updates with EdDSA (Ed25519) signatures, and the update feed is fetched over ordinary TLS, whose certificates are classical and whose key exchange is post-quantum only if the system and the server happen to negotiate a hybrid one (PassStore does not require it). Someone able to break those could attack the update channel, for example by offering a forged update; they would not be able to decrypt a vault or a backup with it.
- **Sharing** uses the X-Wing hybrid KEM, which is designed to stay secure as long as either ML-KEM-768 or X25519 does, and optional ML-DSA-65 signatures (see Sharing above). **Key pair generation** offers NIST post-quantum algorithms alongside Ed25519, with the interoperability limits above.
- None of this has been independently audited or certified. It relies on Apple CryptoKit's implementations of these algorithms.

**Code references**

| Area | File |
|------|------|
| Encryption, KDF, vault files | `PassStore/Data/Security/VaultPersistence.swift` |
| Vault format 2: specification, key schedule, rotation, upgrade | `PassStore/Data/Security/VaultFormatV2.swift`, `VaultFormatV2KeySchedule.swift`, `VaultFormatV2Rotation.swift`, `VaultMigration.swift`, `VaultFolderClassifier.swift` |
| Session, auto-lock, clipboard | `PassStore/Data/Security/VaultSecurity.swift` |
| Keychain vault key | `PassStore/Data/Storage/SecretStores.swift` |
| `.pstore` export/import | `PassStore/Data/ImportExport/VaultTransfer.swift` |
| Sharing format and service | `PassStore/Domain/Sharing/SealedShareFormat.swift`, `PassStore/Data/Sharing/SecretSharingService.swift` |
| Key pair generation | `PassStore/Domain/Generators/KeyPairGenerators.swift` |
