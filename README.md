# PassStore

[![CI](https://github.com/ilmakio/PassStore/actions/workflows/ci.yml/badge.svg)](https://github.com/ilmakio/PassStore/actions/workflows/ci.yml)

A local-first secret manager for developers, built natively for macOS.

PassStore keeps your API keys, database credentials, S3 configs, SSH logins, .env values, and other project secrets encrypted locally on your Mac. No cloud sync. No external backend. No analytics.

[![Download app for macOS](doc/images/download-macos.png)](https://passstore.makio.app)

![PassStore Screenshot](doc/images/thumbnail.jpeg)

## Features

- **Workspaces** to organize secrets by project
- **Multiple secret types:** Generic, .env Group, Database, API Credential, MinIO/S3, Server/SSH, Website/Service, Saved Command, Key Pair, Custom Templates
- **Dynamic fields** with configurable types (text, secret, URL, number, multiline, JSON, one-time code)
- **Time-based one-time codes (TOTP)** from a setup key, an `otpauth://` link or a QR code, with copy limited to the digits
- **Key pair generation:** Ed25519 for SSH, plus ML-DSA, ML-KEM and X-Wing for post-quantum work, with a note on where each can be used
- **Share with a recipient:** encrypt items for one contact with post-quantum encryption (X-Wing), signed by default, as a file or text
- **Expiry dates** for the credentials that stop working on a date somebody else chose
- **Recently Deleted**, so a deleted secret is recoverable for 30 days
- **Encrypted vault** with AES-256-GCM and Argon2id key derivation
- **macOS Keychain** integration for secure key storage
- **Touch ID** biometric unlock, offered automatically on launch and on focus
- **Linked `.env` files:** keep a reference to the file an item came from and update it in one click, in either direction
- **Item history** with previous values, so a rotated secret can be looked up or restored
- **Keyboard shortcuts** for editing, duplicating, favouriting, archiving and deleting the selected items
- **Command palette** with global keyboard shortcut (Cmd+Opt+P) — no Accessibility permission required
- **Menu bar** quick access panel
- **Clipboard auto-clear** after copying secrets
- **Auto-lock** on inactivity, and on sleep / screen lock
- **Encrypted backup** export/import (.pstore format) with a merge-or-replace preview
- **.env file import**
- **Copy as** .env, JSON, or database connection string
- **Search and filter** by title, tags, fields, environment, with matches outside the current view one click away
- **Vault health** report for reused, weak, expiring, expired and stale secrets, scored by entropy
- **Generators** for passwords, passphrases, hex, base64, URL-safe base64 and UUIDs, with the bits of randomness stated
- **Import from developer tools:** `~/.aws/credentials`, `.netrc`, Docker `config.json`, unencrypted Bitwarden exports
- **Scan a folder** for stored secrets sitting in its files in plaintext
- **Open an existing vault** from setup, such as one another Mac syncs
- **Choose where the vault file lives**, so any folder you already sync gives you the same vault on another Mac — with a conflict prompt instead of a silent overwrite
- **Update notice** in the app instead of an interrupting window, with automatic checks you can turn off
- **Remappable global shortcut**, open at login, and an optional menu-bar-only mode
- **Custom templates** for reusable secret types
- **Bulk edit** across a multi-selection
- **Terminal access and SSH agent** (Labs, off by default): a `passstore` command for scripts and shells, and an SSH agent for `ssh` and `git`, both approved in PassStore

## Terminal access

> Labs feature, off by default. It needs a signed build, such as the download from
> [passstore.makio.app](https://passstore.makio.app). It is not in the App Store version.

The `passstore` command reads values from your vault without the value ever passing through a
file. PassStore asks you to approve every request, and shows which program is asking.

1. Open **Settings › Terminal** and turn on **Terminal access**. Confirm, and allow PassStore in
   the background if macOS asks (System Settings › General › Login Items & Extensions).
2. Move PassStore to your Applications folder, then put the command on your PATH. Settings shows
   this command with a Copy button:
   ```bash
   /Applications/PassStore.app/Contents/Helpers/passstore install
   ```
   It creates a link in `~/.local/bin` (if that is on your PATH) or `/usr/local/bin`, so app
   updates also update the command.

```bash
passstore status                                          # running? locked? (asks nothing)
passstore list --workspace api --env Prod                 # titles and field names, never values
passstore get ps://api/Prod/Stripe/secretKey | pbcopy     # one value, piped
passstore copy ps://-/-/GitHub/password                   # to the clipboard, cleared later
passstore run --workspace api --env Dev -- npm start      # .env items as environment variables
passstore run --var STRIPE_KEY=ps://api/Prod/Stripe/secretKey -- ./deploy.sh
passstore scan .env config/                               # vault values sitting in files
```

`get` refuses to print a value to the terminal unless you add `--reveal`. `run` passes values
only in the command's environment, never in arguments or on disk. Run `passstore help` and
`passstore help references` for the full syntax.

**Pre-commit hook.** `passstore scan --staged` checks what the next commit contains for values
that are in your vault. It reports file, line and item, never the value:

```bash
printf '#!/bin/sh\nexec passstore scan --staged\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

It never holds a commit up: if PassStore is locked, not running or does not answer within 25
seconds, it warns and lets the commit through. Only a value found, or a request you deny, stops
the commit. Add `--strict` to fail instead. If your git client cannot find `passstore`, use the
full path of the link.

## SSH agent

> Labs feature, off by default, with the same requirements as terminal access.

PassStore can act as the SSH agent for `ssh`, `git` and `ssh-keygen -Y sign`, with keys from
your Key Pair and Server / SSH items. Private keys never leave PassStore.

1. In **Settings › Terminal**, turn on **SSH agent** and confirm.
2. Under the key list, choose for each key whether it is offered: **Not offered**, **Ask for
   every signature** or **Allow 10 minutes per terminal**. Offering a key asks for Touch
   ID or your login password. Only unencrypted OpenSSH keys can be offered.
3. Point SSH at the agent. In `~/.ssh/config`:
   ```
   Host *
     IdentityAgent ~/.passstore/agent.sock
   ```
   For git commit signing with `ssh-keygen -Y sign`, also add this to your shell profile:
   ```bash
   export SSH_AUTH_SOCK="$HOME/.passstore/agent.sock"
   ```

4. Check it: `ssh-add -l` lists the keys PassStore offers. Add each public key (the item's
   **Copy Public Key**) to the server or to GitHub, then try `ssh -T git@github.com`.

PassStore never edits your SSH configuration. The agent works while PassStore is closed: the
first request opens it in the background. Forwarded connections (`ssh -A`) are refused, and
adding keys with `ssh-add` is not supported: keys are managed in PassStore. If you stop using
the agent, remove the `IdentityAgent` lines so `ssh` goes back to your key files.

## Moving `.env` files into PassStore

1. Import them in the app: **File › New Workspace from Folder…** creates a workspace for a
   project and imports the `.env` files it finds, linked to their files. For an existing
   workspace use **Find .env Files…** in the sidebar, and for one file **File › Import .env
   File…** (⇧⌘O).
2. Check the import: `passstore list --workspace <name> --env <env>` shows the same keys, and
   `passstore scan .env` finds its values in the vault.
3. Start the project with `passstore run --workspace <name> --env <env> -- <command>` instead of
   letting it read the file.

Importing never deletes the original file. Keep it as a backup, or rename it (for example to
`.env.backup`, ignored by git) so the project stops loading it.

## Using PassStore with AI coding agents

Coding agents such as Claude Code or Codex can use the same command, and every request still
waits for your approval on the Mac. Rules worth putting in a project's agent instructions:

- Start commands that need secrets with `passstore run`; never write values to files, logs or
  the chat.
- Never use `get --reveal` or `copy`: the value must not appear in the agent's output.
- Use `passstore list` to see titles and field names, and `passstore scan --staged` before a
  commit.
- `ssh` and `git` already go through the SSH agent once `~/.ssh/config` points at it.

The `passstore` command is read-only: an agent cannot add or change items. Agents that run
commands in their own sandbox cannot reach PassStore (it talks over XPC and a Unix socket), so
those commands have to run outside that sandbox.

## Troubleshooting terminal access and SSH

| What you see | What to do |
| --- | --- |
| Settings › Terminal says *Needs your approval* or *Could not register PassStore Agent* | Allow PassStore in System Settings › General › Login Items & Extensions, and keep the app in Applications. |
| A `passstore` command just waits | It is waiting for your approval on the Mac. |
| *PassStore is locked: unlock it to continue…* | Unlock PassStore; the command goes on by itself. |
| *PassStore is not running.* | Turn on Terminal access in Settings › Terminal, then open PassStore once. |
| `ssh-add -l` says *The agent has no identities* | No key is offered yet: choose how it is offered in Settings › Terminal. |
| `passstore: command not found` | Run the `install` command from Settings › Terminal again, or use the full path `/Applications/PassStore.app/Contents/Helpers/passstore`. |

See [SECURITY.md](SECURITY.md#terminal-access-and-ssh-agent) for how both features are built and
what they protect against.

## Security

PassStore protects your secrets with industry-standard cryptography:

- **AES-256-GCM** symmetric encryption (Apple CryptoKit)
- **Argon2id** memory-hard key derivation (libsodium)
- **macOS Keychain** for local key storage
- **Touch ID** biometric protection via Secure Enclave

Your password never encrypts data directly: it derives a key that unwraps a separate vault key. See [SECURITY.md](SECURITY.md) for the in-repo technical summary and [passstore.makio.app/security](https://passstore.makio.app/security) for the full narrative (threat model, session, clipboard, updates).

## Requirements

- **macOS 26.0** or later
- A recent **Xcode** that supports that SDK

## Building from Source

1. Clone the repository:
   ```bash
   git clone https://github.com/ilmakio/PassStore.git
   cd PassStore
   ```

2. Open `PassStore.xcodeproj` in Xcode

3. Select your development team in **Signing & Capabilities** for each target (PassStore, PassStoreTests, PassStoreUITests)

4. Build and run (Cmd+R)

### Unsigned CLI Verification

For deterministic local verification and GitHub Actions, use the unsigned build-and-unit-test lane:

```bash
xcodebuild build-for-testing \
  -project PassStore.xcodeproj \
  -scheme PassStore \
  -destination 'platform=macOS' \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY=''

xcodebuild test-without-building \
  -project PassStore.xcodeproj \
  -scheme PassStore \
  -destination 'platform=macOS' \
  -only-testing:PassStoreTests \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY=''
```

This compiles the full scheme without signing and runs the unit test bundle. Signed direct-download builds and macOS UI test runs still require your own team, provisioning, notarization, and Sparkle configuration.

### Dependencies

Dependencies are managed via Swift Package Manager and resolved automatically by Xcode:

- [Sparkle](https://github.com/sparkle-project/Sparkle) - Auto-update framework
- [swift-sodium](https://github.com/jedisct1/swift-sodium) - Libsodium bindings for Argon2id

### Note for Forks

The official build includes Sparkle auto-update configured for the PassStore distribution channel. If you fork the project, you should either generate your own Sparkle EdDSA keys or disable the update check.

## Architecture

PassStore follows a clean **MVVM** architecture:

```
PassStore/
├── App/           # App entry point, delegates, commands, Sparkle
├── Domain/        # Models, enums, protocols
├── Data/          # Repositories, security, storage, import/export
├── Presentation/  # Views, view models, components, menu bar
└── Support/       # Utilities, preview data, UTType definitions
PassStoreAgent/    # PassStore Agent: rendezvous and SSH socket relay (holds no secrets)
PassStoreTool/     # The passstore command, embedded in the app
Packages/PassStoreKit/  # Code shared by the app, the agent and the command
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on reporting bugs, suggesting features, and submitting pull requests.

## Security Policy

See [SECURITY.md](SECURITY.md) for how to report vulnerabilities.

## License

[MIT](LICENSE)
