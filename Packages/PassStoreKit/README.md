# PassStoreKit

Code shared by PassStore.app and the `passstore` command-line tool. It has no persistence,
keychain or app types, so the tool can link it without being able to read a vault. The app links
`PassStoreRefs`, `PassStoreIPC` and `PassStorePolicy` for its `cli.sock` server
(`PassStore/App/IPC`, `PassStore/Data/Access`); the tool links `PassStoreCLI`, which depends on
`PassStoreRefs` and `PassStoreIPC` only.

```
swift test --package-path Packages/PassStoreKit
```

No signing and no host app are needed.

## Targets

| Target | Contents |
|---|---|
| `PassStoreRefs` | `ps://` reference grammar: parser, printer, flag form, and the resolution rules over a metadata catalog (`ReferenceResolving`, `CatalogResolver`). |
| `PassStoreIPC` | `cli.sock` wire protocol: framing, messages, version handshake, request validation, scan upload limits, exit codes, UNIX socket path checks. Peer inspection (`Peer*.swift`): audit token, `PeerInspector`, code-signing checks over audit tokens, origin classification, requester formatting. |
| `PassStorePolicy` | `PolicyEngine` (deny / ask / covered by a window), approval prompt model, approval queue, `AccessLogEntry` model. Pure and clock-injected; it never touches a vault and shows no UI. |
| `SSHAgentCore` | SSH agent protocol core: wire codec, message framing, dispatcher, session binding and forwarding refusal, classification of signed data, Ed25519/ECDSA/RSA keys and signatures, `openssh-key-v1` import. No socket server and no vault access. |
| `PassStoreCLI` | The `passstore` tool: argument parsing, help and completions (one verb table), the `cli.sock` client (`SocketAccess`: the socket is reached only through the user's own, non-writable, non-symlinked folders; `ServerTrust` + `PeerBinding`: the listener is checked at connect and after every frame; a hello `nonce` the app must echo), `get` output rules, `run` (PATH resolution, `RunVariablePolicy`, environment merge, `execve`), `scan` uploads (git index or files), `install`/`uninstall`. Every child it starts goes through `ChildProcess` (`posix_spawn` with `POSIX_SPAWN_CLOEXEC_DEFAULT`). |
| `passstore` | The executable: `main.swift` calls `PassStoreTool.main()`. The Xcode target `PassStoreTool` builds the same thing into `PassStore.app/Contents/Helpers/passstore`. |

## Wire protocol (version 1)

- **Framing.** `UInt32` big-endian payload length, then the payload. A payload is 1 byte to
  1 MiB. A zero or oversized length is rejected as soon as the header arrives; the connection is
  then closed. Nothing is truncated.
- **Payload.** One UTF-8 JSON object with a string `type`. Encoding is deterministic (sorted
  keys, no whitespace, unescaped `/`, uppercase UUIDs, Base64 data, absent optionals omitted);
  `Tests/PassStoreIPCTests/Golden/` holds the exact bytes of every message.
- **Sequence.** One connection per invocation: `hello` → request → `event`s → result or `error`.
- **Messages.**
  - tool → app: `hello`, `status`, `list`, `get`, `copy`, `run`, `scanBegin`, `scanChunk`, `scanEnd`
  - app → tool: `hello`, `event`, `status`, `list`, `value`, `copied`, `run`, `scan`, `error`
- **Hello nonce.** The tool's `hello` carries 32 fresh random bytes (`nonce`); `Handshake.respond`
  echoes them in the app's `hello`, and the tool refuses a reply without them, so a reply written
  before the tool's own `hello` is never accepted.
- **Versioning.** The tool speaks one version; the app serves a range and replies with its
  `hello` either way. Out of range is exit 7. Different builds inside the range are only a
  warning. Unknown fields are ignored; new fields are optional and default to the old
  behaviour; a new message type needs a new version or an advertised capability. The shape of
  `hello` never changes.

## Peer inspection

- **Facts from the audit token** (`LOCAL_PEERTOKEN`): pid, pid version, euid. The pid version
  changes on pid reuse *and* on `exec`, so token-keyed calls (`proc_pidpath_audittoken`,
  `SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit`) fail rather than describe
  another program.
- **Read by pid, bracketed by token checks**: start time, controlling terminal, working
  directory. Ancestors carry no token; each is accepted only if it started no later than its
  child and did not change between two reads, otherwise the chain ends as "(parent exited)".
- **Bound to the connection** (`PeerBinding`): `LOCAL_PEERTOKEN` names whichever process used
  the socket last (sent, or entered a receive), in the image it runs now, so a check at connect
  alone can be passed by a parent that `exec`s a signed program while a forked child talks.
  Both sides keep the token captured at connect and `reverify` it (byte-identical token, then
  the code requirement again) after each message they act on and before answering.
  `LOCAL_PEERPID`/`LOCAL_PEEREPID` follow the writer too but carry no pid version, so the token
  is the authoritative one.
- **Never guessed**: every probe is `Observed<T>` (`.observed` or `.notDetermined(reason)`), and
  the formatter says "claims to be" for an identifier no certificate vouches for.
- **Origin** (`OriginClassifier`): an SSH server in the lineage is remote; cron/at is
  headless; an unknown lineage is undetermined. Otherwise the nearest app ancestor must be a
  *verified* app (its signature, read by pid between two start-time reads, chains to Apple or
  a developer team); without one the request is headless. A terminal alone proves nothing
  (`script` gives any background job a pty), so a detached tmux or screen server counts as
  headless too. Remote, headless and undetermined are denied without a prompt.

## Policy

| Request | Approval | Window (D4) | Window scope |
|---|---|---|---|
| `status` | none | — | — |
| `get`, `copy` | every time | never | — |
| `list`, completions | yes | ≤ 15 min | session + filter |
| `run` | yes | ≤ 10 min | session + argv digest + executable + cwd + variables |
| `scan --staged` | every time (locked: skipped, or denied with `--strict`) | never | — |
| `scan <path>` | every time | never | — |
| SSH identities | none while unlocked; unlock while locked | — | — |
| SSH sign | yes | ≤ 10 min, ≤ 50 uses | session + key + host key, or key + SSHSIG namespace |

A session is a terminal (its tty and top-most process on it) or, without one, the nearest app.
Every window ends on lock, sleep, screen lock, session switch, biometric change, quit,
revocation and settings change. Three denials in a minute from one session block it for five
minutes; at most 30 requests a minute are evaluated overall. Every request gets its own prompt:
`ApprovalQueue` merges identical requests only when asked to, because a merged approval would
serve a second process the prompt never named.

## SSH agent protocol (`SSHAgentCore`)

- **Framing.** `UInt32` big-endian length, then a type byte and its contents (RFC 9987, which
  OpenSSH's `PROTOCOL.agent` refers to). A zero length or more than 256 KiB closes the
  connection; so does a message whose contents do not match its type. Unknown types get
  `SSH_AGENT_FAILURE`.
- **Served.** `REQUEST_IDENTITIES` (at most 5 keys by default), `SIGN_REQUEST`, and the
  extensions `query` and `session-bind@openssh.com`. Adding, removing, locking and smartcard
  requests get `SSH_AGENT_FAILURE`: keys are managed in the app.
- **Signing.** Only after `AgentSignApprover` returns `.allow` for that exact request; the
  private key is then fetched from `AgentKeySource`, used once and released. RSA signs only
  `rsa-sha2-256`/`rsa-sha2-512`; a request for SHA-1 `ssh-rsa` is refused before anyone is
  asked.
- **Forwarding.** A connection that sent `session-bind` with `is_forwarding` set gets an empty
  identity list and no signatures.
- **Key types.** Ed25519, ECDSA P-256/P-384/P-521, RSA 2048–8192 bits.

`Tests/SSHAgentCoreTests/Golden/` holds traffic between real OpenSSH tools and a real
`ssh-agent`, recorded with throwaway test-only keys by `Golden/capture.py`. The tests generate
their own keys with `/usr/bin/ssh-keygen` at run time; tests that need OpenSSH are skipped when it
is missing.

## Tests

Golden encodings are re-recorded with `PASSSTOREKIT_RECORD_GOLDENS=1 swift test`. A changed
golden file is a protocol (or access-log format) change and needs a version decision.

`PassStoreCLITests` also runs the `passstore` that `swift test` builds against a fake app in
the test process (a socket in a fresh `/tmp` directory). The tool finds it through DEBUG-only
variables, which release builds ignore: `PASSSTORE_DEV_SOCKET_DIR` (where `cli.sock` is),
`PASSSTORE_DEV_APP_CDHASH` (the app's cdhash, since an unsigned tool cannot check a team
signature), `PASSSTORE_DEV_REPLY_TIMEOUT` and `PASSSTORE_DEV_SYSTEM_BIN_DIR` (stands in for
`/usr/local/bin`). `install` is only ever exercised in temporary directories. The `scan --staged`
tests are skipped when no `git` is available. Completion scripts are golden files
(`Tests/PassStoreCLITests/Golden/`), recorded the same way as the protocol goldens.

Peer-inspection tests start short-lived child processes (`/usr/bin/nc`, `/usr/bin/perl`, an
ad-hoc re-signed copy of `nc`) connected to a socket in a fresh `/tmp` directory.
