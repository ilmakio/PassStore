# PassStoreKit

Code shared by PassStore.app and the future `passstore` command-line tool. It has no
persistence, keychain or app types, so the tool can link it without being able to read a vault.
The app links all three libraries for its `cli.sock` server (`PassStore/App/IPC`,
`PassStore/Data/Access`).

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
- **Never guessed**: every probe is `Observed<T>` (`.observed` or `.notDetermined(reason)`), and
  the formatter says "claims to be" for an identifier no certificate vouches for.
- **Origin** (`OriginClassifier`): an SSH server in the lineage is remote; cron/at, or launchd
  with neither a terminal nor an app, is headless; an unknown lineage is undetermined. All
  three are denied without a prompt.

## Policy

| Request | Approval | Window (D4) | Window scope |
|---|---|---|---|
| `status` | none | — | — |
| `get`, `copy` | every time | never | — |
| `list`, completions | yes | ≤ 15 min | session + filter |
| `run` | yes | ≤ 10 min | session + argv digest + executable + cwd + variables |
| `scan --staged` | yes (locked: skipped, or denied with `--strict`) | ≤ 60 min | session + repository |
| `scan <path>` | every time | never | — |
| SSH identities | none while unlocked; unlock while locked | — | — |
| SSH sign | yes | ≤ 10 min, ≤ 50 uses | session + key + host key, or key + SSHSIG namespace |

A session is a terminal (its tty and top-most process on it) or, without one, the nearest app.
Every window ends on lock, sleep, screen lock, session switch, biometric change, quit,
revocation and settings change. Three denials in a minute from one session block it for five
minutes; at most 30 requests a minute are evaluated overall.

## Tests

Golden encodings are re-recorded with `PASSSTOREKIT_RECORD_GOLDENS=1 swift test`. A changed
golden file is a protocol (or access-log format) change and needs a version decision.

Peer-inspection tests start short-lived child processes (`/usr/bin/nc`, `/usr/bin/perl`, an
ad-hoc re-signed copy of `nc`) connected to a socket in a fresh `/tmp` directory.
