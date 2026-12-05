# PassStoreKit

Code shared by PassStore.app, PassStore Agent and the `passstore` command-line tool. It has no
persistence, keychain or app types, so the tool can link it without being able to read a vault.
The app links `PassStoreRefs`, `PassStoreIPC`, `PassStorePolicy` and `PassStoreAgentCore` for
its terminal servers (`PassStore/App/IPC`, `PassStore/Data/Access`); the tool links
`PassStoreCLI`, which depends on `PassStoreRefs`, `PassStoreIPC` and `PassStoreAgentCore` only.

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
| `PassStoreAgentCore` | PassStore Agent (the LaunchAgent at `Contents/Helpers/PassStoreAgent`): its two Mach services, the rendezvous that hands the tool the app's endpoint, the app's link, the SSH socket and its relay to the app, the agent protocol, and where the agent finds its app. Holds no secret and links no vault code; the app links it for the protocol and its tests. |
| `PassStoreCLI` | The `passstore` tool: argument parsing, help and completions (one verb table), the XPC client (`Transport.swift`: the app's endpoint from PassStore Agent, then protocol 3 directly with the app, both held to this tool's team), `get` output rules, `run` (PATH resolution, `RunVariablePolicy`, environment merge, the environment digest and file identity an approval window binds to, `execve`), `scan` uploads (git index or files), `install`/`uninstall`. Every child it starts goes through `ChildProcess` (`posix_spawn` with `POSIX_SPAWN_CLOEXEC_DEFAULT`). |
| `passstore` | The executable: `main.swift` calls `PassStoreTool.main()`. The Xcode target `PassStoreTool` builds the same thing into `PassStore.app/Contents/Helpers/passstore`. |

## Wire protocol (version 2)

- **Framing.** `UInt32` big-endian payload length, then the payload. A payload is 1 byte to
  1 MiB. A zero or oversized length is rejected as soon as the header arrives; the connection is
  then closed. Nothing is truncated.
- **Payload.** One UTF-8 JSON object with a string `type`. Encoding is deterministic (sorted
  keys, no whitespace, unescaped `/`, uppercase UUIDs, Base64 data, absent optionals omitted);
  `Tests/PassStoreIPCTests/Golden/` holds the exact bytes of every message.
- **Sequence.** One connection per invocation. The app speaks first: `challenge` (32 random
  bytes) → the tool's `hello` → `hello` → request → `event`s → result or `error`, then the app
  shuts the connection down. The tool must not write before it has read the challenge (bytes
  already waiting are refused), and its `hello` and every message after carry the nonce in a
  top-level `challenge` field (`MessageCodec.encode(_:challenge:)`). See `ServerChallenge` for
  why: bytes written before an `exec` are credited to the new image, so a protocol in which the
  tool speaks first can be passed by writing, then `exec`ing a signed program.
- **Messages.**
  - tool → app: `hello`, `status`, `list`, `get`, `copy`, `run`, `scanBegin`, `scanChunk`, `scanEnd`
  - app → tool: `challenge`, `hello`, `event`, `status`, `list`, `value`, `copied`, `run`, `scan`, `error`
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
  is the authoritative one. Not detectable: a process that only waits (`poll`, `select`) on a
  shared descriptor; only the tool's descriptor hygiene keeps answers from it.
- **Never guessed**: every probe is `Observed<T>` (`.observed` or `.notDetermined(reason)`), and
  the formatter says "claims to be" for an identifier no certificate vouches for.
- **Origin** (`OriginClassifier`): an SSH server in the lineage is remote; cron/at is
  headless; an unknown lineage is undetermined. Otherwise the request must come from a *running
  GUI app*: walking up, every app ancestor must be signed (Apple or a developer team) and not an
  interpreter, and the first one that the app registry reports as a regular app, launched from
  its own bundle when the process started (`ProcessInfoSource.applicationFacts`), is the app;
  helper apps below it must share its signer. Without one the request is headless: a path shape
  proves nothing, an app's binary run as a tool is not the app, and a terminal proves nothing
  (`script` gives any background job a pty), so a detached tmux, screen or iTerm2
  session-restoration server counts as headless too. Remote, headless and undetermined are
  denied without a prompt.

## XPC transport (`PassStoreIPC/XPC`, not used yet)

The planned replacement for `cli.sock`. With `labs.terminalAccess` on (off by default) and a
team-signed build, the app also starts its server for it (`XPCTerminalServer`, protocol 3) and
registers with PassStore Agent; no shipped tool speaks protocol 3 yet.

- **Peer checks by XPC, on every message.** `XPCMessageListener` sets the peer's code
  requirement (`XPCPeerCodeRequirement`, our requirement-language text: team + identifier)
  on each incoming connection before activating it. XPC checks each message against the audit
  token of the process that sent it and drops failing ones before any handler runs; the
  listener then closes the connection. A shared descriptor, a forked child or bytes written
  before an `exec` have no equivalent: Mach rights are not inherited across `fork` and die on
  `exec`. libxpc still receives and deserialises a message before checking it.
- **Distribution signing follows our own signature.** When this process is signed with
  Developer ID, every team requirement gets the Developer ID clause (no `get-task-allow`) and
  the peer must run under the hardened runtime (checked on the first message, since the
  requirement language cannot express it); a caller cannot turn this off. A cdhash pin can only
  be built through SPI for tests (`@_spi(Testing) developmentPin(cdhash:)`).
- **Per message** the sender must run as our user, and the listener hands the handler the
  pid and euid XPC reported for that very message (`MessageSender`). `XPCPeer.pid`/`euid` are
  read at the first message only.
- **Protocol 3.** The payloads are protocol 2's JSON without the challenge, and there is no
  `challenge` message or hello nonce. The tool's `hello` carries its own audit token
  (`ClientHello.auditToken`, from `task_info`), since the public API gives the app only the
  sender's pid and euid; the app accepts it only if its pid is the one XPC reports for that
  message and both run as our user (`SelfReportedToken`), then describes the requester from
  it. Every later message must come from the same pid and user. A refused token is counted in
  aggregate only. The tool sends nothing but its `hello` until the app's `hello` has arrived.
- **Envelope.** A message is a dictionary with exactly `v` (envelope version, 1) and `p` (1 byte
  to 1 MiB of payload, the JSON `MessageCodec` writes). Only where the receiver asked for it
  (`acceptsEndpoints`, the agent's rendezvous) may a third key `e` hold an XPC endpoint.
  Anything else closes the connection.
- **Send order (`XPCMessageClient`).** A client's requirement filters only what it receives;
  its own messages reach whoever answers. So a client sends one opening message with nothing
  sensitive in it, and nothing more until the server has answered
  (`XPCTransportError.serverNotYetVerified`). On a Mach service, libxpc silently looks the
  name up again after the server exits, so an answer proves nothing about the next message:
  the default `SendPolicy.singleExchange` allows no message after the answer
  (`.exchangeComplete`). Endpoint connections are never re-established and default to
  `.session`. Unread events are bounded (`maximumPendingMessages`).
- **Listeners** are anonymous (the endpoint is handed out through another link) or a Mach
  service declared in the process's launchd plist. The handler sees a peer only once its first
  message passed every check; connections refused before that (cap, failed requirement,
  wrong user, malformed first message, listener cancelled) are only counted in `refusals`.
  Every peer the handler saw ends with exactly one `.closed`, also when the listener is
  released; a `.closed(.requirementNotSatisfied)` is unauthenticated and must never count
  against a session. `.listenerEnded` reports the listener's own end.
- **Tests** run both ends in the test process with a pin of its own cdhash. The checks go
  through `com.apple.CodeSigningHelper`; in a command sandbox that blocks that lookup every
  message is dropped (fail closed), so run them unrestricted, as CI does.

## PassStore Agent (`PassStoreAgentCore`)

A LaunchAgent the app registers with `SMAppService.agent` only while terminal access or the SSH
agent is on. It is the rendezvous between the `passstore` tool and the sandboxed app, which
cannot host a Mach service itself, and the owner of the SSH agent socket.

- **`app.makio.PassStore.agent.app`**: peers must be the app (our team). One `register {build}`,
  carrying no endpoint, answered `registered` with the endpoint of an anonymous listener made
  for this registration (the *link*), or `refused` (`unsupportedProtocol`, `otherBuild`,
  `alreadyRegistered`); the agent then ends the connection.
- **The link** (one connection, held to the app's requirement): `hello` → `ready`, then
  `attach {terminal}` with the terminal server's endpoint when terminal access is on →
  `attached`, then the SSH relay. The app's endpoint thus reaches only a process that has
  answered as our agent. The registration lives as long as the link; one not attached within
  10 s lapses. While it lives, another app instance is refused `alreadyRegistered` and retries
  later; the registered one is never displaced.
- **`app.makio.PassStore.agent.cli`**: peers must be the tool (our team). One `endpoint`
  request, answered with the app's endpoint, or `appStarting` and later the endpoint or
  `appUnavailable` (`timedOut`, `launchFailed`, `busy`, `terminalAccessOff`). With `"launch":
  false` (`passstore status`, a pre-commit `scan --staged`) the agent never opens the app and
  answers `appUnavailable(notRunning)` instead. A registered app without terminal access (the
  SSH agent on, terminal access off) is answered `terminalAccessOff` at once, with or without
  `launch`, and nothing is opened. The tool then talks to the app directly and holds it to the
  app's requirement: the agent sees no request and no value.
- **Shared waiting room.** SSH clients that arrive while the app is closed wait in the same
  rendezvous as tools, under the same `maximumWaiters` (16) and launch deadline. While the app
  is being opened for an SSH client, `passstore status` or `scan --staged` (`launch: false`)
  still get `notRunning`, and if SSH clients fill the room a tool is told `busy`.
- **App not running.** The agent opens the app it lives in (found from its own path at start,
  never from a message) in the background with `--background-request`, once for all the tools
  waiting together, and gives up after 10 s. A launch older than 10 s no longer counts: the
  next request opens the app again.
- **`run` binds the approval to a file, not a guarantee.** The program's `stat`, `#!` check and
  cdhash come from one open descriptor (cdhash through `/dev/fd/N`), and the path must still
  name that file afterwards; the path is checked again just before `execve`. macOS has no
  `fexecve`, so a writer of the file or its directory can still swap it between that last
  check and `execve`. Like the environment it hands over, `run` is not a vault-grade boundary
  (the `run` help says so).
- **`scan --staged`** without `--strict` has one 25 s deadline for every git command and the
  whole connection together.
- **Signed builds only.** Both requirements come from the agent's own team signature; an
  unsigned agent serves nothing and exits.
- **SSH socket** (`--ssh-agent`, the SSH job only): `~/.passstore` (0700, a real directory
  owned by the user) and `agent.sock` (0600; a stale one is replaced, a live one left alone).
  The agent reads each agent-protocol frame (at most 256 KiB) and relays it to the app over the
  link with the client's audit token at `sshOpened`; the app answers with the bytes to write.
  The agent parses, signs and keeps nothing. A client that writes while no app is attached
  waits like a tool (the app is opened); if the app does not come, its connection is closed.
- **Lifetime.** Two launchd jobs, one registered at a time. Terminal access only:
  `app.makio.PassStore.agent.plist`, launched on demand (no `KeepAlive`, no `RunAtLoad`); it
  exits when idle for a minute and launchd starts it again on the next lookup. SSH agent on:
  `app.makio.PassStore.agent.ssh.plist`, `RunAtLoad` and `KeepAlive {SuccessfulExit: false}`,
  never idle (its socket must exist while the app is closed); SIGTERM (the job unregistered)
  removes the socket. An app of another build is
  answered `otherBuild`; the agent then exits only if its own bundle on disk holds another build
  than the one it started from (an update), so launchd starts the installed one. An old copy of
  the app cannot make the current agent exit.
- **Tests** run the agent's services on anonymous listeners in the test process
  (`AgentServiceTests`), and the SSH socket in a temporary folder (`SSHRelayTests`); nothing
  registers with launchd.

## The `passstore` tool (`PassStoreCLI`)

- **Finding the app.** One exchange with PassStore Agent's `….agent.cli`, holding the agent to
  `identifier "app.makio.PassStore.agent"` and this tool's team. If that connection ends after
  `appStarting` (an agent left running across an update steps aside when the new app
  registers), the tool asks once more; launchd then starts the installed agent.
- **Talking to the app.** A session on the endpoint, holding the app to `identifier
  "app.makio.PassStore"` and this tool's team: the tool's `hello` (versions and its own audit
  token), then nothing until the app's `hello` has arrived, then the request, events and one
  result. A build mismatch inside the protocol range is only a warning; out of range is exit 7.
- **`run` binds the approval to a file, not a guarantee.** The program's `stat`, `#!` check and
  cdhash come from one open descriptor (cdhash through `/dev/fd/N`), and the path must still
  name that file afterwards; the path is checked again just before `execve`. macOS has no
  `fexecve`, so a writer of the file or its directory can still swap it between that last
  check and `execve`. Like the environment it hands over, `run` is not a vault-grade boundary
  (the `run` help says so).
- **`scan --staged`** without `--strict` has one 25 s deadline for every git command and the
  whole connection together.
- **Signed builds only.** An unsigned or ad-hoc tool connects to nothing ("needs a signed
  build"). No argument or environment variable changes whom it talks to or how it checks them.
- **Tests** run the tool's code in the test process (`runInProcess`) against the real
  `AgentService` on anonymous listeners and a fake app, with the test process pinned by cdhash;
  `run` stops where it would `execve` and reports what it would have run. The built (unsigned)
  `passstore` is run only for what needs no app (`--version`, help, completions, `install`).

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
minutes, and six from all the sessions of one running app block the app (a new pty is a new
session, not a new app); at most 30 requests a minute are evaluated overall. Every request gets its own prompt:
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

Peer-inspection tests start short-lived child processes (`/usr/bin/nc`, `/usr/bin/perl`, an
ad-hoc re-signed copy of `nc`) connected to a socket in a fresh `/tmp` directory.
