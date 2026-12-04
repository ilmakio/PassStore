# PassStoreKit

Code shared by PassStore.app and the future `passstore` command-line tool. It has no
persistence, keychain or app types, so the tool can link it without being able to read a vault.
Nothing in the app uses it yet.

```
swift test --package-path Packages/PassStoreKit
```

No signing and no host app are needed.

## Targets

| Target | Contents |
|---|---|
| `PassStoreRefs` | `ps://` reference grammar: parser, printer, flag form, and the resolution rules over a metadata catalog (`ReferenceResolving`, `CatalogResolver`). |
| `PassStoreIPC` | `cli.sock` wire protocol: framing, messages, version handshake, request validation, scan upload limits, exit codes, UNIX socket path checks. |
| `SSHAgentCore` | SSH agent protocol core: wire codec, message framing, dispatcher, session binding and forwarding refusal, classification of signed data, Ed25519/ECDSA/RSA keys and signatures, `openssh-key-v1` import. No socket server and no vault access. |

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
golden file is a protocol change and needs a version decision.
