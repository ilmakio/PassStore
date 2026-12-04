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

## Tests

Golden encodings are re-recorded with `PASSSTOREKIT_RECORD_GOLDENS=1 swift test`. A changed
golden file is a protocol change and needs a version decision.
