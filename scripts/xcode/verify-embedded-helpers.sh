#!/bin/bash
# Check the command-line tool embedded in PassStore.app (Contents/Helpers/passstore).
#
# Build phase (no arguments; uses TARGET_BUILD_DIR and WRAPPER_NAME):
#   Every build: the tool is there and executable.
#   Signed builds (ad-hoc included), additionally:
#     - its signature is valid, with identifier app.makio.PassStore.cli (the app's peer
#       requirement names it) and the hardened runtime;
#     - it carries no com.apple.security.* entitlement except get-task-allow (which Xcode adds
#       to every build and archive, and export removes). In particular not
#       com.apple.security.app-sandbox: Xcode or a --deep re-sign can copy
#       PassStore.entitlements onto nested code (seen with Sparkle's XPC services), and a
#       sandboxed passstore would run every `passstore run` command inside PassStore's sandbox.
#   Unsigned builds (CODE_SIGNING_ALLOWED=NO, as in CI) skip the signature checks and say so.
#
# Exported app (for the release pipeline, after export and before notarisation):
#   verify-embedded-helpers.sh --exported /path/to/PassStore.app
#   All of the above, plus: signed by a developer team, the same team as the app, and no
#   get-task-allow.

set -euo pipefail

EXPECTED_IDENTIFIER="app.makio.PassStore.cli"
EXPORTED=0

if [[ "${1:-}" == "--exported" ]]; then
  [[ -n "${2:-}" ]] || { echo "usage: $0 [--exported /path/to/PassStore.app]" >&2; exit 2; }
  EXPORTED=1
  APP="$2"
else
  APP="${TARGET_BUILD_DIR:?}/${WRAPPER_NAME:?}"
fi
TOOL="${APP}/Contents/Helpers/passstore"

fail() {
  echo "error: verify-embedded-helpers: $*" >&2
  exit 1
}

[[ -f "$TOOL" ]] || fail "missing ${TOOL}"
[[ -x "$TOOL" ]] || fail "not executable: ${TOOL}"

if [[ $EXPORTED -eq 0 && "${CODE_SIGNING_ALLOWED:-YES}" == "NO" ]]; then
  echo "note: code signing disabled; passstore is embedded but its signature is not checked (unsigned build)"
  exit 0
fi

/usr/bin/codesign --verify --strict "$TOOL" || fail "passstore is not validly signed"

info=$(/usr/bin/codesign --display --verbose=2 "$TOOL" 2>&1)
identifier=$(sed -n 's/^Identifier=//p' <<<"$info")
[[ "$identifier" == "$EXPECTED_IDENTIFIER" ]] \
  || fail "passstore is signed as '${identifier}', expected '${EXPECTED_IDENTIFIER}'"
grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info" \
  || fail "passstore is not signed with the hardened runtime"

entitlements=$(/usr/bin/codesign --display --entitlements - --xml "$TOOL" 2>/dev/null || true)
keys=$(grep -Eo '<key>[^<]+</key>' <<<"$entitlements" | sed -E 's#</?key>##g' || true)
while IFS= read -r key; do
  [[ -z "$key" ]] && continue
  case "$key" in
    com.apple.security.get-task-allow)
      [[ $EXPORTED -eq 1 ]] && fail "the exported passstore carries ${key}"
      ;;
    com.apple.security.app-sandbox)
      fail "passstore carries the App Sandbox entitlement; it must be signed without PassStore's entitlements"
      ;;
    com.apple.security.*)
      fail "passstore carries ${key}; it must be signed without PassStore's entitlements"
      ;;
  esac
done <<<"$keys"

if [[ $EXPORTED -eq 1 ]]; then
  tool_team=$(sed -n 's/^TeamIdentifier=//p' <<<"$info")
  app_team=$(/usr/bin/codesign --display --verbose=2 "$APP" 2>&1 | sed -n 's/^TeamIdentifier=//p')
  [[ -n "$tool_team" && "$tool_team" != "not set" ]] || fail "the exported passstore is not signed by a developer team"
  [[ "$tool_team" == "$app_team" ]] || fail "passstore is signed by team ${tool_team}, PassStore.app by ${app_team}"
fi

echo "verify-embedded-helpers: ${TOOL} is signed as ${identifier}, hardened, without app entitlements"
