#!/bin/bash
# Check the command-line tool embedded in PassStore.app (Contents/Helpers/passstore).
#
# Build phase (no arguments; uses TARGET_BUILD_DIR and WRAPPER_NAME):
#   Every build:
#     - the tool is there and executable;
#     - it carries no code coverage instrumentation, unless Xcode is instrumenting this build
#       (CLANG_COVERAGE_MAPPING=YES, which the scheme's coverage setting turns on for build,
#       build-for-testing and test, for every target and package product alike). Never in an
#       archive (ACTION=install). The tool sends its profile to /dev/null (ProfileOutput.c), so
#       an instrumented tool writes no default.profraw.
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
# Exported app (for the release owner, after export and before notarisation; never run by the
# build):
#   verify-embedded-helpers.sh --exported /path/to/PassStore.app
#   All of the above (instrumentation is never allowed), plus:
#     - `codesign --verify --deep --strict` on the whole app;
#     - the tool and the app are signed with a Developer ID Application certificate, by the
#       same team, with a secure timestamp;
#     - the tool carries no get-task-allow.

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

# Runs codesign --display and prints its output; fails loudly instead of exiting silently.
display() {
  local output
  if ! output=$(/usr/bin/codesign --display --verbose=4 "$1" 2>&1); then
    fail "codesign --display failed for $1: ${output}"
  fi
  printf '%s\n' "$output"
}

[[ -f "$TOOL" ]] || fail "missing ${TOOL}"
[[ -x "$TOOL" ]] || fail "not executable: ${TOOL}"

if /usr/bin/otool -l "$TOOL" | grep -q '__llvm_prf_'; then
  if [[ $EXPORTED -eq 1 || "${ACTION:-}" == "install" || "${CLANG_COVERAGE_MAPPING:-NO}" != "YES" ]]; then
    fail "passstore is built with code coverage instrumentation; an archive or export must never be"
  fi
  echo "note: coverage build; passstore is instrumented (its profile output goes to /dev/null)"
fi

if [[ $EXPORTED -eq 0 && "${CODE_SIGNING_ALLOWED:-YES}" == "NO" ]]; then
  echo "note: code signing disabled; passstore is embedded but its signature is not checked (unsigned build)"
  exit 0
fi

if [[ $EXPORTED -eq 1 ]]; then
  /usr/bin/codesign --verify --deep --strict "$APP" || fail "${APP} does not pass codesign --verify --deep --strict"
fi
/usr/bin/codesign --verify --strict "$TOOL" || fail "passstore is not validly signed"

info=$(display "$TOOL")
identifier=$(sed -n 's/^Identifier=//p' <<<"$info")
[[ "$identifier" == "$EXPECTED_IDENTIFIER" ]] \
  || fail "passstore is signed as '${identifier}', expected '${EXPECTED_IDENTIFIER}'"
grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info" \
  || fail "passstore is not signed with the hardened runtime"

if ! entitlements=$(/usr/bin/codesign --display --entitlements - --xml "$TOOL" 2>&1); then
  fail "codesign could not read the entitlements of passstore: ${entitlements}"
fi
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
  app_info=$(display "$APP")
  for pair in "passstore:${info}" "PassStore.app:${app_info}"; do
    name=${pair%%:*}
    details=${pair#*:}
    grep -q '^Authority=Developer ID Application: ' <<<"$details" \
      || fail "${name} is not signed with a Developer ID Application certificate"
    grep -q '^Timestamp=' <<<"$details" \
      || fail "${name} has no secure timestamp (sign with --timestamp)"
  done
  tool_team=$(sed -n 's/^TeamIdentifier=//p' <<<"$info")
  app_team=$(sed -n 's/^TeamIdentifier=//p' <<<"$app_info")
  [[ -n "$tool_team" && "$tool_team" != "not set" ]] || fail "the exported passstore is not signed by a developer team"
  [[ "$tool_team" == "$app_team" ]] || fail "passstore is signed by team ${tool_team}, PassStore.app by ${app_team}"
fi

echo "verify-embedded-helpers: ${TOOL} is signed as ${identifier}, hardened, without app entitlements"
