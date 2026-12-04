#!/bin/bash
# Check the helpers embedded in PassStore.app and PassStore Agent's launchd plist.
#
# Helpers (Contents/Helpers/<name>, expected signing identifier):
#   PassStoreAgent  app.makio.PassStore.agent
# (The `passstore` tool joins this list when it is embedded.)
#
# Build phase (no arguments; uses TARGET_BUILD_DIR and WRAPPER_NAME):
#   Every build:
#     - each helper is there and executable;
#     - no helper carries code coverage instrumentation, unless Xcode is instrumenting this build
#       (CLANG_COVERAGE_MAPPING=YES, which the scheme's coverage setting turns on for build,
#       build-for-testing and test). Never in an archive (ACTION=install) or an export.
#     - Contents/Library/LaunchAgents/app.makio.PassStore.agent.plist is there, is a valid
#       plist, and names the agent's label, its BundleProgram and both Mach services. It is
#       sealed by the app's signature; SMAppService refuses a plist whose BundleProgram is
#       missing.
#   Signed builds (ad-hoc included), additionally:
#     - each helper's signature is valid, with its expected identifier (the peer requirements
#       name it) and the hardened runtime;
#     - it carries no com.apple.security.* entitlement except get-task-allow (which Xcode adds
#       to every development build and archive, and export removes). In particular not
#       com.apple.security.app-sandbox: Xcode or a --deep re-sign can copy
#       PassStore.entitlements onto nested code (seen with Sparkle's XPC services). A sandboxed
#       agent cannot open the app or own ~/.passstore/agent.sock; a sandboxed tool would run
#       every `passstore run` command inside PassStore's sandbox.
#   Unsigned builds (CODE_SIGNING_ALLOWED=NO, as in CI) skip the signature checks and say so.
#
# Exported app (for the release owner, after export and before notarisation; never run by the
# build):
#   verify-embedded-helpers.sh --exported /path/to/PassStore.app
#   All of the above, plus:
#     - `codesign --verify --deep --strict` on the whole app;
#     - every helper and the app are signed with a Developer ID Application certificate, by the
#       same team, with a secure timestamp;
#     - no helper carries get-task-allow;
#     - the app's entitlements carry the mach-lookup exception for <bundle id>.agent.app.

set -euo pipefail

HELPERS=(
  "PassStoreAgent:app.makio.PassStore.agent"
)
AGENT_LABEL="app.makio.PassStore.agent"
AGENT_PLIST_RELATIVE="Contents/Library/LaunchAgents/${AGENT_LABEL}.plist"
EXPORTED=0

if [[ "${1:-}" == "--exported" ]]; then
  [[ -n "${2:-}" ]] || { echo "usage: $0 [--exported /path/to/PassStore.app]" >&2; exit 2; }
  EXPORTED=1
  APP="$2"
else
  APP="${TARGET_BUILD_DIR:?}/${WRAPPER_NAME:?}"
fi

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

# Prints the value at a key path of a plist, or nothing.
plist_value() {
  /usr/bin/plutil -extract "$2" raw -o - "$1" 2>/dev/null || true
}

# --- Presence (every build) ---------------------------------------------------------------

for entry in "${HELPERS[@]}"; do
  name=${entry%%:*}
  path="${APP}/Contents/Helpers/${name}"
  [[ -f "$path" ]] || fail "missing ${path}"
  [[ -x "$path" ]] || fail "not executable: ${path}"
  if /usr/bin/otool -l "$path" | grep -q '__llvm_prf_'; then
    if [[ $EXPORTED -eq 1 || "${ACTION:-}" == "install" || "${CLANG_COVERAGE_MAPPING:-NO}" != "YES" ]]; then
      fail "${name} is built with code coverage instrumentation; an archive or export must never be"
    fi
    echo "note: coverage build; ${name} is instrumented"
  fi
done

PLIST="${APP}/${AGENT_PLIST_RELATIVE}"
[[ -f "$PLIST" ]] || fail "missing ${PLIST}"
/usr/bin/plutil -lint -s "$PLIST" >/dev/null || fail "${PLIST} is not a valid plist"
[[ "$(plist_value "$PLIST" Label)" == "$AGENT_LABEL" ]] || fail "${PLIST}: Label is not ${AGENT_LABEL}"
[[ "$(plist_value "$PLIST" BundleProgram)" == "Contents/Helpers/PassStoreAgent" ]] \
  || fail "${PLIST}: BundleProgram is not Contents/Helpers/PassStoreAgent"
for service in "${AGENT_LABEL}.app" "${AGENT_LABEL}.cli"; do
  [[ "$(plist_value "$PLIST" "MachServices.${service//./\\.}")" == "true" ]] \
    || fail "${PLIST}: MachServices does not declare ${service}"
done

if [[ $EXPORTED -eq 0 && "${CODE_SIGNING_ALLOWED:-YES}" == "NO" ]]; then
  echo "note: code signing disabled; helpers and the agent plist are embedded but signatures are not checked (unsigned build)"
  exit 0
fi

# --- Signatures (signed builds and exports) -----------------------------------------------

if [[ $EXPORTED -eq 1 ]]; then
  /usr/bin/codesign --verify --deep --strict "$APP" || fail "${APP} does not pass codesign --verify --deep --strict"
fi

app_info=""
app_team=""
if [[ $EXPORTED -eq 1 ]]; then
  app_info=$(display "$APP")
  app_team=$(sed -n 's/^TeamIdentifier=//p' <<<"$app_info")
  grep -q '^Authority=Developer ID Application: ' <<<"$app_info" \
    || fail "PassStore.app is not signed with a Developer ID Application certificate"
  grep -q '^Timestamp=' <<<"$app_info" || fail "PassStore.app has no secure timestamp (sign with --timestamp)"
  if ! app_entitlements=$(/usr/bin/codesign --display --entitlements - --xml "$APP" 2>&1); then
    fail "codesign could not read the entitlements of PassStore.app: ${app_entitlements}"
  fi
  bundle_id=$(plist_value "${APP}/Contents/Info.plist" CFBundleIdentifier)
  grep -q "<string>${bundle_id}\.agent\.app</string>" <<<"$app_entitlements" \
    || fail "PassStore.app lacks the mach-lookup exception for ${bundle_id}.agent.app"
fi

for entry in "${HELPERS[@]}"; do
  name=${entry%%:*}
  expected=${entry#*:}
  path="${APP}/Contents/Helpers/${name}"

  /usr/bin/codesign --verify --strict "$path" || fail "${name} is not validly signed"
  info=$(display "$path")
  identifier=$(sed -n 's/^Identifier=//p' <<<"$info")
  [[ "$identifier" == "$expected" ]] || fail "${name} is signed as '${identifier}', expected '${expected}'"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info" \
    || fail "${name} is not signed with the hardened runtime"

  if ! entitlements=$(/usr/bin/codesign --display --entitlements - --xml "$path" 2>&1); then
    fail "codesign could not read the entitlements of ${name}: ${entitlements}"
  fi
  keys=$(grep -Eo '<key>[^<]+</key>' <<<"$entitlements" | sed -E 's#</?key>##g' || true)
  while IFS= read -r key; do
    [[ -z "$key" ]] && continue
    case "$key" in
      com.apple.security.get-task-allow)
        [[ $EXPORTED -eq 1 ]] && fail "the exported ${name} carries ${key}"
        ;;
      com.apple.security.app-sandbox)
        fail "${name} carries the App Sandbox entitlement; it must be signed without PassStore's entitlements"
        ;;
      com.apple.security.*)
        fail "${name} carries ${key}; it must be signed without PassStore's entitlements"
        ;;
    esac
  done <<<"$keys"

  if [[ $EXPORTED -eq 1 ]]; then
    grep -q '^Authority=Developer ID Application: ' <<<"$info" \
      || fail "${name} is not signed with a Developer ID Application certificate"
    grep -q '^Timestamp=' <<<"$info" || fail "${name} has no secure timestamp (sign with --timestamp)"
    team=$(sed -n 's/^TeamIdentifier=//p' <<<"$info")
    [[ -n "$team" && "$team" != "not set" ]] || fail "the exported ${name} is not signed by a developer team"
    [[ "$team" == "$app_team" ]] || fail "${name} is signed by team ${team}, PassStore.app by ${app_team}"
  fi

  echo "verify-embedded-helpers: ${name} is signed as ${identifier}, hardened, without app entitlements"
done
