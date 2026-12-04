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
#       plist, has exactly the keys Label, BundleProgram, AssociatedBundleIdentifiers,
#       MachServices, LimitLoadToSessionType and ProcessType (no KeepAlive, RunAtLoad, program
#       arguments, environment or sockets), with the expected values, and MachServices declares
#       exactly the agent's two services. It is sealed by the app's signature; SMAppService
#       refuses a plist whose BundleProgram is missing.
#   Signed builds (ad-hoc included), additionally:
#     - each helper's signature is valid, with its expected identifier (the peer requirements
#       name it) and the hardened runtime;
#     - its entitlements are empty, except com.apple.security.get-task-allow, which Xcode adds
#       to every development build and archive and export removes. Any other key fails (a
#       whitelist, not a list of forbidden keys): Xcode or a --deep re-sign can copy
#       PassStore.entitlements onto nested code (seen with Sparkle's XPC services). A sandboxed
#       agent cannot open the app or own ~/.passstore/agent.sock; a sandboxed tool would run
#       every `passstore run` command inside PassStore's sandbox.
#   Unsigned builds (CODE_SIGNING_ALLOWED=NO, as in CI) skip the signature checks and say so.
#
# App Store variant (build setting PASSSTORE_APP_STORE=YES, R7): the opposite. The agent, its
# plist and the Contents/Library/LaunchAgents folder must be absent (strip-agent-for-app-store.sh
# removed them), and on a signed build the app's entitlements must not name <bundle id>.agent.app.
#
# Exported app (for the release owner, after export and before notarisation; never run by the
# build):
#   verify-embedded-helpers.sh --exported /path/to/PassStore.app
#   All of the above, plus:
#     - `codesign --verify --deep --strict` on the whole app;
#     - every helper and the app are signed with a Developer ID Application certificate, by the
#       same team, with a secure timestamp;
#     - the app has the hardened runtime and no get-task-allow;
#     - no helper carries any entitlement at all (not even get-task-allow);
#     - the app's entitlements carry the mach-lookup exception for <bundle id>.agent.app.
#   verify-embedded-helpers.sh --exported-app-store /path/to/PassStore.app
#     The App Store variant's checks above, on an exported app.

set -euo pipefail

HELPERS=(
  "PassStoreAgent:app.makio.PassStore.agent"
)
AGENT_LABEL="app.makio.PassStore.agent"
APP_IDENTIFIER="app.makio.PassStore"
AGENT_PLIST_RELATIVE="Contents/Library/LaunchAgents/${AGENT_LABEL}.plist"
EXPECTED_PLIST_KEYS="AssociatedBundleIdentifiers BundleProgram Label LimitLoadToSessionType MachServices ProcessType"
EXPECTED_MACH_SERVICES="${AGENT_LABEL}.app ${AGENT_LABEL}.cli"
EXPORTED=0
APP_STORE=0

usage() {
  echo "usage: $0 [--exported | --exported-app-store /path/to/PassStore.app]" >&2
  exit 2
}

case "${1:-}" in
  --exported)
    [[ -n "${2:-}" ]] || usage
    EXPORTED=1
    APP="$2"
    ;;
  --exported-app-store)
    [[ -n "${2:-}" ]] || usage
    EXPORTED=1
    APP_STORE=1
    APP="$2"
    ;;
  "")
    APP="${TARGET_BUILD_DIR:?}/${WRAPPER_NAME:?}"
    if [[ "${PASSSTORE_APP_STORE:-NO}" == "YES" ]]; then APP_STORE=1; fi
    ;;
  *)
    usage
    ;;
esac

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

# Prints the entitlements of $1 as XML (nothing when it has none); fails loudly.
entitlements_of() {
  local output
  if ! output=$(/usr/bin/codesign --display --entitlements - --xml "$1" 2>&1); then
    fail "codesign could not read the entitlements of $1: ${output}"
  fi
  printf '%s\n' "$output"
}

# Prints every <key> in an XML plist on stdin, one per line.
keys_in() {
  grep -Eo '<key>[^<]+</key>' | sed -E 's#</?key>##g' || true
}

# Prints the value at a key path of a plist, or nothing.
plist_value() {
  /usr/bin/plutil -extract "$2" raw -o - "$1" 2>/dev/null || true
}

is_signed_build() {
  [[ $EXPORTED -eq 1 || "${CODE_SIGNING_ALLOWED:-YES}" != "NO" ]]
}

# --- App Store variant: nothing of the agent ships ----------------------------------------

if [[ $APP_STORE -eq 1 ]]; then
  for entry in "${HELPERS[@]}"; do
    name=${entry%%:*}
    [[ ! -e "${APP}/Contents/Helpers/${name}" ]] || fail "the App Store variant must not contain Contents/Helpers/${name}"
  done
  [[ ! -e "${APP}/${AGENT_PLIST_RELATIVE}" ]] || fail "the App Store variant must not contain ${AGENT_PLIST_RELATIVE}"
  [[ ! -e "${APP}/Contents/Library/LaunchAgents" ]] || fail "the App Store variant must not contain Contents/Library/LaunchAgents"
  if is_signed_build; then
    app_entitlements=$(entitlements_of "$APP")
    if grep -q "\.agent\.app</string>" <<<"$app_entitlements"; then
      fail "the App Store variant's entitlements name PassStore Agent's service (.agent.app)"
    fi
    echo "verify-embedded-helpers: App Store variant without PassStore Agent, its plist or its mach-lookup exception"
  else
    echo "note: code signing disabled; App Store variant has no PassStore Agent or plist (entitlements not checked: unsigned build)"
  fi
  exit 0
fi

# --- Presence (every build) ---------------------------------------------------------------

for entry in "${HELPERS[@]}"; do
  name=${entry%%:*}
  path="${APP}/Contents/Helpers/${name}"
  [[ -f "$path" ]] || fail "missing ${path}"
  [[ -x "$path" ]] || fail "not executable: ${path}"
  # Captured first: `otool | grep -q` under pipefail fails when grep stops reading early, which
  # would hide exactly the match it found.
  if ! load_commands=$(/usr/bin/otool -l "$path" 2>&1); then
    fail "otool could not read ${path}: ${load_commands}"
  fi
  if grep -q '__llvm_prf_' <<<"$load_commands"; then
    if [[ $EXPORTED -eq 1 || "${ACTION:-}" == "install" || "${CLANG_COVERAGE_MAPPING:-NO}" != "YES" ]]; then
      fail "${name} is built with code coverage instrumentation; an archive or export must never be"
    fi
    echo "note: coverage build; ${name} is instrumented"
  fi
done

PLIST="${APP}/${AGENT_PLIST_RELATIVE}"
[[ -f "$PLIST" ]] || fail "missing ${PLIST}"
/usr/bin/plutil -lint -s "$PLIST" >/dev/null || fail "${PLIST} is not a valid plist"
if ! plist_xml=$(/usr/bin/plutil -convert xml1 -o - "$PLIST" 2>&1); then
  fail "${PLIST} could not be read: ${plist_xml}"
fi
# plutil writes one tab per level: top-level keys have one, MachServices' keys two (the only
# nested dictionary; AssociatedBundleIdentifiers is an array of strings).
top_keys=$(grep -E $'^\t<key>' <<<"$plist_xml" | sed -E 's#^[[:space:]]*<key>([^<]*)</key>.*#\1#' | sort | tr '\n' ' ' | sed 's/ $//' || true)
[[ "$top_keys" == "$EXPECTED_PLIST_KEYS" ]] || fail "${PLIST}: keys are '${top_keys}', expected exactly '${EXPECTED_PLIST_KEYS}'"
[[ "$(plist_value "$PLIST" Label)" == "$AGENT_LABEL" ]] || fail "${PLIST}: Label is not ${AGENT_LABEL}"
[[ "$(plist_value "$PLIST" BundleProgram)" == "Contents/Helpers/PassStoreAgent" ]] \
  || fail "${PLIST}: BundleProgram is not Contents/Helpers/PassStoreAgent"
[[ "$(plist_value "$PLIST" AssociatedBundleIdentifiers.0)" == "$APP_IDENTIFIER" && -z "$(plist_value "$PLIST" AssociatedBundleIdentifiers.1)" ]] \
  || fail "${PLIST}: AssociatedBundleIdentifiers is not [${APP_IDENTIFIER}]"
[[ "$(plist_value "$PLIST" LimitLoadToSessionType)" == "Aqua" ]] || fail "${PLIST}: LimitLoadToSessionType is not Aqua"
[[ "$(plist_value "$PLIST" ProcessType)" == "Interactive" ]] || fail "${PLIST}: ProcessType is not Interactive"
mach_keys=$(grep -E $'^\t\t<key>' <<<"$plist_xml" | sed -E 's#^[[:space:]]*<key>([^<]*)</key>.*#\1#' | sort | tr '\n' ' ' | sed 's/ $//' || true)
[[ "$mach_keys" == "$EXPECTED_MACH_SERVICES" ]] || fail "${PLIST}: MachServices declares '${mach_keys}', expected exactly '${EXPECTED_MACH_SERVICES}'"
for service in $EXPECTED_MACH_SERVICES; do
  [[ "$(plist_value "$PLIST" "MachServices.${service//./\\.}")" == "true" ]] \
    || fail "${PLIST}: MachServices does not declare ${service}"
done

if ! is_signed_build; then
  echo "note: code signing disabled; helpers and the agent plist are embedded but signatures are not checked (unsigned build)"
  exit 0
fi

# --- Signatures (signed builds and exports) -----------------------------------------------

app_team=""
if [[ $EXPORTED -eq 1 ]]; then
  /usr/bin/codesign --verify --deep --strict "$APP" || fail "${APP} does not pass codesign --verify --deep --strict"
  app_info=$(display "$APP")
  app_team=$(sed -n 's/^TeamIdentifier=//p' <<<"$app_info")
  grep -q '^Authority=Developer ID Application: ' <<<"$app_info" \
    || fail "PassStore.app is not signed with a Developer ID Application certificate"
  grep -q '^Timestamp=' <<<"$app_info" || fail "PassStore.app has no secure timestamp (sign with --timestamp)"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$app_info" \
    || fail "PassStore.app is not signed with the hardened runtime"
  app_entitlements=$(entitlements_of "$APP")
  if keys_in <<<"$app_entitlements" | grep -qx 'com.apple.security.get-task-allow'; then
    fail "the exported PassStore.app carries com.apple.security.get-task-allow"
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

  # Whitelist: no entitlement at all, except get-task-allow outside an export.
  entitlements=$(entitlements_of "$path")
  while IFS= read -r key; do
    [[ -z "$key" ]] && continue
    if [[ "$key" == "com.apple.security.get-task-allow" && $EXPORTED -eq 0 ]]; then
      continue
    fi
    fail "${name} carries the entitlement ${key}; it must be signed with its own empty entitlements"
  done < <(keys_in <<<"$entitlements")

  if [[ $EXPORTED -eq 1 ]]; then
    grep -q '^Authority=Developer ID Application: ' <<<"$info" \
      || fail "${name} is not signed with a Developer ID Application certificate"
    grep -q '^Timestamp=' <<<"$info" || fail "${name} has no secure timestamp (sign with --timestamp)"
    team=$(sed -n 's/^TeamIdentifier=//p' <<<"$info")
    [[ -n "$team" && "$team" != "not set" ]] || fail "the exported ${name} is not signed by a developer team"
    [[ "$team" == "$app_team" ]] || fail "${name} is signed by team ${team}, PassStore.app by ${app_team}"
  fi

  echo "verify-embedded-helpers: ${name} is signed as ${identifier}, hardened, with no entitlements beyond those allowed"
done
