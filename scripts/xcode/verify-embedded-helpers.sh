#!/bin/bash
# Check the helpers embedded in PassStore.app and PassStore Agent's launchd plist.
#
# Helpers (Contents/Helpers/<name>, expected signing identifier):
#   PassStoreAgent  app.makio.PassStore.agent
#   passstore       app.makio.PassStore.cli
#
# Build phase (no arguments; uses TARGET_BUILD_DIR and WRAPPER_NAME):
#   Every build:
#     - each helper is there and executable;
#     - no helper carries code coverage instrumentation, unless Xcode is instrumenting this build
#       (CLANG_COVERAGE_MAPPING=YES, which the scheme's coverage setting turns on for build,
#       build-for-testing and test). Never in an archive (ACTION=install) or an export.
#     - Contents/Library/LaunchAgents/app.makio.PassStore.agent.plist (terminal access only,
#       started on demand) is there, is a valid plist, has exactly the keys Label,
#       BundleProgram, AssociatedBundleIdentifiers, MachServices, LimitLoadToSessionType and
#       ProcessType (no KeepAlive, RunAtLoad, program arguments, environment or sockets), with
#       the expected values, and MachServices declares exactly the agent's two services.
#     - Contents/Library/LaunchAgents/app.makio.PassStore.agent.ssh.plist (registered instead
#       while the SSH agent is on) has the same keys and values except its Label, plus exactly
#       ProgramArguments [PassStoreAgent, --ssh-agent], RunAtLoad true and
#       KeepAlive {SuccessfulExit: false}: its socket must exist while the app is closed.
#     Both are sealed by the app's signature; SMAppService refuses a plist whose BundleProgram
#     is missing.
#   Signed builds (ad-hoc included), additionally:
#     - each helper's signature is valid, with its expected identifier (the peer requirements
#       name it) and the hardened runtime;
#     - its entitlements are exactly the allowed ones (a whitelist, not a list of forbidden
#       keys), plus com.apple.security.get-task-allow, which Xcode adds to every development
#       build and archive and export removes. Any other key, or another value, fails: Xcode or a
#       --deep re-sign can copy PassStore.entitlements onto nested code (seen with Sparkle's XPC
#       services).
#         passstore       none. A sandboxed tool would run every `passstore run` command
#                         inside a sandbox.
#         PassStoreAgent  the App Sandbox: macOS refuses to register a LaunchAgent of a
#                         sandboxed app unless the agent is sandboxed too. Exactly
#                         com.apple.security.app-sandbox = true;
#                         ...temporary-exception.files.home-relative-path.read-write =
#                         ["/.passstore/"] (the SSH socket's folder); and
#                         ...temporary-exception.sbpl with exactly the rules in
#                         PassStoreAgent/PassStoreAgent.entitlements: bind and connect Unix
#                         sockets under ~/.passstore (the file exception does not cover them),
#                         and read the Info.plist of an app in ~/Applications (the agent reads
#                         its own app's build; /Applications is readable anyway).
#   Unsigned builds (CODE_SIGNING_ALLOWED=NO, as in CI) skip the signature checks and say so.
#
# App Store variant (build setting PASSSTORE_APP_STORE=YES, R7): the opposite. Every helper (the
# agent and the tool), the agent's plists and the Contents/Library/LaunchAgents folder must be
# absent (strip-agent-for-app-store.sh removed them), and on a signed build the app's
# entitlements must not name <bundle id>.agent.app.
#
# Exported app (for the release owner, after export and before notarisation; never run by the
# build):
#   verify-embedded-helpers.sh --exported /path/to/PassStore.app
#   All of the above, plus:
#     - `codesign --verify --deep --strict` on the whole app;
#     - every helper and the app are signed with a Developer ID Application certificate, by the
#       same team, with a secure timestamp;
#     - the app has the hardened runtime and no get-task-allow;
#     - the helpers carry exactly the entitlements above (not even get-task-allow);
#     - the app's entitlements carry the mach-lookup exception for <bundle id>.agent.app.
#   verify-embedded-helpers.sh --exported-app-store /path/to/PassStore.app
#     The App Store variant's checks above, on an exported app.

set -euo pipefail

HELPERS=(
  "PassStoreAgent:app.makio.PassStore.agent"
  "passstore:app.makio.PassStore.cli"
)
AGENT_LABEL="app.makio.PassStore.agent"
APP_IDENTIFIER="app.makio.PassStore"
AGENT_PLIST_RELATIVE="Contents/Library/LaunchAgents/${AGENT_LABEL}.plist"
SSH_AGENT_LABEL="${AGENT_LABEL}.ssh"
SSH_AGENT_PLIST_RELATIVE="Contents/Library/LaunchAgents/${SSH_AGENT_LABEL}.plist"
EXPECTED_PLIST_KEYS="AssociatedBundleIdentifiers BundleProgram Label LimitLoadToSessionType MachServices ProcessType"
EXPECTED_SSH_PLIST_KEYS="AssociatedBundleIdentifiers BundleProgram KeepAlive Label LimitLoadToSessionType MachServices ProcessType ProgramArguments RunAtLoad"
EXPECTED_MACH_SERVICES="${AGENT_LABEL}.app ${AGENT_LABEL}.cli"
# PassStore Agent's entitlements (see above). The sbpl rules are compared with this file.
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AGENT_ENTITLEMENTS_FILE="${SCRIPT_DIR}/../../PassStoreAgent/PassStoreAgent.entitlements"
AGENT_SANDBOX_KEY="com.apple.security.app-sandbox"
AGENT_FOLDER_KEY="com.apple.security.temporary-exception.files.home-relative-path.read-write"
AGENT_SBPL_KEY="com.apple.security.temporary-exception.sbpl"
AGENT_FOLDER="/.passstore/"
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
  [[ ! -e "${APP}/${SSH_AGENT_PLIST_RELATIVE}" ]] || fail "the App Store variant must not contain ${SSH_AGENT_PLIST_RELATIVE}"
  [[ ! -e "${APP}/Contents/Library/LaunchAgents" ]] || fail "the App Store variant must not contain Contents/Library/LaunchAgents"
  if is_signed_build; then
    app_entitlements=$(entitlements_of "$APP")
    if grep -q "\.agent\.app</string>" <<<"$app_entitlements"; then
      fail "the App Store variant's entitlements name PassStore Agent's service (.agent.app)"
    fi
    echo "verify-embedded-helpers: App Store variant without PassStore Agent, passstore, the agent's plists or its mach-lookup exception"
  else
    echo "note: code signing disabled; App Store variant has no PassStore Agent, passstore or the agent's plists (entitlements not checked: unsigned build)"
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

# Prints the sorted keys of the dictionary at a key path of a plist (the top level with "."),
# on one line.
dictionary_keys() {
  local xml
  if [[ "$2" == "." ]]; then
    xml=$(/usr/bin/plutil -convert xml1 -o - "$1" 2>/dev/null) || fail "$1 could not be read"
  else
    xml=$(/usr/bin/plutil -extract "$2" xml1 -o - "$1" 2>/dev/null) || fail "$1: $2 is missing"
  fi
  # plutil writes one tab per level: the dictionary's own keys have exactly one.
  grep -E $'^\t<key>' <<<"$xml" | sed -E 's#^[[:space:]]*<key>([^<]*)</key>.*#\1#' | sort | tr '\n' ' ' | sed 's/ $//' || true
}

# Checks one launchd plist: $1 path, $2 label, $3 expected top-level keys.
check_agent_plist() {
  local plist=$1 label=$2 expected_keys=$3
  [[ -f "$plist" ]] || fail "missing ${plist}"
  /usr/bin/plutil -lint -s "$plist" >/dev/null || fail "${plist} is not a valid plist"
  local top_keys
  top_keys=$(dictionary_keys "$plist" .)
  [[ "$top_keys" == "$expected_keys" ]] || fail "${plist}: keys are '${top_keys}', expected exactly '${expected_keys}'"
  [[ "$(plist_value "$plist" Label)" == "$label" ]] || fail "${plist}: Label is not ${label}"
  [[ "$(plist_value "$plist" BundleProgram)" == "Contents/Helpers/PassStoreAgent" ]] \
    || fail "${plist}: BundleProgram is not Contents/Helpers/PassStoreAgent"
  [[ "$(plist_value "$plist" AssociatedBundleIdentifiers.0)" == "$APP_IDENTIFIER" && -z "$(plist_value "$plist" AssociatedBundleIdentifiers.1)" ]] \
    || fail "${plist}: AssociatedBundleIdentifiers is not [${APP_IDENTIFIER}]"
  [[ "$(plist_value "$plist" LimitLoadToSessionType)" == "Aqua" ]] || fail "${plist}: LimitLoadToSessionType is not Aqua"
  [[ "$(plist_value "$plist" ProcessType)" == "Interactive" ]] || fail "${plist}: ProcessType is not Interactive"
  local mach_keys
  mach_keys=$(dictionary_keys "$plist" MachServices)
  [[ "$mach_keys" == "$EXPECTED_MACH_SERVICES" ]] || fail "${plist}: MachServices declares '${mach_keys}', expected exactly '${EXPECTED_MACH_SERVICES}'"
  local service
  for service in $EXPECTED_MACH_SERVICES; do
    [[ "$(plist_value "$plist" "MachServices.${service//./\\.}")" == "true" ]] \
      || fail "${plist}: MachServices does not declare ${service}"
  done
}

check_agent_plist "${APP}/${AGENT_PLIST_RELATIVE}" "$AGENT_LABEL" "$EXPECTED_PLIST_KEYS"

SSH_PLIST="${APP}/${SSH_AGENT_PLIST_RELATIVE}"
check_agent_plist "$SSH_PLIST" "$SSH_AGENT_LABEL" "$EXPECTED_SSH_PLIST_KEYS"
[[ "$(plist_value "$SSH_PLIST" ProgramArguments.0)" == "PassStoreAgent" \
  && "$(plist_value "$SSH_PLIST" ProgramArguments.1)" == "--ssh-agent" \
  && -z "$(plist_value "$SSH_PLIST" ProgramArguments.2)" ]] \
  || fail "${SSH_PLIST}: ProgramArguments is not [PassStoreAgent, --ssh-agent]"
[[ "$(plist_value "$SSH_PLIST" RunAtLoad)" == "true" ]] || fail "${SSH_PLIST}: RunAtLoad is not true"
[[ "$(dictionary_keys "$SSH_PLIST" KeepAlive)" == "SuccessfulExit" && "$(plist_value "$SSH_PLIST" KeepAlive.SuccessfulExit)" == "false" ]] \
  || fail "${SSH_PLIST}: KeepAlive is not {SuccessfulExit: false}"

if ! is_signed_build; then
  echo "note: code signing disabled; helpers and the agent plists are embedded but signatures are not checked (unsigned build)"
  exit 0
fi

# --- Signatures (signed builds and exports) -----------------------------------------------

# Checks PassStore Agent's entitlements ($1, XML) hold exactly the expected values: the sandbox
# on, the one folder exception, and the sbpl rules of PassStoreAgent.entitlements, in order.
# The keys themselves are checked by the whitelist.
check_agent_entitlements() {
  local signed
  signed=$(mktemp "${TMPDIR:-/tmp}/passstore-agent-entitlements.XXXXXX")
  # codesign prints an "Executable=" line before the XML.
  printf '%s\n' "$1" | sed -n '/^<?xml/,$p' >"$signed"
  local sandbox_value folder_first folder_second
  sandbox_value=$(plist_value "$signed" "${AGENT_SANDBOX_KEY//./\\.}")
  folder_first=$(plist_value "$signed" "${AGENT_FOLDER_KEY//./\\.}.0")
  folder_second=$(plist_value "$signed" "${AGENT_FOLDER_KEY//./\\.}.1")
  local index=0 expected actual
  local sbpl_mismatch=""
  [[ -f "$AGENT_ENTITLEMENTS_FILE" ]] || { rm -f "$signed"; fail "missing ${AGENT_ENTITLEMENTS_FILE}"; }
  while :; do
    expected=$(plist_value "$AGENT_ENTITLEMENTS_FILE" "${AGENT_SBPL_KEY//./\\.}.${index}")
    actual=$(plist_value "$signed" "${AGENT_SBPL_KEY//./\\.}.${index}")
    [[ "$expected" == "$actual" ]] || { sbpl_mismatch="rule ${index}"; break; }
    [[ -z "$expected" ]] && break
    index=$((index + 1))
  done
  rm -f "$signed"
  [[ "$sandbox_value" == "true" ]] || fail "PassStoreAgent is not sandboxed (${AGENT_SANDBOX_KEY} is not true); macOS refuses to register it"
  [[ "$folder_first" == "$AGENT_FOLDER" && -z "$folder_second" ]] \
    || fail "PassStoreAgent: ${AGENT_FOLDER_KEY} is not exactly [${AGENT_FOLDER}]"
  [[ -z "$sbpl_mismatch" && $index -gt 0 ]] \
    || fail "PassStoreAgent: ${AGENT_SBPL_KEY} differs from PassStoreAgent/PassStoreAgent.entitlements (${sbpl_mismatch:-no rules})"
}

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

  # Whitelist: the helper's own keys, plus get-task-allow outside an export.
  entitlements=$(entitlements_of "$path")
  allowed=""
  [[ "$name" == "PassStoreAgent" ]] && allowed="${AGENT_SANDBOX_KEY} ${AGENT_FOLDER_KEY} ${AGENT_SBPL_KEY}"
  while IFS= read -r key; do
    [[ -z "$key" ]] && continue
    if [[ "$key" == "com.apple.security.get-task-allow" && $EXPORTED -eq 0 ]]; then
      continue
    fi
    [[ " ${allowed} " == *" ${key} "* ]] \
      || fail "${name} carries the entitlement ${key}; it must be signed with its own entitlements (${name}'s allow: ${allowed:-none})"
  done < <(keys_in <<<"$entitlements")
  if [[ "$name" == "PassStoreAgent" ]]; then
    check_agent_entitlements "$entitlements"
  fi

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
