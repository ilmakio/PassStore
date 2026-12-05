#!/bin/bash
# App Store variant (R7): remove PassStore Agent, its launchd plists and the `passstore` tool
# from the built app. Terminal access is not offered there: the tool would have no agent to ask.
#
# Runs as a build phase of the PassStore target, after the phases that copy the agent and the
# tool into Contents/Helpers and its plists into Contents/Library/LaunchAgents, and before Xcode
# signs the app (signing comes after every build phase, so the app's seal never covers them).
#
# One build setting governs the variant: PASSSTORE_APP_STORE = YES. It also selects
# PassStore-AppStore.entitlements (no mach-lookup exception for the agent) and the
# PASSSTORE_APP_STORE compilation condition. Any other value leaves the bundle untouched.
# verify-embedded-helpers.sh, the next phase, then checks that all of them are absent.

set -euo pipefail

if [[ "${PASSSTORE_APP_STORE:-NO}" != "YES" ]]; then
  echo "note: PASSSTORE_APP_STORE is not YES; PassStore Agent and passstore stay embedded"
  exit 0
fi

APP="${TARGET_BUILD_DIR:?}/${WRAPPER_NAME:?}"
AGENT="${APP}/Contents/Helpers/PassStoreAgent"
TOOL="${APP}/Contents/Helpers/passstore"
LAUNCH_AGENTS="${APP}/Contents/Library/LaunchAgents"

rm -f "$AGENT" "$TOOL"
rm -rf "$LAUNCH_AGENTS"
# Leave no empty folders behind.
rmdir "${APP}/Contents/Helpers" 2>/dev/null || true
rmdir "${APP}/Contents/Library" 2>/dev/null || true

[[ ! -e "$AGENT" && ! -e "$TOOL" && ! -e "$LAUNCH_AGENTS" ]] || { echo "error: could not remove PassStore Agent and passstore from ${APP}" >&2; exit 1; }
echo "strip-agent-for-app-store: removed PassStore Agent, its launchd plists and passstore (App Store variant)"
