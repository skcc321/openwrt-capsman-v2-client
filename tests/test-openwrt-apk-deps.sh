#!/bin/sh
# Usage: sh tests/test-openwrt-apk-deps.sh /path/to/sdk/apk /path/to/capagent.apk
# Check the generated package metadata; checking DEPENDS text in the recipe
# alone would miss an SDK that silently drops the dependency.
set -eu
[ "$#" -eq 2 ] || { printf 'usage: %s APK TOOL_BUILT_PACKAGE\n' "$0" >&2; exit 2; }
metadata=$("$1" adbdump "$2")
if ! printf '%s\n' "$metadata" | awk '
    /^  depends:/ { deps = 1; next }
    /^  [^ ]/ { deps = 0 }
    deps && /^    - iw$/ { found = 1 }
    END { exit !found }
'; then
    printf 'FAIL: capagent apk does not depend on iw\n' >&2
    exit 1
fi
printf 'PASS: capagent apk declares iw\n'
