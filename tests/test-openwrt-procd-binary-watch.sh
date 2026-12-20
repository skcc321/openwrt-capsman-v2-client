#!/bin/sh
# Verify the packaged service registers its executable as an instance dependency.
# The optional argument selects an alternate init script (e.g. the baseline).
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
. "${1:-$root/openwrt/capagent/files/capagent.init}"
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { [ "$1" != file ] || printf '%s\n' "$*"; }
PREFLIGHT=/nonexistent
out=$(start_instance '' '' 0 "$PROG" --manager auto)
if [ "$out" != 'file /usr/sbin/capagent' ]; then
    printf 'FAIL: expected procd dependency for capagent executable, got: %s\n' "$out" >&2
    exit 1
fi
printf 'PASS: procd tracks the executable used by the package\n'
