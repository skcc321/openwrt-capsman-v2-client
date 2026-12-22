#!/bin/sh
# Host test: the OpenWrt init turns ISOLATE_SSIDS (capagent.conf) into one
# --isolate-ssid argument per line, and passes nothing when the key is absent
# or empty (default off).  procd is stubbed; the init is sourced as is.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
init=$root/openwrt/capagent/files/capagent.init
tmp=$(mktemp -d "${TMPDIR:-/tmp}/init-iso.XXXXXX")
trap 'rm -r "$tmp"' EXIT
fail=0

# procd / rc.common stubs: record the final command, one argument per line.
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { [ "$1" = command ] && { shift; printf '%s\n' "$@" >"$tmp/cmd"; }; }
logger() { :; }
ip() { :; }
mkdir() { :; }

. "$init"
PROG=/bin/true
PREFLIGHT=/nonexistent
MULTI_CONF=$tmp/none

run() {                                  # run <conf body> -> $tmp/cmd
	printf '%s' "$1" >"$tmp/conf"
	CONF=$tmp/conf
	unset ISOLATE_SSIDS
	rm -f "$tmp/cmd"
	start_service
}

expect() {                               # expect <name> <expected --isolate-ssid values, \n separated>
	got=$(awk '$0=="--isolate-ssid"{getline; print}' "$tmp/cmd")
	if [ "$got" = "$2" ]; then echo "ok: $1"; else
		echo "FAIL: $1: got [$got] want [$2]"; fail=1; fi
}

run ''
expect "no ISOLATE_SSIDS key: nothing passed (default off)" ""

run 'ISOLATE_SSIDS=""
'
expect "empty ISOLATE_SSIDS: nothing passed" ""

run 'ISOLATE_SSIDS="guest"
'
expect "one SSID" "guest"

run 'ISOLATE_SSIDS="guest
IoT net
*
caf\\u00e9 \$HOME"
'
expect "several lines; spaces, glob and \$ stay literal" 'guest
IoT net
*
caf\u00e9 $HOME'

run 'ISOLATE_SSIDS="
guest

"
'
expect "blank lines are skipped" "guest"

printf 'ISOLATE_SSIDS="guest\r\nIoT net\r\n"\n' >"$tmp/conf"
CONF=$tmp/conf; unset ISOLATE_SSIDS; start_service
expect "CRLF line endings are stripped" 'guest
IoT net'

# the rest of the command line is untouched and the flag is the last pair
run 'ISOLATE_SSIDS="guest"
'
last=$(tail -n 2 "$tmp/cmd" | tr '\n' ' ')
if [ "$last" = "--isolate-ssid guest " ]; then echo "ok: appended after the agent options"
else echo "FAIL: tail is [$last]"; fail=1; fi
grep -qx -- '--manager' "$tmp/cmd" && echo "ok: normal options still present" ||
	{ echo "FAIL: --manager missing"; fail=1; }

# multi-identity instances get the same list
printf 'tz1 ident1 02:00:00:00:00:01\n' >"$tmp/multi"
printf 'ISOLATE_SSIDS="guest\nIoT net"\n' >"$tmp/conf"
CONF=$tmp/conf; MULTI_CONF=$tmp/multi; unset ISOLATE_SSIDS; start_service
expect "multi-identity instance also gets the list" 'guest
IoT net'
grep -qx -- 'ident1' "$tmp/cmd" && echo "ok: multi-identity path was taken" ||
	{ echo "FAIL: multi path not taken"; fail=1; }

exit $fail
