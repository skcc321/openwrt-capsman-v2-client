#!/bin/sh
# F2: the init scripts forward BRIDGE= from capagent.conf as --bridge NAME,
# and only then (default off, including the packaged capagent.conf).
# usage: test_bridge_init.sh <openwrt-init> <deploy-init> <packaged-capagent.conf>
# No procd, no rc.common: the scripts are sourced with stubbed procd verbs and
# the argument vector each one hands to procd is captured and inspected.
set -u
OW=$1; DEP=$2; PKGCONF=$3
T=$(mktemp -d "${TMPDIR:-/tmp}/bridge-init.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
fail=0

# Run one init's start_service with the given conf; print the captured command.
run_init() {    # $1 = init script, $2 = conf file
	(
		PROG=/bin/true
		CONF=$2
		MULTI_CONF=$T/no-multi.conf
		PREFLIGHT=$T/no-preflight
		logger() { :; }
		uci() { return 1; }
		ip() { :; }
		procd_open_instance() { :; }
		procd_close_instance() { :; }
		procd_set_param() {
			[ "$1" = command ] || return 0
			shift
			printf '%s\n' "$@" >"$T/args"
		}
		# shellcheck disable=SC1090
		. "$1"
		PROG=/bin/true
		CONF=$2
		MULTI_CONF=$T/no-multi.conf
		PREFLIGHT=$T/no-preflight
		start_service
	) >/dev/null 2>&1
	cat "$T/args" 2>/dev/null
	rm -f "$T/args"
}

has_pair() {    # has_pair <args> --bridge br-lan
	printf '%s\n' "$1" | awk -v o="$2" -v v="$3" \
		'{ if (p == o && $0 == v) f = 1; p = $0 } END { exit !f }'
}
has_opt() { printf '%s\n' "$1" | grep -qx -- "$2"; }

check() {   # check <label> <init> <conf> <expect: yes|no> [value]
	out=$(run_init "$2" "$3")
	[ -n "$out" ] || { echo "FAIL $1: no command captured"; fail=1; return; }
	if [ "$4" = yes ]; then
		has_pair "$out" --bridge "$5" ||
			{ echo "FAIL $1: --bridge $5 not forwarded"; fail=1; return; }
	else
		has_opt "$out" --bridge &&
			{ echo "FAIL $1: --bridge present but BRIDGE is unset"; fail=1; return; }
	fi
	echo "ok: $1"
}

printf 'MANAGER=auto\n' >"$T/off.conf"
printf 'MANAGER=auto\nBRIDGE=br-lan\n' >"$T/on.conf"
printf 'MANAGER=auto\nBRIDGE=\n' >"$T/empty.conf"

for pair in "openwrt:$OW" "deploy:$DEP"; do
	name=${pair%%:*}; init=${pair#*:}
	check "$name init, BRIDGE unset -> no --bridge"       "$init" "$T/off.conf"   no
	check "$name init, BRIDGE empty -> no --bridge"       "$init" "$T/empty.conf" no
	check "$name init, BRIDGE=br-lan -> --bridge br-lan"  "$init" "$T/on.conf"    yes br-lan
	check "$name init, packaged capagent.conf is default off" "$init" "$PKGCONF"  no
done
exit $fail
