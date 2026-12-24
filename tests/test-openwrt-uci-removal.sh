#!/bin/bash
# Offline test of the uci-defaults footprint of the capagent package:
#   - the two uci-defaults scripts record what THEY added,
#   - capagent-uci-cleanup (run from prerm on removal) removes exactly that and
#     nothing the operator changed since,
#   - capagent-preflight does not wait on a netifd interface that is not
#     configured at all (a router without WAN).
# `uci` is a small flat-file stand-in (get/set/delete/show/commit); the real
# uci is exercised by the guest lifecycle test (docs/BUILD.md, apk guest run).
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
files=$root/openwrt/capagent/files
tmp=$(mktemp -d "${TMPDIR:-/tmp}/uciremoval.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
fails=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: want [$3] got [$2]"; fi; }

mkdir -p "$tmp/bin"
cat > "$tmp/bin/uci" <<'SH'
#!/bin/sh
# flat-file stand-in: one "key=value" per line in $UCI_DB
db=$UCI_DB; touch "$db"
[ "$1" = -q ] && shift
cmd=$1; shift
case "$cmd" in
get) v=$(grep -m1 "^$1=" "$db") || exit 1; printf '%s\n' "${v#*=}" ;;
set) k=${1%%=*}; v=${1#*=}
	case "$k" in *.*.*) grep -q "^${k%.*}=" "$db" || { echo "uci: Entry not found" >&2; exit 1; } ;; esac
	grep -v "^$k=" "$db" > "$db.n"; printf '%s=%s\n' "$k" "$v" >> "$db.n"; mv "$db.n" "$db" ;;
delete) grep -v -e "^$1=" -e "^$1\\." "$db" > "$db.n"; mv "$db.n" "$db" ;;
commit) echo "$1" >> "$db.commits" ;;
show) p=$1
	grep -e "^$p=" -e "^$p\\." "$db" | while IFS= read -r l; do
		k=${l%%=*}; v=${l#*=}
		case "$k" in *.*.*) printf "%s='%s'\n" "$k" "$v" ;; *) printf '%s=%s\n' "$k" "$v" ;; esac
	done ;;
esac
SH
chmod +x "$tmp/bin/uci"
printf '#!/bin/sh\nexit 0\n' > "$tmp/bin/logger"; chmod +x "$tmp/bin/logger"
# the firewall init is only reloaded when the zone was removed
export PATH="$tmp/bin:$PATH" UCI_DB="$tmp/db" UCI_CONFIG_DIR="$tmp" CAPAGENT_UCI_STATE="$tmp/state"
reset() { : > "$UCI_DB"; : > "$tmp/network"; : > "$tmp/firewall"; rm -f "$UCI_DB.commits" "$CAPAGENT_UCI_STATE"; }
cleanup() { [ -f "$files/capagent-uci-cleanup" ] || { bad "capagent-uci-cleanup missing"; return; }; sh "$files/capagent-uci-cleanup" >/dev/null 2>&1; }
defaults() { sh "$files/98-cap-dhcp138"; sh "$files/99-cap-firewall"; }
seed_net() { printf 'network.wan=interface\nnetwork.wan.proto=dhcp\n' > "$UCI_DB"; : > /dev/null; }
get() { uci -q get "$1" || echo "<unset>"; }

# 1. clean install, then removal: nothing left
reset; seed_net; : > "$tmp/fw"; printf 'firewall.defaults=defaults\n' >> "$UCI_DB"
defaults
eq "defaults add the zone"            "$(get firewall.capvlan)" zone
eq "defaults add reqopts"             "$(get network.wan.reqopts)" 138
cleanup
eq "removal deletes the zone"         "$(get firewall.capvlan)" "<unset>"
eq "removal deletes reqopts"          "$(get network.wan.reqopts)" "<unset>"
eq "removal keeps the rest of config" "$(get network.wan.proto)" dhcp
[ ! -e "$CAPAGENT_UCI_STATE" ] && ok "state file removed" || bad "state file left"

# 2. the defaults run again on upgrade: still one footprint, still removable
reset; seed_net; defaults; defaults
cleanup
eq "re-run defaults, removal: zone gone"    "$(get firewall.capvlan)" "<unset>"
eq "re-run defaults, removal: reqopts gone" "$(get network.wan.reqopts)" "<unset>"

# 3. operator already had reqopts: only our token is removed
reset; seed_net; uci set network.wan.reqopts='1 3 6'
defaults
eq "appended to the operator list"   "$(get network.wan.reqopts)" "1 3 6 138"
cleanup
eq "operator list restored"          "$(get network.wan.reqopts)" "1 3 6"

# 4. operator changed things after install: left alone
reset; seed_net; defaults
uci set firewall.capvlan.input=REJECT
uci set network.wan.reqopts='138 121'
cleanup
eq "edited zone kept"                "$(get firewall.capvlan.input)" REJECT
eq "edited reqopts kept"             "$(get network.wan.reqopts)" "138 121"

# 5. operator referenced the zone from a forwarding: zone kept
reset; seed_net; defaults
printf "firewall.@forwarding[0]=forwarding\nfirewall.@forwarding[0].src=capvlan\n" >> "$UCI_DB"
cleanup
eq "referenced zone kept"            "$(get firewall.capvlan)" zone

# 6. things that were there before the package are not ours
reset; seed_net; uci set network.wan.reqopts=138
printf 'firewall.capvlan=zone\nfirewall.capvlan.name=capvlan\n' >> "$UCI_DB"
defaults
[ ! -e "$CAPAGENT_UCI_STATE" ] && ok "pre-existing config: nothing recorded" || bad "state recorded for pre-existing config"
cleanup
eq "pre-existing zone kept"          "$(get firewall.capvlan)" zone
eq "pre-existing reqopts kept"       "$(get network.wan.reqopts)" 138

# 6b. no wan section at all (router without WAN): nothing added, nothing recorded
reset; printf 'network.lan=interface\n' > "$UCI_DB"
defaults
[ ! -e "$CAPAGENT_UCI_STATE" ] || ! grep -q '^reqopts_' "$CAPAGENT_UCI_STATE" && ok "no wan: nothing recorded" || bad "no wan: reqopts recorded"
uci set network.wan=interface; uci set network.wan.reqopts=138   # operator adds wan later
cleanup
eq "operator's own reqopts kept"     "$(get network.wan.reqopts)" 138

# 7. package installed on a unit never recorded (older package): no-op
reset; seed_net; uci set network.wan.reqopts=138; rm -f "$CAPAGENT_UCI_STATE"
cleanup
eq "no state, no change"             "$(get network.wan.reqopts)" 138

# 8. preflight: an interface that netifd does not know is not waited for
pf() { # <WAIT_IF> -> seconds taken
	local s e
	s=$(date +%s)
	WAIT_IF=$1 WAIT_TIMEOUT=6 WAIT_PHY=no WAIT_HOSTAPD=no POLL=1 sh "$files/capagent-preflight" true >/dev/null 2>&1
	e=$(date +%s); echo $((e - s))
}
cat > "$tmp/bin/ubus" <<'SH'
#!/bin/sh
# netifd answers, but has no interface object for anything (no WAN configured)
case "$1 $2" in "list network.interface") exit 0 ;; esac
exit 4
SH
chmod +x "$tmp/bin/ubus"
reset; seed_net; printf 'network.lan=interface\n' >> "$UCI_DB"; sed -i '/^network.wan/d' "$UCI_DB"
t=$(pf wan)
[ "$t" -lt 3 ] && ok "no wan configured: preflight does not wait (${t}s)" || bad "preflight waited ${t}s for an unconfigured interface"
reset; seed_net
t=$(pf wan)
[ "$t" -ge 5 ] && ok "wan configured but down: preflight still waits for it (${t}s)" || bad "preflight skipped a configured interface (${t}s)"

exit $((fails > 0))
