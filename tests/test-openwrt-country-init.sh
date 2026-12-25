#!/bin/sh
# The init script's local-country fallback: COUNTRY= (operator override) else the first
# OpenWrt radio with wireless.radioN.country, else nothing (never a built-in value).
# usage: test-openwrt-country-init.sh [path-to-capagent.init]
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
init=${1:-$root/openwrt/capagent/files/capagent.init}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/uci" <<'UCI'
#!/bin/sh
# fake uci: radio0 without a country, radio1 with $FAKE_CC1, one non-radio section
case "$*" in
	"-q show wireless")
		printf '%s\n' "wireless.radio0=wifi-device" "wireless.radio0.type='mac80211'" \
			"wireless.default_radio0=wifi-iface" "wireless.radio1=wifi-device" ;;
	"-q get wireless.radio0.country") exit 1 ;;
	"-q get wireless.radio1.country") [ -n "$FAKE_CC1" ] && echo "$FAKE_CC1" || exit 1 ;;
	*) exit 1 ;;
esac
UCI
chmod +x "$tmp/bin/uci"
sed -n '/^uci_country() {/,/^}/p' "$init" > "$tmp/fn.sh"
[ -s "$tmp/fn.sh" ] || { echo "FAIL: uci_country() not found in the init script"; exit 1; }
check() { # name expected FAKE_CC1 COUNTRY
	got=$(PATH="$tmp/bin:$PATH" FAKE_CC1=$3 sh -c '. "$1"; COUNTRY=$2; echo "${COUNTRY:-$(uci_country)}"' sh "$tmp/fn.sh" "$4")
	[ "$got" = "$2" ] || { echo "FAIL $1: expected '$2', got '$got'"; exit 1; }
	echo "ok   $1"
}
check "uci radio1 country is the fallback" UA UA ""
check "COUNTRY= overrides uci"             GR UA GR
check "neither: nothing, no default"       "" "" ""
grep -q 'COUNTRY:-\$(uci_country)' "$init" || { echo "FAIL: common_args does not use the fallback"; exit 1; }
if grep -E '^COUNTRY=[A-Z]' "$root/openwrt/capagent/files/capagent.conf" "$root/openwrt/capagent/files/capagent-solo.conf"; then
	echo "FAIL: a built-in COUNTRY is shipped"; exit 1
fi
echo "ok   no built-in country in the shipped conf files"
