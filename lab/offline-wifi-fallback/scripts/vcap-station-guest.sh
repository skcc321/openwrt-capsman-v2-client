#!/bin/sh
# Runs inside an isolated lab vCAP guest. Read authentication material from stdin.
set -eu
ssid=$1
ip_addr=$2
peer=$3
band=${4:-both}
akm=${5:-psk}
pmf=${6:-disabled}
vap=${7:-0}
bridge=${8:-br-lan}
forbidden=${9:-}
reach=${10:-}
dhcp_prefix=${11:-}
dhcp_hook=${12:-}
IFS= read -r key
case "$akm" in
    psk) [ "${#key}" = 64 ]; case "$key" in *[!0-9a-f]*) exit 2;; esac; key_mgmt=WPA-PSK; key_line=psk=$key ;;
    sae) case "$key" in *'"'*|*'\'*) exit 2;; esac; key_mgmt=SAE; key_line="sae_password=\"$key\"" ;;
    *) exit 2 ;;
esac
case "$pmf" in disabled) ieee80211w=0 ;; optional) ieee80211w=1 ;; required) ieee80211w=2 ;; *) exit 2 ;; esac
case "$vap" in 0|1|2) ;; *) exit 2 ;; esac
case "$band" in 2) aps=phy0-ap$vap ;; 5) aps=phy1-ap$vap ;; both) aps="phy0-ap$vap phy1-ap$vap" ;; *) exit 2 ;; esac
case "$ssid" in ''|*[!a-zA-Z0-9_-]*) exit 2;; esac
[ "$(cat /sys/module/mac80211_hwsim/parameters/radios)" = 3 ]
[ -d /sys/class/ieee80211/phy2 ]
[ "$(cat /sys/class/ieee80211/phy2/macaddress)" = 02:00:00:00:02:00 ]
ns=capsman-test-sta
umask 077
work=$(mktemp -d /tmp/capsman-sta.XXXXXX)
created=0
moved=0
pid=
run() { ip netns exec "$ns" "$@"; }
stop_sta() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; pid=; fi
}
cleanup() {
    rc=$?
    stop_sta
    if [ "$moved" = 1 ]; then
        run iw dev capsta del 2>/dev/null || :
        run iw phy phy2 set netns 1 || { echo 'FAIL could not return phy2 to guest namespace' >&2; rc=1; }
    fi
    [ "$created" = 0 ] || ip netns del "$ns" || rc=1
    rm -rf "$work" || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ip netns add "$ns"
created=1
iw phy phy2 set netns name "$ns"
moved=1
run iw phy phy2 interface add capsta type managed
run ip link set capsta up
if [ -z "$dhcp_prefix" ]; then
    run ip addr add "$ip_addr/24" dev capsta
else
    case "$dhcp_prefix" in 198.18.170|198.18.171|198.18.172) ;; *) exit 2 ;; esac
    [ -n "$dhcp_hook" ] && [ "$band" = 2 ] || exit 2
    command -v udhcpc >/dev/null
    printf '%s\n' "$dhcp_hook" > "$work/dhcp-hook"
    chmod 700 "$work/dhcp-hook"
fi
for ap in $aps; do
    info=$(iw dev "$ap" info)
    bssid=$(printf '%s\n' "$info" | awk '$1 == "addr" {print $2}')
    freq=$(printf '%s\n' "$info" | awk '$1 == "channel" {sub(/^\(/,"",$3); print $3}')
    case "$ap:$freq" in phy0-ap[012]:2412|phy1-ap[012]:5180) ;; *) echo "Unexpected channel: $ap $freq" >&2; exit 1;; esac
    [ -e "/sys/class/net/$bridge/brif/$ap" ] || { echo "FAIL $ap is not in $bridge" >&2; exit 1; }
    if [ -n "$dhcp_prefix" ]; then
        vid=${dhcp_prefix##*.}
        [ "$(printf '%s\n' "$info" | awk '$1 == "ssid" {print $2}')" = "$ssid" ] || exit 1
        [ -e "/sys/class/net/$bridge/brif/eth0.$vid" ] &&
            [ ! -e "/sys/class/net/br-lan/brif/$ap" ] || { echo "FAIL $ap trunk placement" >&2; exit 1; }
    fi
    if [ "${CAPSMAN_SCAN_RSN:-0}" = 1 ]; then
        run iw dev capsta scan freq "$freq" ssid "$ssid" | awk '
            /^BSS /{show=0} /SSID: /{show=1}
            show && /(RSN:|Group cipher|Pairwise ciphers|Authentication suites|Capabilities:|MFP)/{print "BEACON " $0}'
    fi
    printf 'network={\nssid="%s"\nbssid=%s\nscan_freq=%s\nkey_mgmt=%s\nproto=RSN\nieee80211w=%s\n%s\n}\n' \
        "$ssid" "$bssid" "$freq" "$key_mgmt" "$ieee80211w" "$key_line" > "$work/wpa.conf"
    dbg=; [ "${CAPSMAN_STA_DEBUG:-0}" = 1 ] && dbg=-d
    run wpa_supplicant $dbg -D nl80211 -i capsta -c "$work/wpa.conf" > "$work/wpa.log" 2>&1 &
    pid=$!
    i=0
    until grep -Fq "CTRL-EVENT-CONNECTED - Connection to $bssid completed" "$work/wpa.log"; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$i" -ge 30 ]; then
            echo "FAIL $key_mgmt association with $ap ($bssid)" >&2
            [ -z "$dbg" ] || grep -E 'SAE|PMKSA|Auth|auth|CTRL-EVENT|Trying|nl80211: (Connect|Authen)' "$work/wpa.log" | tail -40 >&2
            exit 1
        fi
        i=$((i+1)); sleep 1
    done
    echo "PASS $key_mgmt association: $ap $freq MHz"
    sta=$(run iw dev capsta info | awk '$1 == "addr" {print $2}')
    if [ -n "$dhcp_prefix" ]; then
        run env DHCP_PREFIX="$dhcp_prefix" DHCP_LEASE_FILE="$work/lease" \
            udhcpc -f -q -n -t 4 -T 3 -i capsta -p "$work/udhcpc.pid" -s "$work/dhcp-hook"
        if [ ! -s "$work/lease" ] || ! IFS= read -r ip_addr < "$work/lease"; then
            echo "FAIL DHCP: no validated lease from $peer for $ssid" >&2; exit 1
        fi
        run ip addr add "$ip_addr/24" dev capsta
        default_route=$(run ip -4 route show default)
        [ -z "$default_route" ] || exit 1
        echo "PASS DHCP $ssid lease=$ip_addr/24 server=$peer station=$sta"
    fi
    run ping -I capsta -c 3 -W 2 "$peer"
    run iw dev capsta link | awk '/bitrate:|freq:/ {print}'
    if [ "$pmf" = required ]; then
        iw dev "$ap" station get "$sta" | grep -Eiq 'MFP:[[:space:]]*yes' || {
            echo 'FAIL AP station record does not confirm PMF' >&2; exit 1;
        }
        echo 'PASS AP station record confirms PMF'
    fi
    echo "PASS data path: capsta -> $ap -> $bridge -> $peer"
    if [ -n "$reach" ]; then
        run ping -I capsta -c 3 -W 3 "$reach" || { echo "FAIL same-VLAN endpoint $reach unreachable" >&2; exit 1; }
        echo "PASS same-VLAN endpoint $reach reached through the trunk"
        # Only the negative test's destination is routed; no default route.
        run ip route replace "$forbidden/32" via "$peer" dev capsta
    fi
    if [ -n "$forbidden" ]; then
        if [ -n "$dhcp_prefix" ]; then
            run ip -4 route get "$forbidden"
            packets=$(run env LC_ALL=C ping -I capsta -c 2 -W 2 "$forbidden" 2>&1) && rc=0 || rc=$?
            printf '%s\n' "$packets"
            if [ "$rc" -ne 1 ] || ! printf '%s\n' "$packets" | grep -Eq '^2 packets transmitted, 0 (packets )?received,'; then
                echo "FAIL expected two unanswered probes to $forbidden (ping rc=$rc)" >&2; exit 1
            fi
            echo "OBSERVED no echo from $forbidden; require CHR drop-counter and destination-live control"
        elif run ping -I capsta -c 2 -W 2 "$forbidden" >/dev/null 2>&1; then
            echo "FAIL unexpected cross-VLAN access to $forbidden" >&2; exit 1
        else
            echo "PASS cross-VLAN access to $forbidden blocked"
        fi
    fi
    stop_sta
done
