#!/bin/sh
# Synthetic lab fixture. Do not run on an AP or any connected guest.
set -eu
umask 077
fail() { echo "FAIL: $*" >&2; exit 1; }
wait_for() {
    local n=0
    until "$@"; do
        n=$((n+1)); [ "$n" -lt 20 ] || return 1
        sleep 1
    done
}

# Require a no-uplink QEMU guest before writing any configuration. Probe only
# the unconnected fixture, not the host or a real wireless device.
[ "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU ] || fail 'not the fixture VM'
[ ! -e /sys/class/net/eth0 ] && [ -z "$(ip route show default)" ] || fail 'uplink present'
[ ! -e /etc/cap/client.key ] || fail 'provisioned image'
wait_for test -d /sys/class/ieee80211/phy2 || fail 'hwsim not ready'
for phy in phy0 phy1 phy2; do
    case "$(readlink -f "/sys/class/ieee80211/$phy/device")" in
        */mac80211_hwsim/hwsim[012]) ;;
        *) fail "unexpected $phy" ;;
    esac
done
wait_for ubus call network.wireless status >/dev/null 2>&1 || fail 'netifd not ready'
[ -z "$(pidof capagent || :)" ] && [ ! -e /var/run/capagent-vaps.state ] || fail 'not cold'
printf 'PASS no uplink, verified hwsim PHYs and no CAP process or journal\n'

work=$(mktemp -d)
psk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
sae=synthetic-lab-fallback-only

# Shut down isolated guest radios before changing the snapshot's configs.
wifi down
cat > "$work/network.approved" <<'EOT'
config interface 'loopback'
    option device 'lo'
    option proto 'static'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'
EOT
for vid in 71 72; do
    cat >> "$work/network.approved" <<EOT
config device
    option type '8021q'
    option ifname 'fxtrunk'
    option vid '$vid'
    option name 'fxtrunk.$vid'
config device
    option type 'bridge'
    option name 'br-v$vid'
    list ports 'fxtrunk.$vid'
config interface 'v$vid'
    option device 'br-v$vid'
    option proto 'none'
EOT
done
cat > "$work/wireless.approved" <<EOT
config wifi-device 'radio0'
    option type 'mac80211'
    option phy 'phy0'
    option band '2g'
    option channel '1'
    option htmode 'HT20'
config wifi-iface 'local0'
    option device 'radio0'
    option network 'v71'
    option mode 'ap'
    option ssid 'fixture-offline-psk'
    option encryption 'psk2+ccmp'
    option key '$psk'
    option ieee80211w '1'
    option isolate '1'
config wifi-device 'radio1'
    option type 'mac80211'
    option phy 'phy1'
    option band '5g'
    option channel '36'
    option htmode 'VHT20'
config wifi-iface 'local1'
    option device 'radio1'
    option network 'v72'
    option mode 'ap'
    option ssid 'fixture-offline-sae'
    option encryption 'sae'
    option key '$sae'
    option ieee80211w '2'
    option isolate '1'
EOT

# Two independently live on-link endpoints on separate VLANs of one entirely
# guest-local trunk. No default route or router is involved in the negative.
ip link add fxtrunk type veth peer name fxpeer
ip link set fxtrunk up
ip link set fxpeer up
for vid in 71 72; do
    ip netns add "v$vid"
    ip link add link fxpeer name "fxpeer.$vid" type vlan id "$vid"
    ip link set "fxpeer.$vid" netns "v$vid"
    ip -n "v$vid" link set "fxpeer.$vid" up
    ip -n "v$vid" addr add "198.18.0.$vid/24" dev "fxpeer.$vid"
    ip -d -n "v$vid" link show "fxpeer.$vid" | grep -E "vlan protocol 802.1Q id $vid([[:space:]]|$)"
done

# Trust inputs in this one-use fixture come from the test, not the guest RTC
# or START state: an exact snapshot, generation and synthetic trusted clock.
same_file() {
    local left right
    left=$(sha256sum "$1" 2>/dev/null) && right=$(sha256sum "$2" 2>/dev/null) &&
        [ "${left%% *}" = "${right%% *}" ]
}
valid() {
    [ "$1" = fixture-4 ] || return 1
    case "$2" in ''|*[!0-9]*) return 1;; esac
    [ "$2" -ge 10 ] && [ "$2" -lt 20 ] &&
        same_file "$work/wireless.approved" "$3" &&
        same_file "$work/network.approved" "$4" &&
        same_file /etc/config/network "$4"
}
empty_radios() {
    local radio ap status up pending objects devices list rc
    status=$(ubus call network.wireless status) || return 1
    for radio in radio0 radio1; do
        up=$(jsonfilter -s "$status" -e "@.$radio.up") || return 1
        pending=$(jsonfilter -s "$status" -e "@.$radio.pending") || return 1
        [ "$up:$pending" = false:false ] || { echo "release: $radio up=$up pending=$pending"; return 1; }
    done
    list=$(iw dev) || return 1
    devices=$(printf '%s\n' "$list" | awk '$1 == "Interface" {print $2}')
    [ -z "$devices" ] || { echo "release: live devices $devices"; return 1; }
    objects=$(ubus list) || return 1
    if printf '%s\n' "$objects" | grep -q '^hostapd\.'; then echo 'release: per-BSS objects remain'; return 1; fi
    printf '%s\n' "$objects" | grep -qx hostapd || { echo 'release: global hostapd unavailable'; return 1; }
    for ap in phy0-ap0 phy1-ap0; do
        [ ! -e "/var/run/hostapd/$ap" ] || { echo "release: $ap socket remains"; return 1; }
        rc=0
        ubus call hostapd bss_info "{\"iface\":\"$ap\"}" >/dev/null 2>&1 || rc=$?
        case "$rc" in
            4|252) ;; # UBUS_STATUS_NOT_FOUND, including its negative form.
            *) echo "release: $ap bss_info rc=$rc not a clean absence"; return 1;;
        esac
    done
}
ready_bss() {
    local ap=$1 vid=$2 state
    state=$(ubus call "hostapd.$ap" get_status 2>/dev/null) || return 1
    [ "$(jsonfilter -s "$state" -e '@.status')" = ENABLED ] &&
        iw dev "$ap" info | grep -q 'type AP' &&
        [ -S "/var/run/hostapd/$ap" ] &&
        [ -e "/sys/class/net/br-v$vid/brif/$ap" ] &&
        [ -e "/sys/class/net/br-v$vid/brif/fxtrunk.$vid" ] &&
        [ ! -e "/sys/class/net/br-lan/brif/$ap" ]
}
# Keep a disabled snapshot for both cold admission and the release barrier.
cp "$work/network.approved" /etc/config/network
awk '/^config wifi-iface/{skip=1} /^config wifi-device/{skip=0; print; print "    option disabled 1"; next} !skip' \
    "$work/wireless.approved" > "$work/wireless.disabled"
cp "$work/wireless.disabled" /etc/config/wireless
/etc/init.d/network reload
wifi down radio0
wifi down radio1
radio_evidence() {
    ubus call network.wireless status | jsonfilter -e '@.*.up' -e '@.*.pending' || :
    iw dev || :
    ubus list | awk '/^hostapd([.]|$)/' || :
    logread | grep -E 'hostapd.*(->|AP-ENABLED|fail|cannot|invalid)|netifd.*(PHY|failed|error)' | tail -25 || :
    for p in /var/run/hostapd-phy*.conf /var/run/hostapd/*; do
        [ ! -e "$p" ] || ls -ld "$p"
    done
}
policy_matches() {
    local ap=$1 pmf=$2 akm=$3 info expected
    info=$(ubus call hostapd bss_info "{\"iface\":\"$ap\"}") || return 1
    expected=$(jsonfilter -s "$info" -e '@.wpa' -e '@.wpa_pairwise' -e '@.ieee80211w' -e '@.wpa_key_mgmt') || return 1
    [ "$expected" = "$(printf '2\nCCMP\n%s\n%s' "$pmf" "$akm")" ] || return 1
    grep -qx 'ap_isolate=1' "/var/run/hostapd-${ap%-*}.conf" || return 1
    printf 'PASS effective RSN/CCMP, AKM=%s, PMF=%s, AP isolation: %s\n' "$akm" "$pmf" "$ap"
}
cold_baseline() {
    if empty_radios; then return 0; fi
    # First-boot netifd can finish a queued radio setup after an early down.
    # Retry only on these reserved disabled hwsim radios before any BSS exists.
    same_file "$work/wireless.disabled" /etc/config/wireless || fail 'disabled baseline changed'
    [ -z "$(iw dev | awk '$1 == "Interface" {print $2}')" ] || fail 'unexpected cold owner'
    wifi down radio0 && wifi down radio1 || fail 'cold scoped down'
    return 1
}
wait_for cold_baseline || { radio_evidence; fail 'no independent empty-PHY baseline'; }

live_vlan_ports() {
    local vid link
    for vid in 71 72; do
        set -- /sys/class/net/br-v"$vid"/brif/*
        [ "$#" -eq 1 ] && [ "${1##*/}" = "fxtrunk.$vid" ] || return 1
        [ -e "/sys/class/net/fxtrunk.$vid/lower_fxtrunk" ] || return 1
        link=$(ip -d link show "fxtrunk.$vid") || return 1
        printf '%s\n' "$link" | grep -Eq "vlan protocol 802\.1Q id $vid([[:space:]]|$)" || return 1
    done
}
auth_start() {
    valid "$@" && empty_radios && live_vlan_ports || return 1
    cp "$3" /etc/config/wireless && wifi reload &&
        ubus call network.wireless up '{"device":"radio0"}' &&
        ubus call network.wireless up '{"device":"radio1"}'
}
refuse() {
    local label=$1; shift
    if auth_start "$@"; then fail "unsafe admission: $label"; fi
    empty_radios || fail "AP created after rejection: $label"
    printf 'PASS reject %s; no BSS\n' "$label"
}
wireless="$work/wireless.approved"
network="$work/network.approved"
refuse missing fixture-4 10 "$work/absent" "$network"
refuse stale-generation fixture-3 10 "$wireless" "$network"
refuse expired fixture-4 20 "$wireless" "$network"
refuse untrusted-time fixture-4 '' "$wireless" "$network"
for rule in "s/psk2+ccmp/none/" "s/ieee80211w '2'/ieee80211w '1'/" "s/network 'v71'/network 'lan'/" "s/$psk/stale-fixture-key/"; do
    sed "$rule" "$wireless" > "$work/changed"
    refuse wireless-policy-drift fixture-4 10 "$work/changed" "$network"
done
sed "s/vid '72'/vid '70'/" "$network" > "$work/changed"
refuse wrong-vid fixture-4 10 "$wireless" "$work/changed"
ip link set dev fxtrunk.71 nomaster
refuse missing-live-vlan-port fixture-4 10 "$wireless" "$network"
ip link set dev fxtrunk.71 master br-v71

# A same-PHY foreign interface must not be removed to force admission.
iw phy phy0 interface add foreign0 type monitor
if auth_start fixture-4 10 "$wireless" "$network"; then fail 'accepted foreign owner'; fi
iw dev foreign0 info >/dev/null || fail 'foreign interface removed'
iw dev foreign0 del
printf 'PASS foreign interface left untouched on admission\n'

auth_start fixture-4 10 "$wireless" "$network" || fail 'approved native start'
wait_for ready_bss phy0-ap0 71 || { radio_evidence; fail 'native radio0 readiness'; }
wait_for ready_bss phy1-ap0 72 || { radio_evidence; fail 'native radio1 readiness'; }
printf 'PASS approved native BSSes and bridge ports with manager absent\n'

stations() {
    policy_matches phy0-ap0 1 'WPA-PSK WPA-PSK-SHA256' || return 1
    policy_matches phy1-ap0 2 SAE || return 1
    printf '%s\n' "$psk" | sh /tmp/fixture-station.sh fixture-offline-psk \
        198.18.0.11 198.18.0.71 2 psk required 0 br-v71 198.18.0.72 || return 1
    printf '%s\n' "$sae" | sh /tmp/fixture-station.sh fixture-offline-sae \
        198.18.0.12 198.18.0.72 5 sae required 0 br-v72 198.18.0.71
}
stations || fail 'initial fresh authentication or VLAN traffic'

native_owned() {
    local status devices
    status=$(ubus call network.wireless status) || return 1
    [ "$(jsonfilter -s "$status" -e '@.radio0.interfaces[*].section')" = local0 ] &&
        [ "$(jsonfilter -s "$status" -e '@.radio1.interfaces[*].section')" = local1 ] &&
        [ "$(jsonfilter -s "$status" -e '@.radio0.interfaces[*].ifname')" = phy0-ap0 ] &&
        [ "$(jsonfilter -s "$status" -e '@.radio1.interfaces[*].ifname')" = phy1-ap0 ] || return 1
    devices=$(iw dev) || return 1
    devices=$(printf '%s\n' "$devices" | awk '$1 == "Interface" {print $2}' | sort)
    [ "$devices" = "$(printf 'phy0-ap0\nphy1-ap0')" ] &&
        ready_bss phy0-ap0 71 && ready_bss phy1-ap0 72
}

# Inject a ready->failed takeover transition; no CHR session in this guest.
# The host fixture separately exercises fresh CAP ownership and CAP cleanup.
[ -z "$(pidof capagent || :)" ] || fail 'unexpected reconciler'
old0=$(cat /sys/class/net/phy0-ap0/ifindex)
old1=$(cat /sys/class/net/phy1-ap0/ifindex)
iw phy phy0 interface add foreign0 type monitor
if native_owned; then fail 'foreign owner did not block release'; fi
[ "$(cat /sys/class/net/phy0-ap0/ifindex)" = "$old0" ] &&
    [ "$(cat /sys/class/net/phy1-ap0/ifindex)" = "$old1" ] &&
    iw dev foreign0 info >/dev/null || fail 'foreign-owner check altered the owners'
iw dev foreign0 del
printf 'PASS foreign interface blocked release without removing either native BSS\n'
native_owned || fail 'native owners not verified for release'
same_file /etc/config/wireless "$wireless" || fail 'native profile changed before release'
wifi down radio0
wifi down radio1
cp "$work/wireless.disabled" /etc/config/wireless
wifi reload
wait_for empty_radios || fail 'native release barrier'
printf 'PASS native netifd teardown: no target interfaces, applied BSS config, objects or sockets\n'
refuse expired-at-rollback fixture-4 20 "$wireless" "$network"
auth_start fixture-4 11 "$wireless" "$network" || fail 'approved rollback start'
wait_for ready_bss phy0-ap0 71 || fail 'rollback radio0 readiness'
wait_for ready_bss phy1-ap0 72 || fail 'rollback radio1 readiness'
[ "$(cat /sys/class/net/phy0-ap0/ifindex)" != "$old0" ] &&
    [ "$(cat /sys/class/net/phy1-ap0/ifindex)" != "$old1" ] || fail 'rollback reused BSS identity'
stations || fail 'fresh authentication or VLAN traffic after rollback'
[ ! -e /var/run/capagent-vaps.state ] && [ -z "$(pidof capagent || :)" ] || fail 'CAP state created'
wifi down radio0
wifi down radio1
wait_for empty_radios || fail 'final native release'
printf 'PASS guest native fallback and restoration after injected failure\n'
printf 'FIXTURE_DONE_%s\n' "$FIXTURE_TOKEN"
