# What of CAPsMAN v2 is actually covered

An honest matrix of the official manager's settings against what this CAP has
been **measured** to do. "Live" = Xiaomi Mi Router 4A + RB1100AHx4 /
RouterOS 7.25.1 with a real station; "lab" = CHR 7.25.1 + mac80211-hwsim, or a
virtual station on the hwsim bench.

Legend:

| Mark | Meaning |
|---|---|
| ✅ | implemented and measured (live, or live on the virtual bench where stated) |
| 🟡 | partially implemented, lab-only, implemented but not exercised end to end, or inconclusive in the tested fixture |
| ➖ | not exposed, not applicable, or no delta in the stated fixture; not proof of universal absence |
| ❌ | a real CAP setting the manager actually sends, but this CAP does not implement |

> Read this before assuming "CAPsMAN works": the provisioning path, WPA2-PSK,
> SAE, PMF and WPA2-EAP are proven end to end. Many optional per-VAP knobs
> showed no provisioning in the tested fixtures and are marked ➖ rather than green.

The rows marked "CHR 7.25.1" below come from provisioning captures of a CHR
with a virtual CAP (a "matched control" changes one setting against an
otherwise identical profile and compares the provisioning messages and the
agent's generated hostapd settings; "guest" means a disposable virtual
machine). They show what the manager sends and what the agent renders, not RF
behavior, and they do not update the older hardware results. Rows that keep
"no TLV observed" were not re-checked. The raw captures are not published
(they contain key material).

---

## Manager → CAP message coverage

| Message | Direction | Status | Notes |
|---|---|---|---|
| `0x4029` / `0xc029` join (TLS 5246) | both | ✅ live | plus certificate enrolment `0x76` → `0x77`/`0x78` |
| `0x001d` NEWPHY | CAP → manager | ✅ live | radios, bands, ciphers, interface count |
| `0x000a` / `0x00b7` / `0x0061` channels | both | ✅ live | one `0x0a` record per (freq, band, width) |
| `0x500b` create VAP | manager → CAP | ✅ live | MAC, VLAN (`0x7d`), datachan variant (`a2`) |
| `0xd00b` create reply | CAP → manager | ✅ live | real ifindex |
| `0x6016` start BSS | manager → CAP | ✅ live | SSID, RSN/WPA IE, channel; **never a passphrase** |
| `0x6017` live security change | manager → CAP | ✅ live | re-join + `own_cfg_hash` rebuild after a full local VAP/hostapd teardown, so the burst cannot leave 5 GHz BSSes down; verified 8/8 without a service restart (F82) |
| `0x600c` destroy VAP | manager → CAP | ✅ live | stop hostapd, delete netdev, release vapid |
| `0x2018` assoc/Auth report | CAP → manager | ✅ live | `0x3e` raw frame + `0x0a` channel + `0x3f` rssi; action frames on the virtual bench |
| `0x201b` EAPOL from STA | CAP → manager | ✅ live | per-BSS ext-auth socket |
| `0x201c` EAPOL to STA | manager → CAP | ✅ live | relayed, `ret=0` |
| `0x2019` Auth/Assoc/Deauth/Action to STA | manager → CAP | ✅ live | deauth `ret=0`; BTM action `len=49` on the virtual bench |
| `0x201f` keys | manager → CAP | ✅ live | GTK/IGTK/BIGTK, PTK + `SET_STATION` authorize |
| `0x200e` / `0x2015` / `0x6027` stats | both | ✅ live | signal, counters, poll |
| `0x402b` datachan rekey | manager → CAP | 🟡 protocol only | never observed on the reference manager |
| datachan c2 (`a2=1`, `a2=2`) | both | ✅ **live** | `a2=2` on the RB1100 (F72); `a2=1` on the Xiaomi **2.4 and 5 GHz** with a station `authorized: yes` and ping 0% after the per-VAP variant fix (F81/F88). The 2.4 VAP needs `datapath.traffic-processing=on-capsman` explicitly on the configuration |

## `configuration` settings

| Setting | Status | Evidence / why |
|---|---|---|
| `ssid` | ✅ live | beacon carries the manager's SSID |
| `hide-ssid=yes` | ✅ **live (v0.7.2)** | `0x6016` TLV `0x09` = 1 → hostapd `ignore_broadcast_ssid=1` on the matching BSS (2.4 multi-BSS and 5/6 GHz per-VAP). Live: `cap-hidden` is absent from a host scan (0 results) and still connects with `scan_ssid=1` |
| `security` (see below) | ✅ live | RSN IE from the manager, byte-identical |
| `datapath` (see below) | ✅ live | VLAN per VAP |
| `channel.frequency`, `band`, `width` (20/40/80) | ✅ live | `hw_mode`/`channel`/`ht_capab` derived. 6 GHz `6ghz-ax` is live at 20/40/80/160 on the virtual radio with descriptor band `0x04` (160 = width 5, not 4); `6ghz-be` uses `0x06` for EHT. 320 MHz EHT is encoded by v0.6.8 (`op_class=137`, `eht_oper_chwidth=9`, F89) |
| `country` | ➖ not provisioned | CAPsMAN v2 sends no regulatory country; the CAP uses `--country` |
| `dtim-period` | ✅ live | `0x6016` TLV `0x24` (u32) written as `dtim_period=` in that BSS only |
| `tx-power` (configuration) | 🟡 applied, driver pins it | manager sends `0x500b` TLV `0x61`; the agent calls `NL80211_CMD_SET_WIPHY` (`ret=0`). The reference mt76 driver keeps reporting 20 dBm for every value, so it is a no-op on this hardware |
| `installation` | ➖ not provisioned | no TLV observed on the wire; not implemented (hostapd defaults) |
| `chains`, `tx-chains` | 🟡 inconclusive | no normal START on the tested CHR/hwsim profiles; neither mask application nor the field's absence is proved |
| `antenna-gain` | ❌ sent, not implemented | CHR 7.25.1 + virtual CAP: `0x500b` TLV `0x62`, changing from absent to the u32 value 6 |
| `multicast-enhance` | ❌ sent, not implemented | CHR 7.25.1 changes `0x500b` TLV `0x8f` from 0 to 1 |
| `qos-classifier` | ➖ no measured provisioning delta | CHR 7.25.1 + virtual CAP with a DSCP classifier set: provisioning is identical; not a datapath QoS test |
| `beacon-interval` | ❌ sent, not implemented | CHR 7.25.1 changes `0x6016` TLV `0x23` from 100 to 500 (u32, big-endian); managed hostapd renderer does not set `beacon_int` |
| `distance` | ❌ sent, not implemented | CHR 7.25.1 changes `0x500b` TLV `0x25` (u32, `5000` is sent as `0x4c4b40`); no proof of CAP-side timing application |
| `frame-lifetime`, `guard-interval`, `hw-retries` | ➖ not found | not found in the audited 7.25.1 WiFi profile CLI argument positions; the wire was not measured |
| `hw-protection-mode` | ➖ not provisioned | no TLV observed; not implemented |
| `max-clients` | 🟡 inconclusive | CHR 7.25.1: a guest run with `max-clients` set produced no generated `max_num_sta`; the provisioning messages were not compared, so an ignored TLV would look the same; admission with two stations not tested |
| Frequency lists, `skip-dfs-channels` | 🟡 CHR 7.25.1: list failed in guest; DFS policy not tested | two individually usable non-DFS frequencies, used together as a list, returned the generic error `0x6012` without a matching START. A DFS-capable selection did not reach a working state with either `skip-dfs-channels` value in the guest. No CAC/radar verdict |

## `security` settings

| Setting | Status | Evidence / why |
|---|---|---|
| `authentication-types=wpa2-psk` | ✅ **live** | 4-way via the manager, `authorized: yes`, ping |
| `passphrase` | ✅ by design | stays on the manager: the CAP never receives it and generates no PSK |
| `management-protection=disabled` | ✅ live | the current default profiles |
| `management-protection=required` (PMF) | ✅ **live** | manager sets MFPR; the CAP writes `ieee80211w=2` and reproduces the RSN IE (`caps=0x02c0`); station with MFP=2 → `authorized: yes`, `SET_STATION MFP ret=0`, ping 3/3 0% loss. Also verified in the multi-identity topology |
| `management-protection` change on a live VAP | ✅ **live** | `0x6017` re-join + `own_cfg_hash`, no identity restart (F76). A new security object still needs its passphrase at creation |
| `group-key-update` | ➖ manager-owned | the CAP writes `wpa_group_rekey=0`; the manager owns rekeying, so there is no CAP-side knob |
| `wpa3` / SAE (`authentication-types=wpa3-psk`) | ✅ **live, single-identity and multi-identity** | manager `auth-type=wpa3-psk mfp=yes`, CAP `wpa_key_mgmt=SAE ieee80211w=2 sae_pwe=2`, `0x201c` len=209 → `0x201b` → `0x201f`, station `authorized: yes`, ping 0% (F48/F76) |
| `owe` | ✅ **live (CAP-local OWE)** | the manager still provisions the SSID/security/channel/VLAN, but RouterOS 7.25.1 never sends a DH-bearing `0x6019` and deauthenticates a relayed OWE assoc. A pure-OWE VAP is therefore completed by the CAP's hostapd (`wpa_key_mgmt=OWE`, `ieee80211w=2`, no `external_rsn_auth`); a station performs the OWE DH, the 4-way and pings 3/3 0% (F80). The manager's registration table does not show that client |
| `wpa2-eap` / 802.1X / RADIUS | ✅ **live** | `sec-eap` (wpa2-eap, peap, ccmp) + FreeRADIUS 3.2.8 on 10.0.0.3 (`captest`); CAP writes `wpa_key_mgmt=WPA-EAP`, `ieee80211w=1`, `external_rsn_auth=1` (patch `9999a` allows AKM 1/5); station `authorized: yes`, RADIUS logs the user, ping 3/3 0% loss (F53). The earlier `invalid Message-Authenticator` failure was a duplicate/stale RADIUS entry, since fixed |
| `wpa-psk-sha256` | ➖ not exercised | RouterOS 7.25.1 has no SHA256-only security value to select; the CAP parses AKM 6 but the path is not exercised |
| `wps` | ➖ not exposed | CAPsMAN v2 does not provision WPS to the CAP |
| `ft`, `ft-over-ds`, `ft-mobility-domain` | 🟡 manager IE only; FT-PSK failed | In CHR 7.25.1 the Mobility Domain IE (ID 54) inside `0x6016` TLV `0x04` changes with FT, domain and over-DS. In a matched guest control hostapd rejected FT-PSK with external RSN auth, and an FT-SAE profile rendered ordinary SAE. `rsn_decide.h` parses AKM 3/4 and the mobility domain. No FT association proved. |
| `sae-pwe`, SAE thresholds and groups | 🟡 CHR 7.25.1: no negotiated result | In a matched control the accepted H2E value changed the START IE blob but not rendered `sae_pwe=2`; tested threshold/group values did not change matched CREATEVAP/START. |

## `datapath` settings

| Setting | Status | Evidence / why |
|---|---|---|
| `traffic-processing=on-cap` | ✅ **live, ping 0% loss** (master BSS, or a per-SSID CAP identity — F63/F74) | the supported mode: the manager is the authenticator, the CAP forwards. The agent creates `br-vlan<N>` on demand; the image ships the `br-vlan*` zone |
| `vlan-id` | ✅ live | per-VAP `bridge=` to `br-vlan<N>` |
| `traffic-processing=on-capsman` (`a2=1`) | ✅ **live on the Xiaomi 2.4 and 5 GHz** (F81/F88) | manager sends `a2=1`; the CAP arms the plain datachan on UDP 5248 and a station gets `authorized: yes` + ping 3/3 0% through the manager (`datachan plain` frames both ways). The 2.4 VAP needs `datapath.traffic-processing=on-capsman` explicitly on the configuration (F88); `--datachan --datapath-bridge` is required |
| `traffic-processing=on-capsman-secure` (`a2=2`) | ✅ **live on the RB1100** (F72) | manager sends `a2=2` + 32-byte key + cookie; CAP installs it, listens on UDP 5248, station `authorized: yes` + ping 0% with encrypted datachan frames. The radio-less CHR still never runs the manager key install |
| multi-passphrase / PPSK | ➖ not available | RouterOS 7.25.1 exposes only a `multi-passphrase-group` boolean (no passphrase-group object), so there is nothing to provision; per-station keys are manager-side anyway |
| `bridge`, `interface`, `interface-list` | ➖ not provisioned | the CAP derives the bridge from `vlan-id`; no such TLV is sent |
| `local-forwarding` | ➖ not applicable | not a separate CAPsMAN v2 setting here; the supported equivalent is `traffic-processing=on-cap`, and CAPsMAN v2 never sends the PSK |
| Client Isolation (`client-isolation`) | ➖ no delta on the tested `on-cap` path | A matched CHR 7.25.1 control showed no CREATEVAP/START delta and `ap_isolate=0`. Do not rely on this flag for same-BSS policy or infer controller-tunnel behavior from this test. |
| `client-to-client-forwarding` | ➖ not provisioned | no TLV observed; not implemented |
| `.1x-forwarding` | ➖ not provisioned | no TLV observed; not implemented |

## `provisioning` / manager side

| Setting | Status | Evidence / why |
|---|---|---|
| `action=create-dynamic-enabled` | ✅ live | 8 VAPs from two rules, or 8 masters from eight fake-radio rules (multi-identity/solo) |
| `master-configuration` + `slave-configurations` | ✅ **live** | 1 master + 3 virtuals per radio, all four authenticate on both bands. 2.4 GHz uses the manager's derived BSSIDs; 5 GHz uses the dynamic `2A:...:85/86/87` with `patches/mt76/0001` + `0002` (sequential slots, RX drop fix, driver TX ACK promotion), plus one hostapd per VAP (F92). Solo/multi-identity: 8 masters |
| `radio-mac` | ✅ live | matched against NEWPHY; on 5 GHz the real radio carries a dynamic master+3 manager virtuals (F92); a fake-radio layout needs a distinct first byte per radio (F74) |
| `require-peer-certificate=no` | ✅ live | zero-touch enrolment (`0x76` → `0x77`/`0x78`) |
| `enabled=yes`, `generated-ca-certificate` | ✅ live | the CAP pins the CA when `--ca-cert` is present |
| Manager discovery via DHCP option 138 | ✅ live | `/etc/udhcpc.user.d/99-cap-dhcp138` decodes it into `/tmp/cap-manager`; `10.0.0.1` there and `MANAGER=auto` works |
| `upgrade-policy` | ➖ not exposed | CAPsMAN v2 provisions no CAP firmware upgrade to this client |
| ACL / `access-list` | ✅ **live (manager-side)** | `access-list action=reject` (all) → station cannot associate (`NOT CONNECTED`); removing it → `authorized: yes`, ping 3/3 0%. The manager filters before the CAP, so no CAP change is needed |
| 802.11k steering hints | ✅ **live on a virtual station** | `CAPAGENT_RRM=1` advertises the RM element, patch `9999f` relays the station's Beacon Report as `0x2018`, `9999i` keeps the short RM IE: `rrm-capa=0x70`, `Beacon report token 1`, `0x2018 action len=235` (F69/F71). The Intel 3168 still drops the RM IE |
| 802.11v / BTM | ✅ **live on the virtual bench** | a steering group + `CAPAGENT_FAKE_RSSI=-80` makes the manager send a BTM Request (`0x2019 action len=49`); patch `9999j` relays the BTM Response (`0x2018 action len=29`) (F67). With FT enabled RouterOS 7.25.1 does send a Mobility Domain IE (see the `ft` row); an FT association is not proved |
| 6 GHz | ✅ virtual radio (no 6 GHz on the Xiaomi) | `mac80211_hwsim` at 5955: one radio + a **normal provisioning rule** (master + 3 `slave-configurations`, no static interfaces) at **160 MHz** (`6ghz-ax`, SAE+PMF); the manager derives `cap-wifiN-virtual1/2/3`, all four BSSes `AP-ENABLED`, a station `authorized: yes` on the master and each virtual, 20/40/80/160 pass, one hostapd per VAP (F91, AG54). 320 MHz EHT is encoded (`op_class=137`, `ieee80211be=1`, `eht_oper_chwidth=9`) and manager-accepted; real RF is untested (F89). The Xiaomi has no 6 GHz hardware; use a 6E/7 board (`docs/HARDWARE-6GHZ-MLO-PLAN.md`) |
| MLO / EHT multi-link | ➖ not implemented | no MLD is established; the Deco BE65 stays read-only |
| Sniffer (`/tool sniffer` over CAPsMAN) | ➖ not exposed | no sniffer provisioning reaches the CAP |

## How to extend the matrix

The flow that now works (manager-only, `traffic-processing=on-cap`,
`wpa2-psk`) is the template for every new row above:

```sh
# 1. manager: point one radio at the profile under test
/interface wifi provisioning set [find radio-mac="28:D1:27:1B:2D:82"] \
    master-configuration=<cfg> slave-configurations=""
# 2. CAP: zero-config manager-only run
scripts/live-manager-only.sh           # asserts 0 wifi-iface first
# 3. station
scripts/station-test.sh <ssid> <psk> 192.168.30.50/24 25
```

`0x2018` (Auth + AssocReq) → `0x201c` (M1) → `0x201b` (M2) → `0x201f` (keys) →
`authorized: yes` → ping is the acceptance line for a PSK-family profile;
SAE additionally requires `external_rsn_sae=1` in the generated hostapd
config (the agent writes it when the installed `wpad` advertises the option).
A **pure-OWE** VAP is the exception: it is completed by the CAP's hostapd
(F80), so the agent omits `external_rsn_auth`/`external_rsn_sae` and the
`ext_auth_socket` for it (`CAPAGENT_LOCAL_OWE=0` restores the relay).
