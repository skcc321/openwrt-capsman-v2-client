# Regulatory country

Where the AP's regulatory country comes from, in order (`native/src/country.inc`):

1. **The CAPsMAN manager.** Every `0x500b` observed with RouterOS 7.25.1 carries TLV `0x004a`: a u32 big-endian
   **ISO 3166-1 numeric** code of the profile's `country` (GR 300, UA 804, DE 276, LV 428, US 840). It is decoded
   **per radio** at every `0x500b` (profiles can differ and change), translated through a full ISO 3166-1 table and
   requested from the kernel (`nl80211 REQ_SET_REG`) before the BSS starts; a change is requested the same way.
   **The manager wins.** A `0x500b` without the TLV changes nothing.
2. **The local value**, only while the manager has sent none (cold start before the manager is reachable, offline
   fallback, factory reset): `COUNTRY=` in `capagent.conf` if set (explicit operator override of the fallback), else
   `wireless.radioN.country` of OpenWrt (the first radio that has one; an image can take its default from a build-time
   variable, written by a uci-defaults step only where no country is set; currently not effective on a factory first boot,
   see Validation status).
3. **Neither:** no country. A `0x6016` START on 5 GHz or 6 GHz, or one that names no channel when the VAP has no earlier
   channel, is refused with a log line, and the HE (`5ghz-ax`) path stays off. 2.4 GHz is not gated. The world domain
   `00` of the OpenWrt 25.12 wireless-regdb does not mark 5170-5250 NO-IR, so gating only HE would leave plain 5 GHz
   open; gating every 5/6 GHz START is the chosen, stricter rule.

There is no built-in default country in the source or in the shipped configuration.

Details of the START gate (non-wide path; a wide/HE START is checked by the HE gate against `iw reg get`):

* A 5/6 GHz START is refused when the kernel request failed, and when the radio's country is not the last request the
  kernel accepted (radios with different manager countries share one kernel domain). After an unreadable manager
  code, and while no radio has a readable manager value, no new global request is made, so another radio is refused only
  if its country is not the last accepted request.
* A manager code that is not a 4-byte value or not in the table fails **that radio** closed (the local value does not
  rescue it) and is logged.
* Manager and local differ: manager wins, one `country: WARNING` line per radio and change of its manager value, and
  the status file marks the radio `MISMATCH`.
* The kernel regdomain is **global** (a self-managed phy keeps its own): the value requested is the most recently
  *changed* manager value (a repeated `0x500b` does not move it); radios whose manager values disagree get one
  `conflict` line in the status file, and the differing values are in the per-radio lines.
* A manager value lives in memory for the process lifetime. A restarted process (SIGKILL, crash, procd restart) reads
  the last manager country per radio back from its own status file in tmpfs before it requests anything, so NEWPHY,
  the kernel domain and the D1 wide readopt keep following the manager; the next `0x500b` replaces it. To forget a restored value (changed manager, edited `COUNTRY=`) stop the agent, remove
  `/var/run/capagent-country` and start it. A reboot clears tmpfs and is a cold start: the local value is in force until the manager speaks. NOT TESTED on hardware.
* At the start of every connection attempt, before the manager is reachable, the country in force (the local value on
  a cold start) is requested from the kernel (not in legacy mode, and only when it differs from the last accepted
  request): an AP that cannot reach its manager is expected to show its fallback country in `iw reg get`.
* Status: `cat /var/run/capagent-country` (`global`, `requested`, then radio0 and every radio with a manager state:
  manager, local, effective, source). One file per instance (`.<tag>` suffix with `CAPAGENT_RUN_TAG`).

## Residual risk

A manager that can set the profile country can widen the AP's regulatory domain remotely (for example push `US` on a
`UA` site). That is the chosen design: central control by the operator's own RouterOS, so the country is only as
trustworthy as the manager session. Configure the manager's CA (`ca.pem`) and certificate CN on a production site and do
not set `DONT_VERIFY_CERTIFICATE`.

## Limits (stated, not hidden)

* The request to the kernel (`REQ_SET_REG`) is acknowledged when accepted, not when applied. A 5/6 GHz START is refused
  when the request fails, but plain (non-HE) 5 GHz does not wait for `iw reg get` to show the country; the HE path does
  (it needs every `iw reg get` section to name the country, and waits once per new request). A domain changed later by
  another process is not re-requested.
* Only new STARTs are gated: a BSS that already runs is not stopped when its radio's manager code later turns unknown,
  and the effect of a changed country on a running BSS is whatever the driver does.
* While netifd owns the BSSes (legacy mode) a manager value is recorded and reported but never requested from the kernel
  (`vap_set_regdomain` is a no-op there, also at the start of an attempt).
* The NEWPHY channel list is computed from the country in force at join time. If the manager's country differs from the
  local one at first contact, the AX rows offered to the manager follow the local value until the next join; the HE
  START is re-checked against the manager's country and refused when `iw reg get` does not show it.
* For a non-wide START the reply to the manager does not change when it is refused (as for every other refusal in this
  path). A refused wide (HE80) START is not ACKed.
* The kernel regdomain is global, so several instances with different managers still compete.
* `native/deploy/capagent.init` (manual install) has no UCI fallback: set `COUNTRY=` there. An older `capagent.conf` that
  still has `COUNTRY=GR` keeps acting as the explicit local override.

## Validation status

Host tests (`native/tests/test_country.c`, additions in `test_m1_he20.c`, `tests/test-openwrt-country-init.sh`) and fork
CI.

Hardware: one IPQ5018 + QCN6122 AP (a single unit, one firmware build) running an OpenWrt 25.12.7 image built from this
branch and installed in flash, with a RouterOS 7.25.1 CHR manager in a lab; the production controller was not used. All
rows use the installed image except the factory-default first boot, which was a RAM boot of the same image (a first
boot from flash was not tested). PASS unless marked:

| Check | Result |
| --- | --- |
| Offline cold start, local `UA`, manager unreachable | PASS: status `source=local`, `iw reg get` global and both self-managed phys `UA` (they showed `US` before) |
| Manager country `UA` (profile) | PASS: status `source=manager`, global and both phys `UA`, 5 GHz channel list and the manager's channel offers follow `UA` |
| Manager changed `UA` -> `DE` -> `UA` while running (local value `UA`) | PASS: the change to `DE` was picked up at the next `0x500b`, `WARNING ... differs from the local UA: the manager wins` was logged for `DE` (the return to `UA` matches the local value, so no warning), the domain was re-requested each time. The change is a CAP-wide re-provision: every BSS is recreated |
| HE under `UA` (5 GHz `5ghz-ax`; 2.4 GHz HE is equally affected) | **NOT AVAILABLE on the tested unit and firmware**; we attribute it to the driver/firmware, not to this change: with `UA` every rule of both self-managed phys (2.4 and 5 GHz) shows `NO-HE` and the AP HE capability is absent. By the ath11k source this follows from the firmware's regulatory data for `UA` (a "no 11ax" PHY bit, mapped to `NO-HE`); the bitmap itself was not logged. The manager then offers only `5ghz-a/ac` and the `5ghz-ax` profile gets no channel, so no 5 GHz START happens. Under `DE` the same unit ran 8/8 BSS with HE80 (HE-MCS 11, 2 streams) |
| 5 GHz VHT80 under `UA` (`5ghz-ac` profile) | PASS: 8/8 BSS, client VHT-MCS 9, 2 streams, 80 MHz |
| Single-BSS edit and back (siblings keep their hostapd PID/start, clients keep their traffic) | PASS under `UA`/VHT80 (not repeated under `DE`/HE80) |
| Neither source (`wireless.radioN.country` deleted, no manager) | PASS for the status (`global=none`, nothing requested, the kernel domain stays as it was). A running BSS is not stopped (see Limits). The START refusal itself is covered by host tests only: on RouterOS 7.25.1 unsetting the profile country made the manager send `LV`, so we could not produce this case with a reachable manager |
| Factory-default first boot of the image (RAM boot) | **FAIL**: the build-time default is not applied. The first-boot uci-defaults step ran but `wireless.radioN.country` stayed empty; the same script run by hand sets it. Most likely the radios do not exist yet at that point (boot order: `wifi config`, `kmodloader`, uci-defaults; the ath11k radios are created later by hotplug), not confirmed by a trace. Expected (not tested on hardware) to work when an existing `/etc/config/wireless` already has the radio sections but no country, e.g. after an upgrade that keeps the settings; the installed unit got its `UA` that way, which is not a factory-default test |
| `apk add` / `del` / `add` of the package (upgrade to a newer build restarts the agent without a manual restart; operator conf and enrolment kept) | PASS |
