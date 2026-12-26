# Regulatory country

Where the AP's regulatory country comes from (`native/src/country.inc`):

1. **The CAPsMAN manager.** Every `0x500b` observed with RouterOS 7.25.1 carries TLV `0x004a`: a u32 big-endian
   **ISO 3166-1 numeric** code of the profile's `country` (GR 300, UA 804, DE 276, LV 428, US 840; measured on a
   CHR with a virtual CAP, see `docs/CAPSMAN-COVERAGE.md`). It is decoded **per radio** at every `0x500b` (profiles
   can differ and change), translated through a full ISO 3166-1 table and requested from the kernel
   (`nl80211 REQ_SET_REG`) before the BSS starts; a change is requested the same way. **The manager wins.** A
   `0x500b` without the TLV changes nothing.
2. **The local value**, only while the manager has sent none (cold start before the manager is reachable, offline
   fallback, factory reset): `COUNTRY=` in `capagent.conf` if set (explicit operator override of the fallback), else
   `wireless.radioN.country` of OpenWrt (the first radio that has one). The packaged `capagent.conf` no longer ships
   `COUNTRY=GR`. `capagent.conf` is a conffile: a copy the operator modified is kept on upgrade (and a `COUNTRY=GR` in it
   keeps acting as the explicit local override), an unmodified copy is replaced by the new default, so a unit that relied
   on the old `GR` and has no `wireless.radioN.country` ends up with no country. The manual-install
   `native/deploy/capagent.init` has no UCI fallback: set `COUNTRY=` there.
3. **Neither:** no country. A `0x6016` START on 5 GHz or 6 GHz, or one that names no channel when the VAP has no earlier
   channel, is refused with a log line. 2.4 GHz is not gated. The world domain `00` of the OpenWrt 25.12 wireless-regdb
   does not mark 5170-5250 NO-IR, so gating every 5/6 GHz START is the chosen, stricter rule. There is no built-in
   default country in the source or in the shipped configuration.

START gate details:

* A 5/6 GHz START is refused when the kernel request failed, and when the radio's country is not the last request the
  kernel accepted (radios with different manager countries share one kernel domain). After an unreadable manager code,
  and while no radio has a readable manager value, no new global request is made, so another radio is refused only if
  its country is not the last accepted request.
* The reply to the manager does not change when a START is refused (as for every other refusal in this path). A refused
  `0x6016` is dropped, not deferred: nothing is stored to replay when a country becomes known, so recovery needs a new
  START, and settings that START carried for an already running BSS (for example security) are not applied.

Details:

* A manager code that is not a 4-byte value or not in the table fails **that radio** closed: the local value does not
  rescue it, and nothing is requested from the kernel on its behalf. The error is logged.
* Manager and local differ: manager wins, one `country: WARNING` line per radio and change of its manager value, and
  the status file marks the radio `MISMATCH`.
* The kernel regdomain is **global** (a self-managed phy has its own domain; on the one AP tested, both followed the request): the value requested is the most recently
  *changed* manager value (a repeated `0x500b` does not move it); radios whose manager values disagree get one
  `conflict` line in the status file.
* A manager value lives in memory for the process lifetime: after an agent restart the local value is in force until
  the manager's next `0x500b`.
* At the start of every connection attempt, before the manager is reachable, the country in force (the local value on
  a cold start) is requested from the kernel (not in legacy mode, and only when it differs from the last accepted
  request): an AP that cannot reach its manager is expected to show its fallback country in `iw reg get`.
* Status: `cat /var/run/capagent-country` (`global`, `requested`, then radio0 and every radio with a manager state:
  manager, local, effective, source). One file per instance (`.<tag>` suffix with `CAPAGENT_RUN_TAG`).
* While netifd owns the BSSes (legacy mode) a manager value is recorded and reported but never requested from the
  kernel.

## Residual risk

A manager that can set the profile country can widen the AP's regulatory domain remotely (for example push `US` on a
`UA` site). That is the chosen design: central control by the operator's own RouterOS, so the country is only as
trustworthy as the manager session. Configure the manager's CA (`ca.pem`) and certificate CN on a production site and do
not set `DONT_VERIFY_CERTIFICATE`.

Set `country` explicitly in the manager profile: with it left unset, RouterOS 7.25.1 was seen to send `LV`, which then
overrides a correct local value.

## Limits

* The request to the kernel is acknowledged when accepted, not when applied. A domain changed later by another process
  is not re-requested.
* The kernel regdomain is global, so several instances with different managers still compete.
* Only new STARTs are gated: a BSS that already runs is not stopped when its radio's manager code later turns unknown,
  and the effect of a changed country on a running BSS is whatever the driver does.
* A START does not wait for `iw reg get` to show the country: the request is acknowledged when accepted, not when
  applied. A code the installed wireless-regdb does not know may be acknowledged without changing the domain; that case
  was not tested and the gate would not catch it.
* The gate is in the `0x6016` handler (`vap_provision`), the only place a BSS is started for a manager request; a
  hostapd that dies later is restarted by the existing supervision without a new decision. A START that names no
  channel is judged on the VAP's previous channel.
* Measured only on RouterOS 7.25.1 (CHR); not on other versions or on a production manager.

## Validation status

Host tests: `native/tests/test_country.c` (`make -C native country-test`, decision logic with a replaced nl80211 sender;
the `vap_provision` call site of the START gate is not exercised by it) and `tests/test-openwrt-country-init.sh`
(init fallback, by hand).

Hardware: one IPQ5018 + QCN6122 AP (a single unit) running an OpenWrt 25.12.7 image built from the fork's release
train, which contains this logic **plus other, unmerged commits**, with a RouterOS 7.25.1 CHR manager in a lab; the
production controller was not used. This exact series was not run on hardware.

| Check | Result |
| --- | --- |
| Offline cold start, local `UA`, manager unreachable | PASS: status `source=local`, `iw reg get` global and both self-managed phys `UA` (they showed `US` before) |
| Manager country `UA` (profile) | PASS: status `source=manager`, global and both phys `UA`, 5 GHz channel list follows `UA` |
| Manager changed `UA` -> `DE` -> `UA` while running (local value `UA`) | PASS: picked up at the next `0x500b`, `WARNING ... differs from the local UA: the manager wins` logged for `DE`, the domain re-requested each time. The change is a CAP-wide re-provision: every BSS is recreated |
| 5 GHz VHT80 under `UA` (`5ghz-ac` profile) | PASS: 8/8 BSS, client VHT-MCS 9, 2 streams, 80 MHz |
| Neither source (`wireless.radioN.country` deleted, no manager) | status PASS (`global=none`, nothing requested). The START refusal itself is covered by host tests only: on RouterOS 7.25.1 unsetting the profile country made the manager send `LV`, so this case could not be produced with a reachable manager |
