# Regulatory country

Where the AP's regulatory country comes from (`native/src/country.inc`):

1. **The CAPsMAN manager.** Every `0x500b` observed with RouterOS 7.25.1 carries TLV `0x004a`: a u32 big-endian
   **ISO 3166-1 numeric** code of the profile's `country` (GR 300, UA 804, DE 276, LV 428, US 840; measured on a
   CHR with a virtual CAP, see `docs/CAPSMAN-COVERAGE.md`). It is decoded **per radio** at every `0x500b` (profiles
   can differ and change), translated through a full ISO 3166-1 table and requested from the kernel
   (`nl80211 REQ_SET_REG`) before the BSS starts; a change is requested the same way. **The manager wins.** A
   `0x500b` without the TLV changes nothing.
2. **The local value** (`--country`, `COUNTRY=` in `capagent.conf`), as before, while the manager has sent none.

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
* The effect of a changed country on a running BSS is whatever the driver does.
* Measured only on RouterOS 7.25.1 (CHR); not on other versions or on a production manager.
