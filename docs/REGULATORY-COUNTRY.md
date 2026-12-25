# Regulatory country

Where the AP's regulatory country comes from, in order (`native/src/country.inc`):

1. **The CAPsMAN manager.** Every `0x500b` carries TLV `0x004a`: a u32 big-endian **ISO 3166-1 numeric** code of the
   profile's `country` (RouterOS 7.25.1: GR 300, UA 804, DE 276, LV 428, US 840). It is decoded **per radio** at every
   `0x500b` (profiles can differ and change), translated through a full ISO 3166-1 table and requested from the kernel
   (`nl80211 REQ_SET_REG`) before the BSS starts; a change is applied the same way. **The manager wins.**
2. **The local value**, only while the manager has sent none (cold start before the manager is reachable, offline
   fallback, factory reset): `COUNTRY=` in `capagent.conf` if set (explicit operator override of the fallback), else
   `wireless.radioN.country` of OpenWrt (the first radio that has one).
3. **Neither:** no country. A `0x6016` START on 5 GHz or 6 GHz is refused with a log line and the HE (`5ghz-ax`)
   path stays off. 2.4 GHz is not gated (the world domain does not mark 5180-5240 No-IR, so gating only HE would
   leave plain 5 GHz open; gating all 5/6 GHz START is the chosen, stricter rule).

There is no built-in default country in the source or in the shipped configuration.

* A manager code that is not a 4-byte value or not in the table fails **that radio** closed (the local value does not
  rescue it) and is logged.
* Manager and local differ: manager wins, one `country: WARNING` line, and the status file marks the radio `MISMATCH`.
* The kernel regdomain is **global** (a self-managed phy keeps its own): the value requested is the newest manager value;
  radios whose manager values disagree are listed as `conflict` in the status file.
* A manager value lives in memory for the process lifetime: after an agent restart the local value is in force until
  the manager's next `0x500b`.
* Status: `cat /var/run/capagent-country` (global, applied, per radio: manager, local, effective, source).

## Residual risk

A manager that can set the profile country can widen the AP's regulatory domain remotely (for example push `US` on a
`UA` site). That is the chosen design: central control by the operator's own RouterOS, so the country is only as
trustworthy as the manager session. Pin the manager's CA (`ca.pem`) and its certificate CN on a production site and do
not set `DONT_VERIFY_CERTIFICATE`.

## Not done

* The channel list in NEWPHY is computed from the country in force at join time. If the manager's country differs from the
  local one at first contact, the AX rows offered to the manager follow the local value until the next join; a START is
  re-checked against the manager's country and refused when `iw reg get` does not show it.
