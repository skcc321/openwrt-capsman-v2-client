# 5 GHz HE20 (`5ghz-ax`) channel advertisement

Before this change the CAP announced the `5ghz-ax` band in NEWPHY (`0x4d`,
id `0x04`) for any 5 GHz HE-capable PHY, but its CREATEVAP reply carried only
a/n/ac channel descriptors. RouterOS then had no `/ax` rows in the radio's
`current-channels`, so a configuration with `channel.band=5ghz-ax` could not be
applied: no dynamic provisioning, no BSS.

## Behaviour

For a 5 GHz-only PHY (no 6 GHz inventory) the CAP now adds `0xD00B`
descriptors (band `0x04`, width code 1 = 20 MHz) for 5180/5200/5220/5240 MHz,
and announces `5ghz-ax` with width mask `0x01`, only if **all** hold:

- `iw phy` reports HE AP support for the band and a complete, unrestricted
  frequency row (no disabled / no-IR / radar-detection flag);
- a country is configured (`--country`, `COUNTRY=` in `capagent.conf`);
- `iw reg get` reports that country in the global rules, and in this PHY's own
  section if present (never another PHY's), and every rule covering the
  channel allows a clean 20 MHz HE channel. Unknown flags, NO-HE, DFS/CAC,
  overlapping or contradictory rules, any `iw` failure and unparsable output
  fail closed.
- an indoor-only (`NO-OUTDOOR`) rule counts only with `--indoor`
  (`INDOOR=yes` in `capagent.conf`), i.e. the administrator confirms the CAP is
  installed indoors. Greece 5150-5250 MHz is `NO-OUTDOOR`, so a GR CAP needs
  `INDOOR=yes`.

A 5 GHz `0x04` START is accepted only for one 20 MHz row on a channel the same
check still allows; it then writes `ieee80211ax=1` / `he_oper_chwidth=0` to
hostapd. Any other 5 GHz AX START (other width, other channel, mixed rows,
regulatory refusal) is refused without a success ACK. Structurally valid
legacy and 2.4 GHz records, and 6 GHz HE (`0x04` with one four-byte 6 GHz
frequency), continue on the existing path. The gate also refuses truncated
channel records regardless of band, and cannot treat ambiguous `0x04` rows
as 6 GHz.

With automatic VAP provisioning enabled in CAP-owned mode, the CAP sends the
configured country as a normal nl80211 hint before evaluating an eligible
radio's first NEWPHY advertisement, rather than waiting for START. An ACK is
not proof the kernel has adopted the country. NEWPHY can retry the readback
twice, then continues without AX if the gate still fails. CREATEVAP and START
always use fresh readback; neither sends a hint as part of this check. This
does not force a country or override any restrictions.

HE40/HE80, DFS channels and 5 GHz above 5240 MHz are not provisioned as AX.

Note: with the gate closed (no country, no `--indoor` on a NO-OUTDOOR domain,
`iw` failure) a 5 GHz-only CAP no longer announces `5ghz-ax` at all (previously
it announced the band without any `/ax` channel), rather than announcing a
band it cannot serve.

## Known limits

- A country adopted after the bounded startup checks does not trigger a new
  NEWPHY on the same connection. The next session checks again.
- The two HE20-specific `iw` commands each have a one-second read/exit
  deadline. Incomplete or failed output is discarded. The START gate uses
  only those bounded probes; legacy PHY inventory callers elsewhere are
  unchanged.
- A BSS rebuilt from the saved ownership journal is not re-checked; it keeps
  the mode it was admitted with.
- On a tri-band PHY the existing NEWPHY logic still announces `0x04` (shared
  with 6 GHz); there are no 5 GHz `/ax` rows there and a 5 GHz AX START is
  refused.
- hostapd is not probed for 802.11ax support (as before for 6 GHz HE).

## Test

```sh
make -C native m1-he20-test          # host mbedTLS headers and libraries installed

# or against a local mbedTLS build tree (-no-pie is needed with static libs):
M=/path/to/mbedtls
make -C native m1-he20-test HOST_MBEDTLS_INC="$M/include" \
  HOST_MBEDTLS_LIBS="-no-pie $M/library/libmbedtls.a $M/library/libmbedx509.a $M/library/libmbedcrypto.a"
```

The test runs the real NEWPHY/CREATEVAP serializers, START handler and
hostapd writer against synthetic `iw` output. A local mock nl80211 ACK
exercises delayed and missing country adoption; fixtures also cover valid
output followed by a hang or failed exit. This is not a device measurement.
