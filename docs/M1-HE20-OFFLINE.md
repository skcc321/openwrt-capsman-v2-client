# M1: offline 5 GHz HE20 channel-list candidate

The base CAP announces `0x4d` band `0x04` (AX) but its 5 GHz CREATEVAP
reply has only a/n/ac channel descriptors. The fixture invokes the real
NEWPHY and CREATEVAP channel serializers. On the test-only commit it prints
`NEWPHY AX mask=0x07, 5180/ac/20 exists, 5180/ax/20 missing` and fails.
The GR-shaped `iw` text is synthetic, not a measurement of the RA80 or a
statement that any channel is legal at the lab site.

`CAPAGENT_HE20_5GHZ=indoor` selects the experiment. In the original
**discovery-only** checkpoint, on a
PHY without an active 6 GHz inventory it uses band-scoped HE AP support and
unrestricted `iw phy` frequency rows for the lower four 5 GHz primaries
(5180–5240 MHz). `iw reg get` must report the configured `--country` in the
global rules and in this PHY's section if present. Both must cover the full
20 MHz; DFS/CAC, no-IR, no-HE, restrictions not understood by this parser,
and conflicting rules cannot authorize a row. The opt-in assumes the
indoor condition has independently been verified; it does not establish
regulatory clearance. The `iw` text is not a complete representation of
all nl80211 flags, so use it only for this offline discovery candidate,
never as the authorization source for enabling an AP. The discovery itself
does not alter the legacy or 6 GHz channel inventory (the one country request
before NEWPHY is described under "Packaged use").
With opt-in off, advertisement and START handling are unchanged.

At that checkpoint, with the exact opt-in, 5 GHz `0x04` START and incomplete channel TLVs were
refused before channel bookkeeping, AP provisioning or the success ACK.
Well-formed legacy and 6 GHz `0x04` START continue through the existing
path. No safe legacy or 6 GHz START capture fixture was available; the
compatibility checks use synthetic descriptors. The later START and writer
changes are described below; full inventory and RF validation remain out of scope.
Nothing here clears the lab's RF gate or demonstrates CHR will accept the
new rows.

## Reproduce on the lab development host

Run the same focused test on the test-only commit for RED and this candidate
for GREEN. The native runner calls the fixture binary instead of `iw` and
replaces the real provision/ACK sinks; it does not connect to a controller
or start an AP. The prebuilt lab mbedTLS is non-PIE:

```sh
M=$HOME/workspace/capsman-lab/build/mbedtls-ccm-x86_64
make -C native m1-he20-test HOST_MBEDTLS_INC="$M/include" \
  HOST_MBEDTLS_LIBS="-no-pie $M/library/libmbedtls.a $M/library/libmbedx509.a $M/library/libmbedcrypto.a"
```

Offline regression suite on the host ABI (not a MIPS or OpenWrt build):

```sh
make -C native check m1-he20-test CC=cc STRIP=strip QEMU= \
  MBEDTLS_INC="$M/include" MBEDTLS_LIB="$M/library" \
  HOSTCC="cc -I$M/include -L$M/library -no-pie" \
  HOST_MBEDTLS_INC="$M/include" \
  HOST_MBEDTLS_LIBS="$M/library/libmbedtls.a $M/library/libmbedx509.a $M/library/libmbedcrypto.a"
```

## HE20/40/80 START under the opt-in (offline only)

HE20 accepts no `0x0d` or one four-byte `0x0d` equal to the primary. Wide
START requires a single exact centre: width 2/HE40 is primary 5180,
centre 5190; width 3/HE80 is primary 5180, centre 5210. All member 20 MHz
rows must pass the existing checks. Additionally, wide eligibility requires
the `HE40/HE80/5GHz` capability in the same band's HE AP iftype block and
positive effective-width evidence from `iw phy <name> channels`: `20MHz`
on every member, `HT40+` at 5180 and `HT40-` at 5200, and `VHT80` on all
four HE80 members. Missing evidence removes wide eligibility, not HE20.
Each applicable regulatory section must independently have one rule with
enough bandwidth spanning the entire block. No `AUTO-BW` rule stitching;
overlapping rules with incompatible bandwidth or flags veto the width.
An HT40 prohibition vetoes both wide candidates; `NO-80MHZ` vetoes HE80.
These checks are read-only. Experimental wide START does not issue a
country hint; the inherited behavior for HE20 and legacy is unchanged.
`iw` text remains an offline filter, not RF clearance.

The supplied RA80 `phy1` observations are compatible with the parser's
syntax: global GR `5150–5250 @80` and self-managed `5170–5250 @80`
both span the candidate, channel headers may have trailing blanks after
`[36]`, and `VHT160` alongside `20MHz HT40+ VHT80` is parsed without
enabling 160 MHz. The fixture models those lines; it does not treat the
primary's `HT40+` as evidence of `HT40-` at 5200 or infer the other
members' widths. Without that secondary evidence, both wide rows remain
closed. A separate positive fixture supplies it with the required member
widths. No eligibility rule was relaxed.

NEWPHY `0x4d` and CREATEVAP `0x0a` use the same eligibility mask. CREATEVAP
reserves space for all AX rows plus the trailer before filling the legacy
list; on a saturated opt-in reply it can omit the legacy tail rather than
drop a width NEWPHY promised. Fixtures check serialization with 96 entries,
legacy 80+80 enabled, and the maximum reply prefix. The two messages sample
state separately: if the PHY or rules change between them, CREATEVAP and
START use fresh evidence and may refuse a width previously in NEWPHY.
Widths 2/3 and NEWPHY bits 0x02/0x04 are inferred from legacy encoding; the
lab's CHR has not supplied a 5 GHz AX40/80 START capture. The offline writer
test verifies `HT40+`, VHT/HE width values 0/1, and HE80 centre index 42.

### Wide-only readiness and reapply

- `cap_handle_start` withholds `0xE016` and the requested wide `vchan`
  update unless the current apply succeeds and provisioning verifies the
  requested VAP. Wide bodies larger than the v1 journal's 512-byte body
  limit are refused before tracing, provisioning, or channel bookkeeping.
  A 5 GHz AX40/80 descriptor remains experimental even with the opt-in removed and cannot
  fall back to VHT. Established HE20, non-AX and 6 GHz START ACK semantics
  are unchanged.
- `vap_phy_apply` revalidates the effective master before keeping or
  launching any daemon. Journal retries, restore launches and changed
  profiles all reach that gate. If experimental rows disagree with the
  master, the rebuild is refused; a single shared PHY cannot satisfy both.
  Master selection is still the lowest VAP ID (low byte) within the
  logical radio. Pure non-wide shared/per-VAP transitions retain their
  baseline behavior. A wide apply refuses a live shared daemon or an
  unverified per-VAP incumbent. A non-wide START or apply on a PHY with a
  live wide receipt or a live, journaled wide row is refused before it can
  replace the descriptor or run baseline teardown. Neither mixed direction
  attempts automatic migration or kills a conflicting daemon.
- Deferred/read-only wide requests do not enter the START journal.
  `own_note_start` stages an owned wide request in memory for
  `vap_phy_apply`; a prelaunch refusal restores the previous row before
  any journal write. In particular, a live narrow incumbent cannot acquire
  an unapplied wide descriptor that would veto its next narrow START or
  reconciliation. A failure after launch may leave a wide BSS alive, so
  its wide descriptor is retained for conservative recovery.
- A wide launch requires an owned, auto-hostapd VAP with a control endpoint.
  In addition to the foreground child's `AP-ENABLED` event, it requires
  `STATUS` from that process (Unix peer credentials), with enabled HE and
  the matching BSS name, and a kernel AP chandef on the matching interface
  and wiphy with the exact primary, width and centre. Missing or mismatched
  proof fails the launch; a PID file, a stale log, and a sibling's PID don't
  suffice. The in-memory proof is not restored from the journal. A matching
  duplicate gets a fresh probe and can ACK without restarting the BSS.

**Strict cold canary prerequisites (not exercised here):** Use one isolated
physical PHY and one canary agent, with a fresh dedicated `--vap-state`
journal and no pending legacy/narrow START profile on that PHY. Before
starting, independently confirm no AP daemon or active AP interface from
netifd, a previous run, another logical radio/agent, or an untracked BSS;
PID files alone do not establish this. Require an already-correct regulatory
state, the complete effective width evidence, an independently verified
indoor condition, exact `CAPAGENT_HE20_5GHZ=indoor`, `--vap-auto`, and a
working per-VAP hostapd control endpoint (`--ext-ctrl-dir` or
`--ext-auth-dir` fallback). Do not warm-switch profiles or modes. If the
agent restarts, readiness is lost, or policy becomes invalid, stop only the
exact canary instance through its approved owner and confirm the PHY is
quiet before retrying or returning to non-wide mode. An adopted v1 PID or
process title is not authority to kill; invalid reconcile refuses a new
apply rather than shutting down an adopted daemon. This is not an automatic
regulatory shutdown mechanism.

The host fixture exercises the readiness decision with synthetic STATUS
and chandef samples, the kernel reply decoder, oversized START rejection
with an old applied body, mixed-mode refusal, legacy and HE20 master order,
and the cached reapply guard. The duplicate START test runs the real
`own_note_start` and ACK decision, mocking the apply and readiness probes;
a prior receipt cannot override a zero or negative current apply result. The
ownership suite exercises a narrow resend and reconcile after a deferred or
prelaunch-refused wide START, including a journal reload, and reads a
pre-wide v1 line and writes identical bytes
without wide readiness fields. The suite does not launch
wpad, exercise a live kernel/driver chandef, or connect to CHR. A target
build and proof that the target wpad emits the required STATUS fields and
matches the expected kernel chandef remain required before any RF use.

## Packaged use on OpenWrt (release-3)

- `HE5GHZ=indoor` in `/etc/cap/capagent.conf` (commented out in the shipped
  default) sets `CAPAGENT_HE20_5GHZ=indoor`; `COUNTRY=XX` must be set too.
  An existing unit keeps its operator `capagent.conf`, so the two lines have
  to be added there (the packaged default only reaches fresh installs and
  unmodified conffiles).
- The configured country is requested once before the first NEWPHY and the
  agent waits up to 5 s until `iw reg get` shows it in every section
  (`he20_prepare_country`). The gate still decides on the observed rules; if
  the country does not appear in every section, the per-PHY gate alone decides
  (it still requires the configured country in the global rules and in the
  radio's own section when there is one). Without this, a CAP
  booted in world domain 00 (the installed RA80 state: global `00`,
  self-managed phy1 `US`) advertises no AX rows at all.
- Known limits (reviewed, accepted for the canary, not fixed here): the wide
  readiness receipt is not journaled, so after an agent restart a live HE40/80
  BSS is not re-ACKed until `stop` then `start`; a refused wide START rolls
  back the journal row but not the in-memory VAP flags; the wide path skips
  the SSID-twin release; `ieee80211ax` support of the hostapd build is not
  probed; `iw` probes have no timeout; with the opt-in off an AX 40/80
  START is refused instead of being run as VHT.
