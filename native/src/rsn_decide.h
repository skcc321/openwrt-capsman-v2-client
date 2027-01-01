/* rsn_decide.h — RSN IE parsing and the hostapd RSN option decision.
 *
 * Pure code: no nl80211, no hostapd probing, no I/O.  vap.inc (the per-VAP
 * path, kept for the 0x6016 journal) and phy.inc (the per-phy hostapd that
 * is actually deployed) both call rsn_policy_from_ie()/rsn_conf_write(), and
 * tests/test_rsn.c asserts the mapping so the generated hostapd config does
 * not drift from the manager's RSN IE.
 *
 * The decision is what the split-MAC model needs: the manager is the RSN
 * authenticator, so the CAP only reproduces the AKM set, the PMF setting and
 * the "manager owns 802.11 Auth" (SAE/OWE) switch in hostapd's config.
 */
#ifndef RSN_DECIDE_H
#define RSN_DECIDE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Parsed element 48 (RSN IE).  `valid` means an RSN IE was found; the
 * individual fields stay 0 when the IE is too short to carry them. */
struct rsn_info {
    int valid;
    int group;          /* 4 = CCMP, 2 = TKIP */
    int pairwise;       /* 4 = CCMP */
    int akm_eap;              /* 802.1X (CAPsMAN owns the EAP exchange) */
    int akm_eap256;
    int akm_ft_eap;           /* 3 = FT-802.1X (802.11r) */
    int akm_ft_psk;           /* 4 = FT-PSK (802.11r) */
    int akm_psk;
    int akm_psk256;
    int akm_sae;
    int akm_owe;
    int mfpr;
    int mfpc;
};

/* Parse the RSN IE (element 48) out of an IE blob (the manager's 0x04
 * attribute in 0x6016).  Walks the element list so vendor IEs before or
 * after element 48 are ignored.  Never reads past `len`. */
static void rsn_parse(const uint8_t *ie, size_t len, struct rsn_info *ri)
{
    memset(ri, 0, sizeof(*ri));
    size_t p = 0;
    while (p + 2 <= len) {
        uint8_t id = ie[p], l = ie[p + 1];
        if (p + 2 + l > len) break;
        if (id == 48 && l >= 18) {          /* RSN IE */
            const uint8_t *r = ie + p + 2;
            size_t n = l;
            ri->valid = 1;
            if (n >= 8) ri->group = r[5];
            size_t k = 6;   /* version(2) + group(4) */
            if (k + 2 <= n) {
                int pc = r[k] | (r[k + 1] << 8);
                if (pc >= 1 && k + 6 <= n) ri->pairwise = r[k + 5];
                k += 2 + 4 * (size_t)pc;
            }
            if (k + 2 <= n) {
                int ac = r[k] | (r[k + 1] << 8);
                for (int i = 0; i < ac && k + 4 + 4 * (size_t)i + 3 < n; i++) {
                    const uint8_t *a = r + k + 2 + 4 * (size_t)i;
                    if (a[0] == 0x00 && a[1] == 0x0f && a[2] == 0xac) {
                        if (a[3] == 1)  ri->akm_eap = 1;
                        if (a[3] == 3)  ri->akm_ft_eap = 1;
                        if (a[3] == 4)  ri->akm_ft_psk = 1;
                        if (a[3] == 5)  ri->akm_eap256 = 1;
                        if (a[3] == 2)  ri->akm_psk = 1;
                        if (a[3] == 6)  ri->akm_psk256 = 1;
                        if (a[3] == 8)  ri->akm_sae = 1;
                        if (a[3] == 18) ri->akm_owe = 1;
                    }
                }
                k += 2 + 4 * (size_t)ac;
            }
            if (k + 2 <= n) {
                uint16_t caps = (uint16_t)(r[k] | (r[k + 1] << 8));
                ri->mfpr = !!(caps & 0x0040);
                ri->mfpc = !!(caps & 0x0080);
            }
            return;
        }
        p += 2 + l;
    }
}

/* What the generated hostapd config has to say about RSN. */
struct rsn_policy {
    int wpa;             /* 0 = open/unsupported, 2 = WPA2/WPA3 */
    char key_mgmt[64];   /* hostapd wpa_key_mgmt list, space separated */
    char key_mgmt_base[64]; /* same without the FT-* AKMs (fallback when the
                               manager sends no Mobility Domain element) */
    int ft;              /* the manager advertised an 802.11r AKM */
    char mdid[5];        /* mobility domain from element 54 (4 hex chars) */
    int ieee80211w;      /* 0 = disabled, 1 = capable, 2 = required */
    int group_mgmt_cmac; /* emit group_mgmt_cipher=AES-128-CMAC */
    int sae_pwe;         /* 0 = no line, 2 = sae_pwe=2 */
    int external_auth;   /* SAE/OWE present and the CAP owns 802.11 Auth */
    int local_owe;       /* OWE handled by this hostapd (no manager relay) */
    int want_rsnxe;      /* relay element 244 (RSNXE) too */
    int beacon_prot;     /* emit beacon_prot=1 (6 GHz / be, 0x84 bit 9) */
};

static void rsn_key_mgmt_add(char *buf, size_t n, size_t *len, const char *s)
{
    size_t l = strlen(s);
    if (*len && *len + 1 < n) buf[(*len)++] = ' ';
    if (l > n - 1 - *len) l = n - 1 - *len;
    memcpy(buf + *len, s, l);
    *len += l;
    buf[*len] = 0;
}

/* CAPAGENT_LOCAL_OWE: a pure-OWE VAP can be completed by the CAP's own
 * hostapd (it derives the OWE PMK from the station's DH element and runs
 * the 4-way).  The manager then never sees the association, which is what
 * RouterOS 7.25.1 needs: it has no manager-side OWE DH and would answer
 * the relayed 0x2018 assocreq with a deauth.
 *
 * This is also the one RSN decision the per-VAP key plane has to know about:
 * a local-OWE BSS must never take the manager's 0x201f PTK/GTK/IGTK (they
 * belong to a 4-way that never happened) and must not run an ext-auth relay.
 * `ri->valid` is required so an open VAP (no RSN IE) is never mistaken for
 * one.  Empty/unset CAPAGENT_LOCAL_OWE keeps the local path; 0/no restores
 * the manager relay. */
static int rsn_local_owe(const struct rsn_info *ri)
{
    const char *lo = getenv("CAPAGENT_LOCAL_OWE");
    int local_ok = !lo || (strcmp(lo, "0") && strcmp(lo, "no"));
    return local_ok && ri->valid && ri->akm_owe && !ri->akm_sae &&
           !ri->akm_eap && !ri->akm_psk && !ri->akm_psk256;
}

/* Split-MAC switches for one parsed RSN IE: local_owe = hostapd completes
 * OWE itself; external_auth = the manager owns the 802.11 Auth exchange
 * (SAE/OWE/802.1X).  The two are mutually exclusive: a local-OWE BSS has
 * no manager-owned Auth to relay, so its 0x2019 Auth/0x6019 assoc-resp/
 * 0x201c EAPOL paths and extmux registration must stay off. */
static void rsn_vap_flags(const struct rsn_info *ri, int *local_owe,
                          int *external_auth)
{
    *local_owe = rsn_local_owe(ri);
    *external_auth = !*local_owe && (ri->akm_sae || ri->akm_owe);
}

/* Does the CAP have to report the open-system 802.11 Auth for this
 * Association Request frame?  A BSS that offers SAE/OWE (vap_external_auth)
 * has hostapd relay the real Auth frames, but in a WPA2/WPA3 transition BSS a
 * PSK station still authenticates open-system and hostapd answers that Auth
 * locally, so the manager would only see the AssocReq.  The AKM the station
 * picked in its own RSN IE says which kind of Auth it used.  `fr` is the whole
 * AssocReq frame (24-byte header, capabilities, listen interval, then IEs);
 * without a parsable RSN IE the BSS-wide flag decides.  Only the SAE/OWE AKMs
 * this CAP configures are recognised as relayed; any other AKM is treated as
 * open-system. */
static int rsn_assoc_needs_open_auth(int vap_external_auth, const uint8_t *fr,
                                     size_t len)
{
    struct rsn_info ri;

    if (!vap_external_auth) return 1;
    if (!fr || len < 28) return 0;
    rsn_parse(fr + 28, len - 28, &ri);
    return ri.valid && !ri.akm_sae && !ri.akm_owe;
}

/* ---- F1: per-station PMF decision for the kernel MFP station flag --------
 *
 * The kernel MFP station flag must follow what the *station* negotiated with
 * the *serving BSS*, not what the BSS offers: a PMF-capable BSS
 * (ieee80211w=1) also admits stations without PMF, and flagging those makes
 * the AP drop their unprotected frames.  Three sources, strongest first:
 *   1. the serving hostapd's own accepted state (`STA <mac>` flags: it
 *      validated the station's RSN selection and set or cleared its MFP flag);
 *   2. what the station offered in the (Re)AssocReq relayed for that exact
 *      (BSS port, station) pair, remembered per association;
 *   3. nothing: "unknown", which never invents a negotiated flag.
 * A BSS that *requires* PMF (MFPR) needs no per-station evidence: hostapd
 * refuses a station without it, so every associated station negotiated it. */

#define RSN_PMF_UNKNOWN (-1)
#define RSN_PMF_NO       0
#define RSN_PMF_YES      1

/* Station PMF capability from a (Re)AssocReq frame.  Unlike rsn_parse() this
 * is strict: anything malformed, truncated or not an AssocReq is UNKNOWN
 * (never a definite NO), so a bad frame cannot create false evidence.
 * RSN_PMF_NO = well-formed IE list with no RSN IE, or an RSN IE without MFPC. */
static int rsn_assoc_sta_pmf(const uint8_t *fr, size_t len)
{
    size_t p, hdr;
    int subtype;

    if (!fr || len < 24) return RSN_PMF_UNKNOWN;
    if ((fr[0] & 0x0c) != 0) return RSN_PMF_UNKNOWN;    /* not management */
    subtype = (fr[0] >> 4) & 0xf;
    if (subtype == 0) hdr = 28;                 /* cap, listen interval */
    else if (subtype == 2) hdr = 34;            /* + current AP address */
    else return RSN_PMF_UNKNOWN;
    if (len < hdr) return RSN_PMF_UNKNOWN;
    for (p = hdr; p < len; ) {
        uint8_t id, l;
        if (p + 2 > len) return RSN_PMF_UNKNOWN;
        id = fr[p]; l = fr[p + 1];
        if (p + 2 + l > len) return RSN_PMF_UNKNOWN;       /* overrun */
        if (id == 48) {                                  /* RSN IE */
            const uint8_t *r = fr + p + 2;
            size_t n = l, k = 6;         /* version(2) + group suite(4) */
            size_t cnt;
            if (n < 8) return RSN_PMF_UNKNOWN;
            cnt = (size_t)(r[k] | (r[k + 1] << 8));  /* pairwise count */
            k += 2;
            if (k + 4 * cnt > n) return RSN_PMF_UNKNOWN;
            k += 4 * cnt;
            if (k + 2 > n) return RSN_PMF_UNKNOWN;
            cnt = (size_t)(r[k] | (r[k + 1] << 8));  /* AKM count */
            k += 2;
            if (k + 4 * cnt > n) return RSN_PMF_UNKNOWN;
            k += 4 * cnt;
            if (k + 2 > n) return RSN_PMF_UNKNOWN;   /* no capabilities */
            return (r[k] | (r[k + 1] << 8)) & 0x0080 ? RSN_PMF_YES
                                                      : RSN_PMF_NO;
        }
        p += 2 + (size_t)l;
    }
    return RSN_PMF_NO;
}

/* Association-scoped memory: one record per (BSS port, station MAC).  Every
 * relayed (Re)AssocReq replaces the previous record for that pair, so a
 * reassociation or a malformed request can never leave older evidence behind
 * (it is stored as UNKNOWN).  DELSTA forgets only the port it names; a VAP
 * removal forgets its port; a relay restart/resync forgets everything.  A
 * full table evicts round-robin, which only ever produces UNKNOWN. */
#define RSN_STA_PMF_SLOTS 64
struct rsn_sta_pmf {
    uint16_t port;
    uint8_t mac[6];
    int8_t pmf;
    uint8_t used;
    uint32_t gen;
};
static struct rsn_sta_pmf g_rsn_sta_pmf[RSN_STA_PMF_SLOTS];
static unsigned g_rsn_sta_pmf_next;
static uint32_t g_rsn_sta_pmf_gen;

static struct rsn_sta_pmf *rsn_sta_pmf_find(uint16_t port, const uint8_t mac[6])
{
    for (int i = 0; i < RSN_STA_PMF_SLOTS; i++)
        if (g_rsn_sta_pmf[i].used && g_rsn_sta_pmf[i].port == port &&
            !memcmp(g_rsn_sta_pmf[i].mac, mac, 6))
            return &g_rsn_sta_pmf[i];
    return NULL;
}

/* Record one relayed (Re)AssocReq: pmf = rsn_assoc_sta_pmf() of that frame
 * (UNKNOWN included, so it overwrites older evidence). */
static void rsn_sta_pmf_note(uint16_t port, const uint8_t mac[6], int pmf)
{
    struct rsn_sta_pmf *e = rsn_sta_pmf_find(port, mac);
    if (!e) e = &g_rsn_sta_pmf[g_rsn_sta_pmf_next++ % RSN_STA_PMF_SLOTS];
    e->port = port;
    memcpy(e->mac, mac, 6);
    e->pmf = (int8_t)(pmf == RSN_PMF_YES ? RSN_PMF_YES :
                      pmf == RSN_PMF_NO ? RSN_PMF_NO : RSN_PMF_UNKNOWN);
    e->used = 1;
    e->gen = ++g_rsn_sta_pmf_gen;
}

static int rsn_sta_pmf_lookup(uint16_t port, const uint8_t mac[6])
{
    struct rsn_sta_pmf *e = rsn_sta_pmf_find(port, mac);
    return e ? e->pmf : RSN_PMF_UNKNOWN;
}

static void rsn_sta_pmf_forget(uint16_t port, const uint8_t mac[6])
{
    struct rsn_sta_pmf *e = rsn_sta_pmf_find(port, mac);
    if (e) e->used = 0;
}

static void rsn_sta_pmf_forget_port(uint16_t port)
{
    for (int i = 0; i < RSN_STA_PMF_SLOTS; i++)
        if (g_rsn_sta_pmf[i].used && g_rsn_sta_pmf[i].port == port)
            g_rsn_sta_pmf[i].used = 0;
}

static void rsn_sta_pmf_reset(void)
{
    memset(g_rsn_sta_pmf, 0, sizeof(g_rsn_sta_pmf));
    g_rsn_sta_pmf_next = 0;
}

/* Serving hostapd's answer to `STA <mac>` (text reply).  hostapd prints
 * "<mac>\nflags=[AUTH][ASSOC]...[MFP]..." (ap_sta_flags_txt). */
#define RSN_HAPD_NA      (-1)   /* no usable reply (query failed, odd text) */
#define RSN_HAPD_ABSENT    0    /* station not associated / not known */
#define RSN_HAPD_NO_MFP    1    /* associated, no [MFP]: validated without */
#define RSN_HAPD_MFP       2    /* associated and [MFP]: validated with PMF */
static int rsn_hostapd_sta_state(const char *reply)
{
    const char *f, *e;
    int assoc = 0, mfp = 0;

    if (!reply || !reply[0]) return RSN_HAPD_NA;
    if (!strncmp(reply, "FAIL", 4)) return RSN_HAPD_ABSENT;
    f = strstr(reply, "flags=");
    if (!f) return RSN_HAPD_NA;
    f += 6;
    e = f + strcspn(f, "\r\n");
    for (const char *q = f; q < e; q++)         /* flags are [TOKEN]s only */
        if (*q != '[' && *q != ']' && !(*q >= 'A' && *q <= 'Z') &&
            !(*q >= '0' && *q <= '9') && *q != '_' && *q != '-')
            return RSN_HAPD_NA;
    for (const char *q = f; q < e; q++) {
        if (!strncmp(q, "[ASSOC]", 7)) assoc = 1;
        if (!strncmp(q, "[MFP]", 5)) mfp = 1;
    }
    if (!assoc) return RSN_HAPD_ABSENT;
    return mfp ? RSN_HAPD_MFP : RSN_HAPD_NO_MFP;
}

/* The decision.  bss_mfpc/bss_mfpr = what the serving BSS advertises;
 * observed = rsn_sta_pmf_lookup() of the relayed AssocReq for this BSS and
 * station (primary evidence); hostapd = rsn_hostapd_sta_state(), used only
 * when observed is unknown and only as negative evidence (a hostapd [MFP] is
 * never trusted: external-SAE wpad sets it for every station).
 * Returns 1 = set the kernel MFP flag, 0 = do not.  *clear = 1 when the
 * negative is definite, so a flag that survived on a reused kernel station
 * is cleared.  UNKNOWN never sets and never clears. */
static int rsn_sta_mfp_decide(int bss_mfpc, int bss_mfpr, int hostapd,
                              int observed, int *clear, const char **why)
{
    const char *w;
    int set = 0, clr = 0;

    if (!bss_mfpc && !bss_mfpr) {
        w = "BSS does not offer PMF";
    } else if (bss_mfpr) {
        set = 1; w = "BSS requires PMF";
    } else if (observed == RSN_PMF_YES) {
        set = 1; w = "station offered PMF in its AssocReq";
    } else if (observed == RSN_PMF_NO) {
        clr = 1; w = "station offered no PMF in its AssocReq";
    } else if (hostapd == RSN_HAPD_NO_MFP) {
        /* negative only: the patched wpad sets [MFP] for every station of an
         * external-SAE BSS, so [MFP] proves nothing; its absence does */
        clr = 1; w = "hostapd accepted the station without PMF";
    } else {
        w = "station PMF unknown (no hostapd answer, no AssocReq seen)";
    }
    if (clear) *clear = clr;
    if (why) *why = w;
    return set;
}

/* Turn a parsed IE into the hostapd decision.  sae_override is false when
 * the installed wpad lacks external_rsn_sae: then hostapd cannot suppress
 * its own SAE and the BSS must fall back to wpa=0 (the manager then still
 * sees the external RSN IE, exactly as before). */
static void rsn_policy_from_ie(const struct rsn_info *ri, int sae_override,
                               struct rsn_policy *p)
{
    memset(p, 0, sizeof(*p));

    int have_psk = ri->valid && (ri->akm_psk || ri->akm_psk256);
    /* A local-OWE BSS is not asking hostapd to suppress anything: hostapd
     * runs the OWE state machine itself.  So it must be built from a stock
     * hostapd that only supports OWE, without external_rsn_sae; otherwise
     * wpa would stay 0 and the CAP would emit an OPEN BSS while pretending
     * to be Enhanced Open. */
    p->local_owe = rsn_local_owe(ri);
    int have_sae = ri->valid && (ri->akm_sae || ri->akm_owe) &&
                   (sae_override || p->local_owe);
    int have_eap = ri->valid && (ri->akm_eap || ri->akm_eap256);
    int have_ft = ri->valid && (ri->akm_ft_eap || ri->akm_ft_psk);

    /* 802.1X is also a split-MAC exchange here: the manager terminates EAP
     * with its RADIUS server, so hostapd must relay EAPOL and run no local
     * 802.1X state machine, exactly like SAE/OWE. */
    /* FT-EAP carries 802.1X inside the FT exchange, so the manager owns the
     * Auth there too.  FT-PSK keeps hostapd's open-system Auth (which we
     * mirror to the manager as 0x2018) exactly like plain PSK. */
    p->external_auth = (have_sae && !p->local_owe) || have_eap ||
                       (have_ft && ri->akm_ft_eap);
    p->want_rsnxe = have_sae;
    p->ft = have_ft;
    if (!have_psk && !have_sae && !have_eap && !have_ft) return;

    p->wpa = 2;
    size_t len = 0;
    if (ri->akm_eap)    rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt),
                                         &len, "WPA-EAP");
    if (ri->akm_eap256) rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt),
                                         &len, "WPA-EAP-SHA256");
    if (ri->akm_psk)    rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt),
                                         &len, "WPA-PSK");
    if (ri->akm_psk256) rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt),
                                         &len, "WPA-PSK-SHA256");
    if (have_sae && ri->akm_sae)
        rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt), &len, "SAE");
    if (have_sae && ri->akm_owe)
        rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt), &len, "OWE");
    /* Plain (non-FT) view of the same set: used when the manager advertises
     * FT but no Mobility Domain element, because hostapd refuses FT without
     * mobility_domain and the BSS would not start at all. */
    memcpy(p->key_mgmt_base, p->key_mgmt, sizeof(p->key_mgmt_base));
    if (have_ft) {
        if (ri->akm_ft_eap)
            rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt), &len,
                             "FT-EAP");
        if (ri->akm_ft_psk)
            rsn_key_mgmt_add(p->key_mgmt, sizeof(p->key_mgmt), &len,
                             "FT-PSK");
    }

    /* CAPAGENT_NO_MFP: lab hook for 802.11k tests where the station sends
     * its beacon report as an unprotected robust action frame. */
    p->ieee80211w = getenv("CAPAGENT_NO_MFP") ? 0 :
                    (ri->mfpr ? 2 : (ri->mfpc ? 1 : 0));
    p->group_mgmt_cmac = have_sae && ri->mfpc;
    p->sae_pwe = (have_sae && ri->akm_sae) ? 2 : 0;
}

/* Write the RSN block of a hostapd config into out.  Byte-for-byte what the
 * deployed per-phy path emits today (same lines, same order).  The caller
 * appends external_rsn_sae=1 (only when the binary has it) and
 * ext_auth_socket=... after this block.  Returns the number of bytes
 * written (excluding the NUL), or 0 if out is too small. */
static size_t rsn_conf_write(char *out, size_t n, const struct rsn_policy *p)
{
    int r;
    if (!n) return 0;
    if (!p->wpa) {
        r = snprintf(out, n, "wpa=0\n");
    } else {
        r = snprintf(out, n,
                     "wpa=2\n"
                     "wpa_key_mgmt=%s\n"
                     "rsn_pairwise=CCMP\n"
                     "wpa_group_rekey=0\n"
                     "wpa_ptk_rekey=0\n"
                     "ieee80211w=%d\n"
                     "%s"
                     "%s"
                     "%s"
                     "%s",
                     (p->ft && p->mdid[0]) ? p->key_mgmt :
                         (p->key_mgmt_base[0] ? p->key_mgmt_base
                                             : p->key_mgmt),
                     p->ieee80211w,
                     p->group_mgmt_cmac ?
                         "group_mgmt_cipher=AES-128-CMAC\n" : "",
                     p->sae_pwe ? "sae_pwe=2\n" : "",
                     p->local_owe ? "" : "external_rsn_auth=1\n",
                     p->beacon_prot ? "beacon_prot=1\n" : "");
    }
    if (r < 0) return 0;
    if (p->wpa && p->ft && p->mdid[0]) {
        int r2 = snprintf(out + r, n - (size_t)r,
                          "mobility_domain=%s\nft_over_ds=1\n", p->mdid);
        if (r2 > 0) r += r2;
    }
    if ((size_t)r >= n) { out[n - 1] = 0; return n - 1; }
    return (size_t)r;
}

/* Mobility Domain element (54), 3 bytes: MDID (2, top bit reserved) + FT
 * capability.  Returns 1 and fills out[0..1] when present. */
static int rsn_mde_mdid(const uint8_t *ie, size_t len, uint8_t out[2])
{
    size_t p = 0;
    if (!ie) return 0;
    while (p + 2 <= len) {
        uint8_t id = ie[p], l = ie[p + 1];
        if (p + 2 + l > len) break;
        if (id == 54 && l >= 3) {
            out[0] = ie[p + 2];
            out[1] = ie[p + 3];
            return 1;
        }
        p += 2 + l;
    }
    return 0;
}

/* Copy element 48 — and element 244 (RSNXE) when want_rsnxe — out of an IE
 * blob, preserving the wire bytes.  The station compares both elements
 * against the ones in M3, so they must be relayed verbatim.  Returns the
 * blob length (0 when there is nothing to relay). */
static size_t rsn_ie_blob(uint8_t *out, size_t n, const uint8_t *ie,
                          size_t il, int want_rsnxe)
{
    size_t p = 0, bl = 0;
    if (!ie) return 0;
    while (p + 2 <= il) {
        uint8_t id = ie[p], l = ie[p + 1];
        if (p + 2 + l > il) break;
        if (id == 48 || (want_rsnxe && id == 244)) {
            if (bl + 2 + (size_t)l <= n) {
                memcpy(out + bl, ie + p, 2 + (size_t)l);
                bl += 2 + (size_t)l;
            }
        }
        p += 2 + l;
    }
    return bl;
}

#endif /* RSN_DECIDE_H */
