/* Regulatory country: where it comes from and who may set it.
 *
 * Responsibility of this file: decide, per radio, which ISO 3166-1 alpha-2
 * country is in force and keep one status file saying why.  It sends the
 * request to the kernel through one replaceable sender (vap.inc: vap_reg_send)
 * and does not know hostapd or the HE gate (he20.inc asks cc_for_radio()).
 *
 * Sources, in this order:
 *   1. the MANAGER: every 0x500b carries TLV 0x004a, a u32 big-endian ISO 3166-1
 *      NUMERIC code of the CAPsMAN profile's country (measured on RouterOS
 *      7.25.1: docs/regulatory-country-source.md).  It is decoded per radio
 *      (profiles can differ and change at runtime) and wins over the local value.
 *      A code that is malformed or not in the table fails that radio CLOSED: the
 *      local value does not rescue it, because the owner chose central control and
 *      a manager that names a country we cannot read is not a manager that names
 *      none.
 *   2. the LOCAL value (g_vap_country: --country, which the init script fills
 *      from COUNTRY= in capagent.conf, else from UCI wireless.radioN.country):
 *      used while no manager value was received (cold start, offline fallback,
 *      factory reset).  A manager value is kept in memory for the process
 *      lifetime; a restart is a cold start again.
 *   3. neither: no country.  5 GHz and 6 GHz START and the HE gate refuse.
 *      2.4 GHz is not gated.
 *
 * There is no built-in default country anywhere.  The kernel regdomain is one
 * global setting (a self-managed phy keeps its own), so the value programmed is
 * the most recently received manager value, else the local one; radios whose
 * manager values disagree are reported as a conflict in the status file. */

#include "iso3166.inc"

#ifndef CC_STATUS_FILE
#define CC_STATUS_FILE "/var/run/capagent-country"
#endif

enum { CC_NOTE_NONE, CC_NOTE_OK, CC_NOTE_UNKNOWN };
enum { CC_STATE_NONE, CC_STATE_OK, CC_STATE_UNKNOWN };

struct cc_radio {
    int state;          /* CC_STATE_*: what the manager last said for this radio */
    uint32_t num;       /* the numeric code (0 = malformed TLV) */
    char cc[3];         /* its alpha-2 when state == CC_STATE_OK */
    unsigned seq;       /* order of the last OK value across radios */
};

static struct cc_radio g_cc[MAX_RADIOS];
static unsigned g_cc_seq;
static char g_cc_applied[3];                         /* last country requested OK */
static int vap_reg_send(const char *cc);
static int (*cc_reg_send)(const char *cc) = vap_reg_send;   /* tests replace it */
static void cc_status_write(void);
static int find_el(const uint8_t *b, size_t n, uint16_t id, const uint8_t **val, uint16_t *len);

static const char *cc_iso_to_alpha2(uint32_t num)
{
    size_t lo = 0, hi = sizeof(cc_iso_table) / sizeof(cc_iso_table[0]);
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (cc_iso_table[mid].num == num) return cc_iso_table[mid].cc;
        if (cc_iso_table[mid].num < num) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static int cc_alpha2_valid(const char *s)
{
    return s && strlen(s) == 2 && strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == 2;
}

/* The local value, or NULL when unset or not two capital letters (never repaired). */
static const char *cc_local(void)
{
    static int warned;
    if (cc_alpha2_valid(g_vap_country)) return g_vap_country;
    if (g_vap_country && g_vap_country[0] && !warned) {
        warned = 1;
        fprintf(stderr, "country: local value '%s' is not an ISO 3166-1 alpha-2 code "
                "(two capital letters); ignored\n", g_vap_country);
    }
    return NULL;
}

/* Where the country of one radio comes from: "manager", "local" or "none". */
static const char *cc_source(int phy)
{
    int st = phy >= 0 && phy < MAX_RADIOS ? g_cc[phy].state : CC_STATE_NONE;
    if (st == CC_STATE_OK) return "manager";
    if (st == CC_STATE_NONE && cc_local()) return "local";
    return "none";
}

/* The country in force for one radio, or NULL: no source, or an unreadable manager code. */
static const char *cc_for_radio(int phy)
{
    int st = phy >= 0 && phy < MAX_RADIOS ? g_cc[phy].state : CC_STATE_NONE;
    if (st == CC_STATE_OK) return g_cc[phy].cc;
    if (st == CC_STATE_NONE) return cc_local();
    return NULL;
}

/* The country for the kernel's global regdomain: the newest manager value, else the local one. */
static const char *cc_global(void)
{
    int best = -1;
    for (int i = 0; i < MAX_RADIOS; i++)
        if (g_cc[i].state == CC_STATE_OK && (best < 0 || g_cc[i].seq > g_cc[best].seq))
            best = i;
    return best >= 0 ? g_cc[best].cc : cc_local();
}

/* A START on 5 GHz or 6 GHz needs a known country (world 00 would not stop a channel the
 * site may not use); 2.4 GHz is left alone. */
static int cc_blocks_start(int phy, uint32_t freq)
{
    return freq >= 4900 && !cc_for_radio(phy);
}

/* Request the global country once per value; a failed request is retried on the next call.
 * `early` only labels the log line (the request before the first NEWPHY). */
static int vap_set_regdomain(int early)
{
    const char *cc = cc_global();
    if (!cc) return 0;
    if (!strcmp(g_cc_applied, cc)) return 0;
    int rc = cc_reg_send(cc);
    if (!rc) snprintf(g_cc_applied, sizeof(g_cc_applied), "%s", cc);
    printf("country: regulatory domain %s %s%s\n", cc,
           rc ? strerror(rc < 0 ? -rc : rc) : "requested", early ? " (early)" : "");
    fflush(stdout);
    cc_status_write();
    return rc;
}

/* Decode TLV 0x4a of one 0x500b.  A body without the TLV changes nothing. */
static int cc_note_provision(int phy, const uint8_t *body, uint16_t len)
{
    const uint8_t *v = NULL;
    uint16_t l = 0;
    if (phy < 0 || phy >= MAX_RADIOS || !find_el(body, len, 0x4a, &v, &l))
        return CC_NOTE_NONE;
    struct cc_radio *r = &g_cc[phy];
    struct cc_radio prev = *r;
    const char *a2 = l == 4 ? cc_iso_to_alpha2(rd32(v)) : NULL;
    r->num = l == 4 ? rd32(v) : 0;
    if (a2) {
        r->state = CC_STATE_OK;
        snprintf(r->cc, sizeof(r->cc), "%s", a2);
        r->seq = ++g_cc_seq;
    } else {
        r->state = CC_STATE_UNKNOWN;
        r->cc[0] = 0;
    }
    if (r->state != prev.state || r->num != prev.num) {
        const char *loc = cc_local();
        if (a2 && loc && strcmp(loc, a2))
            printf("country: WARNING radio%d manager country %s (ISO %u) differs from the "
                   "local %s: the manager wins\n", phy, a2, r->num, loc);
        else if (a2)
            printf("country: radio%d manager country %s (ISO %u)\n", phy, a2, r->num);
        else
            fprintf(stderr, "country: radio%d manager country code %u is %s: 5/6 GHz and "
                    "HE stay off for this radio (fail closed)\n", phy, r->num,
                    l == 4 ? "not an ISO 3166-1 code" : "not a 4-byte value");
        fflush(stdout);
        cc_status_write();
    }
    if (a2) vap_set_regdomain(0);
    return a2 ? CC_NOTE_OK : CC_NOTE_UNKNOWN;
}

/* One small file saying which country each radio uses and why (tmpfs; read it with cat). */
static void cc_status_write(void)
{
    FILE *f = fopen(CC_STATUS_FILE, "w");
    if (!f) return;
    const char *loc = cc_local(), *glob = cc_global();
    fprintf(f, "global=%s applied=%s\n", glob ? glob : "none",
            g_cc_applied[0] ? g_cc_applied : "none");
    int conflict = 0;
    for (int i = 0; i < MAX_RADIOS; i++) {
        struct cc_radio *r = &g_cc[i];
        if (i && r->state == CC_STATE_NONE) continue;
        char mgr[32];
        if (r->state == CC_STATE_OK) snprintf(mgr, sizeof(mgr), "%s", r->cc);
        else if (r->state == CC_STATE_UNKNOWN)
            snprintf(mgr, sizeof(mgr), "unknown(%u)", r->num);
        else snprintf(mgr, sizeof(mgr), "none");
        const char *eff = cc_for_radio(i);
        fprintf(f, "radio%d manager=%s local=%s effective=%s source=%s%s\n", i, mgr,
                loc ? loc : "none", eff ? eff : "none", cc_source(i),
                r->state == CC_STATE_OK && loc && strcmp(loc, r->cc) ? " MISMATCH" : "");
        for (int j = 0; j < i; j++)
            if (r->state == CC_STATE_OK && g_cc[j].state == CC_STATE_OK &&
                strcmp(r->cc, g_cc[j].cc))
                conflict = 1;
    }
    if (conflict)
        fprintf(f, "conflict: radios carry different manager countries; the kernel "
                "domain is global and follows the newest\n");
    fclose(f);
}
