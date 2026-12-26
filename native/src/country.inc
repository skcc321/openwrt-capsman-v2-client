/* Regulatory country: where it comes from and who may set it.
 *
 * Responsibility of this file: decide, per radio, which ISO 3166-1 alpha-2
 * country is in force and keep one status file saying why.  It sends the
 * request to the kernel through one replaceable sender (vap.inc: vap_reg_send)
 * and does not know hostapd or the HE gate (he20.inc asks cc_for_radio()).
 *
 * Sources, in this order:
 *   1. the MANAGER: every observed 0x500b carries TLV 0x004a, a u32 big-endian ISO 3166-1
 *      NUMERIC code of the CAPsMAN profile's country (measured on RouterOS
 *      7.25.1: docs/REGULATORY-COUNTRY.md).  It is decoded per radio
 *      (profiles can differ and change at runtime) and wins over the local value.
 *      A code that is malformed or not in the table fails that radio CLOSED: the
 *      local value does not rescue it, because the owner chose central control and
 *      a manager that names a country we cannot read is not a manager that names
 *      none.
 *   2. the LOCAL value (g_vap_country: --country, which the init script fills
 *      from COUNTRY= in capagent.conf, else from UCI wireless.radioN.country):
 *      used while no manager value was received (cold start, offline fallback,
 *      factory reset).  A manager value is kept in memory for the process
 *      lifetime and, for a restarted process, read back from the tmpfs status
 *      file (cc_restore); a reboot clears it and is a cold start again.
 *   3. neither: no country.  5 GHz and 6 GHz START and the HE gate refuse.
 *      2.4 GHz is not gated.  A START that names no channel at all is gated
 *      like 5 GHz (2.4 GHz cannot be shown).  cc_start_refusal() owns the rule.
 *
 * There is no built-in default country anywhere.  The kernel regdomain is one
 * global setting (a self-managed phy keeps its own), so the value requested is
 * the most recently CHANGED manager value, else the local one; radios whose
 * manager values disagree are reported as a conflict in the status file.  After
 * an unknown manager code the local value is not requested globally either.
 * What is requested is not what is in force: the kernel applies it
 * asynchronously (the HE gate observes `iw reg get`; plain 5 GHz does not).
 * Only new STARTs are gated: a BSS that already runs is not stopped when its
 * radio's manager code later turns unknown. */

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
static char g_cc_applied[3];                         /* last country whose request was accepted */
static int g_cc_restored;                            /* the previous run's manager values were read */
static int vap_reg_send(const char *cc);
static const char *ap_tag(void);
static int wl_legacy(void);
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

/* The country for the kernel's global regdomain: the most recently changed manager
 * value; with none, the local one unless a manager code is unreadable (then none). */
static const char *cc_global(void)
{
    int best = -1, unknown = 0;
    for (int i = 0; i < MAX_RADIOS; i++) {
        if (g_cc[i].state == CC_STATE_UNKNOWN) unknown = 1;
        if (g_cc[i].state == CC_STATE_OK && (best < 0 || g_cc[i].seq > g_cc[best].seq))
            best = i;
    }
    if (best >= 0) return g_cc[best].cc;
    return unknown ? NULL : cc_local();
}

/* May a 0x6016 START on `freq` proceed?  NULL: yes.  Otherwise the reason, for the log.
 * 2.4 GHz is never gated; a START that names no channel at all (freq 0) is gated like 5 GHz
 * because 2.4 GHz cannot be shown.  `check_request`: this START itself asked the kernel
 * (reg_rc is that request's result), so the country in force for the radio must be the one
 * just accepted: a failed request, or radios that disagree (the domain is global), refuse. */
static const char *cc_start_refusal(int phy, uint32_t freq, int check_request, int reg_rc)
{
    if (freq && freq < 4900) return NULL;
    const char *cc = cc_for_radio(phy);
    if (!cc)
        return "no regulatory country for this radio (manager sent none or an unknown code, "
               "and no local COUNTRY)";
    if (!check_request) return NULL;
    if (reg_rc) return "the regulatory domain request failed";
    if (strcmp(g_cc_applied, cc))
        return "this radio's country is not the one requested from the kernel (radios "
               "disagree, or a manager code is unreadable on another radio)";
    return NULL;
}

/* Request the global country once per value; a failed request is retried on the next call.
 * `early` only labels the log line (the request before the first NEWPHY).  Returns 0 or the
 * negative errno of a failed request.  0 also means "nothing was requested" (no country, the
 * same value as before, or netifd owns the BSSes and the kernel is read-only): callers that
 * gate on the outcome use cc_start_refusal(). */
static int vap_set_regdomain(int early)
{
    const char *cc = cc_global();
    if (!cc || wl_legacy()) return 0;
    if (!strcmp(g_cc_applied, cc)) return 0;
    int rc = cc_reg_send(cc);
    if (!rc) snprintf(g_cc_applied, sizeof(g_cc_applied), "%s", cc);
    printf("country: regulatory domain %s %s%s\n", cc,
           rc ? strerror(rc < 0 ? -rc : rc) : "requested", early ? " (early)" : "");
    fflush(stdout);
    cc_status_write();
    return rc;
}

/* Path of this instance's status file (CAPAGENT_RUN_TAG), with an optional suffix. */
static void cc_status_path(char *out, size_t n, const char *suffix)
{
    const char *tag = ap_tag();
    snprintf(out, n, "%s%s%s%s", CC_STATUS_FILE, *tag ? "." : "", tag, suffix);
}

static const char *cc_alpha2_known(const char *a2, uint32_t *num)
{
    size_t n = sizeof(cc_iso_table) / sizeof(cc_iso_table[0]);
    for (size_t i = 0; i < n; i++)
        if (!strcmp(cc_iso_table[i].cc, a2)) {
            *num = cc_iso_table[i].num;
            return cc_iso_table[i].cc;
        }
    return NULL;
}

/* A restarted process (SIGKILL, crash, procd restart) lost the manager values it held only in
 * memory, so it would run on the local value, or none, until the next 0x500b: no AX rows in
 * NEWPHY, a kernel domain moved away from the manager's while journaled BSSes still run.  The
 * status file this process wrote (tmpfs, the same lifetime as the VAP journal) names the last
 * manager country per radio: read it back once per process, before anything is requested.  It
 * only fills radios with no value yet, accepts nothing but two capital letters of the table (or the
 * unreadable marker, which keeps failing closed),
 * and the next 0x500b of the session overrides it like any earlier value. */
static void cc_restore(void)
{
    char path[160], line[160];
    cc_status_path(path, sizeof(path), "");
    FILE *f = fopen(path, "r");
    if (!f) return;
    char glob[3] = "";
    while (fgets(line, sizeof(line), f)) {
        int phy;
        char a2[3];
        uint32_t num;
        if (sscanf(line, "global=%2s", glob) == 1 && !cc_alpha2_valid(glob)) glob[0] = 0;
        unsigned unk;
        if (sscanf(line, "radio%d manager=unknown(%u)", &phy, &unk) == 2) {
            /* an unreadable manager code stays unreadable: fail closed until the manager speaks */
            if (phy >= 0 && phy < MAX_RADIOS && g_cc[phy].state == CC_STATE_NONE) {
                g_cc[phy].state = CC_STATE_UNKNOWN;
                g_cc[phy].num = unk;
                printf("country: radio%d manager country code %u restored (unreadable)\n", phy, unk);
            }
            continue;
        }
        if (sscanf(line, "radio%d manager=%2s", &phy, a2) != 2) continue;
        if (phy < 0 || phy >= MAX_RADIOS || g_cc[phy].state != CC_STATE_NONE ||
            !cc_alpha2_valid(a2) || !cc_alpha2_known(a2, &num)) continue;
        g_cc[phy].state = CC_STATE_OK;
        g_cc[phy].num = num;
        snprintf(g_cc[phy].cc, sizeof(g_cc[phy].cc), "%s", a2);
        g_cc[phy].seq = ++g_cc_seq;
        printf("country: radio%d manager country %s restored from the previous run\n", phy, a2);
    }
    fclose(f);
    if (glob[0])                              /* the radio the kernel domain followed stays newest */
        for (int i = 0; i < MAX_RADIOS; i++)
            if (g_cc[i].state == CC_STATE_OK && !strcmp(g_cc[i].cc, glob))
                g_cc[i].seq = ++g_cc_seq;
    fflush(stdout);
}

/* Start of every connection attempt, before the manager is even reachable: request the country
 * in force (a manager value kept from an earlier session or run, else the local fallback) and
 * refresh the status file.  This is what makes an offline cold start show the fallback in
 * `iw reg get`. */
static void cc_session_start(void)
{
    if (!g_cc_restored) {
        g_cc_restored = 1;
        cc_restore();
    }
    vap_set_regdomain(1);
    cc_status_write();
}

/* Decode TLV 0x4a of one 0x500b into the radio's state.  Records and reports only; asking
 * the kernel is cc_handle_provision().  A body without the TLV changes nothing. */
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
    } else {
        r->state = CC_STATE_UNKNOWN;
        r->cc[0] = 0;
    }
    /* Only a change moves the "newest" marker: a repeated 0x500b must not make two
     * radios with different profiles flip the global domain on every message. */
    if (r->state != prev.state || r->num != prev.num) {
        const char *loc = cc_local();
        if (a2) r->seq = ++g_cc_seq;
        if (a2 && loc && strcmp(loc, a2))
            printf("country: WARNING radio%d manager country %s (ISO %u) differs from the "
                   "local %s: the manager wins\n", phy, a2, r->num, loc);
        else if (a2)
            printf("country: radio%d manager country %s (ISO %u)\n", phy, a2, r->num);
        else
            fprintf(stderr, "country: radio%d manager country code %u is %s: new 5/6 GHz "
                    "STARTs and HE stay refused for this radio (fail closed)\n", phy, r->num,
                    l == 4 ? "not an ISO 3166-1 code" : "not a 4-byte value");
        fflush(stdout);
        cc_status_write();
    }
    return a2 ? CC_NOTE_OK : CC_NOTE_UNKNOWN;
}

/* One 0x500b: record the radio's country and request it from the kernel (not while netifd
 * owns the BSSes: vap_set_regdomain).  A radio the agent does not advertise (phy >= nradios)
 * is ignored.  *requested = 1 when a new request was just accepted, so the caller can wait
 * for it once instead of on every message. */
static int cc_handle_provision(int phy, int nradios, const uint8_t *body, uint16_t len,
                               int *requested)
{
    char before[3];
    snprintf(before, sizeof(before), "%s", g_cc_applied);
    if (requested) *requested = 0;
    if (phy < 0 || phy >= nradios) return CC_NOTE_NONE;
    int rc = cc_note_provision(phy, body, len);
    if (rc == CC_NOTE_OK) {
        vap_set_regdomain(0);
        if (requested) *requested = strcmp(before, g_cc_applied) != 0;
    }
    return rc;
}

/* One small file saying which country each radio uses and why (tmpfs; read it with cat).
 * One file per instance (CAPAGENT_RUN_TAG), replaced atomically.  It is also what cc_restore()
 * parses after a restart: the `global=` and `radioN manager=` fields are a format, not prose. */
static void cc_status_write(void)
{
    char path[160], tmp[176];
    cc_status_path(path, sizeof(path), "");
    cc_status_path(tmp, sizeof(tmp), ".new");
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    const char *loc = cc_local(), *glob = cc_global();
    fprintf(f, "global=%s requested=%s\n", glob ? glob : "none",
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
                "domain is global and follows the most recently changed one\n");
    if (fclose(f) == 0) rename(tmp, path);
    else unlink(tmp);
}
