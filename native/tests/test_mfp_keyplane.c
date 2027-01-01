/* F1: the kernel MFP station flag at the real relay -> key-install seam.
 *
 * Production translation unit.  The AssocReq goes through the real extmux
 * relay callback (xm_on_mgmt), DELSTA / VAP removal through the real
 * callbacks (xm_on_delsta, xm_on_vap_del), and the PTK install through the
 * real 0x201f handler (handle_201f).  Only the kernel/hostapd operations
 * (g_kp) are replaced so the calls can be counted: no radio, netlink or
 * hostapd.  The interface is "lo" so if_nametoindex() resolves. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#define main capagent_main
#include "../capagent.c"
#undef main

static int n_pair, n_set, n_clear, n_authz, n_query;
static int hostapd_mode;            /* RSN_HAPD_* to answer, or -9 = no reply */
static char last_query_if[32];

static int f_open(void) { return 0; }
static int f_install(int ifindex, const uint8_t *mac, int idx, uint32_t cipher,
                     const uint8_t *key, size_t klen, const uint8_t *seq,
                     size_t slen, int group)
{
    (void)ifindex; (void)mac; (void)idx; (void)cipher; (void)key;
    (void)klen; (void)seq; (void)slen;
    if (!group) n_pair++;
    return 0;
}
static int f_default(int i, int x, int g, int k) { (void)i; (void)x; (void)g; (void)k; return 0; }
static int f_set(int i, const uint8_t *m) { (void)i; (void)m; n_set++; return 0; }
static int f_clear(int i, const uint8_t *m) { (void)i; (void)m; n_clear++; return 0; }
static int f_authz(int i, const uint8_t *m) { (void)i; (void)m; n_authz++; return 0; }
static int f_extauthz(const struct cfg *c, int i, const uint8_t *m)
{ (void)c; (void)i; (void)m; return 0; }
static int f_hostapd(const struct cfg *c, const char *ifname,
                     const uint8_t *mac, char *reply, size_t rlen)
{
    (void)c; (void)mac;
    n_query++;
    snprintf(last_query_if, sizeof(last_query_if), "%s", ifname);
    switch (hostapd_mode) {
    case RSN_HAPD_MFP:
        snprintf(reply, rlen, "02:11:22:33:44:55\nflags=[AUTH][ASSOC][AUTHORIZED][MFP]\n");
        return 0;
    case RSN_HAPD_NO_MFP:
        snprintf(reply, rlen, "02:11:22:33:44:55\nflags=[AUTH][ASSOC][AUTHORIZED]\n");
        return 0;
    case RSN_HAPD_ABSENT:
        snprintf(reply, rlen, "FAIL\n");
        return 0;
    default:
        return -1;
    }
}

static mbedtls_ssl_context g_ssl;
static struct cfg g_cfg;
static struct xm_ctx g_x;
static const uint8_t STA[6] = { 2, 0x11, 0x22, 0x33, 0x44, 0x55 };

/* RSN IE: CCMP, one AKM (PSK), caps as given */
static size_t rsn_ie(uint8_t *o, uint16_t caps)
{
    static const uint8_t t[] = {
        48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 };
    memcpy(o, t, sizeof(t));
    o[20] = (uint8_t)(caps & 0xff);
    o[21] = (uint8_t)(caps >> 8);
    return sizeof(t);
}

/* Relay one (Re)AssocReq of STA through the real xm_on_mgmt.  kind: 0 assoc,
 * 2 reassoc, 11 = Auth frame (must not count), trunc = chop bytes off the end */
static void relay(uint16_t port, int ifindex, int kind, int caps, int trunc)
{
    uint8_t fr[128];
    size_t hdr = kind == 2 ? 34 : 28, len;
    struct extmux_vap v;

    memset(fr, 0, sizeof(fr));
    fr[0] = (uint8_t)(kind << 4);
    memcpy(fr + 10, STA, 6);
    len = hdr;
    if (caps >= 0) len += rsn_ie(fr + hdr, (uint16_t)caps);
    len -= (size_t)trunc;
    memset(&v, 0, sizeof(v));
    v.used = 1; v.port = port; v.ifindex = ifindex;
    xm_on_mgmt(&g_x, &v, fr, len);
}

static void install_ptk(uint16_t port)
{
    uint8_t body[128], key[16] = { 1 };
    uint8_t inner[64];
    size_t n = 0, m = 0;
    uint8_t ci[4] = { 0x00, 0x0f, 0xac, 0x04 };

    m += put_el(inner + m, 0x0008, STA, 6);
    m += put_el(inner + m, 0x0054, ci, 4);
    m += put_el(inner + m, 0x0051, key, sizeof(key));
    n += put_el(body + n, 0x0050, inner, (uint16_t)m);
    handle_201f(&g_ssl, port, body, n, &g_cfg);
}

static void delsta(uint16_t port, int ifindex)
{
    struct extmux_vap v;
    memset(&v, 0, sizeof(v));
    v.used = 1; v.port = port; v.ifindex = ifindex;
    xm_on_delsta(&g_x, &v, STA);
}

/* Install the PTK and assert (set, clear) outcome; the PTK itself and the
 * authorize step must always happen. */
static void expect(uint16_t port, int set, int clear, int queries)
{
    int sv_mode = hostapd_mode;
    n_pair = n_set = n_clear = n_authz = n_query = 0;
    hostapd_mode = sv_mode;
    install_ptk(port);
    assert(n_pair == 1 && n_authz == 1);
    assert(n_set == set);
    assert(n_clear == clear);
    assert(n_query == queries);
}

static void setup_vap(int wid, int mfp, int mfpr)
{
    struct vap *v = &g_vap[0][wid];
    memset(v, 0, sizeof(*v));
    v->used = 1; v->rid = 0; v->wid = wid;
    snprintf(v->ifname, sizeof(v->ifname), "lo");
    v->ifindex = (int)if_nametoindex("lo");
    v->freq = 2412;
    v->mfp = mfp; v->mfpr = mfpr;
    v->extfd = -1; v->l2fd = -1;
}

int main(void)
{
    int lo = (int)if_nametoindex("lo");
    assert(lo > 0);
    g_kp = (struct key_plane_ops){ f_open, f_install, f_default, f_set,
                                   f_clear, f_authz, f_extauthz, f_hostapd };
    g_wl_legacy = 0;
    mbedtls_ssl_init(&g_ssl);
    g_x.ssl = &g_ssl; g_x.c = &g_cfg;
    rsn_sta_pmf_reset();

    /* two optional-PMF BSSes of one radio (ports 0x0001, 0x0002) */
    setup_vap(1, 1, 0);
    setup_vap(2, 1, 0);

    /* positive: PMF station of BSS 1 gets the flag (hostapd silent) */
    relay(0x0001, lo, 0, 0x00c0 & ~0x0040, 0);        /* MFPC only */
    hostapd_mode = -9;
    expect(0x0001, 1, 0, 0);

    /* negative: station without PMF in the RSN IE -> no flag, stale one cleared */
    relay(0x0001, lo, 0, 0x0000, 0);
    hostapd_mode = -9;
    expect(0x0001, 0, 1, 0);
    /* negative: no RSN IE at all */
    relay(0x0001, lo, 0, -1, 0);
    expect(0x0001, 0, 1, 0);

    /* reassociation replaces the evidence: non-PMF -> PMF, and back */
    relay(0x0001, lo, 2, 0x0080, 0);
    expect(0x0001, 1, 0, 0);
    relay(0x0001, lo, 2, 0x0000, 0);
    expect(0x0001, 0, 1, 0);

    /* BSS scope: the same station non-PMF on BSS 1 is PMF on BSS 2, and a
     * DELSTA from BSS 2 does not touch BSS 1 */
    relay(0x0002, lo, 0, 0x0080, 0);
    expect(0x0002, 1, 0, 0);
    expect(0x0001, 0, 1, 0);
    delsta(0x0002, lo);
    expect(0x0002, 0, 0, 1);                 /* BSS 2 forgotten: unknown */
    expect(0x0001, 0, 1, 0);                 /* BSS 1 still non-PMF */

    /* a stale negative from the old BSS must not suppress a PMF flag on the
     * new one (roam): BSS 1 says "no PMF", BSS 2 sees a PMF association */
    relay(0x0002, lo, 0, 0x0080, 0);
    expect(0x0002, 1, 0, 0);

    /* malformed / truncated request: unknown, never a stale or false answer */
    relay(0x0001, lo, 0, 0x0080, 0);         /* PMF evidence ... */
    relay(0x0001, lo, 0, 0x0080, 3);         /* ... replaced by a cut frame */
    expect(0x0001, 0, 0, 1);
    /* an Auth frame is not an association: it changes nothing */
    relay(0x0001, lo, 0, 0x0080, 0);
    relay(0x0001, lo, 11, 0x0000, 0);
    expect(0x0001, 1, 0, 0);

    /* unknown: relay restart / resync wiped history, or 64+ stations evicted
     * it: no flag is invented and none is cleared */
    relay(0x0001, lo, 0, 0x0080, 0);
    rsn_sta_pmf_reset();
    expect(0x0001, 0, 0, 1);
    /* ... and VAP removal (real on_vap_del) forgets that BSS only */
    relay(0x0001, lo, 0, 0x0080, 0);
    relay(0x0002, lo, 0, 0x0080, 0);
    xm_on_vap_del(&g_x, 0x0001);
    expect(0x0001, 0, 0, 1);
    expect(0x0002, 1, 0, 0);

    /* B1: the patched wpad reports [MFP] for EVERY station of an external-SAE
     * BSS.  A station whose AssocReq had no PMF must NOT get the flag, and
     * hostapd is not even asked when the AssocReq is known. */
    relay(0x0001, lo, 0, 0x0000, 0);
    hostapd_mode = RSN_HAPD_MFP;
    n_query = 0;
    expect(0x0001, 0, 1, 0);
    assert(n_query == 0);
    /* a PMF station: the AssocReq alone sets it, hostapd NO_MFP cannot veto */
    relay(0x0001, lo, 0, 0x0080, 0);
    hostapd_mode = RSN_HAPD_NO_MFP;
    expect(0x0001, 1, 0, 0);
    /* AssocReq unknown: hostapd [MFP] is not evidence (nothing set) ... */
    rsn_sta_pmf_reset();
    hostapd_mode = RSN_HAPD_MFP;
    expect(0x0001, 0, 0, 1);
    assert(!strcmp(last_query_if, "lo"));
    /* ... but hostapd "no [MFP]" is negative evidence and clears */
    hostapd_mode = RSN_HAPD_NO_MFP;
    expect(0x0001, 0, 1, 1);
    hostapd_mode = RSN_HAPD_ABSENT;          /* not associated there: unknown */
    expect(0x0001, 0, 0, 1);

    /* required PMF is preserved even with no evidence at all, and is not
     * delayed by a hostapd query */
    setup_vap(3, 1, 1);
    rsn_sta_pmf_reset();
    hostapd_mode = -9;
    expect(0x0003, 1, 0, 0);
    relay(0x0003, lo, 0, 0x0000, 0);         /* even a (bogus) no-PMF request */
    expect(0x0003, 1, 0, 0);

    /* a BSS that does not offer PMF never touches the flag or asks hostapd */
    setup_vap(4, 0, 0);
    relay(0x0004, lo, 0, 0x0080, 0);
    expect(0x0004, 0, 0, 0);

    /* VAP removal through the real relay: extmux_del_vap must reach
     * xm_on_vap_del and drop that BSS's station evidence (wiring, not just
     * the callback) */
    {
        char dir[] = "/tmp/cap-mfp-XXXXXX";
        struct extmux_cb cb;
        struct extmux *m;
        assert(mkdtemp(dir));
        memset(&cb, 0, sizeof(cb));
        cb.ctx = &g_x;
        cb.on_vap_del = xm_on_vap_del;
        m = extmux_new(dir, dir, &cb);
        assert(m && extmux_add_vap(m, 0x0001, "wlanA", lo, NULL) == 0);
        setup_vap(1, 1, 0);
        rsn_sta_pmf_reset();
        relay(0x0001, lo, 0, 0x0080, 0);
        relay(0x0002, lo, 0, 0x0080, 0);
        assert(rsn_sta_pmf_lookup(0x0001, STA) == RSN_PMF_YES);
        assert(extmux_del_vap(m, 0x0001) == 0);
        assert(rsn_sta_pmf_lookup(0x0001, STA) == RSN_PMF_UNKNOWN);
        assert(rsn_sta_pmf_lookup(0x0002, STA) == RSN_PMF_YES);
        extmux_free(m);
        { char cmd[64]; snprintf(cmd, sizeof(cmd), "rm -rf %s", dir); assert(system(cmd) == 0); }
    }

    puts("station PMF at the relay -> key-install seam: PASS");
    return 0;
}
