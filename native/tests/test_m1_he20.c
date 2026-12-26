/* Offline regression: run the production serializers with this same binary
 * standing in for read-only iw. No agent main, sockets, or AP are started. */
static char profile_test_path[4096];
#define PROFILE_STATUS_FILE profile_test_path
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#include <assert.h>
#include <sys/resource.h>

static int fixture_iw(int argc, char **argv)
{
    const char *op = argv[1];
    const char *mode = getenv("M1_FIXTURE");
    if (!mode) mode = "ok";
    int ra80 = !strncmp(mode, "ra80-", 5);
    int saturated = !strcmp(mode, "saturated");
    int wide40 = !strcmp(mode, "wide40"), wide = !strcmp(mode, "wide") || saturated ||
        !strncmp(mode, "reg-", 4) || !strncmp(mode, "phy-no", 6) ||
        !strcmp(mode, "split-auto-bw") || !strcmp(mode, "missing-he-width") || ra80;
    if (!strcmp(op, "reg")) {
        int world = !strcmp(mode, "world");
        if (!strcmp(mode, "late-gr")) {
            /* the regulatory request takes a few polls to show up */
            const char *cf = getenv("M1_COUNTER");
            int seen = 0;
            FILE *f = cf ? fopen(cf, "r") : NULL;
            if (f) { if (fscanf(f, "%d", &seen) != 1) seen = 0; fclose(f); }
            if ((f = fopen(cf, "w"))) { fprintf(f, "%d\n", seen + 1); fclose(f); }
            world = seen < 2;
        }
        const char *cc = getenv("M1_CC");
        printf("global\ncountry %s: DFS-ETSI\n", world ? "00" : cc ? cc : "GR");
        if (!strcmp(mode, "split-auto-bw"))
            puts("\t(5110 - 5190 @ 80), (N/A, 23), (N/A), AUTO-BW\n"
                 "\t(5190 - 5270 @ 80), (N/A, 23), (N/A), AUTO-BW");
        else
            printf("\t(5150 - 5250 @ %d), (N/A, 23), (N/A), NO-OUTDOOR, %s\n",
                   !strcmp(mode, "reg-at40") ? 40 : 80,
                   !strcmp(mode, "unknown-flag") ? "UNKNOWN-RESTRICTION" :
                   !strcmp(mode, "reg-no80") ? "NO-80MHZ" :
                   !strcmp(mode, "reg-no-plus") ? "NO-HT40PLUS" : "AUTO-BW");
        if (!strcmp(mode, "reg-overlap-no80"))
            puts("\t(5230 - 5310 @ 80), (N/A, 23), (N/A), NO-80MHZ");
        if (!strcmp(mode, "reg-phy-at40"))
            puts("\nphy#0 (self-managed)\ncountry GR: DFS-ETSI\n"
                 "\t(5150 - 5250 @ 40), (N/A, 23), (N/A)");
        puts("\t(5250 - 5350 @ 80), (N/A, 23), (0 ms), DFS");
        if (ra80)
            printf("\nphy#1 (self-managed)\ncountry GR: DFS-ETSI\n"
                   "\t(5170 - 5250 @ %d), (N/A, 23), (N/A)\n",
                   !strcmp(mode, "ra80-own40") ? 40 : 80);
        if (!strcmp(mode, "overlap"))
            puts("\t(5175 - 5215 @ 40), (N/A, 23), (N/A), NO-HE");
        if (!strcmp(mode, "own-phy") || !strcmp(mode, "other-phy"))
            printf("\nphy#%d (self-managed)\ncountry GR: DFS-ETSI\n"
                   "\t(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-HE\n",
                   !strcmp(mode, "own-phy") ? 0 : 42);
        return !strcmp(mode, "reg-error");
    }
    if (strcmp(op, "phy")) return 1;
    if (argc != 4 || strcmp(argv[2], ra80 ? "phy1" : "phy0")) return 1;
    if (!strcmp(argv[3], "channels")) {
        puts("Band 2:");
        for (unsigned i = 0; i < (wide40 ? 2u : 4u); i++)
            printf("\t* %u MHz [%u] \n\t Maximum TX power: 20.0 dBm\n"
                   "\t Channel widths: 20MHz%s%s%s%s\n", 5180 + 20 * i, 36 + 4 * i,
                   i == 0 && strcmp(mode, "phy-no-plus") ? " HT40+" : "",
                   i == 1 && strcmp(mode, "ra80-observed") ? " HT40-" : "",
                   i == 3 && !strcmp(mode, "phy-no80") ? "" : " VHT80",
                   ra80 ? " VHT160" : "");
        return 0;
    }
    if (strcmp(argv[3], "info")) return 1;
    printf("Wiphy %s\n", argv[2]);
    puts("\tAvailable Antennas: TX 0x3 RX 0x3\n"
         "\tSupported Ciphers:\n\t\t* CCMP-128 (00-0f-ac-04)\n"
         "\tvalid interface combinations:\n\t\t * #{ AP } <= 8,\n"
         "\tBand 1:\n\t\tHE Iftypes: AP\n\t\tFrequencies:\n"
         "\t\t\t* 2412.0 MHz [1] (20.0 dBm)\n"
         "\tBand 2:");
    puts(!strcmp(mode, "not-he-ap") ? "\t\tHE Iftypes: managed" : "\t\tHE Iftypes: AP");
    if (!strcmp(mode, "missing-he-width")) puts("\t\tHE Iftypes: managed");
    if (wide || wide40) puts("\t\t\tHE40/HE80/5GHz");
    puts("\t\tFrequencies:\n\t\t\t* 5180.0 MHz [36] (20.0 dBm)");
    puts(wide || wide40 ? "\t\t\t* 5200.0 MHz [40] (20.0 dBm)"
                        : "\t\t\t* 5200.0 MHz [40] (20.0 dBm) (no IR)");
    if (wide) puts("\t\t\t* 5220.0 MHz [44] (20.0 dBm)\n\t\t\t* 5240.0 MHz [48] (20.0 dBm)");
    if (saturated) {
        /* Synthetic: maximize descriptor bytes, not real channel spacing. */
        for (unsigned i = 0; i < PHY_MAX_FREQ; i++)
            printf("\t\t\t* %u MHz [%u] (20.0 dBm)\n", 5500 + i + (i > 60) * 19,
                   (500 + i + (i > 60) * 19) / 5);
    }
    puts("\t\t\t* 5260.0 MHz [52] (20.0 dBm) (radar detection)");
    if (!strcmp(mode, "contradictory-phy")) puts("\t\t\t* 5180.0 MHz [36] (disabled)");
    if (!strcmp(mode, "has-6g")) puts("\tBand 3:\n\t\tHE Iftypes: AP\n"
                                       "\t\tFrequencies:\n\t\t\t* 5955.0 MHz [1] (20.0 dBm)");
    return !strcmp(mode, "phy-error");
}

static int count_row(const uint8_t *body, size_t n, uint32_t freq,
                     uint8_t band, uint8_t width)
{
    int count = 0;
    for (size_t i = 0; i < n;) {
        assert(n - i >= 4);
        uint16_t id = rd16(body + i), l = rd16(body + i + 2), z;
        i += 4;
        assert(l <= n - i);
        const uint8_t *v;
        if (id == 0x0a &&
            find_el(body + i, l, 0x0b, &v, &z) && z == 4 && rd32(v) == freq &&
            find_el(body + i, l, 0x10, &v, &z) && z == 1 && *v == band &&
            find_el(body + i, l, 0x0c, &v, &z) && z == 1 && *v == width)
            count++;
        i += l;
    }
    return count;
}

static int provisions, acks;
static int no_rf(int port, const uint8_t *body, uint16_t len, const struct cfg *c)
{
    provisions++;
    return 0;
}

static int mocked_success(int port, const uint8_t *body, uint16_t len, const struct cfg *c)
{
    provisions++;
    return 1;
}

static void no_wire(mbedtls_ssl_context *ssl, uint16_t type, const uint8_t *hdr,
                    const uint8_t *body, uint16_t len)
{
    assert(type == TYPE_START_RESP && !body && !len);
    acks++;
}

static int start_default_test(void)
{
    static const char *const opts[] = {NULL, "Indoor", "indoor "};
    uint8_t b[128], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    uint16_t n = (uint16_t)add_chan_desc(b, 0, 5180, 1, 0x04, 5180);
    for (size_t i = 0; i < sizeof(opts) / sizeof(opts[0]); i++) {
        assert(!(opts[i] ? setenv("CAPAGENT_HE20_5GHZ", opts[i], 1) :
                           unsetenv("CAPAGENT_HE20_5GHZ")));
        provisions = acks = 0;
        vchan_set(0, 5200, 1, 0x03);
        cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
        uint32_t f;
        uint8_t w, band;
        if (provisions != 1 || acks != 1 ||
            !vchan_get(0, &f, &w, &band) || f != 5180 || w != 1 || band != 0x04) {
            fprintf(stderr, "M1: flag=%s did not preserve baseline START\n",
                    opts[i] ? opts[i] : "unset");
            return 1;
        }
    }
    puts("M1 default START compatibility: PASS");
    return 0;
}

static int start_gate_test(void)
{
    uint8_t b[128], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    uint32_t f;
    uint16_t n;
    /* Refused: AX/20 on a channel iw marks no-IR (5200), a DFS one (5260),
     * a non-20 width, a 5 GHz AX row mixed with a 6 GHz one, truncation. */
    static const struct { uint32_t freq; uint8_t w; } bad[] = {
        {5200, 1}, {5260, 1}, {5180, 2}, {5180, 3}, {5180, 0}, {5220, 1}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        provisions = acks = 0;
        vchan_set(0, 5200, 1, 0x03);
        n = (uint16_t)add_chan_desc(b, 0, bad[i].freq, bad[i].w, 0x04, bad[i].freq);
        cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
        if (provisions || acks || !vchan_get(0, &f, NULL, NULL) || f != 5200) {
            fprintf(stderr, "M2: AX %u/w%u was not refused\n", bad[i].freq, bad[i].w);
            return 1;
        }
    }
    n = (uint16_t)add_chan_desc(b, 0, 5955, 1, 0x04, 5955);
    n = (uint16_t)add_chan_desc(b, n, 5180, 1, 0x04, 5180);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    cap_handle_start(NULL, hdr, 0, b, n - 1, &c, no_rf, no_wire);
    assert(!provisions && !acks);
    static const struct { uint32_t ctr; unsigned count, size; int ok; } centres[] = {
        {0, 0, 0, 1}, {5180, 1, 4, 1}, {5190, 1, 4, 0}, {0, 1, 4, 0},
        {5180, 1, 3, 0}, {5180, 1, 0, 0}, {5180, 2, 4, 0},
    };
    for (size_t i = 0; i < sizeof(centres) / sizeof(centres[0]); i++) {
        uint8_t sub[64], v[4], w = 1, band = 4;
        put32(v, 5180);
        size_t sn = put_el(sub, 0x0b, v, 4);
        sn += put_el(sub + sn, 0x0c, &w, 1);
        sn += put_el(sub + sn, 0x10, &band, 1);
        put32(v, centres[i].ctr);
        for (unsigned j = 0; j < centres[i].count; j++)
            sn += put_el(sub + sn, 0x0d, v, centres[i].size);
        n = (uint16_t)put_el(b, 0x0a, sub, sn);
        provisions = acks = 0;
        vchan_set(0, 5200, 1, 0x03);
        cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
        int ok = centres[i].ok;
        if (provisions != ok || acks != ok || !vchan_get(0, &f, NULL, NULL) ||
            f != (ok ? 5180u : 5200u)) {
            fprintf(stderr, "M2: AX20 centre case %zu, expected accept=%d\n", i, ok);
            return 1;
        }
    }
    /* Regulatory/world fixtures: even 5180 AX20 must be refused. */
    n = (uint16_t)add_chan_desc(b, 0, 5180, 1, 0x04, 5180);
    assert(!setenv("M1_FIXTURE", "world", 1));
    provisions = acks = 0;
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    assert(!provisions && !acks);
    assert(!unsetenv("M1_FIXTURE"));
    n = (uint16_t)add_chan_desc(b, 0, 5180, 1, 0x03, 5180);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    n = (uint16_t)add_chan_desc(b, 0, 5955, 1, 0x04, 5955);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    assert(provisions == 2 && acks == 2);
    puts("M2 5 GHz AX20 START gate: PASS");
    return 0;
}

/* HE40/HE80 on primary 5180 only: width code 2/3 plus segment-0 centre
 * (0x0d) 5190/5210. Every 20 MHz member must pass the same iw checks. */
static size_t wide_row(uint8_t *b, uint32_t f, uint8_t w, uint32_t ctr)
{
    return add_chan_desc(b, 0, f, w, 0x04, ctr);
}

static struct own_entry ready_row;
static struct nl_ap_channel ready_chan;
static const char *ready_status;
static int ready_probes;

static int fake_wide_probe(const struct cfg *c, const struct own_entry *e,
                           pid_t pid, int idx, const struct he5_wide *want)
{
    assert(e == &ready_row && pid == 77 && idx == 12);
    ready_probes++;
    return vap_wide_evidence(ready_status, e->ifname, &ready_chan, want);
}

static int fake_wide_provision(int port, const uint8_t *body, uint16_t n, const struct cfg *c)
{
    struct he5_wide want;
    provisions++;
    assert(port == ready_row.port && he5_wide_request(body, n, &want));
    return vap_wide_applied(c, &ready_row, &ready_row, 77, &want, fake_wide_probe);
}

static int duplicate_apply_rc, duplicate_applies, duplicate_verifies;
static struct vap duplicate_vap;

static int duplicate_apply(int phy, const struct cfg *c)
{
    assert(phy == 0);
    duplicate_applies++;
    return duplicate_apply_rc;
}

static pid_t duplicate_verify(int port, const struct he5_wide *want, const struct cfg *c)
{
    struct own_entry *e = own_by_port(port);
    duplicate_verifies++;
    assert(e && e->wide_pid == 77 && e->wide_ifindex == 12);
    return vap_wide_evidence(ready_status, e->ifname, &ready_chan, want) ? e->wide_pid : 0;
}

static int duplicate_provision(int port, const uint8_t *body, uint16_t len, const struct cfg *c)
{
    struct he5_wide want;
    assert(he5_wide_request(body, len, &want));
    return vap_finish_wide_start(port, body, len, c, &duplicate_vap, 12, &want,
                                  duplicate_apply, duplicate_verify);
}

static int wide_ack_test(void)
{
    uint8_t b[64], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    assert(!setenv("M1_FIXTURE", "wide", 1));
    provisions = acks = 0;
    /* This sink never starts an AP. Admitting the descriptor is not readiness. */
    size_t n = wide_row(b, 5180, 3, 5210);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    if (provisions != 1 || acks != 0) {
        fprintf(stderr, "wide ACK issued without readiness\n");
        return 1;
    }
    static const char enabled[] = "state=ENABLED\nieee80211ax=1\nbss[0]=fixture-ap\n";
    ready_row = (struct own_entry){ .owner = OWN_CAPAGENT, .port = 0,
        .ifname = "fixture-ap", .start_len = n, .applied_len = n };
    memcpy(ready_row.start, b, n);
    ready_row.applied_cfg_hash = vap_pervap_cfg_hash(&ready_row, &ready_row);
    ready_status = enabled;
    ready_chan = (struct nl_ap_channel){5180, NL80211_CHAN_WIDTH_80, 5210};
    /* Journal-like row: applied fields/sibling liveness cannot prove this
     * VAP. The in-memory receipt must belong to its actual pid and netdev. */
    ready_probes = 0;
    cap_handle_start(NULL, hdr, 0, b, n, &c, fake_wide_provision, no_wire);
    assert(ready_probes == 0 && acks == 0);
    ready_row.wide_pid = 77;
    ready_row.wide_ifindex = 12;
    static const struct { const char *status; unsigned width, centre; int ok; } checks[] = {
        {"state=DISABLED\nieee80211ax=1\nbss[0]=fixture-ap\n", NL80211_CHAN_WIDTH_80, 5210, 0},
        {"state=ENABLED\nbss[0]=fixture-ap\n", NL80211_CHAN_WIDTH_80, 5210, 0},
        {"state=ENABLED\nieee80211ax=1\nbss[0]=other-ap\n", NL80211_CHAN_WIDTH_80, 5210, 0},
        {enabled, NL80211_CHAN_WIDTH_40, 5210, 0},
        {enabled, NL80211_CHAN_WIDTH_80, 5190, 0},
        {enabled, NL80211_CHAN_WIDTH_80, 5210, 1},
        {enabled, NL80211_CHAN_WIDTH_80, 5210, 1}, /* duplicate gets fresh probe */
        {enabled, NL80211_CHAN_WIDTH_20, 5180, 0}, /* same request, no longer wide */
    };
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        int before = ready_probes;
        ready_status = checks[i].status;
        ready_chan.width = checks[i].width;
        ready_chan.centre = checks[i].centre;
        acks = 0;
        vchan_set(0, 5200, 1, 0x03);
        cap_handle_start(NULL, hdr, 0, b, n, &c, fake_wide_provision, no_wire);
        uint32_t freq;
        assert(ready_probes == before + 1 && acks == checks[i].ok);
        assert(vchan_get(0, &freq, NULL, NULL) && freq == (checks[i].ok ? 5180u : 5200u));
    }
    /* An old, demonstrably ready generation must not ACK a body that cannot
     * be stored. The provision sink would otherwise report the old success. */
    uint8_t oversized[OWN_START_MAX + 1] = {0};
    uint8_t padding[sizeof(oversized)] = {0};
    memcpy(oversized, b, n);
    put_el(oversized + n, 0x7ffe, padding, sizeof(oversized) - n - 4);
    ready_status = enabled;
    ready_chan = (struct nl_ap_channel){5180, NL80211_CHAN_WIDTH_80, 5210};
    provisions = acks = ready_probes = 0;
    vchan_set(0, 5200, 1, 0x03);
    cap_handle_start(NULL, hdr, 0, oversized, sizeof(oversized), &c, fake_wide_provision, no_wire);
    uint32_t freq;
    if (provisions || acks || ready_probes || !vchan_get(0, &freq, NULL, NULL) || freq != 5200) {
        fprintf(stderr, "oversized wide START reached provisioning or ACK\n");
        return 1;
    }
    put_el(oversized + n, 0x7ffe, padding, OWN_START_MAX - n - 4);
    cap_handle_start(NULL, hdr, 0, oversized, OWN_START_MAX, &c, fake_wide_provision, no_wire);
    assert(provisions == 1 && acks == 1 && ready_probes == 1);
    /* Real provision refuses even an eligible wide request without a control
     * endpoint, before claiming any interface or changing regdomain. */
    acks = 0;
    cap_handle_start(NULL, hdr, 0, b, n, &c, vap_provision, no_wire);
    assert(acks == 0);
    /* Run the real ownership/completion path with only the apply and live
     * probe replaced. Start with an identical, previously verified body. */
    g_own[0] = ready_row;
    g_own[0].used = g_own[0].active = 1;
    static const int results[] = {77, VAP_WIDE_REFUSED, -1, 0, 77};
    for (size_t i = 0; i < sizeof(results) / sizeof(results[0]); i++) {
        duplicate_apply_rc = results[i];
        duplicate_applies = duplicate_verifies = acks = 0;
        cap_handle_start(NULL, hdr, 0, b, n, &c, duplicate_provision, no_wire);
        int ok = results[i] > 0;
        assert(duplicate_applies == 1 && duplicate_verifies == ok && acks == ok);
        assert(duplicate_vap.hostapd_pid == (ok ? 77 : 0));
        assert(g_own[0].wide_pid == 77 && g_own[0].start_len == n && !memcmp(g_own[0].start, b, n));
    }
    memset(&g_own[0], 0, sizeof(g_own[0]));
    assert(!unsetenv("M1_FIXTURE"));
    puts("wide START readiness, mismatch and duplicate ACK: PASS");
    return 0;
}

static void wide_cached_test(void)
{
    struct he5_wide plan;
    struct own_entry *m = &g_own[0], *s = &g_own[1];
    *m = (struct own_entry){ .used = 1, .owner = OWN_CAPAGENT, .active = 1,
        .port = 0, .ifname = "fixture-ap" };
    m->start_len = wide_row(m->start, 5180, 3, 5210);
    *s = *m;
    s->port = 1;
    snprintf(s->ifname, sizeof(s->ifname), "fixture-ap2");
    int sel = vap_phy_master(0, NULL);
    assert(sel == 0 && !setenv("M1_FIXTURE", "wide", 1));
    assert(vap_phy_wide_plan(0, sel, &plan) == 1 && plan.centre == 5210);
    assert(!setenv("M1_FIXTURE", "reg-at40", 1));
    assert(vap_phy_wide_plan(0, sel, &plan) == -1);
    assert(!setenv("M1_FIXTURE", "wide", 1));
    assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
    assert(vap_phy_wide_plan(0, sel, &plan) == -1);
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    s->start_len = wide_row(s->start, 5180, 2, 5190);
    assert(vap_phy_wide_plan(0, sel, &plan) == -1);
    s->start_len = add_chan_desc(s->start, 0, 5180, 1, 4, 5180);
    m->start_len = add_chan_desc(m->start, 0, 5180, 1, 3, 5180);
    assert(vap_phy_wide_plan(0, sel, &plan) == 0);
    memset(m, 0, sizeof(*m));
    memset(s, 0, sizeof(*s));
    assert(!unsetenv("M1_FIXTURE"));
    puts("wide cached reapply gate: PASS");
}

static void mixed_start_test(void)
{
    uint8_t b[64], hdr[10] = {0};
    struct cfg c = {.vap_auto = 1};
    size_t n = add_chan_desc(b, 0, 5180, 1, 3, 5180);
    struct own_entry *e = &g_own[0];
    *e = (struct own_entry){ .used = 1, .active = 1, .owner = OWN_CAPAGENT,
        .port = 1, .ifname = "fixture-wide", .wide_pid = getpid(), .wide_ifindex = 12 };
    /* A narrow request for a sibling may not tear down a verified-wide
     * generation, even after its radio's wide descriptor has been replaced. */
    provisions = acks = 0;
    vchan_set(0, 5200, 1, 3);
    cap_handle_start(NULL, hdr, 0, b, n, &c, mocked_success, no_wire);
    uint32_t freq;
    assert(!provisions && !acks && vchan_get(0, &freq, NULL, NULL) && freq == 5200);
    e->wide_pid = 0;
    e->pid = getpid();
    e->start_len = add_chan_desc(e->start, 0, 2437, 1, 0x82, 2437);
    cap_handle_start(NULL, hdr, 0, b, n, &c, mocked_success, no_wire);
    assert(provisions == 1 && acks == 1);
    assert(!setenv("M1_FIXTURE", "wide", 1));
    uint8_t wide[64];
    size_t wn = wide_row(wide, 5180, 3, 5210);
    duplicate_apply_rc = VAP_WIDE_REFUSED;
    duplicate_applies = duplicate_verifies = acks = 0;
    cap_handle_start(NULL, hdr, 1, wide, wn, &c, duplicate_provision, no_wire);
    assert(duplicate_applies == 1 && !duplicate_verifies && !acks);
    assert(!vap_phy_has_live_wide(0));
    cap_handle_start(NULL, hdr, 1, b, n, &c, mocked_success, no_wire);
    assert(provisions == 2 && acks == 1);

    /* Failure after launch is ambiguous: retain the new wide descriptor so
     * any still-live process remains protected, even without a receipt. */
    duplicate_apply_rc = -1;
    cap_handle_start(NULL, hdr, 1, wide, wn, &c, duplicate_provision, no_wire);
    assert(duplicate_applies == 2 && !duplicate_verifies && acks == 1);
    assert(vap_phy_has_live_wide(0));
    cap_handle_start(NULL, hdr, 0, b, n, &c, mocked_success, no_wire);
    assert(provisions == 2 && acks == 1);
    memset(e, 0, sizeof(*e));
    assert(!unsetenv("M1_FIXTURE"));
    puts("non-wide START preserved; mixed live/cached wide START refused: PASS");
}

/* A START with no 0x0a channel descriptor (what the CHR sends for every
 * slave VAP) inherits the master's chandef: it can neither replace the
 * radio's wide descriptor nor change the channel, so it may join a live wide
 * generation, under the wide rules (ACK only when the BSS is verified).
 * Anything that could differ stays refused. */
static void slave_join_wide_test(void)
{
    uint8_t slave[32], narrow[64], wide[64], big[OWN_START_MAX + 8], bad[16];
    uint8_t hdr[10] = {0};
    struct cfg c = {.vap_auto = 1};
    struct own_entry *m = &g_own[0];
    size_t sn = put_el(slave, 0x03, (const uint8_t *)"s1", 2);
    size_t nn = add_chan_desc(narrow, 0, 5180, 1, 3, 5180);
    size_t wn = wide_row(wide, 5180, 3, 5210);
    uint32_t freq;
    *m = (struct own_entry){ .used = 1, .active = 1, .owner = OWN_CAPAGENT,
        .port = 0, .ifname = "fixture-m", .wide_pid = getpid(), .wide_ifindex = 12 };
    m->start_len = (uint16_t)wn;
    memcpy(m->start, wide, wn);
    assert(vap_phy_has_live_wide(0));
    vchan_set(0, 5200, 1, 3);

    /* higher vapid than the wide master: joins, ACK only on a verified BSS */
    provisions = acks = 0;
    cap_handle_start(NULL, hdr, 1, slave, (uint16_t)sn, &c, mocked_success, no_wire);
    assert(provisions == 1 && acks == 1);
    assert(vchan_get(0, &freq, NULL, NULL) && freq == 5200);
    provisions = acks = 0;
    cap_handle_start(NULL, hdr, 1, slave, (uint16_t)sn, &c, no_rf, no_wire);
    assert(provisions == 1 && acks == 0);   /* refused/unverified apply: no ACK */

    /* opt-in off: a wide generation may not be extended */
    assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
    provisions = acks = 0;
    cap_handle_start(NULL, hdr, 1, slave, (uint16_t)sn, &c, mocked_success, no_wire);
    assert(!provisions && !acks);
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));

    /* the slave carrying its own narrow channel descriptor: still refused */
    provisions = acks = 0;
    cap_handle_start(NULL, hdr, 1, narrow, (uint16_t)nn, &c, mocked_success, no_wire);
    assert(!provisions && !acks && vchan_get(0, &freq, NULL, NULL) && freq == 5200);

    /* a truncated 0x0a TLV is a channel descriptor, not an absent one */
    memcpy(bad, slave, sn);
    put16(bad + sn, 0x0a);
    put16(bad + sn + 2, 40);
    cap_handle_start(NULL, hdr, 1, bad, (uint16_t)(sn + 4), &c, mocked_success, no_wire);
    assert(!provisions && !acks);
    /* trailing bytes that are not a whole TLV */
    memcpy(bad, slave, sn);
    cap_handle_start(NULL, hdr, 1, bad, (uint16_t)(sn + 2), &c, mocked_success, no_wire);
    assert(!provisions && !acks);

    /* oversized descriptor-less START */
    memset(big, 0, sizeof(big));
    put16(big, 0x03);
    put16(big + 2, sizeof(big) - 4);
    cap_handle_start(NULL, hdr, 1, big, (uint16_t)sizeof(big), &c, mocked_success, no_wire);
    assert(!provisions && !acks);

    /* the master's own port without a descriptor: it would drop the wide channel */
    cap_handle_start(NULL, hdr, 0, slave, (uint16_t)sn, &c, mocked_success, no_wire);
    assert(!provisions && !acks);

    /* a descriptor-less START that would become the new lowest vapid (master) */
    m->port = 2;
    cap_handle_start(NULL, hdr, 1, slave, (uint16_t)sn, &c, mocked_success, no_wire);
    assert(!provisions && !acks);
    m->port = 0;

    /* another logical radio has no wide master: the baseline path decides */
    cap_handle_start(NULL, hdr, 0x0101, slave, (uint16_t)sn, &c, mocked_success, no_wire);
    assert(provisions == 1 && acks == 1);

    /* master row not wide (cached or live): the old guard decides, unchanged */
    provisions = acks = 0;
    m->wide_pid = 0;
    m->wide_ifindex = 0;
    m->start_len = (uint16_t)add_chan_desc(m->start, 0, 5180, 1, 3, 5180);
    assert(!vap_phy_has_live_wide(0));
    cap_handle_start(NULL, hdr, 1, slave, (uint16_t)sn, &c, mocked_success, no_wire);
    assert(provisions == 1 && acks == 1);

    memset(m, 0, sizeof(*m));
    puts("slave START without channel descriptor joins a live wide master: PASS");
}

static void master_order_test(void)
{
    /* Deliberately not in VAP ID order; a different radio's VAP0 cannot win. */
    g_own[0] = (struct own_entry){ .used = 1, .active = 1, .port = 0x030b,
        .ifname = "fixture-ap11" };
    g_own[1] = (struct own_entry){ .used = 1, .active = 1, .port = 0x0302,
        .ifname = "fixture-ap2" };
    g_own[2] = (struct own_entry){ .used = 1, .active = 1, .port = 0x0200,
        .ifname = "fixture-other", .start_len = 1 };
    g_own[0].start_len = add_chan_desc(g_own[0].start, 0, 2437, 1, 0x82, 2437);
    for (unsigned band = 3; band <= 4; band++) {
        struct he5_wide plan;
        int count;
        g_own[1].start_len = add_chan_desc(g_own[1].start, 0, 5180, 1, band, 5180);
        int master = vap_phy_master(3, &count);
        assert(count == 2 && master == 1 && vap_chan_freq(&g_own[master]) == 5180);
        assert(vap_phy_wide_plan(3, master, &plan) == 0);
    }
    memset(g_own, 0, 3 * sizeof(*g_own));
    puts("legacy/HE20 master order: PASS");
}

static void ra80_lines_test(void)
{
    /* User-supplied shape, not a full target capture. The observed primary
     * row does not establish HT40- at 5200; use a separate positive control. */
    static const struct { const char *mode; int w40, w80; } cases[] = {
        {"ra80-observed", 0, 0}, {"ra80-with-minus", 1, 1}, {"ra80-own40", 1, 0},
    };
    uint8_t b[BODY_MAX], hdr[10] = {0};
    struct cfg c = {.vap_auto = 1};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        assert(!setenv("M1_FIXTURE", cases[i].mode, 1));
        size_t n = add_channel_tlvs(b, 0, 1);
        assert(count_row(b, n, 5180, 4, 1) == 1);
        assert(count_row(b, n, 5180, 4, 2) == cases[i].w40);
        assert(count_row(b, n, 5180, 4, 3) == cases[i].w80);
        for (uint8_t w = 2; w <= 3; w++) {
            provisions = acks = 0;
            n = wide_row(b, 5180, w, w == 2 ? 5190 : 5210);
            cap_handle_start(NULL, hdr, 0x0100, b, n, &c, mocked_success, no_wire);
            int ok = w == 2 ? cases[i].w40 : cases[i].w80;
            assert(provisions == ok && acks == ok);
        }
    }
    assert(!unsetenv("M1_FIXTURE"));
    puts("RA80-shaped GR phy1 rules, trailing spaces and width tokens: PASS");
}

static void wide_netlink_test(void)
{
    int family = g_nl_family;
    g_nl_family = 42;
    struct nl_buf msg;
    struct nl_ap_channel got;
    nlb_init(&msg, NL80211_CMD_NEW_INTERFACE, 0);
    nlb_u32(&msg, NL80211_ATTR_IFINDEX, 12);
    nlb_u32(&msg, NL80211_ATTR_WIPHY, 2);
    nlb_u32(&msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_AP);
    nlb_u32(&msg, NL80211_ATTR_WIPHY_FREQ, 5180);
    nlb_u32(&msg, NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_80);
    assert(nl_ap_channel_from_reply(msg.nlh, 12, 2, &got) < 0); /* absent centre */
    nlb_u32(&msg, NL80211_ATTR_CENTER_FREQ1, 5210);
    assert(nl_ap_channel_from_reply(msg.nlh, 13, 2, &got) < 0);
    assert(nl_ap_channel_from_reply(msg.nlh, 12, 3, &got) < 0);
    assert(nl_ap_channel_from_reply(msg.nlh, 12, 2, &got) == NL80211_IFTYPE_AP);
    assert(got.freq == 5180 && got.width == NL80211_CHAN_WIDTH_80 && got.centre == 5210);
    nlb_u32(&msg, NL80211_ATTR_CENTER_FREQ2, 5290);
    assert(nl_ap_channel_from_reply(msg.nlh, 12, 2, &got) < 0);
    g_nl_family = family;
    puts("wide kernel chandef parser: PASS");
}

static int newphy_ax_mask(void);

static uint32_t row_centre(const uint8_t *body, size_t n, uint32_t freq,
                           uint8_t band, uint8_t width)
{
    for (size_t i = 0; i < n;) {
        uint16_t id = rd16(body + i), l = rd16(body + i + 2), z;
        i += 4;
        const uint8_t *v, *w;
        if (id == 0x0a && find_el(body + i, l, 0x0b, &v, &z) && rd32(v) == freq &&
            find_el(body + i, l, 0x10, &v, &z) && *v == band &&
            find_el(body + i, l, 0x0c, &w, &z) && *w == width &&
            find_el(body + i, l, 0x0d, &v, &z) && z == 4)
            return rd32(v);
        i += l;
    }
    return 0;
}

/* M3b: 5180/ax/40 (centre 5190) and 5180/ax/80 (5210) are advertised with
 * the same encoding as the a/n/ac rows, only when every member passes. */
static const struct width_case { const char *fx; int w40, w80; } width_cases[] = {
    {"wide", 1, 1}, {"wide40", 1, 0}, {"reg-at40", 1, 0}, {"reg-phy-at40", 1, 0},
    {"reg-no80", 1, 0}, {"reg-overlap-no80", 1, 0}, {"reg-no-plus", 0, 0},
    {"split-auto-bw", 0, 0}, {"phy-no80", 1, 0}, {"phy-no-plus", 0, 0},
    {"missing-he-width", 0, 0}, {"ok", 0, 0},
};

static int wide_advert_test(void)
{
    uint8_t b[BODY_MAX];
    const struct width_case *t = width_cases;
    for (size_t i = 0; i < sizeof(width_cases) / sizeof(width_cases[0]); i++) {
        assert(!setenv("M1_FIXTURE", t[i].fx, 1));
        size_t n = add_channel_tlvs(b, 0, 0);
        if (count_row(b, n, 5180, 0x04, 2) != t[i].w40 ||
            count_row(b, n, 5180, 0x04, 3) != t[i].w80 ||
            (t[i].w40 && row_centre(b, n, 5180, 0x04, 2) != 5190) ||
            (t[i].w80 && row_centre(b, n, 5180, 0x04, 3) != 5210)) {
            fprintf(stderr, "M3b: %s: 5180 ax40=%d ax80=%d, want %d/%d\n", t[i].fx,
                    count_row(b, n, 5180, 0x04, 2), count_row(b, n, 5180, 0x04, 3),
                    t[i].w40, t[i].w80);
            return 1;
        }
        assert(count_row(b, n, 5180, 0x04, 1) == 1);
        assert(newphy_ax_mask() == 1 + 2 * t[i].w40 + 4 * t[i].w80);
        /* other primaries and the legacy rows never gain AX wide rows */
        assert(!count_row(b, n, 5200, 0x04, 2) && !count_row(b, n, 5200, 0x04, 3));
        assert(count_row(b, n, 5180, 0x03, 2) == 1 && count_row(b, n, 5180, 0x03, 3) == 1);
    }
    assert(!setenv("M1_FIXTURE", "saturated", 1));
    assert(!setenv("CAPAGENT_CHAN_8080", "1", 1));
    struct phy_bands pb;
    read_phy_bands(0, &pb);
    assert(pb.nfreq == PHY_MAX_FREQ);
    /* Model the largest real CREATEVAP prefix and trailing channel set. */
    size_t prefix = 10 + 8 + 8 + 4 + 31;
    size_t n = add_channel_tlvs(b, prefix, 0);
    assert(n + 8 + 4 + 4 * pb.nfreq <= sizeof(b));
    assert(count_row(b + prefix, n - prefix, 5180, 0x04, 2) == 1);
    assert(count_row(b + prefix, n - prefix, 5180, 0x04, 3) == 1);
    assert(newphy_ax_mask() == 7);
    assert(!unsetenv("CAPAGENT_CHAN_8080"));
    assert(!setenv("M1_FIXTURE", "wide", 1));
    assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
    assert(!count_row(b, add_channel_tlvs(b, 0, 0), 5180, 0x04, 2));
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    assert(!unsetenv("M1_FIXTURE"));
    puts("M3b HE40/HE80 channel advertisement: PASS");
    return 0;
}

static int wide_start_test(void)
{
    uint8_t b[128], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    static const struct { const char *fx; uint32_t f; uint8_t w; uint32_t ctr; int ok; } t[] = {
        {"wide",   5180, 2, 5190, 1}, {"wide",   5180, 3, 5210, 1},
        {"wide40", 5180, 2, 5190, 1}, {"wide40", 5180, 3, 5210, 0},
        {"ok",     5180, 2, 5190, 0}, {"ok",     5180, 3, 5210, 0},
        {"wide",   5180, 2, 5210, 0}, {"wide",   5180, 3, 5190, 0},
        {"wide",   5180, 2, 5180, 0}, {"wide",   5180, 4, 5210, 0},
        {"wide",   5200, 2, 5190, 0}, {"wide",   5200, 3, 5210, 0},
        {"wide",   5220, 2, 5230, 0}, {"wide",   5260, 2, 5270, 0},
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        assert(!setenv("M1_FIXTURE", t[i].fx, 1));
        provisions = acks = 0;
        uint16_t n = (uint16_t)wide_row(b, t[i].f, t[i].w, t[i].ctr);
        cap_handle_start(NULL, hdr, 0, b, n, &c, mocked_success, no_wire);
        if (provisions != t[i].ok || acks != t[i].ok) {
            fprintf(stderr, "M3: %s %u w%u ctr%u expected ok=%d got prov=%d\n",
                    t[i].fx, t[i].f, t[i].w, t[i].ctr, t[i].ok, provisions);
            return 1;
        }
    }
    for (size_t i = 0; i < sizeof(width_cases) / sizeof(width_cases[0]); i++) {
        assert(!setenv("M1_FIXTURE", width_cases[i].fx, 1));
        for (uint8_t w = 2; w <= 3; w++) {
            provisions = acks = 0;
            vchan_set(0, 5200, 1, 0x03);
            size_t n = wide_row(b, 5180, w, w == 2 ? 5190 : 5210);
            cap_handle_start(NULL, hdr, 0, b, n, &c, mocked_success, no_wire);
            int ok = w == 2 ? width_cases[i].w40 : width_cases[i].w80;
            uint32_t freq;
            if (provisions != ok || acks != ok || !vchan_get(0, &freq, NULL, NULL) ||
                freq != (ok ? 5180u : 5200u)) {
                fprintf(stderr, "M3: width policy %s w%u expected accept=%d\n",
                        width_cases[i].fx, w, ok);
                return 1;
            }
        }
    }
    /* width 2/3 without a centre TLV, and two rows, stay refused */
    assert(!setenv("M1_FIXTURE", "wide", 1));
    provisions = acks = 0;
    uint8_t sub[32], f4[4], w = 3;
    put32(f4, 5180);
    size_t sn = put_el(sub, 0x0b, f4, 4);
    sn += put_el(sub + sn, 0x0c, &w, 1);
    uint8_t band = 4;
    sn += put_el(sub + sn, 0x10, &band, 1);
    uint16_t n = (uint16_t)put_el(b, 0x0a, sub, (uint16_t)sn);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    n = (uint16_t)wide_row(b, 5180, 2, 5190);
    n = (uint16_t)add_chan_desc(b, n, 5180, 1, 0x04, 5180);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    assert(!provisions && !acks);
    assert(!unsetenv("M1_FIXTURE"));
    puts("M3 HE40/HE80 START gate: PASS");
    return 0;
}

static char *hostapd_text(uint32_t freq, int wcode, int band)
{
    char *buf = NULL;
    size_t sz = 0;
    FILE *f = open_memstream(&buf, &sz);
    vap_write_channel(f, freq, wcode, 0, band);
    fclose(f);
    return buf;
}

static int hostapd_test(void)
{
    static const char want[] =
        "hw_mode=a\nchannel=36\nieee80211n=1\nieee80211ac=1\nvht_oper_chwidth=0\n"
        "ieee80211ax=1\nhe_oper_chwidth=0\n";
    char *t = hostapd_text(5180, 1, 0x04);
    if (strcmp(t, want)) { fprintf(stderr, "M2 hostapd HE20 text:\n%s", t); return 1; }
    free(t);
    t = hostapd_text(5240, 1, 0x04);
    assert(strstr(t, "channel=48\n") && strstr(t, "ieee80211ax=1\n")); free(t);
    /* band 0x03 (VHT) and non-20 AX stay HT/VHT only, no HE */
    t = hostapd_text(5180, 1, 0x03); assert(!strstr(t, "ieee80211ax")); free(t);
    t = hostapd_text(5200, 2, 0x04); assert(!strstr(t, "ieee80211ax")); free(t);
    t = hostapd_text(5260, 1, 0x04); assert(!strstr(t, "ieee80211ax")); free(t);
    assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
    t = hostapd_text(5180, 1, 0x04);
    assert(!strstr(t, "ieee80211ax") && !strstr(t, "he_oper")); free(t);
    /* 6 GHz writer unchanged: carries its own ax lines */
    t = hostapd_text(5955, 1, 0x04); assert(strstr(t, "op_class=131")); free(t);
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    /* M3: HE40 5180 (HT40+, he width 0) and HE80 5180 (centre ch42) */
    t = hostapd_text(5180, 2, 0x04);
    if (strcmp(t, "hw_mode=a\nchannel=36\nieee80211n=1\nieee80211ac=1\n"
                  "ht_capab=[HT40+]\nvht_oper_chwidth=0\n"
                  "ieee80211ax=1\nhe_oper_chwidth=0\n")) {
        fprintf(stderr, "M3 HE40 text:\n%s", t); return 1;
    }
    free(t);
    t = hostapd_text(5180, 3, 0x04);
    if (strcmp(t, "hw_mode=a\nchannel=36\nnoscan=1\nieee80211n=1\nieee80211ac=1\n"
                  "ht_capab=[HT40+]\nvht_oper_chwidth=1\nvht_oper_centr_freq_seg0_idx=42\n"
                  "ieee80211ax=1\nhe_oper_chwidth=1\nhe_oper_centr_freq_seg0_idx=42\n")) {
        fprintf(stderr, "M3 HE80 text:\n%s", t); return 1;
    }
    free(t);
    t = hostapd_text(5200, 3, 0x04); assert(!strstr(t, "ieee80211ax")); free(t);
    t = hostapd_text(5180, 3, 0x03); assert(!strstr(t, "ieee80211ax")); free(t);
    puts("M2 hostapd HE20 config text: PASS");
    return 0;
}

static int start_incomplete_channel_test(void)
{
    uint8_t b[32], sub[16], freq[4], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    put32(freq, 5180);
    size_t n = put_el(sub, 0x0b, freq, sizeof(freq));
    put_el(sub + n, 0x0c, NULL, 1);
    /* Correct outer length; inner width header or payload incomplete.
     * No band has been seen, so the guard cannot rule out AX. */
    for (size_t suffix = 3; suffix <= 4; suffix++) {
        uint16_t len = (uint16_t)put_el(b, 0x0a, sub, n + suffix);
        assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
        provisions = acks = 0;
        vchan_set(0, 5200, 1, 0x03);
        cap_handle_start(NULL, hdr, 0, b, len, &c, no_rf, no_wire);
        uint32_t f;
        assert(provisions == 1 && acks == 1);
        assert(vchan_get(0, &f, NULL, NULL) && f == 5180);

        assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
        provisions = acks = 0;
        vchan_set(0, 5200, 1, 0x03);
        cap_handle_start(NULL, hdr, 0, b, len, &c, no_rf, no_wire);
        if (provisions || acks || !vchan_get(0, &f, NULL, NULL) || f != 5200) {
            fprintf(stderr, "M1: incomplete inner TLV (%s) did not fail closed\n",
                    suffix == 3 ? "header" : "payload");
            return 1;
        }
    }
    puts("M1 incomplete inner START TLV: PASS");
    return 0;
}

static int newphy_ax_mask(void)
{
    uint8_t b[BODY_MAX], mac[6] = {2};
    size_t n;
    build_newphy(b, mac, 0, &n);
    int ax = 0;
    for (size_t i = 0; i < n; i += 4 + rd16(b + i + 2))
        if (rd16(b + i) == 0x4d && rd16(b + i + 2) == 5 && b[i + 4] == 0x04)
            ax = b[i + 8];
    return ax;
}

static void regulatory_tests(void)
{
    static const char *const bad[] = {"world", "unknown-flag", "overlap", "own-phy",
        "reg-error", "not-he-ap", "contradictory-phy", "phy-error"};
    uint8_t b[BODY_MAX], baseline[BODY_MAX];
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(!setenv("M1_FIXTURE", bad[i], 1));
        size_t n = add_channel_tlvs(b, 0, 0);
        assert(!newphy_ax_mask());
        assert(!count_row(b, n, 5180, 0x04, 1));
        assert(count_row(b, n, 5180, 0x03, 1) == 1);
    }
    assert(!setenv("M1_FIXTURE", "other-phy", 1));
    assert(newphy_ax_mask() == 1);
    assert(count_row(b, add_channel_tlvs(b, 0, 0), 5180, 0x04, 1) == 1);
    assert(!setenv("M1_FIXTURE", "has-6g", 1));
    size_t n = add_channel_tlvs(b, 0, 0);
    assert(newphy_ax_mask() == 7);
    assert(!count_row(b, n, 5180, 0x04, 1));
    assert(count_row(b, n, 5955, 0x04, 1) == 1);
    assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
    assert(add_channel_tlvs(baseline, 0, 0) == n && !memcmp(b, baseline, n));
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    assert(!unsetenv("M1_FIXTURE"));
    g_vap_country = NULL;
    assert(!newphy_ax_mask());
    assert(!count_row(b, add_channel_tlvs(b, 0, 0), 5180, 0x04, 1));
    g_vap_country = "GR";
    assert(!unsetenv("CAPAGENT_HE20_5GHZ"));
    assert(newphy_ax_mask() == 7);
    n = add_channel_tlvs(baseline, 0, 0);
    assert(!count_row(baseline, n, 5180, 0x04, 1));
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    assert(add_channel_tlvs(b, 0, 0) == n + 22 && !memcmp(b, baseline, n));
    puts("M1 regulatory and default controls: PASS");
}

/* The configured country must reach the kernel before the first NEWPHY, or
 * the regulatory gate sees world domain 00 and offers no AX rows. */
static int reg_requests;
static int fake_reg_request(int early)
{
    reg_requests += early;
    return 0;
}

static void country_prepare_test(void)
{
    he20_reg_request = fake_reg_request;   /* never touch the host's regdomain */
    char tmpl[] = "/tmp/m1-counter-XXXXXX";
    int fd = mkstemp(tmpl);
    assert(fd >= 0);
    close(fd);
    assert(!setenv("M1_COUNTER", tmpl, 1));
    assert(!setenv("M1_FIXTURE", "late-gr", 1));
    he20_reg_wait_ms = 3000;
    assert(he20_prepare_country() == 1 && reg_requests == 1); /* requested once, polls until GR */
    uint8_t b[BODY_MAX];
    size_t n = add_channel_tlvs(b, 0, 0);
    assert(count_row(b, n, 5180, 0x04, 1) == 1);
    assert(!setenv("M1_FIXTURE", "world", 1));
    he20_reg_wait_ms = 400;
    assert(he20_prepare_country() == 0 && reg_requests == 2); /* never GR: bounded, fail closed */
    n = add_channel_tlvs(b, 0, 0);
    assert(count_row(b, n, 5180, 0x04, 1) == 0);
    assert(!unsetenv("M1_FIXTURE"));
    unlink(tmpl);
    puts("country request before NEWPHY: PASS");
}


/* Country from the manager (0x500b TLV 0x4a) drives the HE gate and the 5 GHz START:
 * the manager value wins over the local one, an unreadable code or no source fails closed. */
static int cc_reg_fake(const char *cc)
{
    return 0;
}

static int cc_reg_fail(const char *cc)
{
    return -EPERM;
}

/* stderr of one 0x6016 START for `freq` through the production vap_provision() */
static const char *start_log(uint32_t freq)
{
    static char log[1024];
    uint8_t sub[32], w = 1, band = 3, body[64], v[4];
    put32(v, freq);
    size_t sn = put_el(sub, 0x0b, v, 4);
    sn += put_el(sub + sn, 0x0c, &w, 1);
    sn += put_el(sub + sn, 0x10, &band, 1);
    size_t n = put_el(body, 0x0a, sub, sn);
    struct cfg c = { .vap_auto = 1 };
    char tmpl[] = "/tmp/m1-err-XXXXXX";
    int fd = mkstemp(tmpl), saved = dup(2);
    assert(fd >= 0 && saved >= 0);
    fflush(stderr);
    assert(dup2(fd, 2) >= 0);
    vap_provision(0x0001, body, (uint16_t)n, &c);
    fflush(stderr);
    assert(dup2(saved, 2) >= 0);
    close(saved);
    memset(log, 0, sizeof(log));
    assert(pread(fd, log, sizeof(log) - 1, 0) >= 0);
    close(fd);
    unlink(tmpl);
    return log;
}

static void manager_country_test(void)
{
    uint8_t b[64], v[4];
    size_t bn;
    cc_reg_send = cc_reg_fake;
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    assert(!unsetenv("M1_FIXTURE"));
    /* manager UA, no local value, kernel shows UA: rows offered */
    memset(&g_cc, 0, sizeof(g_cc));
    g_cc_applied[0] = 0;
    g_vap_country = NULL;
    assert(!setenv("M1_CC", "UA", 1));
    assert(!newphy_ax_mask());                               /* no source yet */
    put32(v, 804);
    bn = put_el(b, 0x4a, v, 4);
    assert(cc_note_provision(0, b, (uint16_t)bn) == CC_NOTE_OK);
    assert(newphy_ax_mask() == 1);
    /* the kernel still shows another country than the manager's: the gate refuses */
    assert(!setenv("M1_CC", "GR", 1));
    assert(!newphy_ax_mask());
    /* manager UA wins over local GR even when the kernel shows only GR: never falls back */
    g_vap_country = "GR";
    assert(!newphy_ax_mask());
    assert(!setenv("M1_CC", "UA", 1));
    assert(newphy_ax_mask() == 1);
    /* unknown manager code fails this radio closed although the local value is fine */
    memset(&g_cc, 0, sizeof(g_cc));
    put32(v, 9999);
    bn = put_el(b, 0x4a, v, 4);
    assert(cc_note_provision(0, b, (uint16_t)bn) == CC_NOTE_UNKNOWN);
    assert(!setenv("M1_CC", "GR", 1));
    assert(!newphy_ax_mask());
    /* a START at 5/6 GHz without any country is refused before the netdev is resolved,
     * 2.4 GHz is not */
    memset(&g_cc, 0, sizeof(g_cc));
    g_vap_country = NULL;
    assert(strstr(start_log(5745), "no regulatory country"));
    assert(strstr(start_log(5955), "no regulatory country"));
    assert(!strstr(start_log(2412), "refused"));
    /* the same 5 GHz START passes the country gate once a local value exists (offline fallback) */
    g_vap_country = "UA";
    g_cc_applied[0] = 0;
    assert(!strstr(start_log(5745), "refused"));
    /* a country is known but the kernel request fails: 5 GHz is refused, 2.4 GHz is not */
    cc_reg_send = cc_reg_fail;
    g_cc_applied[0] = 0;
    assert(strstr(start_log(5745), "regulatory domain request failed"));
    assert(!strstr(start_log(2412), "refused"));
    cc_reg_send = cc_reg_fake;
    memset(&g_cc, 0, sizeof(g_cc));
    g_vap_country = "GR";
    assert(!unsetenv("M1_CC"));
    puts("manager country drives the HE gate and the 5 GHz START: PASS");
}

static int unsupported_beacon_interval_test(void)
{
    assert(unsetenv("CAPAGENT_RUN_TAG") == 0);
    char dir[PATH_MAX];
    const char *tmpdir = getenv("TMPDIR");
    assert(tmpdir && *tmpdir);
    int dn = snprintf(dir, sizeof(dir), "%s/capagent-profile-XXXXXX", tmpdir);
    assert(dn > 0 && (size_t)dn < sizeof(dir) && mkdtemp(dir));
    int pn = snprintf(profile_test_path, sizeof(profile_test_path), "%s/status", dir);
    assert(pn > 0 && (size_t)pn < sizeof(profile_test_path));
    /* 6016/0023 from d/cfg-beacon-500, isolated from other IEs. */
    const uint8_t custom[] = {0, 0x23, 0, 4, 0, 0, 0x01, 0xf4};
    const uint8_t standard[] = {0, 0x23, 0, 4, 0, 0, 0, 100};
    const uint8_t malformed[] = {0, 0x23, 0, 2, 'x', 'y'};
    const uint8_t provision[] = {
        0, 0x25, 0, 4, 0, 0x4c, 0x4b, 0x40,
        0, 0x62, 0, 4, 0, 0, 0, 6,
        0, 0x8f, 0, 4, 0, 0, 0, 1,
        0, 0xfe, 0, 4, 'R', 'A', 'W', '!'
    };
    const uint8_t truncated[] = {0, 0x25, 0, 4, 0};
    const uint8_t hdr[10] = {0};
    const struct cfg c = {.nradios = 1};
    FILE *capture = tmpfile();
    assert(capture);
    int saved = dup(STDERR_FILENO);
    assert(saved >= 0 && dup2(fileno(capture), STDERR_FILENO) >= 0);
    cap_handle_start(NULL, hdr, 0, standard, sizeof(standard), &c, no_rf, no_wire);
    cap_handle_start(NULL, hdr, 0, custom, sizeof(custom), &c, no_rf, no_wire);
    cap_handle_start(NULL, hdr, 0, custom, sizeof(custom), &c, no_rf, no_wire);
    cap_handle_start(NULL, hdr, 1, custom, sizeof(custom), &c, no_rf, no_wire);
    cap_handle_start(NULL, hdr, 0, malformed, sizeof(malformed), &c, no_rf, no_wire);
    profile_observe(TYPE_PROVISION, 5, provision, sizeof(provision), 1);
    profile_observe(TYPE_PROVISION, 5, provision, sizeof(provision), 1);
    profile_observe(TYPE_PROVISION, 5, truncated, sizeof(truncated), 1);
    profile_observe(TYPE_PROVISION, 0x0105, provision, sizeof(provision), 1);
    fflush(stderr);
    assert(dup2(saved, STDERR_FILENO) >= 0);
    close(saved);
    rewind(capture);
    char buf[1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, capture);
    buf[n] = 0;
    fclose(capture);
    if (strcmp(buf,
        "profile: port=0x0000 ignored: beacon-interval=500 (not implemented)\n"
        "profile: port=0x0001 ignored: beacon-interval=500 (not implemented)\n"
        "profile: port=0x0000 ignored: beacon-interval (unexpected length 2)\n"
        "profile: port=0x0005 ignored: distance=5000000 (not implemented)\n"
        "profile: port=0x0005 ignored: antenna-gain=6 (not implemented)\n"
        "profile: port=0x0005 ignored: multicast-enhance=1 (not implemented)\n")) {
        fputs("missing or unexpected typed profile diagnostics\n", stderr);
        unlink(profile_test_path);
        rmdir(dir);
        return 1;
    }
    FILE *status = fopen(profile_test_path, "r");
    if (!status) {
        rmdir(dir);
        fputs("missing last-observed profile status\n", stderr);
        return 1;
    }
    n = fread(buf, 1, sizeof(buf) - 1, status);
    buf[n] = 0;
    fclose(status);
    assert(strstr(buf, "port=0x0000 ignored: beacon-interval (unexpected length 2)\n"));
    assert(strstr(buf, "port=0x0001 ignored: beacon-interval=500 (not implemented)\n"));
    assert(strstr(buf, "port=0x0005 ignored: multicast-enhance=1 (not implemented)\n"));
    assert(!strstr(buf, "RAW!") && !strstr(buf, "port=0x0105"));
    cap_handle_start(NULL, hdr, 1, standard, sizeof(standard), &c, no_rf, no_wire);
    status = fopen(profile_test_path, "r");
    assert(status);
    n = fread(buf, 1, sizeof(buf) - 1, status);
    buf[n] = 0;
    fclose(status);
    assert(!strstr(buf, "port=0x0001"));
    assert(strstr(buf, "port=0x0005 ignored: multicast-enhance=1 (not implemented)\n"));
    struct stat st;
    assert(stat(profile_test_path, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* An exhausted write must not present a stale file carrying our PID.
     * RLIMIT_FSIZE forces a real write error without depending on UID. */
    struct rlimit before;
    assert(getrlimit(RLIMIT_FSIZE, &before) == 0);
    struct rlimit blocked = {.rlim_cur = 0, .rlim_max = before.rlim_max};
    void (*handler)(int) = signal(SIGXFSZ, SIG_IGN);
    assert(handler != SIG_ERR && setrlimit(RLIMIT_FSIZE, &blocked) == 0);
    profile_observe(TYPE_START, 0, standard, sizeof(standard), 1);
    assert(setrlimit(RLIMIT_FSIZE, &before) == 0 && signal(SIGXFSZ, handler) != SIG_ERR);
    if (access(profile_test_path, F_OK) == 0) {
        fputs("failed publication left a stale profile status with our live PID\n", stderr);
        unlink(profile_test_path);
        rmdir(dir);
        return 1;
    }
    cap_handle_start(NULL, hdr, 0, standard, sizeof(standard), &c, no_rf, no_wire);
    status = fopen(profile_test_path, "r");
    assert(status);
    n = fread(buf, 1, sizeof(buf) - 1, status);
    buf[n] = 0;
    fclose(status);
    assert(!strstr(buf, "port=0x0000"));
    assert(strstr(buf, "port=0x0005 ignored: multicast-enhance=1 (not implemented)\n"));
    assert(unlink(profile_test_path) == 0 && rmdir(dir) == 0);
    puts("typed unsupported profile diagnostics and status: PASS");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "profile-warning-test"))
        return unsupported_beacon_interval_test();
    if (argc > 1) return fixture_iw(argc, argv);
    assert(!unsetenv("M1_FIXTURE"));
    assert(!unsetenv("CAPAGENT_BAND6"));
    assert(!setenv("CAPAGENT_IW", argv[0], 1));
    assert(!setenv("CAPAGENT_HE20_5GHZ", "indoor", 1));
    g_vap_country = "GR";
    uint8_t b[BODY_MAX];
    int ax = newphy_ax_mask();
    size_t n = add_channel_tlvs(b, 0, 0);
    assert(ax && count_row(b, n, 5180, 0x03, 1) == 1);
    if (count_row(b, n, 5180, 0x04, 1) != 1) {
        fprintf(stderr, "M1: NEWPHY AX mask=0x%02x, 5180/ac/20 exists, 5180/ax/20 missing\n", ax);
        return 1;
    }
    assert(ax == 1);
    assert(!count_row(b, n, 5180, 0x04, 2));
    assert(!count_row(b, n, 5200, 0x04, 1));
    assert(!count_row(b, n, 5260, 0x04, 1));
    puts("M1 channel-list regression: PASS");
    if (start_gate_test() || wide_ack_test() || wide_start_test() || wide_advert_test() || hostapd_test() || start_default_test() || start_incomplete_channel_test()) return 1;
    regulatory_tests();
    wide_cached_test();
    wide_netlink_test();
    master_order_test();
    mixed_start_test();
    slave_join_wide_test();
    ra80_lines_test();
    country_prepare_test();
    manager_country_test();
    return 0;
}
