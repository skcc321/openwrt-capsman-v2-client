/* Offline regression: run the production serializers with this same binary
 * standing in for read-only iw. No agent main, sockets, or AP are started. */
#include <assert.h>
#define main capagent_unused_main
#include "../capagent.c"
#undef main

static int fixture_iw(const char *op)
{
    const char *mode = getenv("M1_FIXTURE");
    if (!mode) mode = "ok";
    if (!strcmp(op, "reg")) {
        printf("global\ncountry %s: DFS-ETSI\n", !strcmp(mode, "world") ? "00" : "GR");
        printf("\t(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-OUTDOOR, %s\n",
               !strcmp(mode, "unknown-flag") ? "UNKNOWN-RESTRICTION" : "AUTO-BW");
        puts("\t(5250 - 5350 @ 80), (N/A, 23), (0 ms), DFS");
        if (!strcmp(mode, "overlap"))
            puts("\t(5175 - 5215 @ 40), (N/A, 23), (N/A), NO-HE");
        if (!strcmp(mode, "own-phy") || !strcmp(mode, "other-phy"))
            printf("\nphy#%d (self-managed)\ncountry GR: DFS-ETSI\n"
                   "\t(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-HE\n",
                   !strcmp(mode, "own-phy") ? 0 : 42);
        return !strcmp(mode, "reg-error");
    }
    if (strcmp(op, "phy")) return 1;
    puts("Wiphy phy0\n\tAvailable Antennas: TX 0x3 RX 0x3\n"
         "\tSupported Ciphers:\n\t\t* CCMP-128 (00-0f-ac-04)\n"
         "\tvalid interface combinations:\n\t\t * #{ AP } <= 8,\n"
         "\tBand 1:\n\t\tHE Iftypes: AP\n\t\tFrequencies:\n"
         "\t\t\t* 2412.0 MHz [1] (20.0 dBm)\n"
         "\tBand 2:");
    puts(!strcmp(mode, "not-he-ap") ? "\t\tHE Iftypes: managed" : "\t\tHE Iftypes: AP");
    puts("\t\tFrequencies:\n"
         "\t\t\t* 5180.0 MHz [36] (20.0 dBm)\n"
         "\t\t\t* 5200.0 MHz [40] (20.0 dBm) (no IR)\n"
         "\t\t\t* 5260.0 MHz [52] (20.0 dBm) (radar detection)");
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
static void no_rf(int port, const uint8_t *body, uint16_t len, const struct cfg *c)
{
    provisions++;
}

static void no_wire(mbedtls_ssl_context *ssl, uint16_t type, const uint8_t *hdr,
                    const uint8_t *body, uint16_t len)
{
    assert(type == TYPE_START_RESP && !body && !len);
    acks++;
}

/* Without --indoor the GR NO-OUTDOOR rule must not authorize AX: the 5 GHz
 * AX START is refused, while legacy-band and 6 GHz STARTs are unaffected. */
static int start_no_indoor_test(void)
{
    uint8_t b[128], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    uint32_t f;
    g_ax_indoor = 0;
    uint16_t n = (uint16_t)add_chan_desc(b, 0, 5180, 1, 0x04, 5180);
    provisions = acks = 0;
    vchan_set(0, 5200, 1, 0x03);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    if (provisions || acks || !vchan_get(0, &f, NULL, NULL) || f != 5200) {
        fprintf(stderr, "M1: AX START accepted without --indoor\n");
        return 1;
    }
    n = (uint16_t)add_chan_desc(b, 0, 5180, 1, 0x03, 5180);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    n = (uint16_t)add_chan_desc(b, 0, 5955, 1, 0x04, 5955);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    assert(provisions == 2 && acks == 2);
    g_ax_indoor = 1;
    puts("M1 no-indoor START gate: PASS");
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
    /* Accepted: the one lawful row, provisioned and ACKed like baseline. */
    vchan_set(0, 5200, 1, 0x03);
    n = (uint16_t)add_chan_desc(b, 0, 5180, 1, 0x04, 5180);
    cap_handle_start(NULL, hdr, 0, b, n, &c, no_rf, no_wire);
    if (provisions != 1 || acks != 1 || !vchan_get(0, &f, NULL, NULL) || f != 5180) {
        fprintf(stderr, "M2: lawful 5180 AX20 START not accepted\n");
        return 1;
    }
    /* Regulatory/world fixtures: even 5180 AX20 must be refused. */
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
    t = hostapd_text(5180, 3, 0x04); assert(!strstr(t, "ieee80211ax")); free(t);
    t = hostapd_text(5200, 2, 0x04); assert(!strstr(t, "ieee80211ax")); free(t);
    t = hostapd_text(5260, 1, 0x04); assert(!strstr(t, "ieee80211ax")); free(t);
    /* 6 GHz writer unchanged: carries its own ax lines */
    t = hostapd_text(5955, 1, 0x04); assert(strstr(t, "op_class=131")); free(t);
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
        uint32_t f;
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
    g_ax_indoor = 0;   /* a 6 GHz inventory is independent of --indoor */
    assert(add_channel_tlvs(baseline, 0, 0) == n && !memcmp(b, baseline, n));
    g_ax_indoor = 1;
    assert(!unsetenv("M1_FIXTURE"));
    g_vap_country = NULL;   /* no configured country: fail closed */
    assert(!newphy_ax_mask());
    assert(!count_row(b, add_channel_tlvs(b, 0, 0), 5180, 0x04, 1));
    g_vap_country = "GR";
    g_ax_indoor = 0;        /* GR 5150-5250 is NO-OUTDOOR: needs --indoor */
    n = add_channel_tlvs(baseline, 0, 0);
    assert(!count_row(baseline, n, 5180, 0x04, 1));
    assert(!newphy_ax_mask());
    g_ax_indoor = 1;
    assert(newphy_ax_mask() == 1);
    assert(add_channel_tlvs(b, 0, 0) == n + 22 && !memcmp(b, baseline, n));
    puts("M1 regulatory and default controls: PASS");
}

int main(int argc, char **argv)
{
    if (argc > 1) return fixture_iw(argv[1]);
    assert(!unsetenv("M1_FIXTURE"));
    assert(!unsetenv("CAPAGENT_BAND6"));
    assert(!setenv("CAPAGENT_IW", argv[0], 1));
    g_ax_indoor = 1;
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
    if (start_gate_test() || hostapd_test() || start_no_indoor_test() || start_incomplete_channel_test()) return 1;
    regulatory_tests();
    return 0;
}
