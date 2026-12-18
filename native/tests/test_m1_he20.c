/* Offline regression: run the production serializers with this same binary
 * standing in for read-only iw. No agent main, network or AP are started. */
#define _GNU_SOURCE
#include <assert.h>
#include <sys/socket.h>
static ssize_t fixture_sendto(int fd, const void *buf, size_t len, int flags,
                              const struct sockaddr *addr, socklen_t addrlen);
#define sendto fixture_sendto
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#undef sendto

static int hint_peer = -1, hints;

static ssize_t fixture_sendto(int fd, const void *buf, size_t len, int flags,
                              const struct sockaddr *addr, socklen_t addrlen)
{
    assert(hint_peer >= 0 && fd == g_nl_cmd_fd);
    const struct nlmsghdr *req = buf;
    const struct genlmsghdr *genl = NLMSG_DATA(req);
    const struct nlattr *attr = (const void *)((const char *)genl + GENL_HDRLEN);
    assert(genl->cmd == NL80211_CMD_REQ_SET_REG);
    assert(attr->nla_type == NL80211_ATTR_REG_ALPHA2 && attr->nla_len == NLA_HDRLEN + 3);
    assert(!memcmp((const char *)attr + NLA_HDRLEN, "GR", 3));
    struct { struct nlmsghdr hdr; struct nlmsgerr ack; } reply = {
        .hdr = { .nlmsg_len = sizeof(reply), .nlmsg_type = NLMSG_ERROR,
                 .nlmsg_seq = req->nlmsg_seq },
    };
    hints++;
    assert(!setenv("M1_HINT", "GR", 1));
    assert(write(hint_peer, &reply, sizeof(reply)) == sizeof(reply));
    return (ssize_t)len;
}

static void fixture_delay(const char *mode, const char *hang, const char *close_first)
{
    if (strcmp(mode, hang) && strcmp(mode, close_first)) return;
    assert(!fflush(stdout));
    if (!strcmp(mode, close_first)) close(STDOUT_FILENO);
    sleep(3);
}

static int fixture_iw(const char *op)
{
    const char *mode = getenv("M1_FIXTURE");
    if (!mode) mode = "ok";
    if (!strcmp(op, "reg")) {
        const char *country = !strcmp(mode, "world") ? "00" : "GR";
        if (!strcmp(mode, "cold") || !strcmp(mode, "stuck-world")) {
            const char *fd = getenv("M1_DELAY_FD");
            char token;
            assert(fd);
            /* Even after ACK the first fresh snapshot remains in world. */
            if (!getenv("M1_HINT") || read(atoi(fd), &token, 1) == 1 ||
                !strcmp(mode, "stuck-world")) country = "00";
        }
        if (!strcmp(mode, "wrong-country")) country = "US";
        printf("global\ncountry %s: DFS-ETSI\n", country);
        printf("\t(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-OUTDOOR, %s\n",
               !strcmp(mode, "unknown-flag") ? "UNKNOWN-RESTRICTION" : "AUTO-BW");
        puts("\t(5250 - 5350 @ 80), (N/A, 23), (0 ms), DFS");
        if (!strcmp(mode, "overlap"))
            puts("\t(5175 - 5215 @ 40), (N/A, 23), (N/A), NO-HE");
        if (!strcmp(mode, "own-phy") || !strcmp(mode, "other-phy"))
            printf("\nphy#%d (self-managed)\ncountry GR: DFS-ETSI\n"
                   "\t(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-HE\n",
                   !strcmp(mode, "own-phy") ? 0 : 42);
        fixture_delay(mode, "reg-hang", "reg-close-hang");
        return !strcmp(mode, "reg-error");
    }
    if (strcmp(op, "phy")) return 1;
    puts("Wiphy phy0\n\tAvailable Antennas: TX 0x3 RX 0x3\n"
         "\tSupported Ciphers:\n\t\t* CCMP-128 (00-0f-ac-04)\n"
         "\tvalid interface combinations:\n\t\t * #{ AP } <= 8,\n"
         "\tBand 1:\n\t\tHE Iftypes: AP\n\t\tFrequencies:\n"
         "\t\t\t* 2412.0 MHz [1] (20.0 dBm)");
    if (!strcmp(mode, "2g-only")) return 0;
    puts("\tBand 2:");
    puts(!strcmp(mode, "not-he-ap") ? "\t\tHE Iftypes: managed" : "\t\tHE Iftypes: AP");
    puts("\t\tFrequencies:\n"
         "\t\t\t* 5180.0 MHz [36] (20.0 dBm)\n"
         "\t\t\t* 5200.0 MHz [40] (20.0 dBm) (no IR)\n"
         "\t\t\t* 5260.0 MHz [52] (20.0 dBm) (radar detection)");
    if (!strcmp(mode, "contradictory-phy")) puts("\t\t\t* 5180.0 MHz [36] (disabled)");
    if (!strcmp(mode, "has-6g")) puts("\tBand 3:\n\t\tHE Iftypes: AP\n"
                                       "\t\tFrequencies:\n\t\t\t* 5955.0 MHz [1] (20.0 dBm)");
    fixture_delay(mode, "phy-hang", "phy-close-hang");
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
    build_newphy(b, mac, 0, &n, !wl_legacy());
    int ax = 0;
    for (size_t i = 0; i < n; i += 4 + rd16(b + i + 2))
        if (rd16(b + i) == 0x4d && rd16(b + i + 2) == 5 && b[i + 4] == 0x04)
            ax = b[i + 8];
    return ax;
}

static void probe_deadline_test(void)
{
    const char *const modes[][3] = {
        {"phy-hang", "phy-close-hang", "phy-error"},
        {"reg-hang", "reg-close-hang", "reg-error"},
    };
    for (int reg = 0; reg <= 1; reg++) {
        for (size_t i = 0; i < 3; i++) {
            struct timespec before, after;
            assert(!setenv("M1_FIXTURE", modes[reg][i], 1));
            assert(!clock_gettime(CLOCK_MONOTONIC, &before));
            unsigned mask = he20_iw_mask(0, "phy0", reg);
            assert(!clock_gettime(CLOCK_MONOTONIC, &after));
            long ms = (after.tv_sec - before.tv_sec) * 1000L +
                      (after.tv_nsec - before.tv_nsec) / 1000000L;
            if (mask || ms >= 2200) {
                fprintf(stderr, "M1 %s: mask=%u elapsed=%ld ms\n", modes[reg][i], mask, ms);
                exit(1);
            }
            assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
        }
    }
    assert(!unsetenv("M1_FIXTURE"));
    puts("M1 bounded HE20 probes: PASS");
}

static void start_probe_deadline_test(void)
{
    uint8_t body[128], hdr[10] = {0};
    struct cfg c = { .vap_auto = 1 };
    uint16_t n = (uint16_t)add_chan_desc(body, 0, 5180, 1, 0x04, 5180);
    provisions = acks = 0;
    assert(!setenv("M1_FIXTURE", "has-6g", 1));
    cap_handle_start(NULL, hdr, 0, body, n, &c, no_rf, no_wire);
    assert(!provisions && !acks);
    assert(!setenv("M1_FIXTURE", "phy-hang", 1));
    int64_t start = he20_now_ms();
    cap_handle_start(NULL, hdr, 0, body, n, &c, no_rf, no_wire);
    int64_t elapsed = he20_now_ms() - start;
    if (elapsed >= 2200) {
        fprintf(stderr, "M1 hung iw on START took %lld ms\n", (long long)elapsed);
        exit(1);
    }
    assert(!provisions && !acks);
    assert(!unsetenv("M1_FIXTURE"));
    puts("M1 bounded fail-closed HE20 START: PASS");
}

static void cold_discovery_test(int adopted)
{
    int ack[2], delay[2];
    char fd[24];
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, ack));
    assert(!pipe(delay));
    size_t tokens = adopted ? 1 : 3;
    assert(write(delay[1], "123", tokens) == (ssize_t)tokens);
    close(delay[1]);
    snprintf(fd, sizeof(fd), "%d", delay[0]);
    assert(!setenv("M1_DELAY_FD", fd, 1));
    assert(!unsetenv("M1_HINT"));
    g_nl_cmd_fd = ack[0];
    hint_peer = ack[1];
    g_wl_legacy = 0;
    assert(!setenv("M1_FIXTURE", "2g-only", 1));
    assert(!newphy_ax_mask() && !hints);
    assert(!setenv("M1_FIXTURE", "has-6g", 1));
    assert(newphy_ax_mask() == 7 && !hints);
    assert(!setenv("M1_FIXTURE", adopted ? "cold" : "stuck-world", 1));
    g_vap_country = "00";
    assert(!newphy_ax_mask() && !hints);
    g_vap_country = "GR";
    assert(!he20_iw_mask(0, "phy0", 1));
    int mask = newphy_ax_mask();
    if (hints != 1 || mask != adopted) {
        fprintf(stderr, "M1 cold NEWPHY: country hints=%d AX mask=%d (want 1/%d)\n",
                hints, mask, adopted);
        exit(1);
    }
    char token;
    assert(read(delay[0], &token, 1) == 0);
    uint8_t b[BODY_MAX];
    size_t n = add_channel_tlvs(b, 0, 0);
    assert(count_row(b, n, 5180, 0x04, 1) == adopted);
    assert(count_row(b, n, 5180, 0x03, 1) == 1 && hints == 1);
    close(ack[0]);
    close(ack[1]);
    close(delay[0]);
    printf("M1 cold NEWPHY/CREATEVAP with %s country adoption: PASS\n",
           adopted ? "delayed" : "no");
}

static void regulatory_tests(void)
{
    static const char *const bad[] = {"world", "wrong-country", "unknown-flag", "overlap", "own-phy",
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
    g_wl_legacy = 1; /* No regulatory writes in the other serializer tests. */
    for (int adopted = 0; adopted <= 1; adopted++) {
        int status;
        assert(!fflush(stdout));
        pid_t pid = fork(); /* Each scenario begins without a cached country ACK. */
        assert(pid >= 0);
        if (!pid) { cold_discovery_test(adopted); exit(0); }
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    probe_deadline_test();
    start_probe_deadline_test();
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
