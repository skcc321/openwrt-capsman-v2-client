/* Control-plane robustness: malformed, reordered, duplicated and truncated
 * manager messages against the real CREATEVAP / START / DESTROY handlers, and
 * sibling-BSS isolation.
 *
 * Built from the production translation unit; the fixtures are the sysfs
 * reads, the TLS write and the nl80211 family lookup.  No radio, kernel
 * object, manager or AP is touched. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <mbedtls/ssl.h>
static __attribute__((noinline)) ssize_t fixture_sendto(int fd, const void *buf,
        size_t len, int flags, const struct sockaddr *addr, socklen_t addrlen);
static FILE *fixture_fopen(const char *path, const char *mode);
static int fixture_tls_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len);
#define sendto fixture_sendto
#define fopen fixture_fopen
#define mbedtls_ssl_write fixture_tls_write
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#undef sendto
#undef fopen
#undef mbedtls_ssl_write

#define NRADIO 2
static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; \
    printf("FAIL %s:%d: %s -- ", __FILE__, __LINE__, #cond); \
    printf(__VA_ARGS__); printf("\n"); } } while (0)

static char live_if[NRADIO][4][32], live_index[NRADIO][4][16], live_address[NRADIO][4][24];
static unsigned char tls_out[BODY_MAX + 16];
static size_t tls_out_len;
static int tls_writes;

static FILE *fixture_fopen(const char *path, const char *mode)
{
    char name[128];
    /* files the handlers write (journal, hostapd conf, pid) live on the
     * private tmpfs mounts; everything else is read-only */
    if (!strncmp(path, "/tmp/", 5) || !strncmp(path, "/var/run/", 9))
        return fopen(path, mode);
    if (strcmp(mode, "r")) { errno = EACCES; return NULL; }
    for (int r = 0; r < NRADIO; r++)
        for (int w = 0; w < 4; w++) {
            if (!live_if[r][w][0]) continue;
            snprintf(name, sizeof(name), "/sys/class/net/%s/ifindex", live_if[r][w]);
            if (!strcmp(path, name))
                return fmemopen(live_index[r][w], strlen(live_index[r][w]), "r");
            snprintf(name, sizeof(name), "/sys/class/net/%s/address", live_if[r][w]);
            if (!strcmp(path, name))
                return fmemopen(live_address[r][w], strlen(live_address[r][w]), "r");
        }
    errno = ENOENT;
    return NULL;
}

static int fixture_tls_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len)
{
    assert(len <= sizeof(tls_out));
    memcpy(tls_out, buf, len);
    tls_out_len = len;
    tls_writes++;
    return (int)len;
}

static ssize_t fixture_sendto(int fd, const void *buf, size_t len, int flags,
                              const struct sockaddr *addr, socklen_t addrlen)
{
    const struct nlmsghdr *req = buf;
    assert(len >= NLMSG_HDRLEN + GENL_HDRLEN && req->nlmsg_type == GENL_ID_CTRL);
    errno = ENODEV;
    return -1;
}

/* ---- state snapshots ------------------------------------------------- */
struct snap {
    struct vap vap[MAX_RADIOS][16];
    struct own_entry own[OWN_MAX];
    unsigned char vmap[sizeof(g_vmap)];
};
static void snap_take(struct snap *s)
{
    memcpy(s->vap, g_vap, sizeof(g_vap));
    memcpy(s->own, g_own, sizeof(g_own));
    memcpy(s->vmap, g_vmap, sizeof(g_vmap));
}
#define VMAP_COLS (sizeof(g_vmap[0]) / sizeof(g_vmap[0][0]))
/* True when everything except slot (r,w) is byte-identical to the snapshot. */
static int others_same(const struct snap *s, int r, int w)
{
    for (int i = 0; i < MAX_RADIOS; i++)
        for (int j = 0; j < 16; j++) {
            if (i == r && j == w) continue;
            if (memcmp(&s->vap[i][j], &g_vap[i][j], sizeof(struct vap))) {
                printf("  vap[%d][%d] differs\n", i, j); return 0; }
            if (memcmp((const char *)s->vmap + ((size_t)i * VMAP_COLS + j) * sizeof(g_vmap[0][0]),
                       &g_vmap[i][j], sizeof(g_vmap[0][0]))) {
                printf("  vmap[%d][%d] differs\n", i, j); return 0; }
        }
    for (int i = 0; i < OWN_MAX; i++) {
        /* the target's own row may be created, rewritten or removed, but
         * only if it was unused or the target's before AND is unused or the
         * target's after; taking over a sibling's row is a failure */
        uint16_t tp = r >= 0 ? (uint16_t)((r << 8) | w) : 0xffff;
        int old_t = !s->own[i].used || s->own[i].port == tp;
        int new_t = !g_own[i].used || g_own[i].port == tp;
        if (r >= 0 && old_t && new_t) continue;
        if (memcmp(&s->own[i], &g_own[i], sizeof(struct own_entry))) {
            printf("  own[%d] differs: used %d->%d port %04x->%04x owner %d->%d name %s->%s\n", i,
                   s->own[i].used, g_own[i].used, s->own[i].port, g_own[i].port,
                   s->own[i].owner, g_own[i].owner, s->own[i].ifname, g_own[i].ifname);
            return 0;
        }
    }
    return 1;
}

static int relay[NRADIO][4][2];
static dev_t relay_dev[NRADIO][4];
static ino_t relay_ino[NRADIO][4];
/* Register a live, capagent-owned, journal-restored-and-bound BSS. */
static void seed_vap(int r, int w)
{
    uint8_t mac[6] = {2, 0, 0, 0, (uint8_t)(0x10 + r), (uint8_t)(w + 1)};
    struct own_entry e = { .used = 1, .active = 1, .port = (uint16_t)((r << 8) | w),
        .owner = OWN_CAPAGENT, .ifindex = 700 + r * 10 + w };
    ap_ifname(e.ifname, sizeof(e.ifname), r, w);
    memcpy(e.bssid, mac, 6);
    snprintf(live_if[r][w], 32, "%s", e.ifname);
    snprintf(live_index[r][w], 16, "%d\n", e.ifindex);
    snprintf(live_address[r][w], 24, "02:00:00:00:%02x:%02x\n", mac[4], mac[5]);
    g_own[r * 4 + w] = e;
    own_mirror(&g_own[r * 4 + w]);
    vapid_claim(r, w, mac);
    g_vap[r][w].extfd = -1;
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, relay[r][w]) != 0) abort();
    struct stat st;
    if (fstat(relay[r][w][0], &st) != 0) abort();
    relay_dev[r][w] = st.st_dev; relay_ino[r][w] = st.st_ino;
    g_vap[r][w].extfd = relay[r][w][0];
    g_vap[r][w].freq = r ? 5180 : 2437;
    vchan_set((uint16_t)((r << 8) | w), g_vap[r][w].freq, 1, band_code_for_freq(g_vap[r][w].freq));
    pmap_set((uint16_t)((r << 8) | w), e.ifindex, mac);
}

static void mac_of(uint8_t mac[6], int r, int w)
{
    uint8_t m[6] = {2, 0, 0, 0, (uint8_t)(0x10 + r), (uint8_t)(w + 1)};
    memcpy(mac, m, 6);
}

static void destroy(const struct cfg *c, uint16_t port, const uint8_t *body, uint16_t len)
{
    int p, v;
    if (vap_destroy_target(port, body, len, &p, &v) == 0)
        vap_destroy((p << 8) | v, c);
}

static void create(const struct cfg *c, int phy, const uint8_t *body, uint16_t len)
{
    const uint8_t hdr[10] = {0};
    tls_writes = 0;
    createvap_response(NULL, hdr, phy, 0, c, body, len);
}

static int relay_alive(int r, int w)
{
    /* same descriptor number is not enough: a closed fd number is reused by
     * the next socket(), so compare the inode recorded at seed time */
    struct stat st;
    return fstat(relay[r][w][0], &st) == 0 && st.st_dev == relay_dev[r][w]
        && st.st_ino == relay_ino[r][w];
}

static void reset_world(const struct cfg *c)
{
    for (int r = 0; r < NRADIO; r++)
        for (int w = 0; w < 4; w++) {
            if (live_if[r][w][0]) { close(relay[r][w][0]); close(relay[r][w][1]); }
            live_if[r][w][0] = 0;
        }
    memset(g_vap, 0, sizeof(g_vap));
    memset(g_vmap, 0, sizeof(g_vmap));
    memset(g_own, 0, sizeof(g_own));
    for (int r = 0; r < MAX_RADIOS; r++)
        for (int w = 0; w < 16; w++) { g_vap[r][w].extfd = -1; g_vap[r][w].l2fd = -1; }
    (void)c;
}

static void seed_three(const struct cfg *c)
{
    reset_world(c);
    seed_vap(0, 0); seed_vap(0, 1); seed_vap(1, 0);
}

int main(void)
{
    const struct cfg c = { .nradios = NRADIO, .vap_teardown = 0, .vap_auto = 0 };
    struct snap s;
    uint8_t body[256], mac[6];
    size_t n;

    g_own_ubus_missing = 1;
    if (setenv("CAPAGENT_IW", "/bin/false", 1)) abort();
    if (setenv("CAPAGENT_HOSTAPD", "/bin/false", 1)) abort();

    /* ---- DESTROY isolation ------------------------------------------- */
    seed_three(&c);
    snap_take(&s);
    destroy(&c, 0x0001, NULL, 0);
    CHECK(!g_vap[0][1].used, "target slot released");
    CHECK(others_same(&s, 0, 1), "destroy of 0/1 changed a sibling slot or row");
    CHECK(relay_alive(0, 0) && relay_alive(1, 0), "sibling relay closed");
    destroy(&c, 0x0001, NULL, 0);                 /* duplicate */
    CHECK(others_same(&s, 0, 1), "duplicate destroy changed a sibling");

    /* destroy for a slot that was never created / out of range */
    seed_three(&c); snap_take(&s);
    destroy(&c, 0x0003, NULL, 0);
    CHECK(others_same(&s, 0, 3), "destroy of never-created slot changed a sibling");
    destroy(&c, 0x0900, NULL, 0);                 /* phy 9 >= MAX_RADIOS */
    destroy(&c, 0x00ff, NULL, 0);                 /* vapid 255 */
    CHECK(others_same(&s, 0, 3), "out-of-range destroy changed state");

    /* malformed bodies: truncated TLV, wrong lengths, huge id, junk MAC */
    {
        static const uint8_t trunc[] = { 0x00, 0x47, 0x00, 0x04 };  /* header only */
        static const uint8_t shortv[] = { 0x00, 0x47, 0x00, 0x02, 0, 1 };
        static const uint8_t bigid[]  = { 0x00, 0x47, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff };
        static const uint8_t badmac[] = { 0x00, 0x08, 0x00, 0x05, 2, 0, 0, 0, 1 };
        static const uint8_t lenover[] = { 0x00, 0x08, 0xff, 0xff, 2, 0, 0 };
        const struct { const uint8_t *b; uint16_t l; const char *n; } cases[] = {
            { trunc, sizeof(trunc), "truncated" }, { shortv, sizeof(shortv), "short-0x47" },
            { bigid, sizeof(bigid), "huge-id" }, { badmac, sizeof(badmac), "short-mac" },
            { lenover, sizeof(lenover), "len-overruns" },
        };
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            seed_three(&c); snap_take(&s);
            destroy(&c, 0x0003, cases[i].b, cases[i].l);  /* port names an empty slot */
            CHECK(others_same(&s, 0, 3), "malformed destroy (%s) disturbed a sibling", cases[i].n);
        }
    }

    /* header port names vap 1, body 0x47 names vap 0: only the body target may go */
    seed_three(&c); snap_take(&s);
    n = put_el(body, 0x47, (uint8_t[]){0, 0, 0, 0}, 4);
    destroy(&c, 0x0001, body, (uint16_t)n);
    CHECK(!g_vap[0][0].used, "body-addressed target 0/0 released");
    CHECK(others_same(&s, 0, 0), "conflicting port/body destroy changed a sibling slot or row");
    {
        uint32_t f = 0;
        CHECK(vchan_get(0x0001, &f, NULL, NULL) && f == 2437,
              "sibling 0/1 channel entry cleared by a destroy that targeted 0/0");
        int idx = 0;
        CHECK(pmap_get(0x0001, &idx, NULL) && idx == 701,
              "sibling 0/1 port map entry removed by a destroy that targeted 0/0");
    }

    /* body MAC of a sibling on ANOTHER radio must not redirect */
    seed_three(&c); snap_take(&s);
    mac_of(mac, 1, 0);
    n = put_el(body, 0x08, mac, 6);
    destroy(&c, 0x0001, body, (uint16_t)n);       /* phy0 port, phy1 BSSID */
    CHECK(g_vap[1][0].used && relay_alive(1, 0), "phy1 BSS destroyed by a phy0 message");

    /* The production default tears the target down (hostapd stop, netdev
     * delete, files): the sibling slots, rows and relays must still be intact.
     * The pid files and /tmp configs live in a private tmpfs. */
    {
        const struct cfg ct = { .nradios = NRADIO, .vap_teardown = 1, .vap_auto = 0 };
        seed_three(&ct); snap_take(&s);
        destroy(&ct, 0x0001, NULL, 0);
        destroy(&ct, 0x0001, NULL, 0);
        CHECK(!g_vap[0][1].used, "teardown destroy released the target");
        CHECK(others_same(&s, 0, 1), "teardown-mode destroy of 0/1 changed a sibling");
        CHECK(relay_alive(0, 0) && relay_alive(1, 0), "teardown-mode destroy closed a sibling relay");
    }

    /* ---- CREATEVAP --------------------------------------------------- */
    seed_three(&c); snap_take(&s);
    {
        uint8_t m2[6] = {2, 0, 0, 0, 0x77, 0x01};
        n = put_el(body, 0x08, m2, 6);
        create(&c, 0, body, (uint16_t)n);
        create(&c, 0, body, (uint16_t)n);         /* duplicate */
        int id = vapid_lookup(0, m2);
        CHECK(id >= 0 && id != 0 && id != 1, "new BSS got slot %d (collides with a live sibling)", id);
        CHECK(g_vap[0][0].used && g_vap[0][1].used && relay_alive(0, 0) && relay_alive(0, 1)
              && relay_alive(1, 0), "create of a new BSS closed a sibling relay");
        for (int i = 0; i < 2; i++)
            CHECK(!memcmp(&g_vap[0][i], &s.vap[0][i], sizeof(struct vap)),
                  "create of a new BSS rewrote sibling 0/%d", i);
        CHECK(!memcmp(&g_vap[1][0], &s.vap[1][0], sizeof(struct vap)), "create on phy0 rewrote phy1");
    }
    /* malformed 0x08 (short / over-long / truncated TLV) */
    {
        static const uint8_t short08[] = { 0x00, 0x08, 0x00, 0x05, 2, 0, 0, 0, 1 };
        static const uint8_t trunc08[] = { 0x00, 0x08, 0x00, 0x06, 2, 0, 0 };
        static const uint8_t ovr08[]   = { 0x00, 0x08, 0xff, 0xff };
        const struct { const uint8_t *b; uint16_t l; const char *n; } cases[] = {
            { short08, sizeof(short08), "short-mac" }, { trunc08, sizeof(trunc08), "truncated" },
            { ovr08, sizeof(ovr08), "len-overruns" }, { NULL, 0, "empty" },
        };
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            seed_three(&c); snap_take(&s);
            create(&c, 0, cases[i].b, cases[i].l);
            for (int j = 0; j < 2; j++)
                CHECK(!memcmp(&g_vap[0][j], &s.vap[0][j], sizeof(struct vap)),
                      "malformed create (%s) rewrote sibling 0/%d", cases[i].n, j);
            CHECK(!memcmp(&g_vap[1][0], &s.vap[1][0], sizeof(struct vap)),
                  "malformed create (%s) rewrote phy1", cases[i].n);
        }
    }
    /* slot exhaustion refuses, leaves siblings intact, and does not reply */
    seed_three(&c); snap_take(&s);
    for (int i = 0; i < 40; i++) {
        uint8_t m3[6] = {2, 0, 0, 0, 0x55, (uint8_t)i};
        n = put_el(body, 0x08, m3, 6);
        create(&c, 0, body, (uint16_t)n);
    }
    CHECK(relay_alive(0, 0) && relay_alive(0, 1) && relay_alive(1, 0), "flood closed a sibling relay");
    for (int j = 0; j < 2; j++)
        CHECK(!memcmp(&g_vap[0][j], &s.vap[0][j], sizeof(struct vap)), "flood rewrote sibling 0/%d", j);

    /* ---- START (0x6016) ----------------------------------------------- */
    /* reordered: START for a slot that was never created */
    seed_three(&c); snap_take(&s);
    {
        uint8_t fb[128]; size_t fn = 0;
        uint8_t fr[4] = {0, 0, 0x14, 0x3c};   /* 5180 */
        uint8_t cv[16]; size_t cn = put_el(cv, 0x0b, fr, 4);
        fn = put_el(fb, 0x0a, cv, (uint16_t)cn);
        vap_provision(0x0005, fb, (uint16_t)fn, &c);
        vap_provision(0x0005, fb, (uint16_t)fn, &c);          /* duplicate */
        CHECK(!g_vap[0][5].used || g_vap[0][5].ifindex == 0, "START-before-CREATE bound a netdev");
        for (int i = 0; i < OWN_MAX; i++)
            if (g_own[i].used && g_own[i].port == 5)
                CHECK(g_own[i].owner != OWN_CAPAGENT || !g_own[i].created,
                      "START-before-CREATE made a capagent-created row");
        for (int j = 0; j < 2; j++)
            CHECK(!memcmp(&g_vap[0][j], &s.vap[0][j], sizeof(struct vap)),
                  "START of 0/5 rewrote sibling 0/%d", j);
        CHECK(!memcmp(&g_vap[1][0], &s.vap[1][0], sizeof(struct vap)), "START of 0/5 rewrote 1/0");
        CHECK(relay_alive(0, 0) && relay_alive(0, 1) && relay_alive(1, 0), "START closed a sibling relay");
    }
    /* targeted START for 0/1 never touches the other slots */
    {
        uint8_t fb[64]; size_t fn;
        uint8_t fr[4] = {0, 0, 0x09, 0x85};   /* 2437 */
        uint8_t cv[16]; size_t cn = put_el(cv, 0x0b, fr, 4);
        fn = put_el(fb, 0x0a, cv, (uint16_t)cn);
        seed_three(&c); snap_take(&s);
        vap_provision(0x0001, fb, (uint16_t)fn, &c);
        CHECK(g_vap[0][0].freq == s.vap[0][0].freq && g_vap[1][0].freq == s.vap[1][0].freq,
              "START of 0/1 changed another VAP's frequency");
        CHECK(!memcmp(&g_vap[0][0], &s.vap[0][0], sizeof(struct vap)) &&
              !memcmp(&g_vap[1][0], &s.vap[1][0], sizeof(struct vap)),
              "START of 0/1 rewrote a sibling");
    }
    /* malformed / out-of-range / truncated START bodies */
    {
        static const uint8_t t1[] = { 0x00, 0x0a, 0x00 };                 /* header cut */
        static const uint8_t t2[] = { 0x00, 0x0a, 0xff, 0xff, 1, 2 };     /* over-long */
        static const uint8_t t3[] = { 0x00, 0x0a, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x04, 0, 0 }; /* nested cut */
        static const uint8_t t4[] = { 0x00, 0x0a, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff };
        static const uint8_t t5[] = { 0x00, 0x04, 0x00, 0x02, 0x30, 0x01 };    /* RSN IE too short */
        static const struct { const uint8_t *b; uint16_t l; const char *n; } cases[] = {
            { t1, sizeof(t1), "hdr-cut" }, { t2, sizeof(t2), "overlong" },
            { t3, sizeof(t3), "nested-cut" }, { t4, sizeof(t4), "freq-0xffffffff" },
            { t5, sizeof(t5), "short-rsn" }, { NULL, 0, "empty" },
        };
        const uint16_t ports[] = { 0x0001, 0x0007, 0x0009, 0x0800, 0xffff };
        for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
            for (unsigned k = 0; k < sizeof(ports) / sizeof(ports[0]); k++) {
                seed_three(&c); snap_take(&s);
                vap_provision(ports[k], cases[i].b, cases[i].l, &c);
                int r = ports[k] >> 8, w = ports[k] & 0xff;
                if (r >= MAX_RADIOS || w > 15) { r = -1; w = -1; }
                CHECK(others_same(&s, r, w),
                      "START %s on port 0x%04x disturbed a sibling", cases[i].n, ports[k]);
            }
    }

    /* ---- deterministic truncation / byte-flip sweep of every parser ----
     * Each handler gets every prefix of a composite well-formed body and a
     * seeded set of single/multi-byte corruptions, on a world with live
     * siblings.  ASan/UBSan are the oracle for memory safety; the live
     * sibling relays must survive every message that does not name them. */
    {
        uint8_t seed[1024]; size_t sn = 0;
        uint8_t f4[4] = {0, 0, 0x14, 0x3c}, id0[4] = {0, 0, 0, 0}, vl[2] = {0, 5};
        uint8_t cv[16], fr[64], key[40];
        size_t cn = put_el(cv, 0x0b, f4, 4);
        uint8_t m9[6] = {2, 0, 0, 0, 0x99, 0x01};
        memset(fr, 0, sizeof(fr));
        fr[0] = 0xb0;                                  /* Auth */
        memcpy(fr + 4, m9, 6); memcpy(fr + 10, m9, 6); memcpy(fr + 16, m9, 6);
        memset(key, 0x41, sizeof(key));
        sn += put_el(seed + sn, 0x08, m9, 6);
        sn += put_el(seed + sn, 0x47, id0, 4);
        sn += put_el(seed + sn, 0x0a, cv, (uint16_t)cn);
        sn += put_el(seed + sn, 0x7d, vl, 2);
        sn += put_el(seed + sn, 0x3e, fr, 40);
        sn += put_el(seed + sn, 0x04, (uint8_t[]){0x30, 0x14, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0}, 22);
        sn += put_el(seed + sn, 0x0050, key, 40);
        sn += put_el(seed + sn, 0x005a, id0, 4);
        sn += put_el(seed + sn, 0x77, key, 32);
        sn += put_el(seed + sn, 0x78, key, 32);
        sn += put_el(seed + sn, 0xa2, id0, 1);

        uint64_t rng = 0x9e3779b97f4a7c15ull;
        unsigned runs = 0;
        for (size_t cut = 0; cut <= sn + 2; cut++)
            for (int mut = 0; mut < 6; mut++) {
                uint8_t b[1024];
                size_t bl = cut > sn ? sn : cut;
                memcpy(b, seed, bl);
                for (int k = 0; mut && k < mut && bl; k++) {
                    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                    b[rng % bl] = (uint8_t)(rng >> 33);
                }
                seed_three(&c);
                tls_writes = 0;
                for (int ph = 0; ph < NRADIO; ph++) {
                    const uint8_t hdr[10] = {0};
                    createvap_response(NULL, hdr, ph, 3 + ph, &c, b, (uint16_t)bl);
                }
                vap_provision(0x0003, b, (uint16_t)bl, &c);
                vap_provision(0x0103, b, (uint16_t)bl, &c);
                { int p, v; if (vap_destroy_target(0x0004, b, (uint16_t)bl, &p, &v) == 0 &&
                                !(p == 0 && v < 2) && !(p == 1 && v == 0))
                      vap_destroy((p << 8) | v, &c); }
                handle_201c(NULL, 0x0003, b, bl);
                handle_201f(NULL, 0x0003, b, bl, &c);
                handle_2019(NULL, 0x0003, b, bl, &c);
                (void)mlme_handle_assoc_resp(NULL, 0x0003, b, bl, &c);
                (void)ext_handle_assoc_resp(NULL, 0x0003, b, bl, &c);
                vchan_from_tlv(0x0003, b, bl);
                g_cert_enrolling = 0;
                CHECK(cert_handle_join_resp(b, (uint16_t)bl) != CERT_RESP_ENROLLED,
                      "stray certificate reply enrolled without a CSR (cut=%zu)", cut);
                CHECK(relay_alive(0, 0) && relay_alive(0, 1) && relay_alive(1, 0),
                      "sweep cut=%zu mut=%d closed a sibling relay", cut, mut);
                CHECK(g_vap[0][0].used && g_vap[0][1].used && g_vap[1][0].used,
                      "sweep cut=%zu mut=%d dropped a sibling VAP", cut, mut);
                runs++;
            }
        printf("sweep: %u corrupted/truncated bodies through 10 parsers\n", runs);
    }

    reset_world(&c);
    printf("control-plane robustness: %s (%d failure%s)\n", failures ? "FAIL" : "PASS",
           failures, failures == 1 ? "" : "s");
    return failures != 0;
}
