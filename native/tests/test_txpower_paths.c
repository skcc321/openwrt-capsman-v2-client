/* F3: the manager's tx power at the real start / reconcile callers.
 *
 * Production translation unit.  The nl80211 setter, the clock and the "is this
 * row really ours and live" probe are replaced (no radio, netlink or sysfs);
 * the row eligibility rule, the per-generation bookkeeping, the back-off and
 * the callers themselves (vap_phy_apply's keep-the-live-hostapd return and
 * the own_service reconcile tick) are the production code.  A stand-in
 * "hostapd" process gives the callers a live pid.  The same adopted-hostapd
 * return is also where F2's late bridge attach is checked. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static FILE *fixture_fopen(const char *path, const char *mode);
#define fopen fixture_fopen
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#undef fopen

static char g_pidfile[128];
static FILE *fixture_fopen(const char *path, const char *mode)
{
    if (g_pidfile[0] && !strcmp(path, OWN_RUN_DIR "/cap-phy0.pid"))
        path = g_pidfile;
    return (fopen)(path, mode);
}

/* ---- fakes ---- */
static int sm_calls, sm_if[8], sm_br[8];
static int fake_setmaster(int ifindex, int master)
{
    assert(sm_calls < 8);
    sm_if[sm_calls] = ifindex; sm_br[sm_calls] = master; sm_calls++;
    return 0;
}
static int fake_bridge_index(const char *n)
{
    if (!strcmp(n, "phy0-ap0")) return 65;
    if (!strcmp(n, "phy0-ap1")) return 66;
    if (!strcmp(n, "br-lan")) return 90;
    return 0;
}
static int calls, last_if, last_dbm, set_ret;
static int fake_set(int ifindex, int dbm)
{
    calls++; last_if = ifindex; last_dbm = dbm;
    return set_ret;
}
static uint64_t now_ms;
static uint64_t fake_now(void) { return now_ms; }

/* Per-row facts keyed by ifname; default = a verified live CAP row. */
struct fact { char name[32]; int foreign, ifindex, is_ap, wiphy, not_hostapd;
              uint64_t ticks; int used; };
static struct fact facts[8];
static struct fact *fact_of(const char *n)
{
    for (int i = 0; i < 8; i++)
        if (facts[i].used && !strcmp(facts[i].name, n)) return &facts[i];
    for (int i = 0; i < 8; i++)
        if (!facts[i].used) {
            facts[i].used = 1;
            snprintf(facts[i].name, sizeof(facts[i].name), "%s", n);
            facts[i].ifindex = -1;      /* -1 = same as the row's ifindex */
            facts[i].is_ap = 1;
            facts[i].wiphy = 0;
            facts[i].ticks = (uint64_t)-1;   /* -1 = derive from the pid */
            return &facts[i];
        }
    assert(0);
    return NULL;
}
static void fake_probe(const struct own_entry *e, struct txp_facts *f)
{
    struct fact *x = fact_of(e->ifname);
    memset(f, 0, sizeof(*f));
    f->capagent = !x->foreign && e->owner == OWN_CAPAGENT;
    f->start_ticks = x->ticks == (uint64_t)-1 ? (uint64_t)e->pid * 1000 + 1
                                              : x->ticks;
    f->is_hostapd = !x->not_hostapd && f->start_ticks;
    f->cur_ifindex = x->ifindex == -1 ? e->ifindex : x->ifindex;
    f->is_ap = x->is_ap;
    f->wiphy = x->wiphy;
}

static struct own_entry *row(int i, const char *ifname, int port, int ifindex,
                             int pid)
{
    struct own_entry *e = &g_own[i];
    memset(e, 0, sizeof(*e));
    e->used = 1; e->owner = OWN_CAPAGENT; e->active = 1;
    e->port = (uint16_t)port; e->ifindex = ifindex; e->pid = pid;
    snprintf(e->ifname, sizeof(e->ifname), "%s", ifname);
    return e;
}

static void reset(void)
{
    memset(g_own, 0, sizeof(g_own));
    memset(g_phy_txpower, 0, sizeof(g_phy_txpower));
    memset(g_txp, 0, sizeof(g_txp));
    memset(facts, 0, sizeof(facts));
    calls = 0; set_ret = 0; now_ms = 100000;
}

static void helper_cases(void)
{
    /* -- one verified row: applied once, then idle -- */
    reset();
    row(0, "phy0-ap0", 0x0000, 23, 7052);
    g_phy_txpower[0] = 17;
    assert(vap_apply_phy_txpower(0, 0) == 1);
    assert(calls == 1 && last_if == 23 && last_dbm == 17);
    assert(vap_apply_phy_txpower(0, 0) == 0 && calls == 1);

    /* -- value change / implausible value -- */
    g_phy_txpower[0] = 14;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 2 && last_dbm == 14);
    g_phy_txpower[0] = 99;                      /* implausible = no policy */
    assert(vap_apply_phy_txpower(0, 0) == 0 && calls == 2);   /* tick: untouched */
    assert(vap_apply_phy_txpower(0, 1) == 1 && calls == 3 && last_dbm == 0);

    /* -- surviving first row + a sibling that starts behind it -- */
    reset();
    row(0, "phy0-ap0", 0x0000, 23, 7052);
    g_phy_txpower[0] = 17;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 1);
    row(1, "phy0-ap1", 0x0001, 24, 7060);        /* new sibling, new process */
    assert(vap_apply_phy_txpower(0, 1) == 1 && calls == 2);
    assert(vap_apply_phy_txpower(0, 0) == 0 && calls == 2);
    /* the sibling is restarted (same ifindex, new pid) or recycled (same pid,
     * new start ticks): a new generation each time, first row unchanged */
    g_own[1].pid = 7070;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 3);
    fact_of("phy0-ap1")->ticks = 424242;         /* pid reused, new process */
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 4);
    /* a changed interface under a surviving daemon */
    g_own[1].ifindex = 99;
    fact_of("phy0-ap1")->ifindex = 99;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 5);

    /* -- rows that must never be the target (fail closed) -- */
    struct { const char *what; int foreign, ifindex, is_ap, wiphy, nohost; } bad[] = {
        { "foreign/netifd row",        1, -1, 1, 0, 0 },
        { "stale ifindex (recycled)",  0, 55, 1, 0, 0 },
        { "interface gone",            0,  0, 1, 0, 0 },
        { "not an AP netdev",          0, -1, 0, 0, 0 },
        { "other wiphy",               0, -1, 1, 1, 0 },
        { "pid is not hostapd",        0, -1, 1, 0, 1 },
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        reset();
        row(0, "phy0-ap0", 0x0000, 23, 7052);
        g_phy_txpower[0] = 17;
        struct fact *x = fact_of("phy0-ap0");
        x->foreign = bad[i].foreign; x->ifindex = bad[i].ifindex;
        x->is_ap = bad[i].is_ap; x->wiphy = bad[i].wiphy;
        x->not_hostapd = bad[i].nohost;
        if (vap_apply_phy_txpower(0, 0) || vap_apply_phy_txpower(0, 1) || calls) {
            fprintf(stderr, "FAIL: %s reached the setter\n", bad[i].what);
            exit(1);
        }
    }
    /* row-level proof: retiring, inactive, netifd owner, other phy, no pid/ifindex */
    reset();
    g_phy_txpower[0] = 17;
    row(0, "a", 0x0000, 23, 7052)->retiring = 1;
    row(1, "b", 0x0001, 24, 7052)->active = 0;
    row(2, "c", 0x0002, 25, 7052)->owner = OWN_NETIFD;
    row(3, "d", 0x0100, 26, 7052);                       /* phy1 */
    row(4, "e", 0x0003, 27, 0);                          /* no pid */
    row(5, "f", 0x0004, 0, 7052);                        /* no ifindex */
    assert(vap_apply_phy_txpower(0, 0) == 0 && vap_apply_phy_txpower(0, 1) == 0);
    assert(calls == 0);
    /* the journaled apply identity must still be this process */
    reset();
    g_phy_txpower[0] = 17;
    row(0, "phy0-ap0", 0, 23, 7052)->applied_to =
        (struct own_applied_identity){ .start_ticks = 7052 * 1000 + 1,
                                       .pid = 7052, .ifindex = 23 };
    assert(vap_apply_phy_txpower(0, 0) == 1);
    reset();
    g_phy_txpower[0] = 17;
    row(0, "phy0-ap0", 0, 23, 7052)->applied_to =
        (struct own_applied_identity){ .start_ticks = 5, .pid = 7052,
                                       .ifindex = 23 };
    assert(vap_apply_phy_txpower(0, 0) == 0 && calls == 0);
    /* a foreign first row does not hide a verified sibling, and is never used */
    reset();
    g_phy_txpower[0] = 17;
    row(0, "phy0-ap0", 0, 23, 7052);
    fact_of("phy0-ap0")->foreign = 1;
    row(1, "phy0-ap1", 1, 24, 7052);
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 1 && last_if == 24);

    /* -- cold adoption, no manager policy: the previous setting stays -- */
    reset();
    row(0, "phy0-ap0", 0, 23, 7052);
    assert(vap_apply_phy_txpower(0, 0) == 0 && calls == 0);
    g_phy_txpower[0] = 0;
    assert(vap_apply_phy_txpower(0, 0) == 0 && calls == 0);
    g_phy_txpower[0] = 16;                       /* the manager speaks later */
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 1 && last_dbm == 16);

    /* -- setter failure is bounded: attempts, back-off, give up, recover -- */
    reset();
    row(0, "phy0-ap0", 0, 23, 7052);
    g_phy_txpower[0] = 17;
    set_ret = -ETIMEDOUT;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 1);   /* attempt 1 */
    for (int t = 0; t < 20; t++)                               /* inside back-off */
        assert(vap_apply_phy_txpower(0, 0) == 0);
    assert(calls == 1);
    now_ms += TXP_RETRY_MS;                                    /* attempt 2 */
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 2);
    assert(vap_apply_phy_txpower(0, 0) == 0);
    now_ms += 2 * TXP_RETRY_MS;                                /* attempt 3 */
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 3);
    now_ms += 100 * TXP_RETRY_MS;                              /* given up */
    for (int t = 0; t < 10; t++)
        assert(vap_apply_phy_txpower(0, 0) == 0);
    assert(calls == 3);
    row(1, "phy0-ap1", 1, 24, 7060);                           /* new generation */
    set_ret = 0;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == 4);
    /* a failing first candidate falls through to the next row, bounded */
    reset();
    row(0, "phy0-ap0", 0, 23, 7052);
    row(1, "phy0-ap1", 1, 24, 7052);
    row(2, "phy0-ap2", 2, 25, 7052);
    g_phy_txpower[0] = 17;
    set_ret = -EIO;
    assert(vap_apply_phy_txpower(0, 0) == 1 && calls == TXP_TARGET_TRY);
}

/* ---- the real callers ---- */
static void caller_cases(void)
{
    char dir[] = "/tmp/cap-txpower-XXXXXX";
    char fake[160], journal[160], arg[400];
    assert(mkdtemp(dir));
    snprintf(fake, sizeof(fake), "%s/hostapd", dir);
    snprintf(journal, sizeof(journal), "%s/state", dir);
    snprintf(g_pidfile, sizeof(g_pidfile), "%s/phy0.pid", dir);
    snprintf(arg, sizeof(arg), "cp /bin/sleep %s", fake);
    assert(system(arg) == 0);
    pid_t hp = fork();
    if (hp == 0) { execl(fake, fake, "300", (char *)NULL); _exit(127); }
    assert(hp > 0);
    for (int i = 0; i < 100 && !own_pid_start_ticks(hp); i++) usleep(20000);
    { FILE *f = (fopen)(g_pidfile, "w"); fprintf(f, "%d\n", (int)hp); fclose(f); }
    for (int i = 0; i < 100 && !vap_proc_is_hostapd(hp); i++) usleep(20000);
    assert(vap_proc_is_hostapd(hp));
    g_own_path = journal;

    /* -- vap_phy_apply: "live hostapd already carries every row" return -- */
    reset();
    for (int k = 0; k < 2; k++) {
        struct own_entry *e = own_alloc((uint16_t)k, "x");
        assert(e);
        snprintf(e->ifname, sizeof(e->ifname), "phy0-ap%d", k);
        e->owner = OWN_CAPAGENT; e->active = 1; e->created = 1;
        e->freq = 2412; e->ifindex = 65 + k; e->pid = (int)hp;
        e->bssid[0] = 0x24; e->bssid[5] = (uint8_t)(0x68 + k);
        uint8_t body[32];
        size_t n = put_el(body, 0x08, e->bssid, 6);
        n += put_el(body + n, 0x09, (const uint8_t *)"abcd", (uint16_t)(1 + k));
        memcpy(e->start, body, n);
        e->start_len = (uint16_t)n;
    }
    int master = vap_phy_master(0, NULL);
    for (int k = 0; k < 2; k++) {
        struct own_entry *e = own_by_name(k ? "phy0-ap1" : "phy0-ap0");
        own_mark_applied(e, own_cfg_hash(e->start, e->start_len),
                         vap_replay_context(e, &g_own[master], 0));
        e->handed_over = 0;
    }
    g_phy_txpower[0] = 17;
    uint64_t real_ticks = own_pid_start_ticks(hp);
    fact_of("phy0-ap0")->ticks = real_ticks;    /* the journaled apply identity */
    fact_of("phy0-ap1")->ticks = real_ticks;
    struct cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.nradios = 1;
    calls = 0;
    assert(vap_phy_apply(0, &cfg) == (int)hp);   /* live hostapd kept ... */
    if (calls != 1 || last_dbm != 17) {          /* ... and the power applied */
        fprintf(stderr, "FAIL: keep-live-hostapd return skipped the tx power "
                "(calls=%d)\n", calls);
        kill(hp, SIGKILL);
        exit(1);
    }
    assert(vap_phy_apply(0, &cfg) == (int)hp && calls == 1);   /* idempotent */
    /* first row unchanged, its sibling no longer the journaled process (pid
     * recycled): that row drops out, the generation changes, and the same
     * caller re-applies through the verified row only */
    fact_of("phy0-ap1")->ticks = real_ticks + 1;
    assert(vap_phy_apply(0, &cfg) == (int)hp && calls == 2);

    /* -- F2 at the same adopted-hostapd caller: an untagged row joins the
     *    --bridge bridge when hostapd's own bridge= is omitted (late mode);
     *    default off; never without the caller -- */
    {
        char fx[200];
        assert(chdir(dir) == 0);
        assert(mkdir("txfix", 0700) == 0 && mkdir(VAP_SYSFS_NET, 0700) == 0);
        snprintf(fx, sizeof(fx), VAP_SYSFS_NET "/br-lan");
        assert(mkdir(fx, 0700) == 0);
        snprintf(fx, sizeof(fx), VAP_SYSFS_NET "/br-lan/bridge");
        { FILE *bf = (fopen)(fx, "w"); assert(bf); fclose(bf); }
        g_bridge_ifindex = fake_bridge_index;
        g_bridge_setmaster = fake_setmaster;
        setenv("CAPAGENT_NO_BRIDGE", "1", 1);
        g_vap_bridge = NULL;                     /* default off */
        sm_calls = 0;
        assert(vap_phy_apply(0, &cfg) == (int)hp && sm_calls == 0);
        g_vap_bridge = "br-lan";
        assert(vap_phy_apply(0, &cfg) == (int)hp);
        if (sm_calls != 2 || sm_br[0] != 90 || sm_br[1] != 90 ||
            sm_if[0] + sm_if[1] != 65 + 66) {
            fprintf(stderr, "FAIL: adopted hostapd return did not attach the "
                    "untagged BSSes to the bridge (calls=%d)\n", sm_calls);
            kill(hp, SIGKILL);
            exit(1);
        }
        unsetenv("CAPAGENT_NO_BRIDGE");
        sm_calls = 0;                            /* regular mode: hostapd's bridge= */
        assert(vap_phy_apply(0, &cfg) == (int)hp && sm_calls == 0);
        g_vap_bridge = NULL;
    }

    /* -- own_service: reconcile tick with the netifd probe unknown (soft) -- */
    setenv("CAPAGENT_NETIFD_STATUS", "/nonexistent/capagent-txpower-test", 1);
    g_own_probe_at = 0;
    memset(g_txp, 0, sizeof(g_txp));
    g_wl_legacy = 0;
    /* rows must look alive to the soft reconcile: a real netdev ("lo") */
    for (int k = 0; k < 2; k++) {
        struct own_entry *e = own_by_name(k ? "phy0-ap1" : "phy0-ap0");
        snprintf(e->ifname, sizeof(e->ifname), "lo");
        e->ifindex = (int)if_nametoindex("lo");
        e->pid = (int)hp;
    }
    fact_of("lo")->ticks = real_ticks;
    calls = 0;
    own_service(&cfg);
    if (calls != 1) {
        fprintf(stderr, "FAIL: reconcile tick did not apply tx power "
                "(calls=%d)\n", calls);
        kill(hp, SIGKILL);
        exit(1);
    }
    own_service(&cfg);
    assert(calls == 1);                           /* nothing changed: idle */
    /* cold adoption tick with no policy: the previous setting is not cleared */
    memset(g_txp, 0, sizeof(g_txp));
    g_phy_txpower[0] = 0;
    calls = 0;
    own_service(&cfg);
    assert(calls == 0);
    unsetenv("CAPAGENT_NETIFD_STATUS");

    kill(hp, SIGKILL);
    waitpid(hp, NULL, 0);
    snprintf(arg, sizeof(arg), "rm -rf %s", dir);
    assert(system(arg) == 0);
}

int main(void)
{
    g_txpower_setter = fake_set;
    g_txp_probe = fake_probe;
    g_txp_now = fake_now;
    helper_cases();
    caller_cases();
    puts("tx-power: verified rows, every start path, bounded retry: PASS");
    return 0;
}
