/* A phy-wide (2.4 GHz) hostapd must keep its applied identity across a
 * journal replay.
 *
 * One hostapd process carries the master and three secondaries.  Hostapd
 * keeps the secondaries' netdevs ("keeping phy0-apN ... for hostapd"), so
 * their rows stay handed_over=0 in the journal.  The replay proof used to
 * demand handed_over=1 for every non-master row of a shared phy, dropped the
 * three secondaries' identity on adoption and rebuilt the whole radio.
 *
 * Host test: a stand-in "hostapd" process, the real journal writer and
 * loader, the production replay predicate.  Only the phy pid file path is
 * redirected into a scratch directory. */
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

int main(void)
{
    char dir[] = "/tmp/cap-phyreplay-XXXXXX";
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
    {
        FILE *f = (fopen)(g_pidfile, "w");
        fprintf(f, "%d\n", (int)hp);
        fclose(f);
    }
    /* comm becomes "hostapd" after exec */
    for (int i = 0; i < 100 && !vap_proc_is_hostapd(hp); i++) usleep(20000);
    assert(vap_proc_is_hostapd(hp));

    g_own_path = journal;
    /* master + 3 secondaries of one 2.4 GHz phy, all in the same process */
    for (int k = 0; k < 4; k++) {
        struct own_entry *e = own_alloc((uint16_t)k, "x");
        assert(e);
        snprintf(e->ifname, sizeof(e->ifname), "phy0-ap%d", k);
        e->owner = OWN_CAPAGENT;
        e->active = 1;
        e->created = 1;
        e->freq = 2412;
        e->vlan = (uint16_t)(10 + k);
        e->ifindex = 65 + k;
        e->pid = (int)hp;
        e->bssid[0] = 0x24; e->bssid[5] = (uint8_t)(0x68 + k);
        uint8_t body[32];   /* 0x08 (10 B) + 0x09 (up to 8 B) */
        size_t n = put_el(body, 0x08, e->bssid, 6);
        n += put_el(body + n, 0x09, (const uint8_t *)"abcd", (uint16_t)(1 + k));
        memcpy(e->start, body, n);
        e->start_len = (uint16_t)n;
    }
    int master = vap_phy_master(0, NULL);
    assert(master >= 0 && g_own[master].port == 0);
    assert(!vap_pervap_wanted(0));
    for (int k = 0; k < 4; k++) {
        struct own_entry *e = own_by_name(g_own[k].ifname);
        own_mark_applied(e, own_cfg_hash(e->start, e->start_len),
                         vap_replay_context(e, &g_own[master], 0));
        e->handed_over = 0;       /* secondary netdev kept for hostapd */
    }
    g_own_dirty = 1;
    assert(own_save() == 0);

    /* agent restart: forget everything, reload the journal */
    memset(g_own, 0, sizeof(g_own));
    own_load();
    master = vap_phy_master(0, NULL);
    assert(master >= 0);
    for (int k = 0; k < 4; k++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "phy0-ap%d", k);
        struct own_entry *e = own_by_name(nm);
        assert(e && e->applied_to.start_ticks && e->pid == (int)hp);
        assert(e->applied_len == e->start_len);
        if (vap_replay_cfg_hash(e) == 0) {
            fprintf(stderr, "FAIL: %s lost its replay proof "
                    "(handed_over=%d)\n", nm, e->handed_over);
            kill(hp, SIGKILL);
            return 1;
        }
    }
    /* a row of a different process must still be refused */
    {
        struct own_entry *s = own_by_name("phy0-ap2");
        s->pid = (int)hp + 1;
        assert(vap_replay_cfg_hash(s) == 0);
        s->pid = (int)hp;
        s->applied_to.context ^= 1;
        assert(vap_replay_cfg_hash(s) == 0);
    }
    /* A handed-over secondary is the same process; the master is expected
     * not to be handed over (unchanged by the fix). */
    {
        struct own_entry *s = own_by_name("phy0-ap2"), *m = own_by_name("phy0-ap0");
        s->applied_to.context ^= 1;       /* undo the tamper above */
        s->handed_over = 1;
        assert(vap_replay_cfg_hash(s) != 0);
        m->handed_over = 1;
        assert(vap_replay_cfg_hash(m) == 0);
    }
    /* The master is removed and the lowest remaining secondary is promoted.
     * Without KEEP_SEC it was handed over (handed_over=1).  vap_phy_apply
     * must clear that on the new master, or the journal stores a master with
     * handed_over=1 and the next restart refuses its replay proof. */
    {
        struct cfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        own_free(own_by_name("phy0-ap0"));
        int m1 = vap_phy_master(0, NULL);
        assert(m1 >= 0 && g_own[m1].port == 1);
        for (int k = 1; k < 4; k++) {
            char nm[32];
            snprintf(nm, sizeof(nm), "phy0-ap%d", k);
            struct own_entry *e = own_by_name(nm);
            assert(e);
            own_mark_applied(e, own_cfg_hash(e->start, e->start_len),
                             vap_replay_context(e, &g_own[m1], 0));
            e->handed_over = 1;           /* every secondary was handed over */
        }
        assert(vap_replay_cfg_hash(own_by_name("phy0-ap1")) == 0);
        assert(vap_phy_apply(0, &cfg) == (int)hp);   /* live hostapd kept */
        struct own_entry *m = own_by_name("phy0-ap1");
        if (m->handed_over) {
            fprintf(stderr, "FAIL: promoted master phy0-ap1 kept "
                    "handed_over=1\n");
            kill(hp, SIGKILL);
            return 1;
        }
        assert(own_by_name("phy0-ap2")->handed_over == 1);
        g_own_dirty = 1;
        assert(own_save() == 0);
        memset(g_own, 0, sizeof(g_own));
        own_load();
        assert(vap_replay_cfg_hash(own_by_name("phy0-ap1")) != 0);
        assert(vap_replay_cfg_hash(own_by_name("phy0-ap2")) != 0);
    }
    kill(hp, SIGKILL);
    waitpid(hp, NULL, 0);
    snprintf(arg, sizeof(arg), "rm -rf %s", dir);
    assert(system(arg) == 0);
    puts("phy-wide replay keeps secondary identity: PASS");
    return 0;
}
