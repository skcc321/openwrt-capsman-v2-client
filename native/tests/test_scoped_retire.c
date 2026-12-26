/* A manager 0x6017 names one VAP in its header port.  With scoped retirement
 * enabled the CAP retires only that VAP and leaves every sibling's hostapd
 * (PID and start time) and journal row alone, so an associated client on a
 * sibling BSS keeps its link.  Anything that cannot be proven sibling-safe
 * returns 0 and the caller keeps the CAP-wide teardown:
 *   - the feature is off, or teardown/read-only policy forbids it;
 *   - the port is not a capagent-owned journal row;
 *   - the row is the phy's master (its channel is every sibling's context);
 *   - the phy runs one hostapd for all rows (2.4 GHz shared layout), where
 *     stopping the target's process would stop the siblings too.
 * Host test: stand-in "hostapd" processes, the production journal.  The
 * Makefile points the journal, pid and config directories at a scratch
 * directory, so no host VAP file is read or written; the /proc scan for a
 * hostapd by name still sees the whole host, so do not run it next to a live
 * capagent. */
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
#define main capagent_unused_main
#include "../capagent.c"
#undef main

static pid_t spawn(const char *fake)
{
    pid_t p = fork();
    if (p == 0) { execl(fake, fake, "300", (char *)NULL); _exit(127); }
    assert(p > 0);
    for (int i = 0; i < 200 && !(own_pid_start_ticks(p) && vap_proc_is_hostapd(p)); i++)
        usleep(10000);
    assert(vap_proc_is_hostapd(p));      /* exec done: comm is "hostapd" */
    return p;
}

static pid_t spawn_named(const char *fake, const char *argv0)
{
    pid_t p = fork();
    if (p == 0) { execl(fake, argv0, "300", (char *)NULL); _exit(127); }
    assert(p > 0);
    for (int i = 0; i < 200 && !(own_pid_start_ticks(p) && vap_proc_is_hostapd(p)); i++)
        usleep(10000);
    assert(vap_proc_is_hostapd(p));      /* exec done: comm is "hostapd" */
    return p;
}

static int alive(pid_t p)
{
    int st;
    if (waitpid(p, &st, WNOHANG) == p) return 0;
    return kill(p, 0) == 0;
}

static struct own_entry *row(int phy, int vapid, unsigned freq, pid_t pid)
{
    struct own_entry *e = own_alloc((uint16_t)((phy << 8) | vapid), "x");
    assert(e);
    snprintf(e->ifname, sizeof(e->ifname), "phy%d-ap%d", phy, vapid);
    e->owner = OWN_CAPAGENT;
    e->active = 1;
    e->created = 1;
    e->freq = freq;
    e->pid = (int)pid;
    e->ifindex = 0;                 /* no kernel netdev in the host test */
    e->bssid[0] = 0x02; e->bssid[4] = (uint8_t)phy; e->bssid[5] = (uint8_t)vapid;
    uint8_t body[16];
    size_t n = put_el(body, 0x08, e->bssid, 6);
    memcpy(e->start, body, n);
    e->start_len = (uint16_t)n;
    return e;
}

static int probe_ok, probes;

/* Records the wide receipt the apply step sees for port 0x0301 (-1 = not called). */
static int seen_wide = -1;
static int spy_apply(int phy, const struct cfg *c)
{
    (void)phy; (void)c;
    struct own_entry *e = own_by_port(0x0301);
    seen_wide = e ? e->wide_pid : -2;
    return 1;
}

static int fake_probe(const struct cfg *c, const struct own_entry *e,
                      pid_t pid, int idx, const struct he5_wide *want)
{
    (void)c; (void)e; (void)pid; (void)idx;
    assert(want->width == 3 && want->freq == 5180 && want->centre == 5210);
    probes++;
    return probe_ok;
}

int main(void)
{
    char dir[] = "/tmp/cap-scoped-XXXXXX";
    char fake[160], journal[160], cmd[400];
    struct cfg c;
    pid_t p[8];

    assert(mkdtemp(dir));
    snprintf(fake, sizeof(fake), "%s/hostapd", dir);
    snprintf(journal, sizeof(journal), "%s/state", dir);
    snprintf(cmd, sizeof(cmd), "cp /bin/sleep %s", fake);
    assert(system(cmd) == 0);
    g_own_path = journal;
    memset(&c, 0, sizeof(c));
    c.vap_teardown = 1;
    c.scoped_retire = 1;
    g_wl_legacy = 0;

    /* phy1: 5 GHz, one hostapd per BSS (master + 2 slaves).
     * phy0: 2.4 GHz, one hostapd carrying master + 2 slaves. */
    for (int i = 0; i < 4; i++) p[i] = spawn(fake);
    row(1, 0, 5180, p[0]);
    row(1, 1, 5180, p[1]);
    row(1, 2, 5180, p[2]);
    row(0, 0, 2412, p[3]);
    row(0, 1, 2412, p[3]);
    row(0, 2, 2412, p[3]);
    assert(vap_pervap_wanted(1) && !vap_pervap_wanted(0));

    /* Fall back to CAP-wide: nothing may be touched. */
    c.scoped_retire = 0;
    assert(inval_scoped_retire(&c, 0x0101) == 0);          /* feature off */
    c.scoped_retire = 1;
    c.vap_teardown = 0;
    assert(inval_scoped_retire(&c, 0x0101) == 0);          /* --no-vap-teardown */
    c.vap_teardown = 1;
    assert(inval_scoped_retire(&c, 0x0100) == 0);          /* master */
    assert(inval_scoped_retire(&c, 0x0105) == 0);          /* not a row */
    assert(inval_scoped_retire(&c, 0x0201) == 0);          /* no such phy */
    assert(inval_scoped_retire(&c, 0x0001) == 0);          /* shared 2.4 phy */
    assert(inval_scoped_retire(&c, 0x0000) == 0);
    for (int i = 0; i < 4; i++) assert(alive(p[i]));
    assert(own_by_port(0x0101) && own_by_port(0x0001));

    /* Slave of the per-VAP phy: only that row and its process go. */
    assert(inval_scoped_retire(&c, 0x0102) == 1);
    assert(!own_by_port(0x0102));
    assert(!alive(p[2]));
    assert(alive(p[0]) && alive(p[1]) && alive(p[3]));
    assert(own_by_port(0x0100) && own_by_port(0x0101));
    assert(own_by_port(0x0100)->pid == (int)p[0]);
    assert(own_by_port(0x0101)->pid == (int)p[1]);
    assert(own_by_port(0x0000) && own_by_port(0x0001) && own_by_port(0x0002));

    /* A sibling whose name only starts with the target's (ap1 / ap10) must
     * survive: the cmdline match is delimited. */
    assert(vap_cmdline_has_name("hostapd: phy1-ap1", 17, "phy1-ap1"));
    static const char cl1[] = "hostapd\0-P\0/x/vap-phy1-ap1.conf", cl2[] = "hostapd\0/x/vap-phy1-ap12.conf";
    assert(vap_cmdline_has_name(cl1, sizeof(cl1) - 1, "phy1-ap1"));
    assert(!vap_cmdline_has_name("hostapd: phy1-ap10", 18, "phy1-ap1"));
    assert(!vap_cmdline_has_name(cl2, sizeof(cl2) - 1, "phy1-ap1"));
    {
        pid_t t = spawn_named(fake, "hostapd: phy1-ap10");
        assert(vap_find_hostapd("phy1-ap1") == 0);
        assert(vap_find_hostapd("phy1-ap10") == t);
        kill(t, SIGKILL); waitpid(t, NULL, 0);
    }

    /* A row with no recorded pid is still checked against the phy: a shared
     * daemon that is live (layout just switched, or 2.4 GHz) refuses. */
    {
        struct own_entry *s1 = own_by_port(0x0101);
        pid_t shared = spawn(fake);
        char pf[200];
        snprintf(pf, sizeof(pf), "%s/cap-phy1.pid", OWN_RUN_DIR);
        FILE *f = fopen(pf, "w");
        assert(f);
        fprintf(f, "%d\n", (int)shared);
        fclose(f);
        assert(inval_scoped_ok(&c, 0x0101) == 0);
        unlink(pf);
        kill(shared, SIGKILL); waitpid(shared, NULL, 0);
        assert(inval_scoped_ok(&c, 0x0101) == 1);
        int saved = s1->pid;
        s1->pid = 0;                              /* nothing recorded */
        assert(inval_scoped_ok(&c, 0x0101) == 1);
        s1->pid = saved;
    }
    /* The master must be vapid 0 (a recreated VAP takes the lowest free id)
     * and itself per-VAP (else removing the target flips the layout). */
    {
        struct own_entry *m = own_by_port(0x0100);
        m->port = 0x0105;
        assert(inval_scoped_ok(&c, 0x0101) == 0);   /* 0x0101 is the master now */
        m->port = 0x0100;
        m->freq = 2412; m->start_len = 0;           /* master without a 5 GHz descriptor */
        assert(inval_scoped_ok(&c, 0x0101) == 0);
        m->freq = 5180; m->start_len = 8;
    }

    /* A burst: each eligible VAP is retired as its 0x6017 arrives; one
     * ineligible VAP in the set sends the whole burst CAP-wide (the caller
     * then tears everything down on top of what is already retired). */
    {
        struct own_entry *x = row(1, 3, 5180, spawn(fake));
        pid_t xp = (pid_t)x->pid;
        assert(!inval_due() && inval_flush() == 0);   /* nothing open */
        inval_note(&c, 0x0103);
        assert(!own_by_port(0x0103) && !alive(xp));
        inval_note(&c, 0x0103);                       /* duplicate: ignored */
        assert(!g_inval_capwide && g_inval_n == 1);
        assert(!inval_due());                         /* window still open */
        g_inval_at -= INVAL_WINDOW_MS;
        assert(inval_due());
        inval_note(&c, 0x0101);                       /* late member extends it */
        assert(!inval_due());
        assert(!own_by_port(0x0101) && !alive(p[1]));
        assert(inval_flush() == 1);                   /* every VAP retired alone */
        assert(g_inval_n == 0 && !g_inval_open);
        assert(alive(p[0]) && own_by_port(0x0100));

        row(1, 1, 5180, spawn(fake));                 /* back, as after a re-join */
        row(1, 2, 5180, spawn(fake));
        pid_t s1 = (pid_t)own_by_port(0x0101)->pid, s2 = (pid_t)own_by_port(0x0102)->pid;
        inval_note(&c, 0x0101);
        inval_note(&c, 0x0100);                       /* master: ineligible */
        inval_note(&c, 0x0102);                       /* later ones are left to the caller */
        assert(g_inval_capwide && !alive(s1) && alive(s2));
        assert(inval_flush() == 0);
        kill(s2, SIGKILL); waitpid(s2, NULL, 0);
        own_free(own_by_port(0x0102));

        for (int i = 0; i < INVAL_MAX + 2; i++) {     /* more VAPs than the set holds */
            struct own_entry *y = row(1, (int)(4 + i % 8), 5180, spawn(fake));
            y->port = (uint16_t)(0x0110 + i);
            snprintf(y->ifname, sizeof(y->ifname), "phy1-ap%d", 4 + i);
            inval_note(&c, y->port);
        }
        assert(g_inval_capwide && inval_flush() == 0);
        assert(own_by_port(0x0100) && alive(p[0]));
    }

    /* A wide (HE40/80) master: a scoped retire is only safe when the rest of
     * the generation can be proven live (the retired slave rejoins under the
     * same proof).  Otherwise the CAP-wide path, which rebuilds cold, runs. */
    {
        pid_t wp[3] = { spawn_named(fake, "hostapd: phy3-ap0"),
                        spawn_named(fake, "hostapd: phy3-ap1"),
                        spawn_named(fake, "hostapd: phy3-ap2") };
        struct own_entry *wr[3];
        for (int i = 0; i < 3; i++) {
            wr[i] = row(3, i, 5180, wp[i]);
            wr[i]->wide_pid = (int)wp[i];
            wr[i]->wide_ifindex = 40 + i;
        }
        wr[0]->start_len = (uint16_t)add_chan_desc(wr[0]->start, 0, 5180, 3, 0x04, 5210);
        assert(vap_pervap_wanted(3));
        for (int i = 0; i < 3; i++) {
            wr[i]->applied_len = 1;
            wr[i]->applied_cfg_hash = vap_pervap_cfg_hash(wr[i], wr[0]);
        }
        /* nothing proves the live generation (no real BSS here): CAP-wide */
        assert(inval_scoped_ok(&c, 0x0301) == 0);
        assert(inval_scoped_retire(&c, 0x0301) == 0 && own_by_port(0x0301) && alive(wp[1]));
        /* every kept row proven live: the slave may be retired alone */
        g_inval_wide_probe = fake_probe;
        probe_ok = 1; probes = 0;
        for (int i = 0; i < 3; i++) {                 /* per-VAP pidfiles name the daemons */
            char cf[200], pf[200];
            vap_paths(wr[i]->ifname, cf, sizeof(cf), pf, sizeof(pf));
            FILE *f = fopen(pf, "w"); assert(f);
            fprintf(f, "%d\n", (int)wp[i]); fclose(f);
        }
        assert(inval_scoped_ok(&c, 0x0301) == 1 && probes == 2);   /* master + the other slave */
        /* one kept sibling fails its probe: CAP-wide */
        probe_ok = 0;
        assert(inval_scoped_ok(&c, 0x0301) == 0);
        probe_ok = 1;
        /* an agent that restarted lost the proof (wide_pid zeroed on load) */
        wr[2]->wide_pid = 0;
        assert(inval_scoped_ok(&c, 0x0301) == 0);
        wr[2]->wide_pid = (int)wp[2];
        assert(inval_scoped_ok(&c, 0x0301) == 1);
        /* D1: an agent restart zeroed the receipts of live, journaled wide
         * rows; they must be re-proven by the live probe, or the master is
         * never ACKed again and the CHR keeps the slaves INACTIVE. */
        {
            struct he5_wide want = { .freq = 5180, .width = 3, .centre = 5210 };
            struct own_entry *m = wr[0];
            for (int i = 0; i < 3; i++) {
                wr[i]->wide_pid = wr[i]->wide_ifindex = 0;
                wr[i]->applied_to.pid = (int)wp[i];
                wr[i]->applied_to.ifindex = 40 + i;
                wr[i]->applied_to.start_ticks = own_pid_start_ticks(wp[i]);
                wr[i]->applied_to.context = vap_replay_context(wr[i], m, 1);
            }
            probe_ok = 1; probes = 0;
            assert(!vap_wide_applied(&c, wr[1], m, wp[1], &want, fake_probe));
            /* probe refuses: nothing adopted */
            probe_ok = 0;
            assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
            assert(!wr[1]->wide_pid && !wr[1]->wide_ifindex);
            probe_ok = 1;
            /* no netdev / no pid / not capagent's / applied hash stale */
            assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 0, &want, fake_probe));
            assert(!vap_wide_readopt(&c, wr[1], m, 0, 41, &want, fake_probe));
            wr[1]->applied_cfg_hash ^= 1;
            assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
            wr[1]->applied_cfg_hash ^= 1;
            wr[1]->applied_len = 0;
            assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
            wr[1]->applied_len = 1;
            /* journaled identity no longer matches: other process, netdev,
             * start time, VLAN (context) or a foreign owner */
            { struct own_applied_identity ok = wr[1]->applied_to;
              wr[1]->applied_to.pid++;
              assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
              wr[1]->applied_to = ok; wr[1]->applied_to.ifindex++;
              assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
              wr[1]->applied_to = ok; wr[1]->applied_to.start_ticks++;
              assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
              wr[1]->applied_to = ok; wr[1]->vlan++;
              assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
              wr[1]->vlan--;
              wr[1]->bssid[5] ^= 1;                    /* BSSID is part of the context too */
              assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
              wr[1]->bssid[5] ^= 1;
              wr[1]->owner = OWN_NONE;
              assert(!vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
              wr[1]->owner = OWN_CAPAGENT; }
            assert(!wr[1]->wide_pid && probes == 1 /* only the probe-refused call */);
            /* live and journaled: receipt rebuilt, then the normal proof holds */
            assert(vap_wide_readopt(&c, wr[1], m, wp[1], 41, &want, fake_probe));
            assert(wr[1]->wide_pid == (int)wp[1] && wr[1]->wide_ifindex == 41);
            assert(vap_wide_applied(&c, wr[1], m, wp[1], &want, fake_probe));
            /* an existing receipt is never overwritten */
            assert(!vap_wide_readopt(&c, wr[1], m, wp[0], 42, &want, fake_probe));
            assert(wr[1]->wide_pid == (int)wp[1] && wr[1]->wide_ifindex == 41);
            /* B1 (review): a slave re-adopted under its OLD journaled VLAN/BSSID
             * must not keep that receipt when its own START then changes either:
             * the apply must see no receipt (refused, cold start), not a reuse. */
            {
                struct cfg cc = c;
                struct vap vp;
                uint8_t body[OWN_START_MAX];
                uint16_t bl = wr[1]->start_len;
                uint16_t keepvlan = wr[1]->vlan;
                uint8_t keepbss[6];
                memcpy(body, wr[1]->start, bl);
                memcpy(keepbss, wr[1]->bssid, 6);
                cc.vap_auto = 1;
                memset(&vp, 0, sizeof(vp));
                memcpy(vp.bssid, keepbss, 6); vp.vlan = keepvlan; vp.freq = 5180;
                seen_wide = -1;
                assert(own_note_start(&cc, 0x0301, body, bl, &vp, 41, 1, spy_apply) == 1);
                assert(seen_wide == (int)wp[1]);         /* unchanged START: receipt kept */
                vp.vlan = (uint16_t)(keepvlan + 5);
                seen_wide = -1;
                own_note_start(&cc, 0x0301, body, bl, &vp, 41, 1, spy_apply);
                assert(seen_wide == 0);                  /* VLAN changed: receipt dropped */
                wr[1]->vlan = keepvlan; wr[1]->wide_pid = (int)wp[1]; wr[1]->wide_ifindex = 41;
                vp.vlan = keepvlan; vp.bssid[5] ^= 0x55;
                seen_wide = -1;
                own_note_start(&cc, 0x0301, body, bl, &vp, 41, 1, spy_apply);
                assert(seen_wide == 0);                  /* BSSID changed: receipt dropped */
                memcpy(wr[1]->bssid, keepbss, 6);
                /* the manager's address changed while own_mirror() left vp->bssid at the
                 * journaled one (agent restart): the effective BSSID is mgr_bssid */
                wr[1]->wide_pid = (int)wp[1]; wr[1]->wide_ifindex = 41;
                memcpy(vp.bssid, keepbss, 6);
                memcpy(vp.mgr_bssid, keepbss, 6);
                seen_wide = -1;
                own_note_start(&cc, 0x0301, body, bl, &vp, 41, 1, spy_apply);
                assert(seen_wide == (int)wp[1]);         /* manager address == journal: kept */
                vp.mgr_bssid[5] ^= 0x33;
                seen_wide = -1;
                own_note_start(&cc, 0x0301, body, bl, &vp, 41, 1, spy_apply);
                assert(seen_wide == 0);                  /* manager address changed: dropped */
                assert(!memcmp(wr[1]->bssid, vp.mgr_bssid, 6));  /* and the row carries it */
                memcpy(wr[1]->bssid, keepbss, 6);
            }
            /* B2 (review): a kept wide row whose START differs from the applied
             * one only in non-configuration bytes must carry the current body
             * hash, or the next restart forgets the proof and refuses the master. */
            {
                struct own_entry *k = wr[1];
                uint32_t cfg = k->applied_cfg_hash;
                struct own_applied_identity id = k->applied_to;
                k->applied_len = 1;
                k->applied_hash = own_body_hash(k->start, k->start_len) ^ 0x5a5a;
                vap_wide_mark_kept(k);
                assert(k->applied_len == k->start_len);
                assert(k->applied_hash == own_body_hash(k->start, k->start_len));
                assert(k->applied_cfg_hash == cfg &&
                       !memcmp(&k->applied_to, &id, sizeof(id)));   /* proof identity untouched */
            }
            for (int i = 0; i < 3; i++) {
                wr[i]->wide_pid = (int)wp[i];
                wr[i]->wide_ifindex = 40 + i;
            }
        }
        /* a narrow master: no wide proof is asked for */
        probes = 0;
        { uint16_t keep = wr[0]->start_len;
          wr[0]->start_len = (uint16_t)add_chan_desc(wr[0]->start, 0, 5180, 1, 0x04, 5180);
          assert(inval_scoped_ok(&c, 0x0301) == 1 && probes == 0);
          wr[0]->start_len = (uint16_t)add_chan_desc(wr[0]->start, 0, 5180, 3, 0x04, 5210);
          assert(wr[0]->start_len == keep); }
        g_inval_wide_probe = vap_wide_probe_live;
        for (int i = 0; i < 3; i++) {
            char cf[200], pf[200];
            vap_paths(wr[i]->ifname, cf, sizeof(cf), pf, sizeof(pf));
            unlink(pf);
        }
        for (int i = 0; i < 3; i++) { kill(wp[i], SIGKILL); waitpid(wp[i], NULL, 0); own_free(wr[i]); }
    }

    /* Every band per-VAP (--per-vap-all-bands): the 2.4 GHz slave too, now
     * that each row has its own process. */
    g_pervap_all = 1;
    assert(vap_pervap_wanted(0));
    struct own_entry *a = own_by_port(0x0000), *b = own_by_port(0x0001),
                     *d = own_by_port(0x0002);
    pid_t q1 = spawn(fake), q2 = spawn(fake);
    a->pid = (int)p[3]; b->pid = (int)q1; d->pid = (int)q2;
    /* a row still sharing its process with a sibling is not retired */
    d->pid = b->pid;
    assert(inval_scoped_retire(&c, 0x0001) == 0);
    assert(alive(q1) && own_by_port(0x0001));
    d->pid = (int)q2;
    assert(inval_scoped_retire(&c, 0x0001) == 1);
    assert(!own_by_port(0x0001) && !alive(q1));
    assert(alive(p[3]) && alive(q2) && alive(p[0]));
    assert(own_by_port(0x0000) && own_by_port(0x0002));

    /* The session ends inside a burst that already decided CAP-wide: the
     * teardown is still owed.  Nothing pending, or an agent that is stopping,
     * owes nothing; either way the burst state is cleared. */
    assert(inval_session_end(&c) == 0);                 /* nothing open */
    inval_note(&c, 0x0100);                             /* master: CAP-wide */
    assert(g_inval_capwide && g_inval_open);
    assert(inval_session_end(&c) == 1);
    assert(!g_inval_open && !g_inval_capwide && g_inval_n == 0);
    inval_note(&c, 0x0100);
    g_stopping = 1;
    assert(inval_session_end(&c) == 0 && !g_inval_open);
    g_stopping = 0;
    for (int i = 0; i < 4; i++) { kill(p[i], SIGKILL); waitpid(p[i], NULL, 0); }
    kill(q2, SIGKILL); waitpid(q2, NULL, 0);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
    assert(system(cmd) == 0);
    puts("sibling-safe scoped retire: PASS");
    return 0;
}
