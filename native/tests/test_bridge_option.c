/* F2: --bridge NAME for untagged on-CAP VAPs.  Production translation unit;
 * the only fixtures are a fake /sys/class/net tree (-DVAP_SYSFS_NET), a fake
 * ifindex map and a recording bridge-setmaster (no netlink, no radio).
 *
 * Covered: the real CLI parser (--bridge reaches g_vap_bridge), the attach
 * decision at the real late-attach callers (vap_attach_bridge and the shared
 * hostapd caller vap_attach_shared_bridges), default-off, missing bridge,
 * non-bridge netdev, VLAN precedence, idempotence and the supported modes.
 * The init scripts' --bridge forwarding is tests/test_bridge_init.sh. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <sys/stat.h>
#define main capagent_main
#include "../capagent.c"
#undef main

static int sm_calls, sm_if, sm_br;
static int fake_setmaster(int ifindex, int master)
{
    sm_calls++; sm_if = ifindex; sm_br = master;
    return 0;
}
static int fake_index(const char *n)
{
    if (!strcmp(n, "phy0-ap0")) return 10;
    if (!strcmp(n, "phy0-ap1")) return 11;
    if (!strcmp(n, "phy1-ap0")) return 12;
    if (!strcmp(n, "br-lan")) return 20;
    if (!strcmp(n, "br-vlan5")) return 25;
    if (!strcmp(n, "notabridge")) return 30;
    return 0;
}

static void mk(const char *p) { assert(mkdir(p, 0700) == 0 || errno == EEXIST); }
static void touch(const char *p)
{
    int fd = open(p, O_CREAT | O_WRONLY, 0600);
    assert(fd >= 0); close(fd);
}

static struct own_entry *row(int i, const char *ifname, int port, int vlan)
{
    struct own_entry *e = &g_own[i];
    memset(e, 0, sizeof(*e));
    e->used = 1; e->active = 1; e->owner = OWN_CAPAGENT; e->port = (uint16_t)port; e->vlan = (uint16_t)vlan;
    e->start_len = 10; e->applied_len = 10;
    snprintf(e->ifname, sizeof(e->ifname), "%s", ifname);
    return e;
}

static int run_cli(const char *opt, const char *val)
{
    char *argv[6];
    int argc = 0;
    argv[argc++] = (char *)"capagent";
    if (opt) { argv[argc++] = (char *)opt; argv[argc++] = (char *)val; }
    argv[argc++] = (char *)"--version";
    argv[argc] = NULL;
    optind = 1;
    return capagent_main(argc, argv);
}

int main(void)
{
    struct cfg c;

    /* ---- CLI: the real getopt table must carry --bridge to the global ---- */
    g_vap_bridge = NULL;
    assert(run_cli(NULL, NULL) == 0);
    assert(g_vap_bridge == NULL);                       /* default off */
    assert(run_cli("--bridge", "br-lan") == 0);
    assert(g_vap_bridge && !strcmp(g_vap_bridge, "br-lan"));
    g_vap_bridge = NULL;

    /* ---- fixture sysfs ---- */
    mk("bridgefix");
    mk(VAP_SYSFS_NET);
    mk(VAP_SYSFS_NET "/br-lan");       touch(VAP_SYSFS_NET "/br-lan/bridge");
    mk(VAP_SYSFS_NET "/br-vlan5");     touch(VAP_SYSFS_NET "/br-vlan5/bridge");
    mk(VAP_SYSFS_NET "/notabridge");   /* a netdev without a bridge/ dir */
    mk(VAP_SYSFS_NET "/phy0-ap0");
    mk(VAP_SYSFS_NET "/phy0-ap1");
    mk(VAP_SYSFS_NET "/phy1-ap0");
    g_bridge_ifindex = fake_index;
    g_bridge_setmaster = fake_setmaster;
    memset(&c, 0, sizeof(c));
    c.nradios = 2;

    /* ---- vap_bridge_if_present: the selection rule ---- */
    char out[32];
    g_vap_bridge = NULL;
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    g_vap_bridge = "";
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    g_vap_bridge = "br-lan";
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!strcmp(out, "br-lan"));
    g_vap_bridge = "br-missing";
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    g_vap_bridge = "notabridge";                 /* exists but is not a bridge */
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    g_vap_bridge = "br-lan";                     /* VLAN policy wins */
    vap_bridge_if_present("phy0-ap0", 5, out, sizeof(out));
    assert(!strcmp(out, "br-vlan5"));

    /* ---- the attach decision (the real late-attach caller helper) ---- */
    struct own_entry *e = row(0, "phy0-ap0", 0x0000, 0);
    g_vap_bridge = NULL;                         /* default off */
    sm_calls = 0;
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);
    g_vap_bridge = "br-missing";
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);
    g_vap_bridge = "notabridge";
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);
    g_vap_bridge = "br-lan";
    assert(vap_attach_bridge(0, e) == 1 && sm_calls == 1 &&
           sm_if == 10 && sm_br == 20);          /* untagged joins br-lan */
    e = row(0, "phy0-ap0", 0x0000, 5);           /* tagged: br-vlan5, not br-lan */
    sm_calls = 0;
    assert(vap_attach_bridge(0, e) == 1 && sm_calls == 1 &&
           sm_if == 10 && sm_br == 25);
    /* idempotent: already a port of the chosen bridge -> no SETLINK */
    assert(symlink("../br-lan", VAP_SYSFS_NET "/phy0-ap1/master") == 0 ||
           errno == EEXIST);
    e = row(0, "phy0-ap1", 0x0001, 0);
    sm_calls = 0;
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);

    /* N2: only a CAP-owned BSS that netifd does not know is ever moved */
    g_vap_bridge = "br-lan";
    e = row(0, "phy0-ap0", 0x0000, 0);
    e->owner = OWN_NETIFD;
    sm_calls = 0;
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);
    e->owner = OWN_FOREIGN;
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);
    e->owner = OWN_CAPAGENT;
    assert(nd_parse("{\"radio0\":{\"up\":true,\"interfaces\":[{\"ifname\":\"phy0-ap0\"}]}}",
                    &g_own_nd) == 0 && own_nd_has("phy0-ap0", NULL, 0));
    assert(vap_attach_bridge(0, e) == 0 && sm_calls == 0);   /* netifd knows it */
    memset(&g_own_nd, 0, sizeof(g_own_nd));
    assert(vap_attach_bridge(0, e) == 1 && sm_calls == 1);   /* control: ours again */

    /* N3: a missing --bridge is reported once, not on every reconcile pass */
    {
        char out[32];
        int nl = 0;
        fflush(stdout);
        int so = dup(1);
        FILE *tf = tmpfile();
        assert(so >= 0 && tf && dup2(fileno(tf), 1) >= 0);
        g_vap_bridge = "br-missing";
        for (int i = 0; i < 5; i++) vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
        g_vap_bridge = "br-lan";                 /* present: re-arms */
        vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
        g_vap_bridge = "br-missing";
        for (int i = 0; i < 3; i++) vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
        fflush(stdout);
        dup2(so, 1); close(so);
        rewind(tf);
        char ln[256];
        while (fgets(ln, sizeof(ln), tf)) if (strstr(ln, "not present")) nl++;
        fclose(tf);
        assert(nl == 2);
        g_vap_bridge = "br-lan";
    }

    /* ---- shared hostapd caller: late attach only when bridge= is omitted ---- */
    g_vap_bridge = "br-lan";
    unsetenv("CAPAGENT_RUN_TAG");
    unsetenv("CAPAGENT_NO_BRIDGE");
    memset(g_own, 0, sizeof(g_own));
    row(0, "phy0-ap0", 0x0000, 0);
    row(1, "phy1-ap0", 0x0100, 0);
    sm_calls = 0;
    vap_attach_shared_bridges(0, &c);            /* regular mode: hostapd bridge= */
    assert(sm_calls == 0);
    setenv("CAPAGENT_NO_BRIDGE", "1", 1);        /* late-attach mode */
    vap_attach_shared_bridges(0, &c);
    assert(sm_calls == 1 && sm_if == 10 && sm_br == 20);   /* phy0 only */
    sm_calls = 0;
    vap_attach_shared_bridges(1, &c);
    assert(sm_calls == 1 && sm_if == 12 && sm_br == 20);
    unsetenv("CAPAGENT_NO_BRIDGE");
    setenv("CAPAGENT_RUN_TAG", "t1", 1);         /* multi-identity run tag */
    sm_calls = 0;
    vap_attach_shared_bridges(0, &c);
    assert(sm_calls == 1 && sm_br == 20);
    unsetenv("CAPAGENT_RUN_TAG");
    /* default off in late mode too */
    setenv("CAPAGENT_NO_BRIDGE", "1", 1);
    g_vap_bridge = NULL;
    sm_calls = 0;
    vap_attach_shared_bridges(0, &c);
    assert(sm_calls == 0);
    /* a tagged row keeps its VLAN bridge in the same loop */
    g_vap_bridge = "br-lan";
    row(1, "phy0-ap1", 0x0001, 5);
    sm_calls = 0;
    vap_attach_shared_bridges(0, &c);
    assert(sm_calls == 2);                       /* ap0 -> br-lan, ap1 -> br-vlan5 */
    assert(sm_if == 11 && sm_br == 25);
    /* rows that are retiring / inactive / of another phy are not touched */
    memset(g_own, 0, sizeof(g_own));
    e = row(0, "phy0-ap0", 0x0000, 0); e->retiring = 1;
    e = row(1, "phy0-ap1", 0x0001, 0); e->active = 0;
    sm_calls = 0;
    vap_attach_shared_bridges(0, &c);
    assert(sm_calls == 0);
    unsetenv("CAPAGENT_NO_BRIDGE");
    puts("bridge option (CLI, attach decision, late-attach callers): PASS");
    return 0;
}
