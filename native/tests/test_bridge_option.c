/* --bridge NAME: an on-CAP VAP without a VLAN joins an EXISTING bridge.
 * Host test on the production translation unit; the only fixture is a fake
 * /sys/class/net tree (-DVAP_SYSFS_NET).  No radio, bridge or manager. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <sys/stat.h>
#define main capagent_main
#include "../capagent.c"
#undef main

int main(void)
{
    char out[32];

    assert(mkdir("bridgefix", 0700) == 0 || errno == EEXIST);
    assert(mkdir(VAP_SYSFS_NET, 0700) == 0 || errno == EEXIST);
    assert(mkdir(VAP_SYSFS_NET "/br-lan", 0700) == 0 || errno == EEXIST);
    int fd = open(VAP_SYSFS_NET "/br-lan/bridge", O_CREAT | O_WRONLY, 0600);
    assert(fd >= 0); close(fd);

    /* default: no --bridge, untagged VAP stays unbridged (unchanged) */
    g_vap_bridge = NULL;
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    g_vap_bridge = "";
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    /* --bridge br-lan, bridge exists: joined */
    g_vap_bridge = "br-lan";
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!strcmp(out, "br-lan"));
    /* --bridge of a bridge that does not exist: ignored, never created */
    g_vap_bridge = "br-missing";
    vap_bridge_if_present("phy0-ap0", 0, out, sizeof(out));
    assert(!out[0]);
    puts("bridge option (untagged VAP joins an existing bridge): PASS");
    return 0;
}
