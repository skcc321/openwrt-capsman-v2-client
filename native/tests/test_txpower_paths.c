/* F3: the manager's tx power must reach the driver whichever path started the
 * hostapd: the reconcile tick re-applies it when the hostapd pid or the value
 * changed, and only then.  Host test on the production translation unit with
 * the nl80211 setter replaced (no radio, no netlink). */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#define main capagent_main
#include "../capagent.c"
#undef main

static int calls, last_if, last_dbm;
static int fake_set(int ifindex, int dbm)
{
    calls++; last_if = ifindex; last_dbm = dbm;
    return 0;
}

int main(void)
{
    g_txpower_setter = fake_set;
    memset(g_own, 0, sizeof(g_own));
    memset(g_phy_txpower, 0, sizeof(g_phy_txpower));

    /* row of phy0 (2.4 GHz, port 0x0000), live hostapd, manager said 17 dBm */
    g_own[0].used = 1; g_own[0].ifindex = 23; g_own[0].port = 0x0000;
    g_own[0].pid = 7052;
    g_phy_txpower[0] = 17;

    assert(vap_apply_phy_txpower(0) == 1);        /* applied (was skipped) */
    assert(calls == 1 && last_if == 23 && last_dbm == 17);
    assert(vap_apply_phy_txpower(0) == 0 && calls == 1);   /* idempotent */

    g_own[0].pid = 7100;                          /* hostapd restarted */
    assert(vap_apply_phy_txpower(0) == 1 && calls == 2);
    g_phy_txpower[0] = 14;                        /* manager changed it */
    assert(vap_apply_phy_txpower(0) == 1 && calls == 3 && last_dbm == 14);

    g_phy_txpower[0] = 99;                        /* implausible = automatic */
    assert(vap_apply_phy_txpower(0) == 1 && last_dbm == 0);

    /* no live hostapd / retiring / other phy: nothing is touched */
    g_own[0].pid = 0;
    assert(vap_apply_phy_txpower(0) == 0);
    g_own[0].pid = 7100; g_own[0].retiring = 1;
    assert(vap_apply_phy_txpower(0) == 0);
    assert(vap_apply_phy_txpower(1) == 0);
    assert(vap_apply_phy_txpower(-1) == 0 && vap_apply_phy_txpower(MAX_RADIOS) == 0);
    puts("tx-power applied on every start path, once per (pid, dbm): PASS");
    return 0;
}
