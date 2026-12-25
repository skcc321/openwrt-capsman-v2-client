/* Host-only test: which VAP a manager 0x6017 ("configuration changed") names.
 *
 * Evidence (RouterOS 7.25.1 CHR, capsman-lab t_ec426bc1): the 0x6017 body is empty (len 0) but the 14-byte header
 * port field is the port of the invalidated VAP: slave 1 -> 0x0001, slave 2 -> 0x0002, master -> 0x0000, and a manager
 * re-provision emits one 0x6017 per VAP.  Compiles the shipped helper (native/src/inval6017.inc); no radio or manager.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/inval6017.inc"

/* registry: phy0 has vapid 0,1,2 ; phy1 has vapid 0 */
static int used(void *ctx, int phy, int vap)
{
    (void)ctx;
    return (phy == 0 && vap >= 0 && vap <= 2) || (phy == 1 && vap == 0);
}

static void names(uint16_t port, int want_phy, int want_vap)
{
    int phy = -9, vap = -9;
    assert(inval6017_target(port, 2, used, NULL, &phy, &vap) == 1);
    assert(phy == want_phy && vap == want_vap);
}

static void none(uint16_t port)
{
    int phy = -9, vap = -9;
    assert(inval6017_target(port, 2, used, NULL, &phy, &vap) == 0);
    assert(phy == -9 && vap == -9);   /* outputs untouched when nothing is named */
}

int main(void)
{
    names(0x0000, 0, 0);   /* master config change (seen live) */
    names(0x0001, 0, 1);   /* slave A (seen live) */
    names(0x0002, 0, 2);   /* slave B (seen live) */
    names(0x0100, 1, 0);   /* 5 GHz master */
    none(0x0003);          /* registered nowhere: caller must stay CAP-wide */
    none(0x0101);
    none(0x0200);          /* phy beyond nradios */
    none(0x00ff);
    none(0xffff);
    int phy, vap;
    assert(inval6017_target(0x0001, 2, NULL, NULL, &phy, &vap) == 0);   /* no registry: never guess */
    printf("test_inval6017: ok\n");
    return 0;
}
