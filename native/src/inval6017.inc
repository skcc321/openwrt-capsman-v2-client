/* Which VAP does a manager 0x6017 ("configuration changed") name?
 *
 * The 0x6017 body is empty, but on RouterOS 7.25.1 the 14-byte header port field carries the port (phy << 8 | vapid)
 * of the invalidated VAP (slave 1 -> 0x0001, slave 2 -> 0x0002, master -> 0x0000, 5 GHz master -> 0x0100; a manager
 * re-provision sends one 0x6017 per VAP).  Return 1 and the (phy, vapid) only when that port is a VAP this CAP has
 * registered; return 0 and leave the outputs untouched for anything else, so a caller that
 * acts on it keeps the CAP-wide path instead of guessing (this unit only names the VAP; whether a retire may be scoped is decided by the caller).  `used(ctx, phy, vapid)` is the registry lookup.  Pure, no I/O. */
static int inval6017_target(uint16_t port, int nradios,
                            int (*used)(void *ctx, int phy, int vapid),
                            void *ctx, int *out_phy, int *out_vapid)
{
    int phy = (port >> 8) & 0xff;
    int vapid = port & 0xff;

    if (!used || phy >= nradios || vapid > 15 || !used(ctx, phy, vapid))
        return 0;
    *out_phy = phy;
    *out_vapid = vapid;
    return 1;
}
