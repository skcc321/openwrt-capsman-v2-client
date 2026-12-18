/* Regulatory-gated 5 GHz HE20 (5180-5240 MHz, 5ghz-ax) for 5 GHz-only PHYs.
 * A row is advertised, and a START accepted, only when the PHY reports HE AP
 * support for the channel and `iw reg get` (for the configured --country)
 * allows a clean 20 MHz HE rule. Anything unparsed, missing or restricted
 * fails closed. Indoor-only (NO-OUTDOOR) rules count only with
 * --indoor / INDOOR=yes. The legacy and 6 GHz inventories are never altered. */

#define HE20_FIRST 5180u
#define HE20_COUNT 4u
#define HE20_FREQ(i) (HE20_FIRST + 20u * (i))

/* The only accepted PHY suffix is a complete power field, with no flags. */
static int he20_phy_row(const char *line, uint32_t f)
{
    const char *p = strchr(line, '[');
    int ch, n = 0;
    if (!p || sscanf(p, "[%3d] (%n", &ch, &n) != 1 || !n ||
        ch != (int)((f - 5000) / 5)) return 0;
    p += n;
    if (*p == '-') p++;
    if (!isdigit((unsigned char)*p)) return 0;
    while (isdigit((unsigned char)*p)) p++;
    if (*p == '.') {
        p++;
        if (!isdigit((unsigned char)*p)) return 0;
        while (isdigit((unsigned char)*p)) p++;
    }
    return !strcmp(p, " dBm)\n");
}

static unsigned he20_phy_mask(FILE *fp)
{
    unsigned good = 0, seen = 0, usable = 0;
    int band = 0, ap = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (!strchr(line, '\n')) return 0;
        const char *p = line + strspn(line, " \t");
        uint32_t f;
        if (!strncmp(p, "Band ", 5)) {
            if (ap) usable |= good;
            band = 0;
            int n = 0;
            if (sscanf(p, "Band %3d:%n", &band, &n) != 1 || !n ||
                strcmp(p + n, "\n") || band <= 0) return 0;
            good = 0;
            ap = 0;
        } else if (!strncmp(p, "HE Iftypes: ", 12)) {
            /* iw prints comma-separated iftypes in a band. */
            for (p += 12; *p; ) {
                size_t l = strcspn(p, ",\n");
                if (l == 2 && !memcmp(p, "AP", 2)) ap = 1;
                p += l;
                if (*p != ',') break;
                p += 1 + strspn(p + 1, " \t");
            }
        } else if (*p == '*') {
            /* 0x04 is shared with 6 GHz. START uses this fresh inventory
             * directly rather than a second, legacy unbounded iw probe. */
            if (parse_iw_frequency(line, &f) && f >= 5925) return 0;
            /* Parse the prefix without flags so even a disabled duplicate
             * cannot make a contradictory inventory look eligible. */
            char *suffix = strchr(line, '(');
            if (suffix) *suffix = '\0';
            int parsed = parse_iw_frequency(line, &f);
            if (suffix) *suffix = '(';
            if (!parsed) continue;
            for (unsigned i = 0; i < HE20_COUNT; i++) {
                if (f != HE20_FREQ(i)) continue;
                unsigned bit = 1u << i;
                if (!band || (seen & bit)) return 0;
                seen |= bit;
                if (he20_phy_row(line, f)) good |= bit;
            }
        }
    }
    return ferror(fp) ? 0 : usable | (ap ? good : 0);
}

static int he20_reg_flags(const char *p)
{
    /* The last entry is indoor-only: honoured only when the administrator
     * confirmed an indoor installation. */
    static const char *const allowed[] = {"AUTO-BW",
        "NO-HT40MINUS", "NO-HT40PLUS", "NO-80MHZ", "NO-160MHZ",
        "NO-320MHZ", "NO-EHT", "NO-OUTDOOR"};
    size_t nallowed = sizeof(allowed) / sizeof(allowed[0]) - (g_ax_indoor ? 0 : 1);
    while (*p != '\n') {
        if (strncmp(p, ", ", 2)) return 0;
        p += 2;
        size_t n = strcspn(p, ",\n");
        int match = 0;
        for (size_t i = 0; i < nallowed; i++)
            if (strlen(allowed[i]) == n && !memcmp(allowed[i], p, n)) match = 1;
        if (!match) return 0;
        p += n;
    }
    return 1;
}

/* Every applicable section must independently cover the entire 20 MHz.
 * Reject overlapping restrictions, and never use another phy's rules. */
static unsigned he20_reg_mask(FILE *fp, int phy, const char *country)
{
    unsigned good[2] = {0}, bad[2] = {0};
    int section = -1, seen[2] = {0}, cc[2] = {0};
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (!strchr(line, '\n')) return 0;
        if (!strcmp(line, "\n")) continue;
        if (!strcmp(line, "global\n")) {
            section = 0;
            if (seen[0]++) return 0;
            continue;
        }
        if (!strncmp(line, "phy#", 4)) {
            int id, n = 0;
            if (sscanf(line, "phy#%9d%n", &id, &n) != 1 || id < 0 ||
                (strcmp(line + n, "\n") && strcmp(line + n, " (self-managed)\n")))
                return 0;
            section = id == phy ? 1 : 2;
            if (section == 1 && seen[1]++) return 0;
            continue;
        }
        if (section == 2) continue;
        if (section < 0) return 0;
        if (!strncmp(line, "country ", 8)) {
            const char *region = line + 8;
            if (cc[section]++ || strncmp(region, country, 2) ||
                (strcmp(region + 2, ": DFS-ETSI\n") &&
                 strcmp(region + 2, ": DFS-FCC\n") &&
                 strcmp(region + 2, ": DFS-JP\n") &&
                 strcmp(region + 2, ": DFS-UNSET\n"))) return 0;
            continue;
        }
        unsigned lo, hi, width;
        int n = 0;
        if (!cc[section] ||
            sscanf(line, " (%6u - %6u @ %6u), (%n", &lo, &hi, &width, &n) != 3 ||
            !n || lo >= hi || hi > 100000 || !width || width > hi - lo) return 0;
        const char *p = line + n;
        int gain, power;
        n = 0;
        if (sscanf(p, "N/A, %5d), (%n", &power, &n) != 1 || !n) {
            n = 0;
            if (sscanf(p, "%5d, %5d), (%n", &gain, &power, &n) != 2 || !n) return 0;
        }
        p += n;
        unsigned cac;
        if (!strncmp(p, "N/A)", 4)) {
            p += 4;
        } else {
            n = 0;
            if (sscanf(p, "%9u ms)%n", &cac, &n) != 1 || !n) return 0;
            p += n;
            width = 0; /* no DFS/CAC in the M1 candidate */
        }
        int allowed = width >= 20 && he20_reg_flags(p);
        for (unsigned i = 0; i < HE20_COUNT; i++) {
            unsigned f = HE20_FREQ(i), bit = 1u << i;
            if (lo < f + 10 && hi > f - 10 && !allowed) bad[section] |= bit;
            if (allowed && lo <= f - 10 && hi >= f + 10) good[section] |= bit;
        }
    }
    if (ferror(fp) || !cc[0] || (seen[1] && !cc[1])) return 0;
    unsigned global = good[0] & ~bad[0];
    return seen[1] ? global & good[1] & ~bad[1] : global;
}

static int64_t he20_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Read-only commands, without a shell. A single deadline covers stdout
 * and exit; parsing only starts after EOF and successful exit. */
static unsigned he20_iw_mask(int phy, const char *name, int reg)
{
    const size_t cap = 256 * 1024;
    char *buf = malloc(cap);
    int fd[2], status;
    unsigned mask = 0;
    if (!buf) return 0;
    int64_t start = he20_now_ms();
    if (start < 0 || pipe(fd) < 0) goto done;
    if (fcntl(fd[0], F_SETFL, O_NONBLOCK) < 0) {
        close(fd[0]);
        close(fd[1]);
        goto done;
    }
    const char *iw = iw_exe();
    pid_t pid = fork();
    if (!pid) {
        close(fd[0]);
        if (dup2(fd[1], STDOUT_FILENO) < 0) _exit(127);
        if (fd[1] != STDOUT_FILENO) close(fd[1]);
        if (reg) execl(iw, iw, "reg", "get", (char *)NULL);
        else execl(iw, iw, "phy", name, "info", (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    if (pid < 0) { close(fd[0]); goto done; }

    size_t len = 0;
    int eof = 0;
    for (;;) {
        int64_t now = he20_now_ms();
        if (now < 0 || now - start >= 1000) break;
        int left = (int)(1000 - (now - start));
        if (eof) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid) {
                pid = -1;
                if (WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
                    len && !memchr(buf, '\0', len)) {
                    FILE *fp = fmemopen(buf, len, "r");
                    if (fp) {
                        mask = reg ? he20_reg_mask(fp, phy, g_vap_country)
                                   : he20_phy_mask(fp);
                        fclose(fp);
                    }
                }
                break;
            }
            if (r < 0) {
                if (errno == EINTR) continue;
                pid = -1;
                break;
            }
            poll(NULL, 0, left < 10 ? left : 10);
            continue;
        }
        struct pollfd pfd = { .fd = fd[0], .events = POLLIN };
        int ready = poll(&pfd, 1, left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;
        ssize_t n = read(fd[0], buf + len, cap - len);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0) break;
        eof = n == 0;
        len += (size_t)n;
        if (len == cap) break;
    }
    close(fd[0]);
    if (pid > 0) {
        /* No asynchronous reaper here: this PID still belongs to us. */
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
done:
    free(buf);
    return mask;
}

static int vap_set_regdomain(int early);

static int he20_has_country(void)
{
    return g_vap_country && strlen(g_vap_country) == 2 &&
           strspn(g_vap_country, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == 2;
}

static unsigned he20_discovery_mask(int phy, const struct phy_bands *pb, int prepare)
{
    if (!he20_has_country()) return 0;
    /* Discovery intersects its emitted inventory with the fresh probe;
     * START has no inventory in hand and uses the bounded probe alone. */
    unsigned inventory = (1u << HE20_COUNT) - 1;
    if (pb) {
        inventory = 0;
        for (int j = 0; j < pb->nfreq; j++) {
            if (pb->freq[j] >= 5925) return 0;
            for (unsigned i = 0; i < HE20_COUNT; i++)
                if (pb->freq[j] == HE20_FREQ(i)) inventory |= 1u << i;
        }
    }
    if (!inventory) return 0;
    int idx = real_phy(phy);
    char name[32];
    phy_name_by_index(idx, name, sizeof(name));
    /* NEWPHY must not depend on START reaching vap_provision() first.
     * The ACK is only for the request: allow two short retries for cfg80211
     * to apply it, and require fresh regulatory and PHY evidence each time.
     * If it never applies, continue the session without 5 GHz AX rows. */
    int retries = prepare && vap_set_regdomain(1) == 0 ? 2 : 0;
    do {
        unsigned hw = inventory & he20_iw_mask(idx, name, 0);
        unsigned mask = hw ? hw & he20_iw_mask(idx, name, 1) : 0;
        if (mask) return mask;
        if (retries) usleep(100000);
    } while (retries--);
    return 0;
}

/* hostapd HE20 is requested only for the exact row (width code 1, band
 * 0x04, 5180-5240). A live START is admitted by cap_start_blocks_ax5; a BSS
 * rebuilt from the saved ownership journal is not re-checked here and keeps
 * the mode it was admitted with (VHT20 on the same channel is no more
 * permissive than HE20). */
static int he20_hostapd_wanted(uint32_t freq, int wcode, int band)
{
    if (band != 0x04 || wcode != 1) return 0;
    for (unsigned i = 0; i < HE20_COUNT; i++)
        if (freq == HE20_FREQ(i)) return 1;
    return 0;
}
