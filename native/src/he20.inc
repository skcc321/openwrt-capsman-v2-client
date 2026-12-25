/* M1 discovery-only experiment, informed by PR #2 (d02ee6a).
 * Do not alter the legacy inventory here. The only side effect is the one
 * country request in he20_prepare_country() (opt-in on, before NEWPHY). */

#define HE20_FIRST 5180u
#define HE20_COUNT 4u
#define HE20_FREQ(i) (HE20_FIRST + 20u * (i))
#define HE20_ROWS ((1u << HE20_COUNT) - 1)
#define HE5_W40 (1u << HE20_COUNT)
#define HE5_W80 (HE5_W40 << 1)
#define HE5_WIDE (HE5_W40 | HE5_W80)

static int he20_discovery_enabled(void)
{
    const char *v = getenv("CAPAGENT_HE20_5GHZ");
    return v && !strcmp(v, "indoor");
}

struct he5_wide { uint32_t freq, centre; uint8_t width; };
static int find_el(const uint8_t *b, size_t n, uint16_t id,
                   const uint8_t **val, uint16_t *len);

/* Identify the experimental descriptor even with the opt-in off, including
 * cached bodies. Full TLV/capability validation is separate and mandatory. */
static int he5_wide_request(const uint8_t *body, uint16_t len, struct he5_wide *out)
{
    const uint8_t *ch;
    uint16_t cl;
    struct he5_wide w = {0};
    int band = -1, width = -1;
    if (!find_el(body, len, 0x0a, &ch, &cl)) return 0;
    /* Match the writer's first well-sized band and width, even for an old
     * malformed journal body. The gate then rejects the malformed row. */
    for (size_t p = 0; p + 4 <= cl;) {
        uint16_t id = rd16(ch + p), l = rd16(ch + p + 2);
        p += 4;
        if (p + l > cl) break;
        if (id == 0x0b && l == 4 && !w.freq) w.freq = rd32(ch + p);
        if (id == 0x0c && l == 1 && width < 0) width = ch[p];
        if (id == 0x10 && l == 1 && band < 0) band = ch[p];
        if (id == 0x0d && l == 4 && !w.centre) w.centre = rd32(ch + p);
        p += l;
    }
    if (band != 4 || (width != 2 && width != 3) ||
        (w.freq && w.freq < 4900) || (w.freq >= 5925 && w.freq <= 7125)) return 0;
    w.width = width;
    if (out) *out = w;
    return 1;
}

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
    int band = 0, ap = 0, ap_block = 0, ap_blocks = 0, wide = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (!strchr(line, '\n')) return 0;
        const char *p = line + strspn(line, " \t");
        uint32_t f;
        if (!strncmp(p, "Band ", 5)) {
            if (ap) usable |= good;
            if (ap_blocks == 1 && wide && (good & 0x3) == 0x3)
                usable |= HE5_W40 | (good == HE20_ROWS ? HE5_W80 : 0);
            band = 0;
            int n = 0;
            if (sscanf(p, "Band %3d:%n", &band, &n) != 1 || !n ||
                strcmp(p + n, "\n") || band <= 0) return 0;
            good = 0;
            ap = ap_block = ap_blocks = wide = 0;
        } else if (!strncmp(p, "HE Iftypes: ", 12)) {
            /* iw prints comma-separated iftypes in a band. */
            ap_block = 0;
            for (p += 12; *p; ) {
                size_t l = strcspn(p, ",\n");
                if (l == 2 && !memcmp(p, "AP", 2)) ap_block = 1;
                p += l;
                if (*p != ',') break;
                p += 1 + strspn(p + 1, " \t");
            }
            if (ap_block) { ap = 1; ap_blocks++; }
        } else if (!strncmp(p, "EHT Iftypes:", 12) || !strcmp(p, "Frequencies:\n")) {
            ap_block = 0;
        } else if (ap_block && !strcmp(p, "HE40/HE80/5GHz\n")) {
            wide = 1; /* iw's rendering of HE PHY byte 0 bit 2 */
        } else if (*p == '*') {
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
    if (ap) usable |= good;
    if (ap_blocks == 1 && wide && (good & 0x3) == 0x3)
        usable |= HE5_W40 | (good == HE20_ROWS ? HE5_W80 : 0);
    return ferror(fp) ? 0 : usable;
}

/* iw's info format omits the width prohibitions. Its channels view prints
 * effective width tokens; require positive evidence for every wide member. */
static unsigned he5_phy_widths(FILE *fp)
{
    unsigned seen = 0, reported = 0, w20 = 0, w80 = 0;
    int row = -1, plus = 0, minus = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (!strchr(line, '\n')) return 0;
        const char *p = line + strspn(line, " \t");
        if (!strncmp(p, "Band ", 5) || *p == '\n') row = -1;
        else if (*p == '*') {
            unsigned freq, ch;
            int n = 0;
            row = -1;
            if (sscanf(p, "* %5u MHz [%3u]%n", &freq, &ch, &n) != 2 || !n)
                continue;
            for (unsigned i = 0; i < HE20_COUNT; i++) {
                if (freq != HE20_FREQ(i)) continue;
                unsigned bit = 1u << i;
                if (seen & bit) return 0;
                seen |= bit;
                if (ch != (freq - 5000) / 5 || p[n + strspn(p + n, " \t")] != '\n')
                    break;
                row = (int)i;
            }
        } else if (row >= 0 && !strncmp(p, "Channel widths:", 15)) {
            unsigned bit = 1u << row;
            unsigned widths = 0;
            if (reported & bit) return 0;
            reported |= bit;
            for (p += 15; *p != '\n';) {
                if (*p++ != ' ') return 0;
                size_t n = strcspn(p, " \n");
                if (n == 5 && !memcmp(p, "20MHz", n)) widths |= 1;
                else if (n == 5 && !memcmp(p, "HT40+", n)) widths |= 2;
                else if (n == 5 && !memcmp(p, "HT40-", n)) widths |= 4;
                else if (n == 5 && !memcmp(p, "VHT80", n)) widths |= 8;
                else if (n != 6 || memcmp(p, "VHT160", n)) return 0;
                p += n;
            }
            if (widths & 1) {
                w20 |= bit;
                if (widths & 8) w80 |= bit;
                if (row == 0) plus = widths & 2;
                if (row == 1) minus = widths & 4;
            }
        } else if (row >= 0 && strncmp(p, "Maximum TX power: ", 18)) {
            /* No IR, DFS or unrecognized details on this row. */
            unsigned bit = 1u << row;
            w20 &= ~bit;
            w80 &= ~bit;
            row = -1;
        }
    }
    if (ferror(fp) || !plus || !minus || (w20 & 0x3) != 0x3) return 0;
    return HE5_W40 | (w80 == HE20_ROWS ? HE5_W80 : 0);
}

static unsigned he20_reg_flags(const char *p)
{
    static const struct { const char *name; unsigned veto; } flags[] = {
        {"NO-OUTDOOR", 0}, {"AUTO-BW", 0}, {"NO-HT40MINUS", HE5_WIDE},
        {"NO-HT40PLUS", HE5_WIDE}, {"NO-80MHZ", HE5_W80},
        {"NO-160MHZ", 0}, {"NO-320MHZ", 0}, {"NO-EHT", 0},
    };
    unsigned mask = HE20_ROWS | HE5_WIDE;
    while (*p != '\n') {
        if (strncmp(p, ", ", 2)) return 0;
        p += 2;
        size_t n = strcspn(p, ",\n");
        size_t i = 0, count = sizeof(flags) / sizeof(flags[0]);
        while (i < count && (strlen(flags[i].name) != n || memcmp(flags[i].name, p, n))) i++;
        if (i == count) return 0;
        mask &= ~flags[i].veto;
        p += n;
    }
    return mask;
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
        unsigned allowed = width >= 20 ? he20_reg_flags(p) : 0;
        for (unsigned i = 0; i < HE20_COUNT; i++) {
            unsigned f = HE20_FREQ(i), bit = 1u << i;
            if (lo < f + 10 && hi > f - 10 && !(allowed & bit)) bad[section] |= bit;
            if ((allowed & bit) && lo <= f - 10 && hi >= f + 10) good[section] |= bit;
        }
        /* No AUTO-BW stitching: one rule in each section must cover the
         * entire block, and any overlapping width restriction vetoes it. */
        for (unsigned bw = 40, bit = HE5_W40; bw <= 80; bw *= 2, bit <<= 1) {
            unsigned lower = HE20_FIRST - 10, upper = lower + bw;
            if (lo >= upper || hi <= lower) continue;
            if (width < bw || !(allowed & bit)) bad[section] |= bit;
            else if (lo <= lower && hi >= upper) good[section] |= bit;
        }
    }
    if (ferror(fp) || !cc[0] || (seen[1] && !cc[1])) return 0;
    unsigned global = good[0] & ~bad[0];
    return seen[1] ? global & good[1] & ~bad[1] : global;
}

/* 1 when every regulatory section names the configured country (and there is
 * at least one): the request has taken effect on the global domain and on any
 * self-managed phy. Anything else, including a parse oddity, is not ready. */
static unsigned he20_reg_ready(FILE *fp, const char *country)
{
    char line[512];
    unsigned seen = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "country ", 8)) continue;
        if (strncmp(line + 8, country, 2) || line[10] != ':') return 0;
        seen = 1;
    }
    return !ferror(fp) && seen;
}

/* Read-only commands, without a shell. Ignore even good-looking partial
 * output if iw fails. SIGCHLD has no asynchronous reaper in this path. */
enum he5_iw_query { HE5_PHY_INFO, HE5_PHY_WIDTHS, HE5_REG, HE5_REG_READY };

static unsigned he20_iw_mask(int phy, const char *name, enum he5_iw_query query,
                             const char *country)
{
    int fd[2], status;
    if (pipe(fd) != 0) return 0;
    const char *iw = iw_exe();
    pid_t pid = fork();
    if (!pid) {
        close(fd[0]);
        if (dup2(fd[1], STDOUT_FILENO) < 0) _exit(127);
        if (fd[1] != STDOUT_FILENO) close(fd[1]);
        if (query == HE5_REG || query == HE5_REG_READY) execl(iw, iw, "reg", "get", (char *)NULL);
        else execl(iw, iw, "phy", name, query == HE5_PHY_INFO ? "info" : "channels",
                   (char *)NULL);
        _exit(127);
    }
    close(fd[1]);
    if (pid < 0) { close(fd[0]); return 0; }
    unsigned mask = 0;
    FILE *fp = fdopen(fd[0], "r");
    if (fp) {
        if (query == HE5_REG) mask = he20_reg_mask(fp, phy, country);
        else if (query == HE5_REG_READY) mask = he20_reg_ready(fp, country);
        else if (query == HE5_PHY_INFO) mask = he20_phy_mask(fp);
        else mask = he5_phy_widths(fp);
        fclose(fp);
    } else close(fd[0]);
    pid_t r;
    do { r = waitpid(pid, &status, 0); } while (r < 0 && errno == EINTR);
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? mask : 0;
}

/* The configured country normally reaches the kernel only when the first BSS
 * is provisioned, i.e. after NEWPHY. The regulatory gate below would then see
 * the world domain at NEWPHY time and the manager would get no AX rows. With
 * the opt-in on, request the country in force (country.inc: the manager value
 * kept from an earlier session, else the local one) once before NEWPHY and
 * wait, bounded, until iw shows it. The gate still decides on the observed
 * rules; after a timeout the per-PHY gate alone decides. Returns 1 when the
 * country is visible. */
static int he20_reg_wait_ms = 5000;
static int (*he20_reg_request)(int early) = vap_set_regdomain; /* tests replace it */

/* Poll, bounded, until `iw reg get` names `cc` in every section. */
static int he20_reg_wait(const char *cc)
{
    for (int waited = 0; !g_stopping; waited += 200) {
        if (he20_iw_mask(0, "", HE5_REG_READY, cc)) return 1;
        if (waited >= he20_reg_wait_ms) break;
        usleep(200 * 1000);
    }
    if (g_stopping) return 0;
    fprintf(stderr, "he20: country %s not visible in every iw reg get section after %d ms; the per-PHY gate decides\n",
            cc, he20_reg_wait_ms);
    return 0;
}

static int he20_prepare_country(void)
{
    const char *cc = cc_global();
    if (!he20_discovery_enabled() || !cc) return 0;
    if (he20_iw_mask(0, "", HE5_REG_READY, cc)) return 1;
    he20_reg_request(1);
    return he20_reg_wait(cc);
}

static unsigned he20_discovery_mask(int phy, const struct phy_bands *pb)
{
    const char *cc = cc_for_radio(phy);
    if (!he20_discovery_enabled() || !cc) return 0;
    /* 0x04 is shared with 6 GHz. Leave a 6 GHz inventory untouched. */
    unsigned inventory = 0;
    for (int j = 0; j < pb->nfreq; j++) {
        if (pb->freq[j] >= 5925) return 0;
        for (unsigned i = 0; i < HE20_COUNT; i++)
            if (pb->freq[j] == HE20_FREQ(i)) inventory |= 1u << i;
    }
    if (!inventory) return 0;
    int idx = real_phy(phy);
    char name[32];
    phy_name_by_index(idx, name, sizeof(name));
    unsigned hw = (inventory | HE5_WIDE) & he20_iw_mask(idx, name, HE5_PHY_INFO, cc);
    if (!(hw & HE20_ROWS)) return 0;
    unsigned mask = hw & he20_iw_mask(idx, name, HE5_REG, cc);
    if ((mask & 0x3) != 0x3) mask &= ~HE5_WIDE;
    if ((mask & HE20_ROWS) != HE20_ROWS) mask &= ~HE5_W80;
    if (mask & HE5_WIDE)
        mask &= HE20_ROWS | he20_iw_mask(idx, name, HE5_PHY_WIDTHS, cc);
    return mask;
}

/* hostapd HE is requested only for the exact lawful row (band 0x04; width
 * code 1 on 5180-5240, codes 2/3 on 5180 only) and only behind the opt-in. */
static int he20_hostapd_wanted(uint32_t freq, int wcode, int band)
{
    if (!he20_discovery_enabled() || band != 0x04) return 0;
    if (wcode == 2 || wcode == 3) return freq == HE20_FIRST;
    if (wcode != 1) return 0;
    for (unsigned i = 0; i < HE20_COUNT; i++)
        if (freq == HE20_FREQ(i)) return 1;
    return 0;
}
