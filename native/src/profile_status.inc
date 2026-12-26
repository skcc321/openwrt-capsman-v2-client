/* Profile diagnostics: last observed unsupported settings, not applied state.
 * Never copy unknown payloads to the log or to the status file. */
#ifndef PROFILE_STATUS_FILE
#define PROFILE_STATUS_FILE "/var/run/capagent-profile"
#endif

static const struct {
    uint16_t message, tlv;
    uint32_t default_value;
    const char *name;
} profile_fields[] = {
    {TYPE_START, 0x23, 100, "beacon-interval"},
    {TYPE_PROVISION, 0x25, 0, "distance"},
    {TYPE_PROVISION, 0x62, 0, "antenna-gain"},
    {TYPE_PROVISION, 0x8f, 0, "multicast-enhance"},
};

enum profile_kind { PROFILE_NONE, PROFILE_NUMBER, PROFILE_LENGTH };
struct profile_note { uint32_t sample; enum profile_kind kind; };
enum { PROFILE_FIELD_COUNT = sizeof(profile_fields) / sizeof(profile_fields[0]) };
static struct profile_note profile_last[MAX_RADIOS][256][PROFILE_FIELD_COUNT];
static int profile_status_dirty;

static void profile_line(FILE *f, uint16_t port, unsigned i, struct profile_note note)
{
    if (note.kind == PROFILE_LENGTH)
        fprintf(f, "port=0x%04x ignored: %s (unexpected length %u)\n",
                port, profile_fields[i].name, note.sample);
    else if (note.kind == PROFILE_NUMBER)
        fprintf(f, "port=0x%04x ignored: %s=%u (not implemented)\n",
                port, profile_fields[i].name, note.sample);
}

static void profile_status_write(void)
{
    if (!*PROFILE_STATUS_FILE) return;
    char path[PATH_MAX], tmp[PATH_MAX];
    const char *tag = ap_tag();
    for (const char *p = tag; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '-' || *p == '_')) return;
    int n = snprintf(path, sizeof(path), "%s%s%s", PROFILE_STATUS_FILE, *tag ? "." : "", tag);
    if (n < 0 || (size_t)n >= sizeof(path)) return;
    n = snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return;
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0) goto failed;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        goto failed;
    }
    fprintf(f, "last-observed-profile pid=%ld (not applied state)\n", (long)getpid());
    for (unsigned phy = 0; phy < MAX_RADIOS; ++phy)
        for (unsigned vap = 0; vap < 256; ++vap)
            for (unsigned i = 0; i < PROFILE_FIELD_COUNT; ++i)
                if (profile_last[phy][vap][i].kind != PROFILE_NONE)
                    profile_line(f, (phy << 8) | vap, i, profile_last[phy][vap][i]);
    int ok = !ferror(f);
    if (fclose(f) == 0 && ok && rename(tmp, path) == 0) {
        if (profile_status_dirty)
            fputs("profile: status update recovered\n", stderr);
        profile_status_dirty = 0;
        return;
    }
    unlink(tmp);
failed:
    if (!profile_status_dirty)
        fputs("profile: status update failed; snapshot may be unavailable or stale\n", stderr);
    profile_status_dirty = 1;
    unlink(path);
}

static void profile_observe(uint16_t message, uint16_t port, const uint8_t *body,
                            uint16_t len, int nradios)
{
    unsigned phy = port >> 8, vap = port & 0xff;
    if (!len || phy >= MAX_RADIOS || (int)phy >= nradios) return;
    /* Do not clear evidence on an incomplete TLV envelope. */
    for (size_t p = 0; p < len;) {
        if (len - p < 4) return;
        size_t size = rd16(body + p + 2);
        if (size > len - p - 4) return;
        p += 4 + size;
    }
    int changed = 0;
    for (unsigned i = 0; i < PROFILE_FIELD_COUNT; ++i) {
        if (profile_fields[i].message != message) continue;
        struct profile_note next = {0};
        const uint8_t *value;
        uint16_t size;
        if (find_el(body, len, profile_fields[i].tlv, &value, &size)) {
            if (size != 4) next = (struct profile_note){size, PROFILE_LENGTH};
            else if (rd32(value) != profile_fields[i].default_value)
                next = (struct profile_note){rd32(value), PROFILE_NUMBER};
        }
        struct profile_note *last = &profile_last[phy][vap][i];
        if (last->kind == next.kind && last->sample == next.sample) continue;
        *last = next;
        if (next.kind != PROFILE_NONE) {
            fputs("profile: ", stderr);
            profile_line(stderr, port, i, next);
        }
        changed = 1;
    }
    if (changed || profile_status_dirty) profile_status_write();
}
