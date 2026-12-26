/* Regulatory country from the manager (0x500b TLV 0x004a) with the local
 * value as fallback.  Offline: production country.inc and the production
 * vap_set_regdomain(); the nl80211 sender is replaced, nothing touches the
 * host regdomain.  The 0x500b bodies are SYNTHETIC: TLV layout and the 0x4a
 * values come from the measured CHR 7.25.1 table (docs/REGULATORY-COUNTRY.md),
 * the other TLVs are placeholders.  No capture is committed. */
#define CC_STATUS_FILE "country-status.txt"
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#include <assert.h>

static int sent_n;
static char sent[16][3];
static int send_rc;

static int fake_send(const char *cc)
{
    assert(sent_n < 16);
    snprintf(sent[sent_n++], 3, "%s", cc);
    return send_rc;
}

static void reset(const char *local)
{
    memset(&g_cc, 0, sizeof(g_cc));
    g_vap_country = local;
    cc_reg_send = fake_send;
    sent_n = 0;
    send_rc = 0;
    g_cc_applied[0] = 0;
    g_cc_restored = 0;
    g_cc_seq = 0;
    unlink(CC_STATUS_FILE);
}

/* a new process: everything in memory is gone, the tmpfs status file stays */
static void restart(const char *local)
{
    memset(&g_cc, 0, sizeof(g_cc));
    g_vap_country = local;
    g_cc_applied[0] = 0;
    g_cc_restored = 0;
    g_cc_seq = 0;
    sent_n = 0;
}

/* synthetic 0x500b body: radio MAC, optional country, an unrelated TLV after it */
static uint16_t body500b(uint8_t *b, int with_cc, uint32_t num, int cc_len)
{
    size_t n = 0;
    uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x01}, v[4];
    n += put_el(b + n, 0x08, mac, 6);
    if (with_cc) {
        put32(v, num);
        n += put_el(b + n, 0x4a, v, (uint16_t)cc_len);
    }
    put32(v, 20);
    n += put_el(b + n, 0x61, v, 4);
    return (uint16_t)n;
}

static int note(int phy, uint32_t num)
{
    uint8_t b[64];
    uint16_t n = body500b(b, 1, num, 4);
    return cc_handle_provision(phy, MAX_RADIOS, b, n, NULL);
}

static int blocked(int phy, uint32_t freq)
{
    return cc_start_refusal(phy, freq, 0, 0) != NULL;
}

static int streq(const char *a, const char *b)
{
    return a && b && !strcmp(a, b);
}

static char *status_text(void)
{
    static char buf[2048];
    FILE *f = fopen(CC_STATUS_FILE, "r");
    size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    if (f) fclose(f);
    buf[n] = 0;
    return buf;
}

static void table_test(void)
{
    /* measured values, CHR 7.25.1 */
    assert(streq(cc_iso_to_alpha2(300), "GR"));
    assert(streq(cc_iso_to_alpha2(804), "UA"));
    assert(streq(cc_iso_to_alpha2(276), "DE"));
    assert(streq(cc_iso_to_alpha2(428), "LV"));
    assert(streq(cc_iso_to_alpha2(840), "US"));
    assert(streq(cc_iso_to_alpha2(4), "AF"));      /* first */
    assert(streq(cc_iso_to_alpha2(894), "ZM"));    /* last */
    assert(!cc_iso_to_alpha2(0) && !cc_iso_to_alpha2(1) && !cc_iso_to_alpha2(9999));
    assert(!cc_iso_to_alpha2(0x10000 + 804));      /* must not truncate to 16 bits */
    size_t n = sizeof(cc_iso_table) / sizeof(cc_iso_table[0]);
    assert(n == 249);
    for (size_t i = 0; i < n; i++) {
        assert(cc_iso_table[i].cc[0] >= 'A' && cc_iso_table[i].cc[0] <= 'Z');
        assert(cc_iso_table[i].cc[1] >= 'A' && cc_iso_table[i].cc[1] <= 'Z');
        assert(i == 0 || cc_iso_table[i - 1].num < cc_iso_table[i].num);
    }
    puts("country table: PASS");
}

static void decode_test(void)
{
    static const struct { uint32_t num; const char *cc; } t[] = {
        {300, "GR"}, {804, "UA"}, {276, "DE"}, {428, "LV"}, {840, "US"}};
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        reset(NULL);
        assert(note(0, t[i].num) == CC_NOTE_OK);
        assert(streq(cc_for_radio(0), t[i].cc));
        assert(streq(cc_source(0), "manager"));
        assert(streq(cc_global(), t[i].cc));
        assert(sent_n == 1 && streq(sent[0], t[i].cc));    /* applied from the 0x500b */
    }
    puts("decode GR/UA/DE/LV/US from 0x500b: PASS");
}

static void no_tlv_test(void)
{
    uint8_t b[64];
    reset(NULL);
    assert(cc_note_provision(0, b, body500b(b, 0, 0, 0)) == CC_NOTE_NONE);
    assert(!cc_for_radio(0) && !sent_n);
    reset("UA");
    assert(cc_note_provision(0, b, body500b(b, 0, 0, 0)) == CC_NOTE_NONE);
    assert(streq(cc_for_radio(0), "UA") && streq(cc_source(0), "local"));
    /* a 0x4a that is not a u32 is malformed: fail closed, never reinterpreted */
    assert(cc_note_provision(0, b, body500b(b, 1, 804, 2)) == CC_NOTE_UNKNOWN);
    assert(!cc_for_radio(0) && streq(cc_source(0), "none"));
    puts("missing / malformed 0x4a: PASS");
}

static void unknown_test(void)
{
    reset("UA");                       /* a local value must NOT rescue an unknown manager code */
    assert(note(0, 9999) == CC_NOTE_UNKNOWN);
    assert(!cc_for_radio(0) && streq(cc_source(0), "none"));
    assert(!sent_n);                   /* kernel domain untouched */
    /* the local value must not be requested globally behind an unreadable manager code */
    assert(!cc_global() && vap_set_regdomain(0) == 0 && !sent_n);
    assert(blocked(0, 5180) && blocked(0, 5955) && !blocked(0, 2412));
    assert(strstr(status_text(), "radio0 manager=unknown(9999)"));
    /* a later valid value recovers the radio */
    assert(note(0, 804) == CC_NOTE_OK && streq(cc_for_radio(0), "UA"));
    assert(!blocked(0, 5180));
    puts("unknown manager code fails closed per radio: PASS");
}

static void per_radio_test(void)
{
    reset("UA");
    assert(note(0, 804) == CC_NOTE_OK);        /* radio0 UA, same as local: one request */
    assert(note(1, 276) == CC_NOTE_OK);        /* radio1 uses another profile */
    assert(streq(cc_for_radio(0), "UA") && streq(cc_for_radio(1), "DE"));
    assert(streq(cc_global(), "DE"));          /* kernel domain is global: latest manager value */
    assert(sent_n == 2 && streq(sent[0], "UA") && streq(sent[1], "DE"));
    assert(strstr(status_text(), "radio0 manager=UA") && strstr(status_text(), "radio1 manager=DE"));
    assert(strstr(status_text(), "conflict"));  /* radios disagree: said in the status */
    assert(note(1, 804) == CC_NOTE_OK);        /* radios agree again */
    assert(!strstr(status_text(), "conflict"));
    puts("per-radio profiles: PASS");
}

static void runtime_change_test(void)
{
    reset("UA");
    note(0, 804);
    assert(sent_n == 1);
    note(0, 804);                               /* every 0x500b repeats the value */
    assert(sent_n == 1);                        /* no repeat request */
    assert(note(0, 428) == CC_NOTE_OK);         /* profile changed to Latvia */
    assert(sent_n == 2 && streq(sent[1], "LV") && streq(cc_for_radio(0), "LV"));
    assert(note(0, 804) == CC_NOTE_OK);         /* and back */
    assert(sent_n == 3 && streq(sent[2], "UA") && streq(cc_for_radio(0), "UA"));
    puts("runtime change and back: PASS");
}

static void precedence_test(void)
{
    reset("GR");                                /* local differs from the manager */
    assert(streq(cc_for_radio(0), "GR") && streq(cc_source(0), "local"));
    note(0, 804);
    assert(streq(cc_for_radio(0), "UA") && streq(cc_source(0), "manager"));
    assert(streq(sent[0], "UA"));
    assert(strstr(status_text(), "radio0 manager=UA local=GR effective=UA source=manager MISMATCH"));
    reset("UA");                                /* equal: no mismatch marker */
    note(0, 804);
    assert(!strstr(status_text(), "MISMATCH"));
    puts("manager wins over local, mismatch reported: PASS");
}

static void no_source_test(void)
{
    reset(NULL);
    assert(!cc_for_radio(0) && !cc_global() && streq(cc_source(0), "none"));
    assert(vap_set_regdomain(0) == 0 && !sent_n);     /* nothing is invented */
    assert(blocked(0, 5180) && blocked(0, 5745) && blocked(0, 5955));
    assert(!blocked(0, 2412));                /* 2.4 GHz is not gated: stated limit */
    reset("");
    assert(!cc_for_radio(0) && blocked(0, 5180));
    puts("no source fails closed (5/6 GHz START and HE): PASS");
}

static void fallback_test(void)
{
    reset("UA");                                /* cold start / offline: no manager value */
    assert(streq(cc_for_radio(0), "UA") && streq(cc_global(), "UA"));
    assert(vap_set_regdomain(1) == 0 && sent_n == 1 && streq(sent[0], "UA"));
    assert(vap_set_regdomain(0) == 0 && sent_n == 1);   /* once */
    assert(!blocked(0, 5180));
    assert(strstr(status_text(), "radio0 manager=none local=UA effective=UA source=local"));
    /* the manager value then replaces the fallback and is applied */
    note(0, 428);
    assert(sent_n == 2 && streq(sent[1], "LV"));
    puts("local fallback (offline / cold start): PASS");
}

static void send_failure_test(void)
{
    reset("UA");
    send_rc = -EPERM;
    assert(vap_set_regdomain(1) == -EPERM);    /* early failure is not remembered ... */
    send_rc = 0;
    assert(vap_set_regdomain(0) == 0 && sent_n == 2);   /* ... the provisioning-time call retries */
    assert(vap_set_regdomain(0) == 0 && sent_n == 2);
    puts("failed early request retries: PASS");
}

static void repeat_test(void)
{
    reset("UA");
    note(0, 804);
    note(1, 276);                               /* newest change: DE */
    assert(sent_n == 2 && streq(cc_global(), "DE"));
    note(0, 804);                               /* unchanged repeats of radio0 ... */
    note(0, 804);
    assert(sent_n == 2 && streq(cc_global(), "DE"));   /* ... do not flip the domain back */
    puts("repeated 0x500b does not flap the global domain: PASS");
}

static void requested_flag_test(void)
{
    uint8_t b[64];
    int req = -1;
    uint16_t n;
    reset("UA");
    n = body500b(b, 1, 804, 4);
    assert(cc_handle_provision(0, 2, b, n, &req) == CC_NOTE_OK && req == 1);  /* new request */
    assert(cc_handle_provision(0, 2, b, n, &req) == CC_NOTE_OK && req == 0);  /* repeat */
    n = body500b(b, 1, 428, 4);
    assert(cc_handle_provision(0, 2, b, n, &req) == CC_NOTE_OK && req == 1);  /* change */
    n = body500b(b, 1, 9999, 4);
    assert(cc_handle_provision(1, 2, b, n, &req) == CC_NOTE_UNKNOWN && req == 0);
    puts("one wait per new request: PASS");
}

static void legacy_and_range_test(void)
{
    uint8_t b[64];
    uint16_t n = body500b(b, 1, 804, 4);
    int req = -1;
    reset(NULL);
    /* netifd owns the BSSes: the value is recorded and reported, the kernel is not asked */
    g_wl_legacy = 1;
    assert(cc_handle_provision(0, 2, b, n, &req) == CC_NOTE_OK && req == 0);
    assert(!sent_n && streq(cc_for_radio(0), "UA") && streq(cc_source(0), "manager"));
    assert(vap_set_regdomain(1) == 0 && !sent_n);       /* nor on the next join */
    g_wl_legacy = 0;
    /* a radio the agent does not advertise is ignored */
    reset(NULL);
    assert(cc_handle_provision(3, 2, b, n, &req) == CC_NOTE_NONE && !sent_n);
    assert(!cc_for_radio(3) && !cc_for_radio(0));
    assert(cc_handle_provision(-1, 2, b, n, &req) == CC_NOTE_NONE);
    puts("legacy mode records without requesting; unknown radio ignored: PASS");
}

static void start_refusal_test(void)
{
    uint8_t b[64];
    reset("UA");
    /* 2.4 GHz is never gated, 5/6 GHz and "no channel" are */
    assert(!cc_start_refusal(0, 2412, 1, 0));
    /* radio0 unreadable, radio1 has no manager value yet: nothing is requested for radio1's
     * local value, so its 5/6 GHz START is refused (not silently allowed) */
    cc_handle_provision(0, 2, b, body500b(b, 1, 9999, 4), NULL);
    assert(!cc_global() && vap_set_regdomain(0) == 0 && !sent_n);
    assert(strstr(cc_start_refusal(1, 5745, 1, 0), "not the one requested"));
    assert(!cc_start_refusal(1, 2412, 1, 0));
    /* radios disagree: only the radio whose country the kernel was asked for may start */
    reset("UA");
    note(0, 804);
    note(1, 276);
    assert(streq(g_cc_applied, "DE"));
    assert(cc_start_refusal(0, 5745, 1, 0) && !cc_start_refusal(1, 5745, 1, 0));
    /* a failed request refuses 5/6 GHz but not 2.4 GHz */
    assert(strstr(cc_start_refusal(1, 5745, 1, -EPERM), "request failed"));
    assert(!cc_start_refusal(1, 2412, 1, -EPERM));
    /* no channel known: gated like 5 GHz when the radio has no country, open when it has one */
    reset(NULL);
    assert(cc_start_refusal(0, 0, 0, 0));
    note(0, 804);
    assert(!cc_start_refusal(0, 0, 1, 0));
    /* the wide path does not ask the kernel itself: only the country must be known */
    reset("UA");
    assert(!cc_start_refusal(0, 5180, 0, 0));
    note(0, 9999);
    assert(cc_start_refusal(0, 5180, 0, 0));
    puts("START refusal (unreadable code elsewhere, conflict, failed request, no channel): PASS");
}

static void session_start_test(void)
{
    /* cold start, the manager is not reachable (and never was): the local value is requested
     * and the status file exists, so `iw reg get` shows the fallback with no CHR */
    reset("UA");
    cc_session_start();
    assert(sent_n == 1 && streq(sent[0], "UA"));
    assert(strstr(status_text(), "global=UA requested=UA"));
    assert(strstr(status_text(), "radio0 manager=none local=UA effective=UA source=local"));
    cc_session_start();                         /* every attempt: no second request */
    assert(sent_n == 1);
    /* a failed request is not cached: the next attempt sends again, exactly once */
    reset("UA");
    send_rc = -EPERM;
    cc_session_start();
    assert(sent_n == 1 && !g_cc_applied[0]);
    send_rc = 0;
    cc_session_start();
    cc_session_start();
    assert(sent_n == 2 && streq(g_cc_applied, "UA"));
    /* a manager value kept from an earlier session is what the next attempt keeps requesting */
    note(0, 428);
    assert(sent_n == 3 && streq(sent[2], "LV"));
    cc_session_start();
    assert(sent_n == 3);
    /* no source: nothing requested, but the status file says so */
    reset(NULL);
    cc_session_start();
    assert(!sent_n && strstr(status_text(), "global=none requested=none"));
    /* netifd owns the BSSes: read-only */
    reset("UA");
    g_wl_legacy = 1;
    cc_session_start();
    assert(!sent_n && strstr(status_text(), "radio0 manager=none local=UA"));
    g_wl_legacy = 0;
    puts("session start requests the local fallback (offline cold start): PASS");
}

static void restart_test(void)
{
    /* SIGKILL / crash: the manager country was only in memory, so the restart used the local value
     * (or none) until the next 0x500b: AX rows (and D1 wide readopt) depended on it. The last\n     * manager value is now read back from the tmpfs status file, and the next 0x500b still wins. */
    reset(NULL);
    note(0, 276); note(1, 276);                 /* manager: DE, no local value at all */
    restart(NULL);
    cc_session_start();
    assert(streq(cc_for_radio(0), "DE") && streq(cc_for_radio(1), "DE"));
    assert(sent_n == 1 && streq(sent[0], "DE"));
    assert(!blocked(0, 5180));
    /* local differs from the manager: the restart must not move the kernel to the local value */
    reset("UA");
    note(0, 276);
    sent_n = 0;
    restart("UA");
    cc_session_start();
    assert(streq(cc_for_radio(0), "DE") && sent_n == 1 && streq(sent[0], "DE"));
    assert(strstr(status_text(), "radio0 manager=DE local=UA effective=DE source=manager MISMATCH"));
    /* the first 0x500b of the new process replaces the restored value */
    note(0, 804);
    assert(streq(cc_for_radio(0), "UA"));
    /* restored once per process, not on every connection attempt */
    cc_session_start();
    assert(streq(cc_for_radio(0), "UA"));
    /* two radios, different countries: the most recently changed one stays global */
    reset(NULL);
    note(1, 804); note(0, 276);                 /* radio0 DE is the newest: file order alone says UA */
    restart(NULL);
    cc_session_start();
    assert(streq(cc_for_radio(0), "DE") && streq(cc_for_radio(1), "UA") && streq(sent[0], "DE"));
    /* an unreadable manager code is not restored as a country; garbage in the file is ignored */
    reset("UA");
    note(0, 9999);
    restart("UA");
    cc_session_start();
    assert(!cc_for_radio(0));
    FILE *f = fopen(CC_STATUS_FILE, "w");
    fputs("global=XX requested=XX\nradio0 manager=d3 local=UA effective=d3 source=manager\nradio9 manager=DE x\n", f);
    fclose(f);
    restart("UA");
    cc_session_start();
    assert(streq(cc_for_radio(0), "UA") && streq(cc_source(0), "local"));
    /* no status file (reboot clears tmpfs): a cold start, local value only */
    reset("UA");
    cc_session_start();
    assert(streq(cc_source(0), "local"));
    puts("restart keeps the last manager country (status file in tmpfs): PASS");
}

int main(void)
{
    table_test();
    decode_test();
    no_tlv_test();
    unknown_test();
    per_radio_test();
    runtime_change_test();
    precedence_test();
    no_source_test();
    fallback_test();
    send_failure_test();
    repeat_test();
    requested_flag_test();
    legacy_and_range_test();
    start_refusal_test();
    session_start_test();
    restart_test();
    unlink(CC_STATUS_FILE);
    puts("ALL country tests: PASS");
    return 0;
}
