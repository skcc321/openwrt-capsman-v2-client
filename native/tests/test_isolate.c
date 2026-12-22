/* Pure host test: --isolate-ssid list parser and exact-SSID matching
 * (src/isolate.h).  No mbedTLS, radio or manager. */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "isolate.h"

static size_t tlv(uint8_t *b, unsigned t, const void *v, size_t l)
{
    b[0] = t >> 8; b[1] = t & 0xff; b[2] = l >> 8; b[3] = l & 0xff;
    memcpy(b + 4, v, l);
    return 4 + l;
}

static int body_iso(const char *ssid)
{
    uint8_t b[128];
    size_t n = tlv(b, 0x04, "\x01", 1);              /* unrelated TLV first */
    n += tlv(b + n, 0x03, ssid, strlen(ssid));
    n += tlv(b + n, 0x09, "\x00", 1);
    return vap_start_isolated(b, n);
}

int main(void)
{
    char long32[33], long33[34];
    memset(long32, 'a', 32); long32[32] = 0;
    memset(long33, 'a', 33); long33[33] = 0;

    /* default off: empty list isolates nothing */
    assert(g_iso_n == 0);
    assert(!vap_isolate_ssid((const uint8_t *)"guest", 5));
    assert(!body_iso("guest"));

    /* parser: reject the unusable, accept the rest */
    assert(vap_isolate_add(NULL) == -1);
    assert(vap_isolate_add("") == -1);
    assert(vap_isolate_add(long33) == -1);
    assert(vap_isolate_add("bad\nssid") == -1);
    assert(vap_isolate_add("bad\tssid") == -1);
    assert(vap_isolate_add("bad\x7f") == -1);
    assert(g_iso_n == 0);                            /* rejects add nothing */
    assert(vap_isolate_add("guest") == 0);
    assert(vap_isolate_add("IoT net") == 0);         /* spaces are legal */
    assert(vap_isolate_add(long32) == 0);            /* 32 bytes is the max */
    assert(vap_isolate_add("caf\xc3\xa9") == 0);     /* UTF-8 bytes */
    assert(g_iso_n == 4);

    /* exact byte match: no prefix, suffix, case folding or wildcard */
    assert(body_iso("guest"));
    assert(body_iso("IoT net"));
    assert(body_iso(long32));
    assert(body_iso("caf\xc3\xa9"));
    assert(!body_iso("guests"));
    assert(!body_iso("gues"));
    assert(!body_iso("Guest"));
    assert(!body_iso("IoT"));
    assert(!body_iso("main"));
    assert(!body_iso(""));
    assert(!vap_isolate_ssid(NULL, 5));

    /* a start body without an SSID, or a truncated one, is never isolated */
    {
        uint8_t b[16];
        size_t n = tlv(b, 0x04, "\x01", 1);
        assert(!vap_start_isolated(b, n));
        assert(!vap_start_isolated(b, 0));
        assert(!vap_start_isolated(NULL, 4));
        n = tlv(b, 0x03, "guest", 5);
        assert(vap_start_isolated(b, n));
        assert(!vap_start_isolated(b, n - 1));       /* truncated value */
    }

    /* the list is bounded */
    for (int i = g_iso_n; i < ISO_SSID_MAX; i++) {
        char s[8];
        snprintf(s, sizeof(s), "n%d", i);
        assert(vap_isolate_add(s) == 0);
    }
    assert(g_iso_n == ISO_SSID_MAX);
    assert(vap_isolate_add("one-too-many") == -1);
    assert(g_iso_n == ISO_SSID_MAX);

    puts("isolate: parser rejects bad values; exact-SSID match; default off");
    return 0;
}
