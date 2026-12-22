/* isolate.h - local operator policy: per exact SSID ap_isolate=1.
 *
 * Not CHR parity: RouterOS 7.25.1 does not provision same-BSS client
 * isolation on this path, so a CAP operator can opt in per exact SSID
 * (--isolate-ssid, ISOLATE_SSIDS in capagent.conf).  Default off: with an
 * empty list every BSS renders ap_isolate=0.  Exact byte match, no wildcard;
 * every BSS that carries a listed SSID is isolated, on every band.
 *
 * Self-contained (no mbedTLS, no nl80211) so it has a pure host test.
 */
#ifndef CAPAGENT_ISOLATE_H
#define CAPAGENT_ISOLATE_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define ISO_SSID_MAX 16
static char g_iso_ssid[ISO_SSID_MAX][33];
static size_t g_iso_len[ISO_SSID_MAX];
static int g_iso_n;

/* Add one --isolate-ssid value.  0 = ok, -1 = rejected: empty, longer than
 * 32 bytes, contains a control character, or the list is full. */
static int vap_isolate_add(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n == 0 || n > 32 || g_iso_n >= ISO_SSID_MAX) return -1;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f) return -1;
    memcpy(g_iso_ssid[g_iso_n], s, n + 1);
    g_iso_len[g_iso_n++] = n;
    return 0;
}

/* Is this exact SSID (not NUL-terminated) in the list? */
static int vap_isolate_ssid(const uint8_t *ssid, size_t sl)
{
    if (!ssid || !sl) return 0;
    for (int i = 0; i < g_iso_n; i++)
        if (g_iso_len[i] == sl && !memcmp(g_iso_ssid[i], ssid, sl)) return 1;
    return 0;
}

/* Effective ap_isolate for a 0x6016 start body (TLV 0x03 is the SSID). */
static int vap_start_isolated(const uint8_t *b, size_t n)
{
    size_t i = 0;
    if (!g_iso_n || !b) return 0;
    while (i + 4 <= n) {
        unsigned t = (unsigned)((b[i] << 8) | b[i + 1]);
        size_t l = (size_t)((b[i + 2] << 8) | b[i + 3]);
        if (i + 4 + l > n) break;
        if (t == 0x03) return vap_isolate_ssid(b + i + 4, l);
        i += 4 + l;
    }
    return 0;
}

#endif
