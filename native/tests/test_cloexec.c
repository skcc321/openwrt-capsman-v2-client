/* Long-lived sockets must not leak into the hostapds capagent spawns.
 *
 * hostapd now outlives capagent (it leaves the procd cgroup), so any
 * descriptor it inherits stays open for as long as the daemon runs: the
 * nl80211 sockets, the AF_PACKET datapath sockets and the data channel.
 * Host test: socket() is wrapped; the long-lived openers are driven and
 * every descriptor they create must carry SOCK_CLOEXEC.  A source scan
 * additionally rejects any socket() call in src/ without it. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_calls, g_missing;
static int fixture_socket(int domain, int type, int protocol)
{
    g_calls++;
    if (!(type & SOCK_CLOEXEC)) g_missing++;
    return (socket)(domain, type, protocol);
}
#define socket fixture_socket
#define main capagent_unused_main
#include "../capagent.c"
#undef main
#undef socket

static void expect(const char *what, int calls_before)
{
    if (g_calls == calls_before) {
        printf("SKIP %s: no socket opened\n", what);
        return;
    }
    if (g_missing) {
        fprintf(stderr, "FAIL: %s opened a socket without SOCK_CLOEXEC\n", what);
        exit(1);
    }
}

int main(void)
{
    int before = g_calls, fd;

    fd = nl_open_socket();
    expect("nl_open_socket", before);
    assert(g_calls > before);
    if (fd >= 0) {
        assert(fcntl(fd, F_GETFD) & FD_CLOEXEC);
        close(fd);
    }

    before = g_calls;
    struct dc_ctx d;
    memset(&d, 0, sizeof(d));
    d.fd = -1;
    if (dc_open(&d, 0) == 0) {
        assert(fcntl(d.fd, F_GETFD) & FD_CLOEXEC);
        close(d.fd);
    }
    expect("dc_open", before);

    before = g_calls;
    (void)dp_add_fd(1, NULL);                 /* AF_PACKET, may lack CAP_NET_RAW */
    expect("dp_add_fd", before);
    if (g_ndp > 0) assert(fcntl(g_dp[0].fd, F_GETFD) & FD_CLOEXEC);

    before = g_calls;
    uint8_t frame[64] = {0};
    (void)l2_send(1, frame, sizeof(frame));
    expect("l2_send", before);

    /* every socket() in the sources, long-lived or not */
    const char *srcs[] = {"nl80211", "datachan", "datapath", "discovery",
                          "mgmt", "vap", "util", "lab", "mlme", "service_stop"};
    for (size_t i = 0; i < sizeof(srcs) / sizeof(srcs[0]); i++) {
        char path[96], line[512];
        snprintf(path, sizeof(path), "src/%s.inc", srcs[i]);
        FILE *f = (fopen)(path, "r");
        assert(f);
        for (int n = 1; fgets(line, sizeof(line), f); n++) {
            char *p = strstr(line, " socket(");
            if (!p && !strncmp(line, "socket(", 7)) p = line;
            if (p && !strstr(line, "SOCK_CLOEXEC")) {
                fprintf(stderr, "FAIL: %s:%d socket() without SOCK_CLOEXEC\n", path, n);
                return 1;
            }
        }
        fclose(f);
    }
    puts("long-lived sockets are close-on-exec: PASS");
    return 0;
}
