/* F1 transport: the REAL cap_hostapd_query / kp_hostapd_sta / key_plane_sta_mfp
 * against a fake datagram hostapd that answers `STA <mac>` with hostapd's real
 * multi-line reply.  Regression for the reply being cut at the first newline
 * (then rsn_hostapd_sta_state() could only ever say "n/a").  Also proves an
 * answer from a process other than the owned hostapd is refused. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#define main capagent_main
#include "../capagent.c"
#undef main

static const uint8_t STA[6] = { 2, 0, 0, 0, 0, 1 };
static int n_set, n_clear;
static int f_set(int ifindex, const uint8_t mac[6]) { (void)ifindex; (void)mac; n_set++; return 0; }
static int f_clear(int ifindex, const uint8_t mac[6]) { (void)ifindex; (void)mac; n_clear++; return 0; }

static pid_t g_owned;
static pid_t owned_pid(const char *ifname) { (void)ifname; return g_owned; }

/* fake hostapd: answer every datagram with `reply` until killed */
static pid_t serve(const char *dir, const char *ifname, const char *reply)
{
    char path[108];
    struct sockaddr_un sa;
    int fd;
    snprintf(path, sizeof(path), "%s/%s", dir, ifname);
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    assert(fd >= 0);
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    unlink(path);
    assert(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    pid_t p = fork();
    assert(p >= 0);
    if (p == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);        /* never outlive a failed assert */
        for (;;) {
            char buf[128];
            struct sockaddr_un from;
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
            if (n < 0) _exit(1);
            sendto(fd, reply, strlen(reply), 0, (struct sockaddr *)&from, fl);
        }
    }
    close(fd);
    return p;
}

static void reap(pid_t p) { kill(p, SIGKILL); waitpid(p, NULL, 0); }

int main(void)
{
    char dir[] = "/tmp/kpsta.XXXXXX", reply[1024];
    struct cfg c;
    struct vap vp;
    int lo = (int)if_nametoindex("lo");

    assert(lo > 0 && mkdtemp(dir));
    memset(&c, 0, sizeof(c));
    c.ext_ctrl_dir = dir;
    memset(&vp, 0, sizeof(vp));
    vp.used = 1; vp.mfp = 1; vp.mfpr = 0;
    snprintf(vp.ifname, sizeof(vp.ifname), "lo");
    vp.ifindex = lo;
    g_kp.sta_mfp = f_set;
    g_kp.sta_mfp_clear = f_clear;
    g_kp_hostapd_pid = owned_pid;
    rsn_sta_pmf_reset();

    /* 1. MFP station: the whole multi-line reply reaches the parser */
    g_owned = serve(dir, "lo", "02:00:00:00:00:01\nflags=[AUTH][ASSOC][AUTHORIZED][WMM][MFP]\naid=1\n");
    reply[0] = 0;
    assert(g_kp.hostapd_sta == kp_hostapd_sta);       /* production op, not a fake */
    assert(g_kp.hostapd_sta(&c, "lo", STA, reply, sizeof(reply)) == 0);
    assert(strstr(reply, "flags=[AUTH]"));
    assert(rsn_hostapd_sta_state(reply) == RSN_HAPD_MFP);
    /* B1: a hostapd [MFP] is no evidence (the patched external-SAE wpad sets it
     * for every station): with no AssocReq seen, nothing is set or cleared */
    n_set = n_clear = 0;
    assert(key_plane_sta_mfp(&c, &vp, lo, 1, STA) == 0 && n_set == 0 && n_clear == 0);
    reap(g_owned);

    /* 2. non-MFP station: hostapd's answer (whole reply parsed) is negative
     * evidence -> flag not set and a stale one cleared */
    g_owned = serve(dir, "lo", "02:00:00:00:00:01\nflags=[AUTH][ASSOC][AUTHORIZED][WMM]\naid=1\n");
    n_set = n_clear = 0;
    assert(key_plane_sta_mfp(&c, &vp, lo, 1, STA) == 0 && n_set == 0 && n_clear == 1);
    reap(g_owned);

    /* 3. the answer comes from a process that is not the owned hostapd */
    g_owned = serve(dir, "lo", "02:00:00:00:00:01\nflags=[AUTH][ASSOC][AUTHORIZED][MFP]\n");
    pid_t other = g_owned;
    g_owned = getpid();                               /* "owned" pid != sender */
    assert(g_kp.hostapd_sta(&c, "lo", STA, reply, sizeof(reply)) < 0);
    n_set = 0;
    assert(key_plane_sta_mfp(&c, &vp, lo, 1, STA) == 0 && n_set == 0);
    reap(other);

    /* 4. no owned hostapd at all: no query, no evidence */
    g_owned = 0;
    assert(g_kp.hostapd_sta(&c, "lo", STA, reply, sizeof(reply)) < 0);

    /* 5. the production owner lookup refuses an unknown / foreign BSS */
    memset(g_own, 0, sizeof(g_own));
    assert(kp_owned_hostapd_pid_real("lo") == 0);

    unlink(dir);
    {
        char p[128]; snprintf(p, sizeof(p), "%s/lo", dir); unlink(p);
    }
    rmdir(dir);
    printf("ok: hostapd STA transport (real cap_hostapd_query)\n");
    return 0;
}
