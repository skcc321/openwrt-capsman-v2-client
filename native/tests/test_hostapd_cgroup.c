/* A per-VAP hostapd must leave the supervisor's cgroup before exec.
 *
 * procd writes cgroup.kill for the service instance's cgroup whenever the
 * instance exits (crash, respawn, stop, restart).  A hostapd that stayed in
 * that cgroup dies with its capagent, so neither the SIGKILL recovery nor the
 * SIGUSR1 restart handoff can adopt it.  The production fork helper must
 * write "0" (the calling process) to the root cgroup.procs.
 *
 * Host test, no radio/cgroup/root needed: CAPAGENT_CGROUP_PROCS points to a
 * regular file standing in for the root cgroup.procs; a stand-in hostapd
 * script exits non-zero unless the file already says "0" at exec time, and a
 * fork() hook asserts the parent had not written it. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>
static const char *g_procs_probe;   /* file the fork hook inspects */
static pid_t fixture_fork(void);
#define fork fixture_fork
#define main capagent_main
#include "../capagent.c"
#undef main
#undef fork

/* The move must happen in the child: at fork() time the parent has not
 * touched the stand-in cgroup.procs (it is empty or absent). */
static pid_t fixture_fork(void)
{
    char c;
    FILE *f = g_procs_probe ? fopen(g_procs_probe, "r") : NULL;
    if (f) {
        assert(fread(&c, 1, 1, f) == 0);
        fclose(f);
    }
    return (fork)();
}

static void slurp(const char *path, char *buf, size_t len)
{
    FILE *f = fopen(path, "r");
    buf[0] = 0;
    if (!f) return;
    size_t n = fread(buf, 1, len - 1, f);
    buf[n] = 0;
    fclose(f);
}

static void run_child(const char *procs, int expect_moved, int *reaped_ok)
{
    char dir[] = "/tmp/cap-cg-XXXXXX";
    assert(mkdtemp(dir));
    char conf[128], pidf[128], logf[128];
    snprintf(conf, sizeof(conf), "%s/h.conf", dir);
    snprintf(pidf, sizeof(pidf), "%s/h.pid", dir);
    snprintf(logf, sizeof(logf), "%s/h.log", dir);
    /* Stand-in hostapd: exits 0 only when the move was already done at exec. */
    char fake[128];
    snprintf(fake, sizeof(fake), "%s/hostapd", dir);
    FILE *sf = fopen(fake, "w");
    assert(sf);
    fprintf(sf, "#!/bin/sh\n%s\n", expect_moved
            ? "[ \"$(cat \"$CAPAGENT_CGROUP_PROCS\")\" = 0 ]"
            : "[ ! -e \"$CAPAGENT_CGROUP_PROCS\" ]");
    fclose(sf);
    assert(chmod(fake, 0700) == 0);
    setenv("CAPAGENT_HOSTAPD", fake, 1);
    g_procs_probe = procs;
    if (procs) setenv("CAPAGENT_CGROUP_PROCS", procs, 1);
    else unsetenv("CAPAGENT_CGROUP_PROCS");
    struct hostapd_ctrl ctrl = { .dir = dir, .count = 0 };
    pid_t pid = vap_pervap_fork(conf, pidf, logf, &ctrl);
    assert(pid > 0);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    *reaped_ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    unlink(logf);
    unlink(fake);
    rmdir(dir);
}

int main(void)
{
    char dir[] = "/tmp/cap-cgprocs-XXXXXX";
    assert(mkdtemp(dir));
    char procs[128], buf[16];
    snprintf(procs, sizeof(procs), "%s/cgroup.procs", dir);
    int fd = open(procs, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    assert(fd >= 0);
    close(fd);

    /* cgroup2 present: the child asks to be moved to the root cgroup. */
    int ok = 0;
    run_child(procs, 1, &ok);
    slurp(procs, buf, sizeof(buf));
    assert(ok);
    if (strcmp(buf, "0") != 0) {
        fprintf(stderr, "FAIL: root cgroup.procs got \"%s\", want \"0\"\n", buf);
        return 1;
    }

    /* No cgroup2 (path absent): hostapd still starts, nothing is created. */
    unlink(procs);
    ok = 0;
    run_child(procs, 0, &ok);
    assert(ok);
    assert(access(procs, F_OK) != 0);
    rmdir(dir);
    puts("PASS: hostapd child leaves the service cgroup; absent cgroup2 is harmless");
    return 0;
}
