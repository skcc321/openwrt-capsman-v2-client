/* Offline regression: the TLS write path must survive a manager that reset the
 * TCP connection.  Writing with mbedtls_net_send() = write(2) to such a
 * connection raises SIGPIPE, whose default action ends the process without a
 * log line; the shipped BIO callback uses send(MSG_NOSIGNAL) and returns a
 * connection error instead, so the agent reaches its reconnect loop.  No
 * radio, manager or TLS needed: the TLS BIO callback of the shipped code is
 * driven over a real loopback TCP connection whose peer resets.
 *
 * This shows the mechanism can kill the binary.  It does not show that this
 * is what ended the agent in lab run 845 (its exit status was not recorded);
 * that remains a hypothesis until a supervised run records the exit signal. */
#define _GNU_SOURCE
#undef NDEBUG
#include <assert.h>
#define main capagent_main
#include "../capagent.c"
#undef main

/* Connected loopback pair; the server side is closed with SO_LINGER 0 = RST. */
static void reset_pair(mbedtls_net_context *cli)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET,
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof(a);
    assert(ls >= 0 && bind(ls, (void *)&a, sizeof(a)) == 0 && listen(ls, 1) == 0);
    assert(getsockname(ls, (void *)&a, &al) == 0);
    cli->fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(cli->fd >= 0 && connect(cli->fd, (void *)&a, sizeof(a)) == 0);
    int srv = accept(ls, NULL, NULL);
    assert(srv >= 0);
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    assert(setsockopt(srv, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    close(srv);
    close(ls);
    usleep(50000);
}

static int run_child(int fixed)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        mbedtls_net_context c;
        int r = 0;
        reset_pair(&c);
        /* The first write after the RST reports ECONNRESET; the next one is the
         * EPIPE that raises SIGPIPE (the agent keeps writing: echo, status). */
        for (int i = 0; i < 3; i++)
            r = fixed ? tls_write_stop(&c, (const unsigned char *)"x", 1)
                      : mbedtls_net_send(&c, (const unsigned char *)"x", 1);
        _exit(r == MBEDTLS_ERR_NET_CONN_RESET ? 0 : 3);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    return st;
}

int main(void)
{
    /* Control: the old path is killed by SIGPIPE on a reset connection. */
    int st = run_child(0);
    assert(WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE);
    /* Fixed path: a clean connection-reset error, process alive. */
    st = run_child(1);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    puts("tls peer reset: old path SIGPIPE reproduced, fixed path returns CONN_RESET: PASS");
    return 0;
}
