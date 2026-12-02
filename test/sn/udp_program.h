/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* A device program run in a child process, and clients of it over loopback UDP.
 * Include it after the program's own .c file, whose main it calls. POSIX only. */
#ifndef UDP_PROGRAM_H
#define UDP_PROGRAM_H

#include "shieldnet/sn_client.h"
#include "shieldnet/sn_source.h"
#include "shieldnet_os.h"
#include "ikcp.h"

#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

#define UP_ID_HEX "0102030405060708"
static const uint8_t UP_ID[8] = {1,2,3,4,5,6,7,8};
static pid_t up_pid;
static uint16_t up_port;

/* Runs program_main(argc, argv) in a child, with a PSK of 32 octets 0x11 in a
 * file, and takes its port from the first line it prints, within 10 s. 0, or -1;
 * up_stop stops the child either way. */
static int up_start(int (*program)(int, char **), int argc, char **argv) {
    char path[] = "/tmp/sn_program_psk.XXXXXX", line[128] = "";
    int p[2], fd = mkstemp(path);
    for (int i = 0; i < 64; i++) if (write(fd, "1", 1) != 1) return -1;
    close(fd);
    setenv("SHIELDNET_PSK_FILE", path, 1);
    setvbuf(stdout, NULL, _IOLBF, 0); /* before any output, for the child too */
    if (pipe(p) != 0 || (up_pid = fork()) < 0) return -1;
    if (up_pid == 0) {
        struct rlimit none = { 0, 0 };
        setrlimit(RLIMIT_CORE, &none);
#ifdef __linux__
        prctl(PR_SET_DUMPABLE, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL); /* a test that is killed takes it along */
#endif
        dup2(p[1], 1);
        close(p[0]); close(p[1]);
        _exit(program(argc, argv));
    }
    close(p[1]); /* p[0] stays open: the program goes on printing */
    struct pollfd f = { .fd = p[0], .events = POLLIN };
    for (size_t n = 0; n < sizeof line - 1 && poll(&f, 1, 10000) > 0 &&
                       read(p[0], line + n, 1) == 1 && line[n] != '\n'; n++) {}
    unlink(path);
    const char *port = strrchr(line, strncmp(line, "PORT ", 5) == 0 ? ' ' : ':');
    up_port = (uint16_t)(port ? atoi(port + 1) : 0);
    return up_port != 0 ? 0 : -1;
}

/* Whether the program is still running; then it is stopped. */
static int up_stop(void) {
    if (up_pid <= 0) return 0;
    int st = 0, running = waitpid(up_pid, &st, WNOHANG) == 0;
    if (running) { kill(up_pid, SIGKILL); waitpid(up_pid, &st, 0); }
    else printf("     (the program ended, status %#x)\n", (unsigned)st);
    return running;
}

typedef struct {
    int fd;
    int n;                /* messages received: app messages, or raw octets */
    uint32_t type;        /* the last app message */
    size_t len;
    uint8_t body[16384];  /* its body; the octets received in raw mode */
    uint8_t carry[32768], rawb[16384], dec[16384], decomp[16384], enc[16384];
    uint8_t comp[SN_CLIENT_COMPRESS_BUF_MIN];
    sn_client c;
} up_client;

static void up_send(void *x, const uint8_t *d, size_t l) {
    (void)!send(((up_client *)x)->fd, d, l, 0);
}
static void up_on_app(void *x, uint32_t type, const uint8_t *b, size_t l) {
    up_client *u = x;
    u->n++; u->type = type; u->len = l;
    if (l <= sizeof u->body) memcpy(u->body, b, l);
}
static void up_on_msg(void *x, const uint8_t *b, size_t l) {
    up_client *u = x;
    if ((size_t)u->n + l <= sizeof u->body) { memcpy(u->body + u->n, b, l); u->n += (int)l; }
}

/* Runs the client for ms, or until it has received n (0: no limit). */
static void up_run(up_client *u, unsigned ms, int n) {
    uint32_t s = shieldnet_os_now_ms();
    while (shieldnet_os_now_ms() - s < ms && (n == 0 || u->n < n)) {
        struct pollfd p = { u->fd, POLLIN, 0 };
        if (poll(&p, 1, 5) > 0) {
            uint8_t b[2048];
            ssize_t l = recv(u->fd, b, sizeof b, 0);
            if (l > 0) sn_client_input(&u->c, b, (size_t)l, shieldnet_os_now_ms());
        }
        sn_client_tick(&u->c, shieldnet_os_now_ms());
    }
}

/* A client that takes control, with an app message (kind, body) or raw octets.
 * Returns whether it was admitted. */
static int up_open(up_client *u, int app, uint8_t kind, const char *body) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(up_port) }, me;
    socklen_t ml = sizeof me;
    memset(u, 0, sizeof *u);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    u->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (connect(u->fd, (struct sockaddr *)&to, sizeof to) != 0 ||
        getsockname(u->fd, (struct sockaddr *)&me, &ml) != 0) return 0;
    sn_client_config cf;
    memset(&cf, 0, sizeof cf);
    memset(cf.psk, 0x11, 32);
    memcpy(cf.device_id, UP_ID, 8);
    uint8_t a16[16] = {0};
    a16[10] = a16[11] = 0xff;
    memcpy(a16 + 12, &me.sin_addr, 4);
    sn_canonical_source(a16, ntohs(me.sin_port), cf.own_source);
    sn_client_init(&u->c, &cf);
    sn_client_set_send(&u->c, up_send, u);
    if (app) {
        sn_client_set_app_buffers(&u->c, u->carry, sizeof u->carry, u->rawb, sizeof u->rawb,
                                  u->dec, sizeof u->dec, u->decomp, sizeof u->decomp,
                                  u->enc, sizeof u->enc);
        sn_client_set_compress_buffer(&u->c, u->comp, sizeof u->comp);
        sn_client_set_on_app(&u->c, up_on_app, u);
        sn_client_take_control_app(&u->c, kind, (const uint8_t *)body, strlen(body),
                                   shieldnet_os_now_ms());
    } else {
        sn_client_set_on_msg(&u->c, up_on_msg, u);
        sn_client_take_control(&u->c, (const uint8_t *)body, strlen(body), shieldnet_os_now_ms());
    }
    for (int i = 0; i < 1000 && sn_client_get_state(&u->c) != SN_CLIENT_ESTABLISHED; i++)
        up_run(u, 5, 0);
    return sn_client_get_state(&u->c) == SN_CLIENT_ESTABLISHED;
}

static void up_close(up_client *u) {
    sn_client_free(&u->c);
    close(u->fd);
}

#endif
