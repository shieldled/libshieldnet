/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* A device program (SN_PROGRAM, examples/led_device.c or host/sn_host.c) whose
 * device locks cannot be created: it must exit with an error, without having
 * printed that it listens. POSIX only. */
#define main program_main
#include SN_PROGRAM
#undef main

#include "os_fail.h"

#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

/* Runs the program in a child; returns its wait status and what it printed,
 * killing it once it prints or after 5 s. */
static int run(int mutex, int signal, char out[256]) {
    static char *args_led[] = { "led_device", "-same-host", "127.0.0.1", "0", "0102030405060708", NULL };
    static char *args_host[] = { "sn_host", "0", "0102030405060708", NULL };
    int led = strstr(SN_PROGRAM, "led_device") != NULL, p[2], status = 0;
    char **args = led ? args_led : args_host;
    fflush(stdout);
    if (pipe(p) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        struct rlimit none = { 0, 0 };
        setrlimit(RLIMIT_CORE, &none);
#ifdef __linux__
        prctl(PR_SET_DUMPABLE, 0);
#endif
        dup2(p[1], 1);
        close(p[0]); close(p[1]);
        os_fail_mutex = mutex; os_fail_signal = signal;
        int rc = program_main(led ? 5 : 3, args);
        fflush(stdout);
        _exit(rc);
    }
    close(p[1]);
    struct pollfd f = { .fd = p[0], .events = POLLIN };
    ssize_t n = poll(&f, 1, 5000) > 0 ? read(p[0], out, 255) : 0;
    out[n > 0 ? n : 0] = '\0';
    close(p[0]);
    if (n != 0) kill(pid, SIGKILL); /* it is serving */
    for (int i = 0; i < 50 && waitpid(pid, &status, WNOHANG) == 0; i++) {
        struct timespec ts = { 0, 100000000 };
        nanosleep(&ts, NULL);
        if (i == 49) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    }
    return status;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0); /* before any output, for the child too */
    char path[] = "/tmp/sn_locks_psk.XXXXXX", out[256];
    int fd = mkstemp(path);
    for (int i = 0; i < 64; i++) if (write(fd, "1", 1) != 1) return 1;
    close(fd);
    setenv("SHIELDNET_PSK_FILE", path, 1);

    int st = run(1, 0, out);
    printf("     (status %#x, output \"%s\")\n", (unsigned)st, out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1 && out[0] == '\0', "17.1 no mutex: the program refuses to start");
    st = run(0, 1, out);
    printf("     (status %#x, output \"%s\")\n", (unsigned)st, out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1 && out[0] == '\0', "17.1 no signal: the program refuses to start");
    st = run(0, 0, out);
    CHECK(strstr(out, "127.0.0.1:") != NULL || strncmp(out, "PORT ", 5) == 0,
          "17.1 with both created the program listens");
    unlink(path);
    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    return 0;
}
