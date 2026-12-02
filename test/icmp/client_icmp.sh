#!/bin/sh
# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# A client program and ICMP errors, and the device's socket. Registered with ctest by
# examples/CMakeLists.txt and host/CMakeLists.txt; runnable by hand too:
#
#   sh test/icmp/client_icmp.sh led <led_device_icmp> <led_client_icmp>
#   sh test/icmp/client_icmp.sh sn  <sn_host_icmp>    <sn_client_host_icmp>
#
# The clients are built behind icmp_shim.h, which counts their poll() and send
# calls and can make a send meet a pending ICMP error. Checks that a client
# whose sends all meet one is still admitted, that a failing send is tried
# twice at most and only after an ICMP-derived errno, and that a client whose
# device port is closed sleeps in poll() and loses no datagram. On Linux, also
# that both programs' sockets have path MTU discovery set to probe (mtu_shim.h).
#
# POSIX sh only: no bash, no coreutils timeout(1).
set -u

usage="usage: client_icmp.sh led|sn <device> <client>"
KIND=${1:?${usage}}
DEV_BIN=${2:?${usage}}
CLI_BIN=${3:?${usage}}
ID=0102030405060708

failures=0
dev_pid=
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/client_icmp.XXXXXX") || exit 1

cleanup() {
    if [ -n "${dev_pid}" ]; then
        kill "${dev_pid}" 2>/dev/null
        wait "${dev_pid}" 2>/dev/null
        dev_pid=
    fi
}
trap 'cleanup; rm -rf "${work}"' EXIT
trap 'exit 1' HUP INT TERM

ok()   { echo "ok   $*"; }
fail() { echo "FAIL $*"; failures=$((failures + 1)); }
check() { # check <message> <command...>
    msg=$1; shift
    if "$@"; then ok "${msg}"; else fail "${msg}"; fi
}
show() { echo "---- $1"; cat "$1"; echo "----"; }

psk="${work}/psk"
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"${psk}"

case "${KIND}" in
led)
    POLL_MS=10
    device() { exec env SHIELDNET_PSK_FILE="${psk}" "${DEV_BIN}" -same-host 127.0.0.1 0 "${ID}"; }
    client() { exec env SHIELDNET_PSK_FILE="${psk}" "${CLI_BIN}" -same-host 127.0.0.1 "${port}" "${ID}" 00ff80; }
    ADMITTED='^sent 5 frames of '
    ;;
sn)
    POLL_MS=50
    device() { SHIELDNET_PSK_FILE="${psk}" exec "${DEV_BIN}" 0 "${ID}"; }
    client() { SHIELDNET_PSK_FILE="${psk}" exec "${CLI_BIN}" 127.0.0.1 "${port}" "${ID}" hello; }
    ADMITTED='^ADMITTED$'
    ;;
*)
    echo "${usage}" >&2
    exit 2
    ;;
esac

# run <hold-s> [shim mode]: run the client with stdin a pipe that stays open
# <hold-s> seconds (sn_client_host exits only after EOF), kill it after 20 s, and
# set rc to its exit status and polls, calls, failed and ms to what the shim
# counted (0 if it printed nothing). A poll loop in this shell, not a background
# subshell that would inherit the EXIT trap.
run() {
    hold=$1
    if [ $# -gt 1 ]; then ICMP_SHIM=$2; export ICMP_SHIM; else unset ICMP_SHIM; fi
    sleep "${hold}" 2>/dev/null | client >"${work}/out" 2>"${work}/err" &
    pid=$!
    ticks=0
    while kill -0 "${pid}" 2>/dev/null; do
        if [ "${ticks}" -ge 200 ]; then
            echo "     (timed out)"
            kill "${pid}" 2>/dev/null
            break
        fi
        sleep 0.1
        ticks=$((ticks + 1))
    done
    wait "${pid}"
    rc=$?
    polls=0; calls=0; failed=0; ms=0
    eval "$(sed -n 's/^shim \(polls=[0-9]* calls=[0-9]* failed=[0-9]* ms=[0-9]*\)$/\1/p' "${work}/err" | tr ' ' ';')"
    echo "     rc=${rc} polls=${polls} calls=${calls} failed=${failed} ms=${ms}"
}
admitted() { [ "${rc}" -eq 0 ] && grep -q "${ADMITTED}" "${work}/out"; }

# ── a live device; every datagram's send meets a pending error ──
device >"${work}/dev.out" 2>"${work}/dev.err" </dev/null &
dev_pid=$!
port=
i=0
while [ "${i}" -lt 100 ] && [ -z "${port}" ]; do
    sleep 0.1
    port=$(sed -n -e 's/^listening on 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' \
                  -e 's/^PORT \([0-9][0-9]*\)$/\1/p' "${work}/dev.out")
    i=$((i + 1))
done
if [ -z "${port}" ]; then
    fail "the device printed its port"
    show "${work}/dev.out"; show "${work}/dev.err"
    exit 1
fi

run 0
check "no ICMP error: admitted" admitted
check "no ICMP error: no send fails" test "${failed}" -eq 0

if [ "$(uname -s)" = Linux ]; then
    check "the device's socket has IP_PMTUDISC_PROBE" grep -q '^shim mtu_probe=1$' "${work}/dev.err"
    check "the client's socket has IP_PMTUDISC_PROBE" grep -q '^shim mtu_probe=1$' "${work}/err"
    # the shim waits for the error as Linux reports it
    run 0 refused
    check "a real pending ECONNREFUSED before every datagram: admitted" admitted
    check "a real pending ECONNREFUSED: it was met, and each send was tried twice" \
        test "${failed}" -gt 0 -a "${calls}" -eq $((2 * failed))
fi

errnos="ECONNREFUSED EHOSTUNREACH ENETUNREACH EHOSTDOWN ENOPROTOOPT EPROTO EMSGSIZE"
[ "$(uname -s)" = Linux ] && errnos="${errnos} ENONET"
for e in ${errnos}; do
    run 0 "once:${e}"
    check "${e} before every datagram: admitted" admitted
done

# ── no device: admission sends its INIT three times, then gives up ──
cleanup

run 5 always:EHOSTUNREACH
check "an error that does not clear: each INIT is tried twice, no more" \
    test "${calls}" -eq 6 -a "${failed}" -eq 6
check "an error that does not clear: the client gives up (exit 1)" test "${rc}" -eq 1

run 5 always:EPERM
check "an error ICMP cannot cause: each INIT is tried once" test "${calls}" -eq 3

run 5
check "closed port: the client gives up (exit 1)" test "${rc}" -eq 1
check "closed port: the client slept in poll() (at most ms/${POLL_MS} + 5 per INIT calls)" \
    test "${polls}" -gt 0 -a "${polls}" -le $((ms / POLL_MS + 15))
check "closed port: all three INITs were sent, none failed" \
    test "${calls}" -eq 3 -a "${failed}" -eq 0

if [ "${failures}" -ne 0 ]; then
    show "${work}/dev.err"
    show "${work}/err"
    echo "${failures} FAILURES"
    exit 1
fi
echo "all ${KIND} client ICMP cases pass"
exit 0
