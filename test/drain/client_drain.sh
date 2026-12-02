#!/bin/sh
# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# A client program that was not scheduled past the end of a phase reads every
# datagram already received before it acts on the timer (transport 10.3 rule 4).
# Registered with ctest by examples/CMakeLists.txt and host/CMakeLists.txt;
# runnable by hand too:
#
#   sh test/drain/client_drain.sh led <led_device> <led_client_drain>
#   sh test/drain/client_drain.sh sn  <sn_host>    <sn_client_host_drain>
#
# The clients are built behind drain_shim.h, which makes the situation.
#
# POSIX sh only: no bash, no coreutils timeout(1).
set -u

usage="usage: client_drain.sh led|sn <device> <client>"
KIND=${1:?${usage}}
DEV_BIN=${2:?${usage}}
CLI_BIN=${3:?${usage}}
ID=0102030405060708

failures=0
dev_pid=
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/client_drain.XXXXXX") || exit 1

cleanup() {
    if [ -n "${dev_pid}" ]; then
        kill "${dev_pid}" 2>/dev/null
        wait "${dev_pid}" 2>/dev/null
        dev_pid=
    fi
}
trap 'cleanup; rm -rf "${work}"' EXIT
trap 'exit 1' HUP INT TERM

check() { # check <message> <command...>
    msg=$1; shift
    if "$@"; then echo "ok   ${msg}"; else
        echo "FAIL ${msg}"; failures=$((failures + 1))
        cat "${work}/out" "${work}/err"
    fi
}

psk="${work}/psk"
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' >"${psk}"

case "${KIND}" in
led)
    device() { exec env SHIELDNET_PSK_FILE="${psk}" "${DEV_BIN}" -same-host 127.0.0.1 0 "${ID}"; }
    client() { exec env SHIELDNET_PSK_FILE="${psk}" "${CLI_BIN}" -same-host 127.0.0.1 "${port}" "${ID}" 00ff80; }
    ADMITTED='^sent 5 frames of '
    GAVE_UP='^failed (state 0, end reason 1)$'
    ;;
sn)
    device() { SHIELDNET_PSK_FILE="${psk}" exec "${DEV_BIN}" 0 "${ID}"; }
    client() { SHIELDNET_PSK_FILE="${psk}" exec "${CLI_BIN}" 127.0.0.1 "${port}" "${ID}" hello; }
    ADMITTED='^ADMITTED$'
    GAVE_UP='^attempt failed$'
    ;;
*)
    echo "${usage}" >&2
    exit 2
    ;;
esac

# run [shim case]: run the client, kill it after 20 s; rc is its exit status.
run() {
    if [ $# -gt 0 ]; then DRAIN_SHIM=$1; export DRAIN_SHIM; else unset DRAIN_SHIM; fi
    client >"${work}/out" 2>"${work}/err" </dev/null &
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
}
admitted() { [ "${rc}" -eq 0 ] && grep -q "${ADMITTED}" "${work}/out"; }
stalled() { admitted && grep -q '^shim stalls=1$' "${work}/err"; }
# The timers ran out, not some other failure.
gave_up() { [ "${rc}" -eq 1 ] && grep -q "${GAVE_UP}" "${work}/err"; }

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
    echo "FAIL the device printed its port"
    cat "${work}/dev.out" "${work}/dev.err"
    exit 1
fi

run
check "nothing in the way: admitted" admitted
run admit
check "ADMIT waiting behind a duplicate RETRY when its phase ends: admitted" stalled
run push
check "the acknowledgement waiting behind a duplicate ADMIT when its phase ends: admitted" stalled
run error
check "ADMIT waiting behind a duplicate and an ICMP error: admitted" stalled
run late
check "ADMIT arriving after a poll() that timed out, its phase over since: admitted" stalled
run flood
check "a socket that is never empty: the timers still run, and the client gives up" gave_up

if [ "${failures}" -ne 0 ]; then
    cat "${work}/dev.err"
    echo "${failures} FAILURES"
    exit 1
fi
echo "all ${KIND} client drain cases pass"
exit 0
