#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (C) 2026 Embetrix Embedded Systems Solutions
set -eu
umask 077
export LC_ALL=C
export PQC_TZ_TIMING=0

if [ "$#" -ne 0 ]; then
    echo "Usage: pqc-tz-cli-test.sh"
    [ "$#" -eq 1 ] && [ "$1" = --help ] && exit 0
    exit 1
fi
command -v pqc_tz_client >/dev/null 2>&1 || {
    echo "FAIL: pqc_tz_client is missing" >&2
    exit 1
}
work=$(mktemp -d "${TMPDIR:-/tmp}/pqc-tz-cli.XXXXXX")
key_id=
cleanup() {
    status=$?
    trap - 0 HUP INT TERM
    if [ -n "$key_id" ]; then
        pqc_tz_client delete "$key_id" || status=1
    fi
    rm -rf "$work" || status=1
    if [ "$status" -eq 0 ]; then
        echo "PASS: PQC CLI smoke test"
    else
        echo "FAIL: PQC CLI smoke test" >&2
    fi
    exit "$status"
}
trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_failure() {
    if "$@" >"$work/stdout" 2>"$work/stderr"; then
        fail "command unexpectedly succeeded: $*"
    else
        result=$?
        if [ "$result" -ne 1 ]; then
            cat "$work/stderr" >&2
            fail "command exited with $result, expected 1: $*"
        fi
    fi
}
generate() {
    key_id=$(pqc_tz_client generate "$1")
    case "$key_id" in ''|*[!0-9a-fA-F]*) fail "invalid key ID" ;; esac
    [ "${#key_id}" -eq 32 ] || fail "invalid key ID length"
}

expect_failure pqc_tz_client
expect_failure pqc_tz_client unknown-command
expect_failure pqc_tz_client generate
expect_failure pqc_tz_client generate invalid-algorithm
expect_failure pqc_tz_client public invalid-id "$work/public"

generate mldsa65
pqc_tz_client list >"$work/keys"
grep -q "^$key_id " "$work/keys" || fail "key missing from list"
pqc_tz_client public "$key_id" "$work/public"
printf 'CLI smoke test\n' >"$work/message"
pqc_tz_client sign "$key_id" "$work/message" "$work/signature"
pqc_tz_client verify "$work/public" "$work/message" "$work/signature"
cp "$work/signature" "$work/saved-signature"
expect_failure pqc_tz_client sign "$key_id" "$work/message" "$work/signature"
cmp -s "$work/signature" "$work/saved-signature" || fail "existing signature overwritten"
expect_failure pqc_tz_client sign "$key_id" "$work/missing" "$work/missing-signature"
[ ! -e "$work/missing-signature" ] || fail "failed signing created output"
printf 'changed message\n' >"$work/changed"
expect_failure pqc_tz_client verify "$work/public" "$work/changed" "$work/signature"
pqc_tz_client delete "$key_id"
deleted_id=$key_id
key_id=
expect_failure pqc_tz_client public "$deleted_id" "$work/deleted-public"

generate mlkem768
pqc_tz_client public "$key_id" "$work/kem-public"
pqc_tz_client encap "$work/kem-public" "$work/ciphertext" "$work/secret"
pqc_tz_client decap "$key_id" "$work/ciphertext" "$work/recovered"
[ "$(wc -c < "$work/secret")" -eq 32 ] || fail "invalid secret length"
cmp -s "$work/secret" "$work/recovered" || fail "shared secrets differ"
pqc_tz_client delete "$key_id"
key_id=
