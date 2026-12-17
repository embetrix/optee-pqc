#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Compatibility entry point: correctness only. Run pqc_tz_bench separately.
set -eu
if [ "$#" -ne 0 ]; then
    echo "Usage: pqc-tz-test.sh"
    echo "Runs pqc_tz_test and pqc-tz-cli-test.sh; use pqc_tz_bench for timings."
    [ "$#" -eq 1 ] && [ "$1" = --help ] && exit 0
    exit 1
fi
pqc_tz_test
exec pqc-tz-cli-test.sh
