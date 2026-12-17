/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PQC_TEST_H
#define PQC_TEST_H
#include <signal.h>
#include "pqc_tz_client.h"
extern volatile sig_atomic_t test_signal;
int test_multipart(uint32_t algorithm);
#endif
