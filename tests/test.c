// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (C) 2026 Embetrix Embedded Systems Solutions */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"

volatile sig_atomic_t test_signal;

static void stop(int signal_number)
{
	test_signal = signal_number;
}

#define CHECK(call, expected)                                                  \
        do {                                                                   \
                TEEC_Result actual;                                            \
                if (test_signal)                                               \
                        goto out;                                              \
                actual = (call);                                               \
                if (actual != (expected)) {                                    \
                        fprintf(stderr,                                        \
                                "line %d: %s: 0x%08x, expected 0x%08x\n",      \
                                __LINE__, #call, (unsigned)actual,             \
                                (unsigned)(expected));                         \
                        goto out;                                              \
                }                                                              \
        } while (0)
#define REQUIRE(condition)                                                     \
        do {                                                                   \
                if (!(condition)) {                                            \
                        fprintf(stderr, "line %d: %s\n", __LINE__,             \
                                #condition);                                   \
                        goto out;                                              \
                }                                                              \
        } while (0)

struct timing_check {
	unsigned calls;
	struct pqc_timing last;
};

static void record_timing(void *data, const struct pqc_timing *timing)
{
	struct timing_check *check = data;
	check->calls++;
	check->last = *timing;
}

static int test_timing(void)
{
	struct pqc_tz_client c = { 0 };
	struct timing_check timing = { 0 };
	size_t length = 0;
	int status = 1;

	CHECK(pqc_open(&c), TEEC_SUCCESS);
	pqc_set_timing(&c, record_timing, &timing);
	CHECK(pqc_dsa_abort(&c), TEEC_SUCCESS);
	REQUIRE(timing.calls == 1 && timing.last.valid &&
		timing.last.command == PQC_DSA_ABORT &&
		timing.last.result == TEEC_SUCCESS);
	CHECK(pqc_call(&c, UINT32_MAX, NULL, 0, NULL, &length),
	      TEEC_ERROR_NOT_SUPPORTED);
	REQUIRE(timing.calls == 2 && timing.last.valid &&
		timing.last.command == UINT32_MAX &&
		timing.last.result == TEEC_ERROR_NOT_SUPPORTED);
	CHECK(pqc_sign_update(&c, NULL, PQC_MAX_CHUNK_SIZE + 1),
	      TEEC_ERROR_BAD_PARAMETERS);
	REQUIRE(timing.calls == 2);
	pqc_set_timing(&c, NULL, NULL);
	CHECK(pqc_dsa_abort(&c), TEEC_SUCCESS);
	REQUIRE(timing.calls == 2);
	status = 0;
out:
	pqc_close(&c);
	printf("%s: timing collection and local validation\n",
	       status ? "FAIL" : "PASS");
	return status;
}

static TEEC_Result listed(struct pqc_tz_client *client, const uint8_t *id,
			  uint32_t algorithm, bool *found)
{
	uint8_t page[PQC_LIST_PAGE_SIZE];
	bool reset = true;
	*found = false;
	for (;;) {
		size_t length = sizeof(page);
		TEEC_Result result;
		if (test_signal)
			return TEEC_ERROR_CANCEL;
		result = pqc_list(client, reset, page, &length);
		if (result)
			return result;
		if (length % PQC_LIST_ENTRY_SIZE)
			return TEEC_ERROR_COMMUNICATION;
		for (size_t i = 0; i < length; i += PQC_LIST_ENTRY_SIZE) {
			if (!memcmp(page + i, id, PQC_ID_SIZE)) {
				if (pqc_get32(page + i + PQC_ID_SIZE) !=
				    algorithm)
					return TEEC_ERROR_COMMUNICATION;
				*found = true;
			}
		}
		if (length < sizeof(page))
			return TEEC_SUCCESS;
		reset = false;
	}
}

static int test_keys(uint32_t algorithm)
{
	struct pqc_tz_client c = { 0 };
	uint8_t id[PQC_ID_SIZE], pk[PQC_MAX_PK_SIZE], page[PQC_LIST_PAGE_SIZE];
	uint8_t request[4];
	uint32_t actual_algorithm;
	size_t length;
	bool created = false, found;
	int status = 1;

	CHECK(pqc_open(&c), TEEC_SUCCESS);
	length = 0;
	CHECK(pqc_call(&c, UINT32_MAX, NULL, 0, NULL, &length),
	      TEEC_ERROR_NOT_SUPPORTED);
	CHECK(pqc_generate(&c, UINT32_MAX, id), TEEC_ERROR_BAD_PARAMETERS);
	pqc_put32(request, algorithm);
	length = 0;
	CHECK(pqc_call(&c, PQC_GENERATE, request, 3, NULL, &length),
	      TEEC_ERROR_BAD_PARAMETERS);
	CHECK(pqc_call(&c, PQC_GENERATE, request, 4, NULL, &length),
	      TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(length == PQC_ID_SIZE);
	CHECK(pqc_generate(&c, algorithm, id), TEEC_SUCCESS);
	created = true;
	CHECK(listed(&c, id, algorithm, &found), TEEC_SUCCESS);
	REQUIRE(found);
	length = 0;
	CHECK(pqc_list(&c, true, NULL, &length), TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(length == PQC_LIST_PAGE_SIZE);
	CHECK(pqc_list(&c, true, page, &length), TEEC_SUCCESS);
	length = 0;
	CHECK(pqc_public(&c, id, &actual_algorithm, NULL, &length),
	      TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(length == pqc_pk_size(algorithm) &&
		actual_algorithm == algorithm);
	CHECK(pqc_public(&c, id, &actual_algorithm, pk, &length), TEEC_SUCCESS);
	length = 0;
	CHECK(pqc_call(&c, PQC_PUBLIC, id, PQC_ID_SIZE, NULL, &length),
	      TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(length == 4 + pqc_pk_size(algorithm));
	CHECK(pqc_delete(&c, id), TEEC_SUCCESS);
	created = false;
	CHECK(pqc_delete(&c, id), TEEC_ERROR_ITEM_NOT_FOUND);
	length = sizeof(pk);
	CHECK(pqc_public(&c, id, &actual_algorithm, pk, &length),
	      TEEC_ERROR_ITEM_NOT_FOUND);
	CHECK(listed(&c, id, algorithm, &found), TEEC_SUCCESS);
	REQUIRE(!found);
	status = 0;
out:
	if (created && pqc_delete(&c, id))
		status = 1;
	pqc_close(&c);
	printf("%s: %s key lifecycle and protocol\n", status ? "FAIL" : "PASS",
	       pqc_algorithm(algorithm)->name);
	return status;
}

static int test_kem(uint32_t algorithm)
{
	struct pqc_tz_client c = { 0 };
	uint8_t ids[2][PQC_ID_SIZE], pk[PQC_MAX_PK_SIZE], ct[PQC_MAX_CT_SIZE];
	uint8_t secret[PQC_SECRET_SIZE], recovered[PQC_SECRET_SIZE],
		rejected[PQC_SECRET_SIZE];
	uint8_t request[4 + PQC_MAX_PK_SIZE + PQC_ID_SIZE + PQC_MAX_CT_SIZE];
	uint8_t output[PQC_MAX_CT_SIZE + PQC_SECRET_SIZE];
	uint32_t actual_algorithm;
	size_t pk_len = sizeof(pk), ct_len, length;
	unsigned created = 0;
	int status = 1;

	CHECK(pqc_open(&c), TEEC_SUCCESS);
	for (; created < 2; created++)
		CHECK(pqc_generate(&c, algorithm, ids[created]), TEEC_SUCCESS);
	CHECK(pqc_public(&c, ids[0], &actual_algorithm, pk, &pk_len),
	      TEEC_SUCCESS);
	REQUIRE(actual_algorithm == algorithm &&
		pk_len == pqc_pk_size(algorithm));
	ct_len = 0;
	CHECK(pqc_encapsulate_ex(&c, algorithm, pk, pk_len, NULL, &ct_len,
				 secret),
	      TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(ct_len == pqc_ct_size(algorithm));
	CHECK(pqc_encapsulate_ex(&c, algorithm, pk, pk_len - 1, ct, &ct_len,
				 secret),
	      TEEC_ERROR_BAD_PARAMETERS);
	CHECK(pqc_encapsulate_ex(&c, UINT32_MAX, pk, pk_len, ct, &ct_len,
				 secret),
	      TEEC_ERROR_BAD_PARAMETERS);
	/* Bypass client-side checks to exercise TA framing and output lengths. */
	pqc_put32(request, algorithm);
	memcpy(request + 4, pk, pk_len);
	length = sizeof(output);
	CHECK(pqc_call(&c, PQC_ENCAPSULATE_ALG, request, 4 + pk_len - 1, output,
		       &length),
	      TEEC_ERROR_BAD_PARAMETERS);
	length = 0;
	CHECK(pqc_call(&c, PQC_ENCAPSULATE_ALG, request, 4 + pk_len, NULL,
		       &length),
	      TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(length == pqc_ct_size(algorithm) + PQC_SECRET_SIZE);
	CHECK(pqc_encapsulate_ex(&c, algorithm, pk, pk_len, ct, &ct_len,
				 secret),
	      TEEC_SUCCESS);
	REQUIRE(ct_len == pqc_ct_size(algorithm));
	CHECK(pqc_decapsulate_ex(&c, ids[0], ct, ct_len, recovered),
	      TEEC_SUCCESS);
	REQUIRE(!memcmp(secret, recovered, sizeof(secret)));
	CHECK(pqc_decapsulate_ex(&c, ids[1], ct, ct_len, recovered),
	      TEEC_SUCCESS);
	REQUIRE(memcmp(secret, recovered, sizeof(secret)));
	ct[0] ^= 1;
	CHECK(pqc_decapsulate_ex(&c, ids[0], ct, ct_len, rejected),
	      TEEC_SUCCESS);
	REQUIRE(memcmp(secret, rejected, sizeof(secret)));
	CHECK(pqc_decapsulate_ex(&c, ids[0], ct, ct_len, recovered),
	      TEEC_SUCCESS);
	REQUIRE(!memcmp(rejected, recovered, sizeof(rejected)));
	ct[0] ^= 1;
	memcpy(request, ids[0], PQC_ID_SIZE);
	memcpy(request + PQC_ID_SIZE, ct, ct_len);
	length = sizeof(recovered);
	CHECK(pqc_call(&c, PQC_DECAPSULATE, request, PQC_ID_SIZE + ct_len - 1,
		       recovered, &length),
	      TEEC_ERROR_BAD_PARAMETERS);
	length = 0;
	CHECK(pqc_call(&c, PQC_DECAPSULATE, request, PQC_ID_SIZE + ct_len, NULL,
		       &length),
	      TEEC_ERROR_SHORT_BUFFER);
	REQUIRE(length == PQC_SECRET_SIZE);
	CHECK(pqc_decapsulate_ex(&c, ids[0], ct, ct_len, recovered),
	      TEEC_SUCCESS);
	REQUIRE(!memcmp(secret, recovered, sizeof(secret)));
	status = 0;
out:
	while (created)
		if (pqc_delete(&c, ids[--created]))
			status = 1;
	pqc_close(&c);
	pqc_clear(secret, sizeof(secret));
	pqc_clear(recovered, sizeof(recovered));
	pqc_clear(rejected, sizeof(rejected));
	printf("%s: %s encapsulation, rejection and buffers\n",
	       status ? "FAIL" : "PASS", pqc_algorithm(algorithm)->name);
	return status;
}

static int test_signature(uint32_t algorithm)
{
	struct pqc_tz_client c = { 0 };
	uint8_t ids[2][PQC_ID_SIZE], pk[2][PQC_MAX_PK_SIZE],
		sig[PQC_MAX_SIG_SIZE];
	uint8_t message[] = "OP-TEE PQC test", context[] = "context";
	uint32_t actual_algorithm;
	size_t pk_len, sig_len = sizeof(sig);
	unsigned created = 0;
	int status = 1;

	CHECK(pqc_open(&c), TEEC_SUCCESS);
	for (; created < 2; created++)
		CHECK(pqc_generate(&c, algorithm, ids[created]), TEEC_SUCCESS);
	for (unsigned i = 0; i < 2; i++) {
		pk_len = sizeof(pk[i]);
		CHECK(pqc_public(&c, ids[i], &actual_algorithm, pk[i], &pk_len),
		      TEEC_SUCCESS);
		REQUIRE(actual_algorithm == algorithm &&
			pk_len == pqc_pk_size(algorithm));
	}
	CHECK(pqc_sign_ex(&c, ids[0], message, sizeof(message), context,
			  sizeof(context), sig, &sig_len),
	      TEEC_SUCCESS);
	REQUIRE(sig_len == pqc_sig_size(algorithm));
#define VERIFY(key)                                                            \
        pqc_verify_ex(&c, algorithm, pk[key], pk_len, message,                 \
                      sizeof(message), context, sizeof(context), sig, sig_len)
	CHECK(VERIFY(0), TEEC_SUCCESS);
	CHECK(VERIFY(1), TEE_ERROR_SIGNATURE_INVALID);
	message[0] ^= 1;
	CHECK(VERIFY(0), TEE_ERROR_SIGNATURE_INVALID);
	message[0] ^= 1;
	context[0] ^= 1;
	CHECK(VERIFY(0), TEE_ERROR_SIGNATURE_INVALID);
	context[0] ^= 1;
	sig[0] ^= 1;
	CHECK(VERIFY(0), TEE_ERROR_SIGNATURE_INVALID);
	sig[0] ^= 1;
	CHECK(VERIFY(0), TEEC_SUCCESS);
#undef VERIFY
	status = 0;
out:
	while (created)
		if (pqc_delete(&c, ids[--created]))
			status = 1;
	pqc_close(&c);
	printf("%s: %s signatures and wrong inputs\n", status ? "FAIL" : "PASS",
	       pqc_algorithm(algorithm)->name);
	return status;
}

int main(int argc, char **argv)
{
	struct sigaction action = { .sa_handler = stop,
				    .sa_flags = SA_RESTART };
	int status = EXIT_FAILURE;

	if (argc != 1) {
		printf("Usage: %s\nTests all six parameter sets; deletes only its own test keys.\n",
		       argv[0]);
		return argc == 2 && !strcmp(argv[1], "--help") ? EXIT_SUCCESS
							       : EXIT_FAILURE;
	}
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) ||
	    sigaction(SIGTERM, &action, NULL)) {
		perror("sigaction");
		return EXIT_FAILURE;
	}
	/* Check cancellation before calls so generated keys are recorded before
	 * taking the normal cleanup path. The signal handler never calls TEEC. */
	if (test_timing())
		goto out;
	for (uint32_t algorithm = 1; algorithm <= PQC_ALGORITHM_COUNT;
	     algorithm++) {
		if (test_keys(algorithm))
			goto out;
		if (pqc_ct_size(algorithm)) {
			if (test_kem(algorithm))
				goto out;
		} else if (test_signature(algorithm) ||
			   test_multipart(algorithm)) {
			goto out;
		}
	}
	status = EXIT_SUCCESS;
out:
	if (test_signal) {
		fprintf(stderr, "FAIL: interrupted by signal %d\n",
			(int)test_signal);
		return EXIT_FAILURE;
	}
	if (status == EXIT_SUCCESS)
		puts("PASS: all PQC API tests passed");
	return status;
}
