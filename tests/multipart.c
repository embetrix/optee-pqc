// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (C) 2026 Embetrix Embedded Systems Solutions */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"

#define CHECK(call, expected)                                                  \
        do {                                                                   \
                TEEC_Result actual;                                            \
                if (test_signal)                                               \
                        goto out;                                              \
                actual = (call);                                               \
                if (actual != (expected)) {                                    \
                        fprintf(stderr,                                        \
                                "line %d: %s: 0x%08x, expected 0x%08x\n",      \
                                __LINE__, #call, actual,                       \
                                (unsigned int)(expected));                     \
                        goto out;                                              \
                }                                                              \
        } while (0)

static TEEC_Result feed(struct pqc_tz_client *client, bool signing,
			const uint8_t *message, size_t length, size_t chunk)
{
	while (length) {
		size_t n = length < chunk ? length : chunk;
		TEEC_Result result;

		if (test_signal)
			return TEEC_ERROR_CANCEL;
		if (n > PQC_MAX_CHUNK_SIZE)
			n = PQC_MAX_CHUNK_SIZE;
		result = signing ? pqc_sign_update(client, message, n)
				 : pqc_verify_update(client, message, n);

		if (result)
			return result;
		message += n;
		length -= n;
	}
	return TEEC_SUCCESS;
}

static TEEC_Result raw(struct pqc_tz_client *client, uint32_t command,
		       const uint8_t *input, size_t length)
{
	size_t size = 0;

	return pqc_call(client, command, input, length, NULL, &size);
}

int test_multipart(uint32_t algorithm)
{
	struct pqc_tz_client a = { 0 }, b = { 0 };
	uint8_t id[PQC_ID_SIZE], pk[PQC_MAX_PK_SIZE],
		sig[PQC_MAX_SIG_SIZE] = { 0 };
	uint8_t context[PQC_MAX_CONTEXT], saved_context[PQC_MAX_CONTEXT];
	uint8_t request[PQC_ID_SIZE + 4 + PQC_MAX_CONTEXT + 1] = { 0 };
	const size_t large = 1024 * 1024 + 17;
	const size_t lengths[] = { 0, 1, 4097, PQC_MAX_MESSAGE };
	uint8_t *message = malloc(large);
	size_t pk_len = sizeof(pk), sig_len;
	uint32_t actual_algorithm;
	bool created = false;
	int status = 1;

	if (!message)
		return 1;
	for (size_t i = 0; i < large; i++)
		message[i] = (uint8_t)(i * 13 + i / 251);
	memset(saved_context, 0x5a, sizeof(saved_context));
	CHECK(pqc_open(&a), TEEC_SUCCESS);
	CHECK(pqc_open(&b), TEEC_SUCCESS);
	CHECK(pqc_generate(&a, algorithm, id), TEEC_SUCCESS);
	created = true;
	CHECK(pqc_public(&a, id, &actual_algorithm, pk, &pk_len), TEEC_SUCCESS);
	if (actual_algorithm != algorithm || pk_len != pqc_pk_size(algorithm))
		goto out;

	/* Idle operations and malformed INIT requests reach the TA directly. */
	CHECK(raw(&a, PQC_SIGN_UPDATE, NULL, 0), TEEC_ERROR_BAD_STATE);
	CHECK(raw(&a, PQC_VERIFY_FINAL, sig, pqc_sig_size(algorithm)),
	      TEEC_ERROR_BAD_STATE);
	CHECK(raw(&a, PQC_SIGN_INIT, id, sizeof(id)),
	      TEEC_ERROR_BAD_PARAMETERS);
	memcpy(request, id, sizeof(id));
	pqc_put32(request + PQC_ID_SIZE, PQC_MAX_CONTEXT + 1);
	CHECK(raw(&a, PQC_SIGN_INIT, request, sizeof(request)),
	      TEEC_ERROR_BAD_PARAMETERS);
	pqc_put32(request, PQC_MLKEM768);
	CHECK(raw(&a, PQC_VERIFY_INIT, request, 4), TEEC_ERROR_BAD_PARAMETERS);

	/* Cross-check both directions against the existing one-shot commands. */
	for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
		size_t context_len = i % 2 ? sizeof(context) : 0;
		size_t length = lengths[i];

		memcpy(context, saved_context, sizeof(context));
		CHECK(pqc_sign_init(&a, id, context, context_len),
		      TEEC_SUCCESS);
		memset(context, 0, sizeof(context));
		CHECK(pqc_sign_init(&a, id, NULL, 0), TEEC_ERROR_BAD_STATE);
		CHECK(pqc_verify_update(&a, message, 1), TEEC_ERROR_BAD_STATE);
		CHECK(raw(&a, PQC_VERIFY_FINAL, sig, pqc_sig_size(algorithm)),
		      TEEC_ERROR_BAD_STATE);
		CHECK(raw(&a, PQC_SIGN_UPDATE, message, PQC_MAX_CHUNK_SIZE + 1),
		      TEEC_ERROR_BAD_PARAMETERS);
		CHECK(raw(&a, PQC_SIGN_FINAL, message, 1),
		      TEEC_ERROR_BAD_PARAMETERS);
		CHECK(raw(&a, PQC_DSA_ABORT, message, 1),
		      TEEC_ERROR_BAD_PARAMETERS);
		CHECK(pqc_sign_update(&a, NULL, 0), TEEC_SUCCESS);
		CHECK(feed(&a, true, message, length, 4093), TEEC_SUCCESS);
		sig_len = 0;
		CHECK(pqc_sign_final(&a, NULL, &sig_len),
		      TEEC_ERROR_SHORT_BUFFER);
		if (sig_len != pqc_sig_size(algorithm))
			goto out;
		sig_len--;
		CHECK(pqc_sign_final(&a, sig, &sig_len),
		      TEEC_ERROR_SHORT_BUFFER);
		CHECK(pqc_sign_final(&a, sig, &sig_len), TEEC_SUCCESS);
		CHECK(pqc_sign_final(&a, sig, &sig_len), TEEC_ERROR_BAD_STATE);
		sig_len = pqc_sig_size(algorithm);
		CHECK(pqc_verify_ex(&b, algorithm, pk, pk_len, message, length,
				    saved_context, context_len, sig, sig_len),
		      TEEC_SUCCESS);

		sig_len = sizeof(sig);
		CHECK(pqc_sign_ex(&a, id, message, length, saved_context,
				  context_len, sig, &sig_len),
		      TEEC_SUCCESS);
		memcpy(context, saved_context, sizeof(context));
		CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, context,
				      context_len),
		      TEEC_SUCCESS);
		memset(context, 0, sizeof(context));
		CHECK(pqc_sign_update(&b, message, 1), TEEC_ERROR_BAD_STATE);
		CHECK(pqc_verify_update(&b, NULL, 0), TEEC_SUCCESS);
		CHECK(feed(&b, false, message, length, 257), TEEC_SUCCESS);
		CHECK(raw(&b, PQC_VERIFY_FINAL, sig, sig_len - 1),
		      TEEC_ERROR_BAD_PARAMETERS);
		CHECK(pqc_verify_final(&b, sig, sig_len), TEEC_SUCCESS);
		CHECK(pqc_verify_final(&b, sig, sig_len), TEEC_ERROR_BAD_STATE);
	}

	/* Boundaries follow the configured chunk size, including builds where
	 * two chunks exceed the one-shot API limit. */
	const size_t boundaries[] = {
		PQC_MAX_CHUNK_SIZE - 1, PQC_MAX_CHUNK_SIZE,
		PQC_MAX_CHUNK_SIZE + 1, 2 * PQC_MAX_CHUNK_SIZE - 1,
		2 * PQC_MAX_CHUNK_SIZE, 2 * PQC_MAX_CHUNK_SIZE + 1,
	};
	for (size_t i = 0; i < sizeof(boundaries) / sizeof(boundaries[0]);
	     i++) {
		size_t length = boundaries[i];
		CHECK(pqc_sign_init(&a, id, NULL, 0), TEEC_SUCCESS);
		CHECK(feed(&a, true, message, length, PQC_MAX_CHUNK_SIZE),
		      TEEC_SUCCESS);
		sig_len = sizeof(sig);
		CHECK(pqc_sign_final(&a, sig, &sig_len), TEEC_SUCCESS);
		CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, NULL, 0),
		      TEEC_SUCCESS);
		CHECK(feed(&b, false, message, length, PQC_MAX_CHUNK_SIZE),
		      TEEC_SUCCESS);
		CHECK(pqc_verify_final(&b, sig, sig_len), TEEC_SUCCESS);
	}

	/* Interleaved sessions and messages larger than the one-shot limit. */
	CHECK(pqc_sign_init(&a, id, saved_context, sizeof(saved_context)),
	      TEEC_SUCCESS);
	CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, saved_context,
			      sizeof(saved_context)),
	      TEEC_SUCCESS);
	for (size_t offset = 0; offset < large;) {
		size_t n = large - offset;
		if (n > PQC_MAX_CHUNK_SIZE)
			n = PQC_MAX_CHUNK_SIZE;
		CHECK(pqc_sign_update(&a, message + offset, n), TEEC_SUCCESS);
		CHECK(feed(&b, false, message + offset, n, 8191), TEEC_SUCCESS);
		offset += n;
	}
	sig_len = sizeof(sig);
	CHECK(pqc_sign_final(&a, sig, &sig_len), TEEC_SUCCESS);
	CHECK(pqc_verify_final(&b, sig, sig_len), TEEC_SUCCESS);
	CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, saved_context,
			      sizeof(saved_context)),
	      TEEC_SUCCESS);
	CHECK(feed(&b, false, message, large, PQC_MAX_CHUNK_SIZE),
	      TEEC_SUCCESS);
	sig[0] ^= 1;
	CHECK(pqc_verify_final(&b, sig, sig_len), TEE_ERROR_SIGNATURE_INVALID);
	CHECK(pqc_verify_update(&b, message, 1), TEEC_ERROR_BAD_STATE);
	sig[0] ^= 1;
	/* Detect a changed final byte after more than 1 MiB of valid prefix. */
	CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, saved_context,
			      sizeof(saved_context)),
	      TEEC_SUCCESS);
	message[large - 1] ^= 1;
	CHECK(feed(&b, false, message, large, PQC_MAX_CHUNK_SIZE),
	      TEEC_SUCCESS);
	message[large - 1] ^= 1;
	CHECK(pqc_verify_final(&b, sig, sig_len), TEE_ERROR_SIGNATURE_INVALID);
	CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, NULL, 0),
	      TEEC_SUCCESS);
	CHECK(feed(&b, false, message, large, PQC_MAX_CHUNK_SIZE),
	      TEEC_SUCCESS);
	CHECK(pqc_verify_final(&b, sig, sig_len), TEE_ERROR_SIGNATURE_INVALID);

	/* Closing one session must release its state without touching another. */
	CHECK(pqc_verify_init(&b, algorithm, pk, pk_len, saved_context,
			      sizeof(saved_context)),
	      TEEC_SUCCESS);
	CHECK(feed(&b, false, message, large, PQC_MAX_CHUNK_SIZE),
	      TEEC_SUCCESS);
	CHECK(pqc_sign_init(&a, id, NULL, 0), TEEC_SUCCESS);
	pqc_close(&a);
	CHECK(pqc_open(&a), TEEC_SUCCESS);
	CHECK(pqc_sign_update(&a, message, 1), TEEC_ERROR_BAD_STATE);
	CHECK(pqc_verify_final(&b, sig, sig_len), TEEC_SUCCESS);
	for (unsigned int i = 0; i < 32; i++) {
		CHECK(pqc_sign_init(&a, id, NULL, 0), TEEC_SUCCESS);
		CHECK(pqc_sign_update(&a, message, 1), TEEC_SUCCESS);
		CHECK(pqc_dsa_abort(&a), TEEC_SUCCESS);
		CHECK(pqc_dsa_abort(&a), TEEC_SUCCESS);
	}

	/* INIT snapshots the key: deletion prevents future INIT, not completion. */
	CHECK(pqc_sign_init(&a, id, NULL, 0), TEEC_SUCCESS);
	CHECK(pqc_delete(&b, id), TEEC_SUCCESS);
	created = false;
	CHECK(pqc_sign_init(&b, id, NULL, 0), TEEC_ERROR_ITEM_NOT_FOUND);
	sig_len = sizeof(sig);
	CHECK(pqc_sign_final(&a, sig, &sig_len), TEEC_SUCCESS);
	CHECK(pqc_verify_ex(&b, algorithm, pk, pk_len, NULL, 0, NULL, 0, sig,
			    sig_len),
	      TEEC_SUCCESS);
	status = 0;
out:
	if (created &&
	    (!a.open ? pqc_open(&a) : TEEC_SUCCESS) == TEEC_SUCCESS) {
		if (pqc_delete(&a, id))
			status = 1;
	}
	pqc_close(&a);
	pqc_close(&b);
	pqc_clear(message, large);
	free(message);
	printf("%s: %s multipart ML-DSA\n", status ? "FAIL" : "PASS",
	       pqc_algorithm(algorithm)->name);
	return status;
}
