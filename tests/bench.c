// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (C) 2026 Embetrix Embedded Systems Solutions */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include "pqc_tz_client.h"
#include "bench_build.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_BYTES (64u * 1024u * 1024u)
enum phase { INIT, UPDATE, FINAL, TOTAL, PHASES };
static const char *phase_names[] = { "init", "update", "final", "total" };
static volatile sig_atomic_t interrupted;
struct sample {
	uint64_t ns[PHASES];
	unsigned calls[PHASES];
	bool invalid;
};
struct options {
	uint32_t algorithm;
	const char *operation, *mode, *output, *label;
	unsigned runs, warmup;
	size_t bytes;
	bool fixed_bytes;
};
struct reports {
	FILE *samples, *summary, *metadata;
};
struct operation {
	struct pqc_tz_client client;
	uint32_t algorithm;
	const char *name;
	bool multipart, created;
	uint8_t id[PQC_ID_SIZE], pk[PQC_MAX_PK_SIZE];
	uint8_t sig[PQC_MAX_SIG_SIZE], ct[PQC_MAX_CT_SIZE];
	uint8_t secret[PQC_SECRET_SIZE], recovered[PQC_SECRET_SIZE];
	uint8_t *message;
	size_t bytes, pk_len, sig_len, ct_len;
};

static void stop(int signal_number)
{
	(void)signal_number;
	interrupted = 1;
}

static void collect(void *data, const struct pqc_timing *t)
{
	struct sample *s = data;
	enum phase p = TOTAL;
	switch (t->command) {
	case PQC_SIGN_INIT:
	case PQC_VERIFY_INIT:
		p = INIT;
		break;
	case PQC_SIGN_UPDATE:
	case PQC_VERIFY_UPDATE:
		p = UPDATE;
		break;
	case PQC_SIGN_FINAL:
	case PQC_VERIFY_FINAL:
		p = FINAL;
		break;
	default:
		break;
	}
	if (!t->valid || t->result != TEEC_SUCCESS)
		s->invalid = true;
	s->ns[TOTAL] += t->elapsed_ns;
	s->calls[TOTAL]++;
	if (p != TOTAL) {
		s->ns[p] += t->elapsed_ns;
		s->calls[p]++;
	}
}

static int number(const char *text, unsigned long max, unsigned long *value)
{
	char *end;
	if (!*text || strspn(text, "0123456789") != strlen(text))
		return -1;
	errno = 0;
	*value = strtoul(text, &end, 10);
	return errno || *end || *value > max ? -1 : 0;
}

static void usage(const char *program)
{
	printf("Usage: %s [options]\n"
	       "  --profile quick|full       quick: 2 warm-ups/5 runs; full: 5/100\n"
	       "  --algorithm NAME           e.g. mldsa65; default: all six\n"
	       "  --operation NAME           generate|sign|verify|encap|decap; default: all\n"
	       "  --mode both|multipart|oneshot   signature mode (default: both)\n"
	       "  --bytes N                  signature message length, 0..67108864\n"
	       "  --runs N                   measured samples, 1..100000\n"
	       "  --warmup N                 discarded operations, 0..10000\n"
	       "  --output DIR               new report directory (default: temporary)\n"
	       "  --label TEXT               board/deployed TA/build identification\n"
	       "One-shot messages are limited to %u bytes. Defaults sweep 0..1 MiB.\n"
	       "Timing includes invocations and TA storage; excludes session setup,\n"
	       "client buffer preparation, validation and report I/O.\n",
	       program, PQC_MAX_MESSAGE);
}

static int parse(int argc, char **argv, struct options *o)
{
	unsigned long runs = 0, warmup = 0;
	bool have_runs = false, have_warmup = false;
	*o = (struct options){ .operation = "all",
			       .mode = "both",
			       .label = "unspecified",
			       .runs = 5,
			       .warmup = 2 };
	for (int i = 1; i < argc; i++) {
		const char *arg = argv[i], *value;
		unsigned long n;
		if (i + 1 == argc)
			return -1;
		value = argv[++i];
		if (!strcmp(arg, "--profile")) {
			if (!strcmp(value, "quick")) {
				o->runs = 5;
				o->warmup = 2;
			} else if (!strcmp(value, "full")) {
				o->runs = 100;
				o->warmup = 5;
			} else
				return -1;
		} else if (!strcmp(arg, "--algorithm")) {
			o->algorithm = 0;
			for (uint32_t a = 1; a <= PQC_ALGORITHM_COUNT; a++)
				if (!strcmp(value, pqc_algorithm(a)->cli_name))
					o->algorithm = a;
			if (!o->algorithm)
				return -1;
		} else if (!strcmp(arg, "--operation")) {
			if (strcmp(value, "all") && strcmp(value, "generate") &&
			    strcmp(value, "sign") && strcmp(value, "verify") &&
			    strcmp(value, "encap") && strcmp(value, "decap"))
				return -1;
			o->operation = value;
		} else if (!strcmp(arg, "--mode")) {
			if (strcmp(value, "both") &&
			    strcmp(value, "multipart") &&
			    strcmp(value, "oneshot"))
				return -1;
			o->mode = value;
		} else if (!strcmp(arg, "--bytes")) {
			if (number(value, MAX_BYTES, &n))
				return -1;
			o->bytes = n;
			o->fixed_bytes = true;
		} else if (!strcmp(arg, "--runs")) {
			if (number(value, 100000, &runs) || !runs)
				return -1;
			have_runs = true;
		} else if (!strcmp(arg, "--warmup")) {
			if (number(value, 10000, &warmup))
				return -1;
			have_warmup = true;
		} else if (!strcmp(arg, "--output"))
			o->output = value;
		else if (!strcmp(arg, "--label")) {
			if (strchr(value, '\n') || strchr(value, '\r'))
				return -1;
			o->label = value;
		} else
			return -1;
	}
	if (have_runs)
		o->runs = runs;
	if (have_warmup)
		o->warmup = warmup;
	if (o->fixed_bytes && o->bytes > PQC_MAX_MESSAGE &&
	    !strcmp(o->mode, "oneshot"))
		return -1;
	if (o->algorithm && strcmp(o->operation, "all") &&
	    strcmp(o->operation, "generate")) {
		bool dsa = pqc_sig_size(o->algorithm) != 0;
		bool signature = !strcmp(o->operation, "sign") ||
				 !strcmp(o->operation, "verify");
		if (dsa != signature)
			return -1;
	}
	return 0;
}

static TEEC_Result signature(struct operation *op, bool signing)
{
	TEEC_Result r;
	if (signing)
		op->sig_len = sizeof(op->sig);
	if (!op->multipart) {
		if (signing)
			return pqc_sign_ex(&op->client, op->id, op->message,
					   op->bytes, NULL, 0, op->sig,
					   &op->sig_len);
		return pqc_verify_ex(&op->client, op->algorithm, op->pk,
				     op->pk_len, op->message, op->bytes, NULL,
				     0, op->sig, op->sig_len);
	}
	r = signing ? pqc_sign_init(&op->client, op->id, NULL, 0)
		    : pqc_verify_init(&op->client, op->algorithm, op->pk,
				      op->pk_len, NULL, 0);
	for (size_t offset = 0; !r && offset < op->bytes;) {
		size_t n = op->bytes - offset;
		if (n > PQC_MAX_CHUNK_SIZE)
			n = PQC_MAX_CHUNK_SIZE;
		r = signing ? pqc_sign_update(&op->client, op->message + offset,
					      n)
			    : pqc_verify_update(&op->client,
						op->message + offset, n);
		offset += n;
	}
	if (r)
		return r;
	return signing ? pqc_sign_final(&op->client, op->sig, &op->sig_len)
		       : pqc_verify_final(&op->client, op->sig, op->sig_len);
}

static TEEC_Result encapsulate(struct operation *op)
{
	op->ct_len = sizeof(op->ct);
	return pqc_encapsulate_ex(&op->client, op->algorithm, op->pk,
				  op->pk_len, op->ct, &op->ct_len, op->secret);
}

static TEEC_Result execute(struct operation *op)
{
	if (!strcmp(op->name, "generate")) {
		TEEC_Result r =
			pqc_generate(&op->client, op->algorithm, op->id);
		if (!r)
			op->created = true;
		return r;
	}
	if (!strcmp(op->name, "sign"))
		return signature(op, true);
	if (!strcmp(op->name, "verify"))
		return signature(op, false);
	if (!strcmp(op->name, "encap"))
		return encapsulate(op);
	return pqc_decapsulate_ex(&op->client, op->id, op->ct, op->ct_len,
				  op->recovered);
}

/* Called with timing collection disabled. */
static TEEC_Result validate(struct operation *op)
{
	TEEC_Result r;
	if (!strcmp(op->name, "generate")) {
		uint32_t a;
		op->pk_len = sizeof(op->pk);
		r = pqc_public(&op->client, op->id, &a, op->pk, &op->pk_len);
		if (r)
			return r;
		if (a != op->algorithm || op->pk_len != pqc_pk_size(a))
			return TEEC_ERROR_COMMUNICATION;
		r = pqc_delete(&op->client, op->id);
		if (!r)
			op->created = false;
		return r;
	}
	if (!strcmp(op->name, "sign")) {
		if (op->sig_len != pqc_sig_size(op->algorithm))
			return TEEC_ERROR_COMMUNICATION;
		return signature(op, false);
	}
	if (!strcmp(op->name, "verify"))
		return TEEC_SUCCESS;
	if (op->ct_len != pqc_ct_size(op->algorithm))
		return TEEC_ERROR_COMMUNICATION;
	if (!strcmp(op->name, "encap")) {
		r = pqc_decapsulate_ex(&op->client, op->id, op->ct, op->ct_len,
				       op->recovered);
		if (r)
			return r;
	}
	return memcmp(op->secret, op->recovered, PQC_SECRET_SIZE)
		       ? TEEC_ERROR_SECURITY
		       : TEEC_SUCCESS;
}

static int compare_ns(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

static int report(struct reports *r, const struct operation *op,
		  const struct sample *samples, unsigned runs)
{
	uint64_t *sorted = malloc(runs * sizeof(*sorted));
	const char *mode =
		pqc_sig_size(op->algorithm) && strcmp(op->name, "generate")
			? (op->multipart ? "multipart" : "oneshot")
			: "single";
	const char *name =
		!strcmp(op->name, "generate") ? "generate-store" : op->name;
	const char *kind = !strcmp(op->name, "generate")
				   ? "none"
				   : (pqc_sig_size(op->algorithm)
					      ? "message"
					      : (!strcmp(op->name, "encap")
							 ? "public_key"
							 : "ciphertext"));
	size_t bytes =
		!strcmp(op->name, "generate")
			? 0
			: (pqc_sig_size(op->algorithm)
				   ? op->bytes
				   : (!strcmp(op->name, "encap") ? op->pk_len
								 : op->ct_len));
	if (!sorted)
		return -1;
	for (unsigned p = op->multipart ? INIT : TOTAL; p < PHASES; p++) {
		double mean = 0, m2 = 0;
		for (unsigned i = 0; i < runs; i++) {
			double x = samples[i].ns[p] / 1e6, delta = x - mean;
			mean += delta / (i + 1);
			m2 += delta * (x - mean);
			sorted[i] = samples[i].ns[p];
			fprintf(r->samples,
				"%s,%s,%s,%s,%zu,%u,%s,%u,%" PRIu64 "\n",
				pqc_algorithm(op->algorithm)->cli_name, name,
				mode, kind, bytes, i + 1, phase_names[p],
				samples[i].calls[p], samples[i].ns[p]);
		}
		qsort(sorted, runs, sizeof(*sorted), compare_ns);
		double median = runs % 2 ? sorted[runs / 2] / 1e6
					 : (sorted[runs / 2 - 1] / 1e6 +
					    sorted[runs / 2] / 1e6) /
						   2;
		double sd = runs > 1 ? sqrt(m2 / (runs - 1)) : NAN;
		double cv = mean > 0 ? 100 * sd / mean : NAN;
		fprintf(r->summary,
			"%s,%s,%s,%s,%zu,%s,%u,%u,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f\n",
			pqc_algorithm(op->algorithm)->cli_name, name, mode,
			kind, bytes, phase_names[p], runs, samples[0].calls[p],
			sorted[0] / 1e6, median, mean, sorted[runs - 1] / 1e6,
			sd, cv);
		if (p == TOTAL)
			printf("%-10s %-14s %-9s %8zu bytes: median %.3f ms, mean %.3f ms, CV %.2f%% (n=%u)\n",
			       pqc_algorithm(op->algorithm)->cli_name, name,
			       mode, bytes, median, mean, cv, runs);
	}
	free(sorted);
	int failed = fflush(r->samples) != 0;
	failed |= fflush(r->summary) != 0;
	return failed || ferror(r->samples) || ferror(r->summary) ? -1 : 0;
}

static int run_case(struct reports *reports, const struct options *o,
		    uint32_t algorithm, const char *name, bool multipart,
		    size_t bytes)
{
	struct operation op = { .algorithm = algorithm,
				.name = name,
				.multipart = multipart,
				.bytes = bytes };
	struct sample *samples = calloc(o->runs, sizeof(*samples));
	TEEC_Result r = TEEC_SUCCESS;
	int status = 1;
	uint32_t actual_algorithm;
	const char *failure = "operation failed";
	op.message = calloc(bytes ? bytes : 1, 1);
	if (!samples || !op.message) {
		r = TEEC_ERROR_OUT_OF_MEMORY;
		goto out;
	}
	r = pqc_open(&op.client);
	if (r)
		goto out;
	if (strcmp(name, "generate")) {
		r = pqc_generate(&op.client, algorithm, op.id);
		if (r)
			goto out;
		op.created = true;
		op.pk_len = sizeof(op.pk);
		r = pqc_public(&op.client, op.id, &actual_algorithm, op.pk,
			       &op.pk_len);
		if (r)
			goto out;
		if (actual_algorithm != algorithm ||
		    op.pk_len != pqc_pk_size(algorithm)) {
			r = TEEC_ERROR_COMMUNICATION;
			goto out;
		}
		if (!strcmp(name, "verify"))
			r = signature(&op, true);
		else if (!strcmp(name, "decap"))
			r = encapsulate(&op);
		if (r)
			goto out;
	}
	for (unsigned i = 0; i < o->warmup + o->runs; i++) {
		struct sample warmup = { 0 };
		struct sample *s =
			i < o->warmup ? &warmup : &samples[i - o->warmup];
		unsigned updates =
			(bytes + PQC_MAX_CHUNK_SIZE - 1) / PQC_MAX_CHUNK_SIZE;
		if (interrupted) {
			failure = "interrupted";
			goto out;
		}
		pqc_set_timing(&op.client, collect, s);
		r = execute(&op);
		pqc_set_timing(&op.client, NULL, NULL);
		if (r)
			goto out;
		if (s->invalid ||
		    s->calls[TOTAL] != (multipart ? updates + 2 : 1) ||
		    (multipart &&
		     (s->calls[INIT] != 1 || s->calls[UPDATE] != updates ||
		      s->calls[FINAL] != 1))) {
			failure = "invalid timing sample";
			goto out;
		}
		r = validate(&op);
		if (r)
			goto out;
	}
	if (report(reports, &op, samples, o->runs)) {
		failure = "could not write benchmark reports";
		goto out;
	}
	status = 0;
out:
	pqc_set_timing(&op.client, NULL, NULL);
	if (status) {
		fprintf(stderr, "FAIL: %s %s: %s",
			pqc_algorithm(algorithm)->cli_name, name, failure);
		if (r)
			fprintf(stderr, " (0x%08" PRIx32 ": %s, origin %s)", r,
				pqc_result_string(r),
				pqc_origin_string(op.client.error_origin));
		fputc('\n', stderr);
	}
	if (op.created && pqc_delete(&op.client, op.id)) {
		fprintf(stderr, "Could not delete test key ");
		for (size_t i = 0; i < sizeof(op.id); i++)
			fprintf(stderr, "%02x", op.id[i]);
		fputc('\n', stderr);
		status = 1;
	}
	pqc_close(&op.client);
	pqc_clear(op.secret, sizeof(op.secret));
	pqc_clear(op.recovered, sizeof(op.recovered));
	free(op.message);
	free(samples);
	return status;
}

static FILE *open_report(const char *directory, const char *name)
{
	char path[PATH_MAX];
	int length = snprintf(path, sizeof(path), "%s/%s", directory, name);
	if (length < 0 || (size_t)length >= sizeof(path)) {
		errno = ENAMETOOLONG;
		return NULL;
	}
	return fopen(path, "wx");
}

static void metadata_file(FILE *out, const char *key, const char *path)
{
	char line[256];
	FILE *in = fopen(path, "r");
	fprintf(out, "%s=", key);
	if (in && fgets(line, sizeof(line), in)) {
		line[strcspn(line, "\r\n")] = 0;
		fprintf(out, "%s\n", line);
	} else
		fputs("unavailable\n", out);
	if (in)
		fclose(in);
}

static int metadata(FILE *out, const struct options *o)
{
	struct utsname u;
	struct timespec resolution;
	time_t now = time(NULL);
	struct tm utc;
	char timestamp[64] = "unknown";
	if (gmtime_r(&now, &utc))
		strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ",
			 &utc);
	fprintf(out, "started_utc=%s\nlabel=%s\n%s\n", timestamp, o->label,
		PQC_BENCH_BUILD);
	fprintf(out,
		"chunk_bytes=%u\nruns=%u\nwarmup=%u\nalgorithm=%s\noperation=%s\nmode=%s\n",
		PQC_MAX_CHUNK_SIZE, o->runs, o->warmup,
		o->algorithm ? pqc_algorithm(o->algorithm)->cli_name : "all",
		o->operation, o->mode);
	if (o->fixed_bytes)
		fprintf(out, "message_bytes=%zu\n", o->bytes);
	else
		fputs("message_bytes=sweep\n", out);
	if (!uname(&u))
		fprintf(out, "system=%s %s %s\n", u.sysname, u.release,
			u.machine);
	if (!clock_getres(CLOCK_MONOTONIC, &resolution))
		fprintf(out,
			"clock=CLOCK_MONOTONIC\nclock_resolution_ns=%" PRIu64
			"\n",
			(uint64_t)resolution.tv_sec * UINT64_C(1000000000) +
				resolution.tv_nsec);
	metadata_file(out, "board", "/sys/firmware/devicetree/base/model");
	metadata_file(out, "cpu0_governor",
		      "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor");
	metadata_file(out, "cpu0_frequency_khz_start",
		      "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq");
	fputs("messages=zero-filled; context=empty\ntiming=TEEC_InvokeCommand only; includes TA storage; excludes client setup and validation\n"
	      "stddev=sample (n-1); CV=100*stddev/mean; nan when undefined\n"
	      "build_note=build configuration describes this runner; identify deployed TA/OP-TEE in label\n",
	      out);
	return fflush(out) || ferror(out) ? -1 : 0;
}

static bool wanted(const struct options *o, const char *operation)
{
	return !strcmp(o->operation, "all") || !strcmp(o->operation, operation);
}

static int run_all(struct reports *r, const struct options *o)
{
	const size_t sizes[] = { 0,
				 1,
				 32,
				 256,
				 1024,
				 4096,
				 PQC_MAX_CHUNK_SIZE - 1,
				 PQC_MAX_CHUNK_SIZE,
				 PQC_MAX_CHUNK_SIZE + 1,
				 2 * PQC_MAX_CHUNK_SIZE - 1,
				 2 * PQC_MAX_CHUNK_SIZE,
				 2 * PQC_MAX_CHUNK_SIZE + 1,
				 PQC_MAX_MESSAGE,
				 PQC_MAX_MESSAGE + 1,
				 1048576 };
	for (uint32_t a = 1; a <= PQC_ALGORITHM_COUNT; a++) {
		if (o->algorithm && a != o->algorithm)
			continue;
		if (wanted(o, "generate") &&
		    run_case(r, o, a, "generate", false, 0))
			return 1;
		if (pqc_ct_size(a)) {
			if (wanted(o, "encap") &&
			    run_case(r, o, a, "encap", false, 0))
				return 1;
			if (wanted(o, "decap") &&
			    run_case(r, o, a, "decap", false, 0))
				return 1;
			continue;
		}
		for (size_t i = 0; i < (o->fixed_bytes ? 1 : ARRAY_SIZE(sizes));
		     i++) {
			size_t bytes = o->fixed_bytes ? o->bytes : sizes[i];
			bool duplicate = false;
			for (size_t j = 0; !o->fixed_bytes && j < i; j++)
				if (sizes[j] == bytes)
					duplicate = true;
			if (duplicate)
				continue;
			for (unsigned multipart = 0; multipart <= 1;
			     multipart++) {
				if ((!multipart &&
				     (bytes > PQC_MAX_MESSAGE ||
				      !strcmp(o->mode, "multipart"))) ||
				    (multipart && !strcmp(o->mode, "oneshot")))
					continue;
				if (wanted(o, "sign") &&
				    run_case(r, o, a, "sign", multipart, bytes))
					return 1;
				if (wanted(o, "verify") &&
				    run_case(r, o, a, "verify", multipart,
					     bytes))
					return 1;
			}
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct options o;
	struct reports r = { 0 };
	char temporary[] = "/tmp/pqc-tz-bench.XXXXXX";
	int status = 1;
	struct sigaction action = { .sa_handler = stop };
	if (argc == 2 && !strcmp(argv[1], "--help")) {
		usage(argv[0]);
		return 0;
	}
	if (parse(argc, argv, &o)) {
		usage(argv[0]);
		return 1;
	}
	umask(077);
	if (o.output) {
		if (mkdir(o.output, 0700)) {
			perror(o.output);
			return 1;
		}
	} else {
		o.output = mkdtemp(temporary);
		if (!o.output) {
			perror("mkdtemp");
			return 1;
		}
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("Reports: %s (complete only when metadata ends with status=complete)\n",
	       o.output);
	/* Benchmark collection is independent of the CLI's diagnostic logging. */
	if (unsetenv("PQC_TZ_TIMING"))
		goto out;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL) ||
	    sigaction(SIGTERM, &action, NULL))
		goto out;
	r.metadata = open_report(o.output, "metadata.txt");
	r.samples = open_report(o.output, "samples.csv");
	r.summary = open_report(o.output, "summary.csv");
	if (!r.metadata || !r.samples || !r.summary) {
		perror("report creation");
		goto out;
	}
	if (metadata(r.metadata, &o))
		goto out;
	fputs("algorithm,operation,mode,input_kind,input_bytes,iteration,phase,invocations,invoke_ns\n",
	      r.samples);
	fputs("algorithm,operation,mode,input_kind,input_bytes,phase,runs,invocations,min_ms,median_ms,mean_ms,max_ms,stddev_ms,cv_percent\n",
	      r.summary);
	status = run_all(&r, &o);
out:
	if (r.samples && fclose(r.samples))
		status = 1;
	if (r.summary && fclose(r.summary))
		status = 1;
	if (interrupted)
		status = 1;
	if (r.metadata) {
		metadata_file(
			r.metadata, "cpu0_frequency_khz_end",
			"/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq");
		fprintf(r.metadata, "status=%s\n",
			status ? "incomplete" : "complete");
		if (fclose(r.metadata))
			status = 1;
	}
	printf("%s: benchmark reports in %s\n",
	       status ? "FAIL (incomplete)" : "PASS", o.output);
	return status;
}
