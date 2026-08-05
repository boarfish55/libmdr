/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 *
 * Typed-decode harness. For each input it applies every spec in
 * fuzz_all_specs[] (umdr_unpack does not validate dcv against the spec, so
 * any spec can be tried against any bytes) and then walks the unpacked
 * vector through the public accessor API: umdr_vec_a*() for arrays,
 * umdr_rseq() for repeated sequences, umdr_vec_am()/umdr_print() for nested
 * messages. That accessor walk is what drives the "nochk" element readers
 * where length fields are trusted.
 *
 * The um is re-initialised before every spec attempt: umdr_unpack advances
 * an internal field cursor that umdr_init resets, so reusing a um across
 * specs without re-init would resume mid-spec.
 *
 * Build with -fsanitize=fuzzer,address,undefined.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <mdr/mdr.h>

#include "fuzz_specs.h"

/*
 * Bound on how many elements/rows we ever pull out. The accessors copy
 * MIN(claimed_length, maxlen) elements, so a fixed destination of this size
 * with maxlen == UV_MAX is always a safe sink regardless of the (attacker
 * controlled) claimed length.
 */
#define UV_MAX 256

static FILE *sink;

static void fuzz_walk(struct umdr_vec *uv, size_t n, int depth);

/* Drain one array vector into a bounded stack buffer, per element type. */
static void
walk_array(struct umdr_vec *v)
{
	union {
		uint8_t  u8[UV_MAX];
		uint16_t u16[UV_MAX];
		uint32_t u32[UV_MAX];
		uint64_t u64[UV_MAX];
		int8_t   i8[UV_MAX];
		int16_t  i16[UV_MAX];
		int32_t  i32[UV_MAX];
		int64_t  i64[UV_MAX];
		float    f32[UV_MAX];
		double   f64[UV_MAX];
		const char *s[UV_MAX];
	} out;

	switch (v->type) {
	case MDR_AU8:  umdr_vec_au8(&v->v.au8, out.u8, UV_MAX);    break;
	case MDR_AU16: umdr_vec_au16(&v->v.au16, out.u16, UV_MAX); break;
	case MDR_AU32: umdr_vec_au32(&v->v.au32, out.u32, UV_MAX); break;
	case MDR_AU64: umdr_vec_au64(&v->v.au64, out.u64, UV_MAX); break;
	case MDR_AI8:  umdr_vec_ai8(&v->v.ai8, out.i8, UV_MAX);    break;
	case MDR_AI16: umdr_vec_ai16(&v->v.ai16, out.i16, UV_MAX); break;
	case MDR_AI32: umdr_vec_ai32(&v->v.ai32, out.i32, UV_MAX); break;
	case MDR_AI64: umdr_vec_ai64(&v->v.ai64, out.i64, UV_MAX); break;
	case MDR_AF32: umdr_vec_af32(&v->v.af32, out.f32, UV_MAX); break;
	case MDR_AF64: umdr_vec_af64(&v->v.af64, out.f64, UV_MAX); break;
	case MDR_AS:   umdr_vec_as(&v->v.as, out.s, UV_MAX);       break;
	default:                                                   break;
	}
}

static void
fuzz_walk(struct umdr_vec *uv, size_t n, int depth)
{
	size_t          i;
	int32_t         got, j;
	struct umdr     nested;
	struct mdr      am[UV_MAX];
	struct umdr_vec rows[UV_MAX];

	/* Cap recursion so a crafted nesting depth can't overflow our stack. */
	if (depth > 8)
		return;

	for (i = 0; i < n; i++) {
		switch (uv[i].type) {
		case MDR_M:
			nested.m = uv[i].v.m.m;
			umdr_print(sink, &nested);
			break;

		case MDR_AM:
			got = umdr_vec_am(&uv[i].v.am, am, UV_MAX);
			for (j = 0; got != MDR_FAIL && j < got; j++) {
				nested.m = am[j];
				umdr_print(sink, &nested);
			}
			break;

		case MDR_RSEQ:
			got = umdr_rseq(&uv[i].v.rseq, rows, UV_MAX);
			if (got != MDR_FAIL)
				fuzz_walk(rows, (size_t)got, depth + 1);
			break;

		case MDR_AU8:  case MDR_AU16: case MDR_AU32: case MDR_AU64:
		case MDR_AI8:  case MDR_AI16: case MDR_AI32: case MDR_AI64:
		case MDR_AF32: case MDR_AF64: case MDR_AS:
			walk_array(&uv[i]);
			break;

		default:
			/* Scalars/strings/bytes already extracted by unpack. */
			break;
		}
	}
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	fuzz_register_specs();
	if (sink == NULL)
		sink = fopen("/dev/null", "w");
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	const struct mdr_spec **sp;
	struct umdr             um;
	struct umdr_vec         uv[UV_MAX];

	for (sp = fuzz_all_specs; *sp != NULL; sp++) {
		if ((*sp)->vec_size > UV_MAX)
			continue;
		/* MDR_FALL: accept feature-flagged messages so the optional
		 * header fields get decoded (see fuzz_umdr_print.c). */
		if (umdr_init(&um, data, len, MDR_FALL) == MDR_FAIL)
			continue;
		if (umdr_unpack(&um, *sp, uv, UV_MAX) == MDR_FAIL)
			continue;
		fuzz_walk(uv, (*sp)->vec_size, 0);
	}
	return 0;
}
