/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 *
 * Spec-free decoder harness. umdr_init() frames the raw input, then
 * umdr_print() walks the whole self-describing structure generically:
 * scalars, strings, byte blobs, nested messages, every array kind and
 * repeated sequences. Broadest coverage for the least scaffolding, and it
 * needs no schema, so it exercises paths no single spec reaches.
 *
 * Build with -fsanitize=fuzzer,address,undefined; ASan/UBSan do the
 * catching, the fuzzer just drives inputs.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <mdr/mdr.h>

/* Opened once; reused across iterations so print I/O never dominates. */
static FILE *sink;

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
	struct umdr um;

	if (sink == NULL) {
		if ((sink = fopen("/dev/null", "w")) == NULL)
			return 0;
	}

	/*
	 * Accept every defined feature (MDR_FALL) so the optional-header paths
	 * (tail bytes, stream/acct/trace ID) are reachable: umdr_init bounces
	 * any message carrying a feature bit not in accept_features, so passing
	 * MDR_FNONE would make that whole class of decode code unreachable.
	 */
	if (umdr_init(&um, data, len, MDR_FALL) == MDR_FAIL)
		return 0;

	umdr_print(sink, &um);
	return 0;
}
