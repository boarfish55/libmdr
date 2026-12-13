/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 *
 * Print harness. umdr_init() frames the raw input, then umdr_print()
 * renders it. mdr_print() looks the DCV up in the registry, so the specs
 * from fuzz.spec and mdr.spec are loaded first; a DCV with no spec only
 * gets a hex dump of its payload. Unlike fuzz_umdr_unpack, which applies
 * every spec to every input, the spec used here is the one the input's own
 * DCV selects, so this covers the lookup and rendering paths.
 *
 * Build with -fsanitize=fuzzer,address,undefined; ASan/UBSan do the
 * catching, the fuzzer just drives inputs.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <mdr/mdr.h>
#include "fuzz_specs.h"

/* Opened once; reused across iterations so print I/O never dominates. */
static FILE *sink;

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
	struct umdr um;

	if (sink == NULL) {
		if ((sink = fopen("/dev/null", "w")) == NULL)
			return 0;
	}

	/*
	 * Accept every defined feature (MDR_FALL) so the optional-header paths
	 * (stream/acct/trace ID) are reachable: umdr_init bounces
	 * any message carrying a feature bit not in accept_features, so passing
	 * MDR_FNONE would make that whole class of decode code unreachable.
	 */
	if (umdr_init(&um, data, len, MDR_FALL) == MDR_FAIL)
		return 0;

	umdr_print(sink, &um);
	return 0;
}
