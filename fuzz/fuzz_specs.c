/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <err.h>
#include <stddef.h>

#include <mdr/mdr.h>

#include "fuzz_specs.h"

const struct mdr_spec *fuzz_spec_scalars;
const struct mdr_spec *fuzz_spec_arrays;
const struct mdr_spec *fuzz_spec_mdr;
const struct mdr_spec *fuzz_spec_rseq;
const struct mdr_spec *fuzz_spec_rseq_wide;

const struct mdr_spec *fuzz_all_specs[16];

static const struct mdr_spec *
get(uint64_t dcv, const char *label)
{
	const struct mdr_spec *s;

	if ((s = mdr_get_spec(dcv)) == NULL)
		errx(1, "mdr_get_spec(%s): not in %s", label, FUZZ_SPEC_PATH);
	return s;
}

void
fuzz_register_specs(void)
{
	static int  done = 0;
	size_t      n = 0;
	char *const specs[] = { BASE_SPEC_PATH, FUZZ_SPEC_PATH, NULL };

	if (done)
		return;
	done = 1;

	if (mdr_load_specs(specs, NULL) == MDR_FAIL)
		errx(1, "mdr_load_specs");

	fuzz_spec_scalars   = get(FUZZ_DCV_SCALARS, "mdr.test.scalars");
	fuzz_spec_arrays    = get(FUZZ_DCV_ARRAYS, "mdr.test.arrays");
	fuzz_spec_mdr       = get(FUZZ_DCV_MDR, "mdr.test.mdr");
	fuzz_spec_rseq      = get(FUZZ_DCV_RSEQ, "mdr.test.rseq");
	fuzz_spec_rseq_wide = get(FUZZ_DCV_RSEQ_WIDE, "mdr.test.rseq.wide");

	fuzz_all_specs[n++] = fuzz_spec_scalars;
	fuzz_all_specs[n++] = fuzz_spec_arrays;
	fuzz_all_specs[n++] = fuzz_spec_mdr;
	fuzz_all_specs[n++] = fuzz_spec_rseq;
	fuzz_all_specs[n++] = fuzz_spec_rseq_wide;
	/* A couple of real over-the-wire specs for good measure. */
	fuzz_all_specs[n++] = mdr_msg_mdrd_bein;
	fuzz_all_specs[n++] = mdr_msg_error;
	fuzz_all_specs[n++] = NULL;
}
