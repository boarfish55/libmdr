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

/* Every scalar width, plus a string and a byte blob. */
static struct mdr_def def_scalars = {
	FUZZ_DCV_SCALARS,
	"fuzz.scalars",
	{
		MDR_U8, MDR_U16, MDR_U32, MDR_U64,
		MDR_I8, MDR_I16, MDR_I32, MDR_I64,
		MDR_F32, MDR_F64,
		MDR_S, MDR_B,
		MDR_LAST
	}
};

/* Every array kind, including the nested-message array (MDR_AM). */
static struct mdr_def def_arrays = {
	FUZZ_DCV_ARRAYS,
	"fuzz.arrays",
	{
		MDR_AU8, MDR_AU16, MDR_AU32, MDR_AU64,
		MDR_AI8, MDR_AI16, MDR_AI32, MDR_AI64,
		MDR_AF32, MDR_AF64,
		MDR_AS, MDR_AM,
		MDR_LAST
	}
};

/* A single nested message. */
static struct mdr_def def_mdr = {
	FUZZ_DCV_MDR,
	"fuzz.mdr",
	{
		MDR_M,
		MDR_LAST
	}
};

/* Two repeated sequences, mirroring msg_test_6. */
static struct mdr_def def_rseq = {
	FUZZ_DCV_RSEQ,
	"fuzz.rseq",
	{
		MDR_RSEQ, MDR_U8, MDR_S, MDR_END_RSEQ,
		MDR_RSEQ, MDR_I16, MDR_AU32, MDR_END_RSEQ,
		MDR_LAST
	}
};

/*
 * A wide repeated sequence exercising every packable element type inside an
 * rseq, mirroring msg_test_7. This is the densest path through the "nochk"
 * row walkers.
 */
static struct mdr_def def_rseq_wide = {
	FUZZ_DCV_RSEQ_WIDE,
	"fuzz.rseq.wide",
	{
		MDR_RSEQ,
		MDR_U32, MDR_U64, MDR_I8, MDR_I32, MDR_I64, MDR_F32, MDR_F64,
		MDR_B, MDR_AU8, MDR_AI16, MDR_AF64, MDR_AS,
		MDR_END_RSEQ,
		MDR_LAST
	}
};

const struct mdr_spec *fuzz_all_specs[16];

static const struct mdr_spec *
reg(struct mdr_def *def)
{
	const struct mdr_spec *s;

	if ((s = mdr_register_spec(def)) == NULL)
		err(1, "mdr_register_spec(%s)", def->label);
	return s;
}

void
fuzz_register_specs(void)
{
	static int  done = 0;
	size_t      n = 0;
	char *const specs[] = { "mdr.spec", NULL };

	if (done)
		return;
	done = 1;

	if (mdr_load_specs(specs, NULL) == MDR_FAIL)
		err(1, "mdr_register_builtin_specs");

	fuzz_spec_scalars   = reg(&def_scalars);
	fuzz_spec_arrays    = reg(&def_arrays);
	fuzz_spec_mdr       = reg(&def_mdr);
	fuzz_spec_rseq      = reg(&def_rseq);
	fuzz_spec_rseq_wide = reg(&def_rseq_wide);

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
