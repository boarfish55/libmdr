/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 *
 * Shared spec set for the mdr fuzz harnesses and the corpus generator.
 * A single place to declare the message shapes we throw at the decoder so
 * that gen_corpus produces seeds whose layout matches what the unpack
 * harness feeds to umdr_unpack().
 */
#ifndef FUZZ_SPECS_H
#define FUZZ_SPECS_H

#include <mdr/mdr.h>

/*
 * Spec files loaded by fuzz_register_specs(), relative to the source root:
 * the harnesses and gen_corpus are always run from there (see the fuzz
 * targets in GNUmakefile).
 */
#define BASE_SPEC_PATH "mdr.spec"
#define FUZZ_SPEC_PATH "fuzz/fuzz.spec"

/* Must match the entries in fuzz/fuzz.spec. */
#define FUZZ_DCV_SCALARS   MDR_DCV(0x00000000, 0x0004, 0x0010)
#define FUZZ_DCV_ARRAYS    MDR_DCV(0x00000000, 0x0004, 0x0011)
#define FUZZ_DCV_MDR       MDR_DCV(0x00000000, 0x0004, 0x0012)
#define FUZZ_DCV_RSEQ      MDR_DCV(0x00000000, 0x0004, 0x0013)
#define FUZZ_DCV_RSEQ_WIDE MDR_DCV(0x00000000, 0x0004, 0x0014)

/*
 * Loads the shipped and fuzz-local spec files, then resolves the specs
 * above. Idempotent: safe to call from LLVMFuzzerInitialize and from
 * gen_corpus main(). Aborts on failure (there is nothing sensible a harness
 * can do without specs).
 */
void fuzz_register_specs(void);

/* Populated by fuzz_register_specs(). */
extern const struct mdr_spec *fuzz_spec_scalars;
extern const struct mdr_spec *fuzz_spec_arrays;
extern const struct mdr_spec *fuzz_spec_mdr;
extern const struct mdr_spec *fuzz_spec_rseq;
extern const struct mdr_spec *fuzz_spec_rseq_wide;

/*
 * NULL-terminated table of every spec the unpack harness applies to an
 * input, custom and built-in. Valid only after fuzz_register_specs().
 */
extern const struct mdr_spec *fuzz_all_specs[];

#endif /* FUZZ_SPECS_H */
