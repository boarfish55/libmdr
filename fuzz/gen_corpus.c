/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 *
 * Emits valid MDR messages, one per file, into a corpus directory so the
 * coverage-guided fuzzers start from well-framed inputs and mutate from
 * there instead of rediscovering the header layout from scratch. The seeds
 * are packed with pmdr_pack() over the same specs the unpack harness
 * applies, so they land squarely on the decode paths we care about.
 *
 *   usage: gen_corpus <dir>
 *
 * Built without the fuzzer sanitizer (it has its own main()).
 */
#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <mdr/mdr.h>

#include "fuzz_specs.h"

static const char *corpus_dir;

static void
emit(const char *name, const void *buf, size_t sz)
{
	char  path[1024];
	FILE *f;

	if (snprintf(path, sizeof(path), "%s/%s", corpus_dir, name)
	    >= (int)sizeof(path))
		errx(1, "seed path too long: %s", name);
	if ((f = fopen(path, "wb")) == NULL)
		err(1, "fopen %s", path);
	if (sz != 0 && fwrite(buf, 1, sz, f) != sz)
		err(1, "fwrite %s", path);
	if (fclose(f) != 0)
		err(1, "fclose %s", path);
	printf("  %s (%zu bytes)\n", name, sz);
}

static void
gen_scalars(void)
{
	char            buf[512];
	struct pmdr     pm;
	struct pmdr_vec pv[12];

	if (pmdr_init(&pm, buf, sizeof(buf), MDR_FNONE) == MDR_FAIL)
		err(1, "pmdr_init");
	pv[0].type  = MDR_U8;  pv[0].v.u8   = 0x7f;
	pv[1].type  = MDR_U16; pv[1].v.u16  = 0xbeef;
	pv[2].type  = MDR_U32; pv[2].v.u32  = 0xdeadbeef;
	pv[3].type  = MDR_U64; pv[3].v.u64  = 0x1122334455667788ULL;
	pv[4].type  = MDR_I8;  pv[4].v.i8   = -8;
	pv[5].type  = MDR_I16; pv[5].v.i16  = -1234;
	pv[6].type  = MDR_I32; pv[6].v.i32  = -123456;
	pv[7].type  = MDR_I64; pv[7].v.i64  = -9876543210LL;
	pv[8].type  = MDR_F32; pv[8].v.f32  = 1.25f;
	pv[9].type  = MDR_F64; pv[9].v.f64  = 2.5;
	pv[10].type = MDR_S;   pv[10].v.s   = "hello";
	pv[11].type = MDR_B;   pv[11].v.b.bytes = "\x00\x01\x02\x03";
	                       pv[11].v.b.sz    = 4;
	if (pmdr_pack(&pm, fuzz_spec_scalars, pv, 12) == MDR_FAIL)
		err(1, "pmdr_pack scalars");
	emit("scalars", pmdr_buf(&pm), pmdr_size(&pm));
}

static void
gen_arrays(void)
{
	char            buf[1024];
	struct pmdr     pm, nested0, nested1;
	char            nbuf0[64], nbuf1[64];
	struct pmdr     am_items[2];
	struct pmdr_vec pv[12];

	uint8_t  au8[]  = { 1, 2, 3 };
	uint16_t au16[] = { 10, 20, 30 };
	uint32_t au32[] = { 100, 200, 300 };
	uint64_t au64[] = { 1000, 2000 };
	int8_t   ai8[]  = { -1, -2, -3 };
	int16_t  ai16[] = { -10, -20 };
	int32_t  ai32[] = { -100, -200 };
	int64_t  ai64[] = { -1000, -2000 };
	float    af32[] = { 1.5f, 2.5f };
	double   af64[] = { 3.5, 4.5 };
	const char *as[] = { "red", "green", "blue" };

	/* Two nested empty messages for the MDR_AM array. */
	if (pmdr_init(&nested0, nbuf0, sizeof(nbuf0), MDR_FNONE) == MDR_FAIL ||
	    pmdr_pack(&nested0, mdr_msg_ping, NULL, 0) == MDR_FAIL)
		err(1, "pmdr nested0");
	if (pmdr_init(&nested1, nbuf1, sizeof(nbuf1), MDR_FNONE) == MDR_FAIL ||
	    pmdr_pack(&nested1, mdr_msg_ping, NULL, 0) == MDR_FAIL)
		err(1, "pmdr nested1");
	am_items[0] = nested0;
	am_items[1] = nested1;

	if (pmdr_init(&pm, buf, sizeof(buf), MDR_FNONE) == MDR_FAIL)
		err(1, "pmdr_init");
	pv[0].type = MDR_AU8;  pv[0].v.au8.items  = au8;  pv[0].v.au8.length  = 3;
	pv[1].type = MDR_AU16; pv[1].v.au16.items = au16; pv[1].v.au16.length = 3;
	pv[2].type = MDR_AU32; pv[2].v.au32.items = au32; pv[2].v.au32.length = 3;
	pv[3].type = MDR_AU64; pv[3].v.au64.items = au64; pv[3].v.au64.length = 2;
	pv[4].type = MDR_AI8;  pv[4].v.ai8.items  = ai8;  pv[4].v.ai8.length  = 3;
	pv[5].type = MDR_AI16; pv[5].v.ai16.items = ai16; pv[5].v.ai16.length = 2;
	pv[6].type = MDR_AI32; pv[6].v.ai32.items = ai32; pv[6].v.ai32.length = 2;
	pv[7].type = MDR_AI64; pv[7].v.ai64.items = ai64; pv[7].v.ai64.length = 2;
	pv[8].type = MDR_AF32; pv[8].v.af32.items = af32; pv[8].v.af32.length = 2;
	pv[9].type = MDR_AF64; pv[9].v.af64.items = af64; pv[9].v.af64.length = 2;
	pv[10].type = MDR_AS;  pv[10].v.as.items  = as;   pv[10].v.as.length  = 3;
	pv[11].type = MDR_AM;  pv[11].v.am.items  = am_items;
	                       pv[11].v.am.length = 2;
	if (pmdr_pack(&pm, fuzz_spec_arrays, pv, 12) == MDR_FAIL)
		err(1, "pmdr_pack arrays");
	emit("arrays", pmdr_buf(&pm), pmdr_size(&pm));
}

static void
gen_mdr(void)
{
	char            buf[256], nbuf[128];
	struct pmdr     pm, nested;
	struct pmdr_vec pv[1];

	/* A plain empty message stands in as the nested payload. */
	if (pmdr_init(&nested, nbuf, sizeof(nbuf), MDR_FNONE) == MDR_FAIL ||
	    pmdr_pack(&nested, mdr_msg_ping, NULL, 0) == MDR_FAIL)
		err(1, "pmdr nested");

	if (pmdr_init(&pm, buf, sizeof(buf), MDR_FNONE) == MDR_FAIL)
		err(1, "pmdr_init");
	pv[0].type   = MDR_M;
	pv[0].v.pmdr = &nested;
	if (pmdr_pack(&pm, fuzz_spec_mdr, pv, 1) == MDR_FAIL)
		err(1, "pmdr_pack mdr");
	emit("mdr", pmdr_buf(&pm), pmdr_size(&pm));
}

static void
gen_rseq(void)
{
	char            buf[1024];
	struct pmdr     pm;
	struct pmdr_vec pv[2];
	struct pmdr_vec seq0[2 * 2];  /* 2 rows x { U8, S }     */
	struct pmdr_vec seq1[2 * 2];  /* 2 rows x { I16, AU32 } */
	uint32_t        au32[] = { 0, 1, 2 };

	seq0[MDR_RSEQ_IDX(2, 0, 0)].type = MDR_U8;
	seq0[MDR_RSEQ_IDX(2, 0, 0)].v.u8 = 1;
	seq0[MDR_RSEQ_IDX(2, 0, 1)].type = MDR_S;
	seq0[MDR_RSEQ_IDX(2, 0, 1)].v.s  = "row0";
	seq0[MDR_RSEQ_IDX(2, 1, 0)].type = MDR_U8;
	seq0[MDR_RSEQ_IDX(2, 1, 0)].v.u8 = 2;
	seq0[MDR_RSEQ_IDX(2, 1, 1)].type = MDR_S;
	seq0[MDR_RSEQ_IDX(2, 1, 1)].v.s  = "row1";

	seq1[MDR_RSEQ_IDX(2, 0, 0)].type = MDR_I16;
	seq1[MDR_RSEQ_IDX(2, 0, 0)].v.i16 = -10;
	seq1[MDR_RSEQ_IDX(2, 0, 1)].type = MDR_AU32;
	seq1[MDR_RSEQ_IDX(2, 0, 1)].v.au32.items  = au32;
	seq1[MDR_RSEQ_IDX(2, 0, 1)].v.au32.length = 3;
	seq1[MDR_RSEQ_IDX(2, 1, 0)].type = MDR_I16;
	seq1[MDR_RSEQ_IDX(2, 1, 0)].v.i16 = -11;
	seq1[MDR_RSEQ_IDX(2, 1, 1)].type = MDR_AU32;
	seq1[MDR_RSEQ_IDX(2, 1, 1)].v.au32.items  = au32;
	seq1[MDR_RSEQ_IDX(2, 1, 1)].v.au32.length = 3;

	if (pmdr_init(&pm, buf, sizeof(buf), MDR_FNONE) == MDR_FAIL)
		err(1, "pmdr_init");
	pv[0].type = MDR_RSEQ;
	pv[0].v.rseq.items  = seq0;
	pv[0].v.rseq.length = PMDRVECLEN(seq0);
	pv[1].type = MDR_RSEQ;
	pv[1].v.rseq.items  = seq1;
	pv[1].v.rseq.length = PMDRVECLEN(seq1);
	if (pmdr_pack(&pm, fuzz_spec_rseq, pv, 2) == MDR_FAIL)
		err(1, "pmdr_pack rseq");
	emit("rseq", pmdr_buf(&pm), pmdr_size(&pm));
}

static void
gen_rseq_wide(void)
{
	enum { ROWS = 2, COLS = 12 };

	char            buf[2048];
	struct pmdr     pm;
	struct pmdr_vec pv[1];
	struct pmdr_vec seq[COLS * ROWS];
	int             r;

	static uint8_t  au8[ROWS][3]  = { { 10, 11, 12 }, { 20, 21, 22 } };
	static int16_t  ai16[ROWS][3] = { { -1, -2, -3 }, { -4, -5, -6 } };
	static double   af64[ROWS][2] = { { 1.5, 2.5 }, { 3.5, 4.5 } };
	static uint8_t  blob[ROWS][4] = {
		{ 0xde, 0xad, 0xbe, 0xef }, { 0x01, 0x02, 0x03, 0x04 }
	};
	static const char *as[ROWS][2] = {
		{ "red", "green" }, { "blue", "cyan" }
	};

	for (r = 0; r < ROWS; r++) {
		seq[MDR_RSEQ_IDX(COLS, r, 0)].type  = MDR_U32;
		seq[MDR_RSEQ_IDX(COLS, r, 0)].v.u32 = 0xcafe0000 + r;
		seq[MDR_RSEQ_IDX(COLS, r, 1)].type  = MDR_U64;
		seq[MDR_RSEQ_IDX(COLS, r, 1)].v.u64 = 0x1122334455660000ULL + r;
		seq[MDR_RSEQ_IDX(COLS, r, 2)].type  = MDR_I8;
		seq[MDR_RSEQ_IDX(COLS, r, 2)].v.i8  = -8 - r;
		seq[MDR_RSEQ_IDX(COLS, r, 3)].type  = MDR_I32;
		seq[MDR_RSEQ_IDX(COLS, r, 3)].v.i32 = -123456 - r;
		seq[MDR_RSEQ_IDX(COLS, r, 4)].type  = MDR_I64;
		seq[MDR_RSEQ_IDX(COLS, r, 4)].v.i64 = -9876543210LL - r;
		seq[MDR_RSEQ_IDX(COLS, r, 5)].type  = MDR_F32;
		seq[MDR_RSEQ_IDX(COLS, r, 5)].v.f32 = 1.25f + r;
		seq[MDR_RSEQ_IDX(COLS, r, 6)].type  = MDR_F64;
		seq[MDR_RSEQ_IDX(COLS, r, 6)].v.f64 = 2.5 + r;
		seq[MDR_RSEQ_IDX(COLS, r, 7)].type  = MDR_B;
		seq[MDR_RSEQ_IDX(COLS, r, 7)].v.b.bytes = blob[r];
		seq[MDR_RSEQ_IDX(COLS, r, 7)].v.b.sz    = sizeof(blob[r]);
		seq[MDR_RSEQ_IDX(COLS, r, 8)].type  = MDR_AU8;
		seq[MDR_RSEQ_IDX(COLS, r, 8)].v.au8.items  = au8[r];
		seq[MDR_RSEQ_IDX(COLS, r, 8)].v.au8.length = 3;
		seq[MDR_RSEQ_IDX(COLS, r, 9)].type  = MDR_AI16;
		seq[MDR_RSEQ_IDX(COLS, r, 9)].v.ai16.items  = ai16[r];
		seq[MDR_RSEQ_IDX(COLS, r, 9)].v.ai16.length = 3;
		seq[MDR_RSEQ_IDX(COLS, r, 10)].type = MDR_AF64;
		seq[MDR_RSEQ_IDX(COLS, r, 10)].v.af64.items  = af64[r];
		seq[MDR_RSEQ_IDX(COLS, r, 10)].v.af64.length = 2;
		seq[MDR_RSEQ_IDX(COLS, r, 11)].type = MDR_AS;
		seq[MDR_RSEQ_IDX(COLS, r, 11)].v.as.items  = as[r];
		seq[MDR_RSEQ_IDX(COLS, r, 11)].v.as.length = 2;
	}

	if (pmdr_init(&pm, buf, sizeof(buf), MDR_FNONE) == MDR_FAIL)
		err(1, "pmdr_init");
	pv[0].type = MDR_RSEQ;
	pv[0].v.rseq.items  = seq;
	pv[0].v.rseq.length = PMDRVECLEN(seq);
	if (pmdr_pack(&pm, fuzz_spec_rseq_wide, pv, 1) == MDR_FAIL)
		err(1, "pmdr_pack rseq_wide");
	emit("rseq_wide", pmdr_buf(&pm), pmdr_size(&pm));
}

/*
 * Message carrying the header-embedded feature fields (stream/acct/trace ID).
 * These live entirely in the header, so pmdr_size() covers them — no trailing
 * content needed. Unlocks umdr_stream_id/acct_id/trace_id and the matching
 * branches in umdr_init/umdr_print, which MDR_FNONE messages never reach.
 */
static void
gen_flagged(void)
{
	char               buf[256];
	struct pmdr        pm;
	union mdr_trace_id tid = {
		.u8 = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
			0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff }
	};

	if (pmdr_init(&pm, buf, sizeof(buf),
	    MDR_FSTREAMID | MDR_FACCTID | MDR_FTRACEID) == MDR_FAIL)
		err(1, "pmdr_init flagged");
	if (pmdr_pack(&pm, mdr_msg_ping, NULL, 0) == MDR_FAIL)
		err(1, "pmdr_pack flagged");
	if (pmdr_set_stream_id(&pm, 0x1122334455667788ULL) == MDR_FAIL)
		err(1, "pmdr_set_stream_id");
	if (pmdr_set_acct_id(&pm, 0x99aabbccddeeff00ULL) == MDR_FAIL)
		err(1, "pmdr_set_acct_id");
	if (pmdr_set_trace_id(&pm, &tid) == MDR_FAIL)
		err(1, "pmdr_set_trace_id");
	emit("flagged", pmdr_buf(&pm), pmdr_size(&pm));
}

/*
 * Message with tail bytes: arbitrary content appended after the structured
 * payload and NOT counted in pmdr_size(). Exercises the MDR_FTAILBYTES path
 * in umdr_init/umdr_print. The tail content is written after the structured
 * buffer to form a complete on-wire message.
 */
static void
gen_tailbytes(void)
{
	char        buf[256];
	char        msg[512];
	struct pmdr pm;
	uint64_t    hdrsz;
	const char  tail[] = "TAILBYTES-arbitrary-trailing-content";
	size_t      tlen = sizeof(tail) - 1;

	if (pmdr_init(&pm, buf, sizeof(buf), MDR_FTAILBYTES) == MDR_FAIL)
		err(1, "pmdr_init tailbytes");
	if (pmdr_pack(&pm, mdr_msg_ping, NULL, 0) == MDR_FAIL)
		err(1, "pmdr_pack tailbytes");
	if (pmdr_add_tail_bytes(&pm, tlen) == MDR_FAIL)
		err(1, "pmdr_add_tail_bytes");

	hdrsz = pmdr_size(&pm);
	if (hdrsz + tlen > sizeof(msg))
		errx(1, "tailbytes seed too large");
	memcpy(msg, pmdr_buf(&pm), hdrsz);
	memcpy(msg + hdrsz, tail, tlen);
	emit("tailbytes", msg, hdrsz + tlen);
}

int
main(int argc, char **argv)
{
	if (argc != 2)
		errx(1, "usage: %s <corpus-dir>", argv[0]);
	corpus_dir = argv[1];

	fuzz_register_specs();

	printf("writing seeds to %s:\n", corpus_dir);
	gen_scalars();
	gen_arrays();
	gen_mdr();
	gen_rseq();
	gen_rseq_wide();
	gen_flagged();
	gen_tailbytes();
	return 0;
}
