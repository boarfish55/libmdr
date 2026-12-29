/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/param.h>
#include <sys/tree.h>
#include <endian.h>
#include <err.h>
#include <errno.h>
#include <fts.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mdr/mdr.h>
#include <mdr/util.h>
#include "mdr_reg.h"

union mdr_num_v {
	uint8_t  u8;
	int8_t   i8;

	uint16_t u16;
	int16_t  i16;

	uint32_t u32;
	int32_t  i32;

	uint64_t u64;
	int64_t  i64;

	float    f32;
	double   f64;
};

const struct mdr_spec *mdr_msg_null = NULL;
const struct mdr_spec *mdr_msg_ping = NULL;
const struct mdr_spec *mdr_msg_pong = NULL;
const struct mdr_spec *mdr_msg_ok = NULL;
const struct mdr_spec *mdr_msg_error = NULL;

const struct mdr_spec *mdr_msg_mdrd_bein = NULL;
const struct mdr_spec *mdr_msg_mdrd_beout = NULL;
const struct mdr_spec *mdr_msg_mdrd_beout_empty = NULL;
const struct mdr_spec *mdr_msg_mdrd_beclose = NULL;
const struct mdr_spec *mdr_msg_mdrd_besesserr = NULL;
const struct mdr_spec *mdr_msg_mdrd_bebackoff = NULL;
const struct mdr_spec *mdr_msg_mdrd_beresume = NULL;

const struct mdr_spec *mdr_msg_fileserve_get = NULL;
const struct mdr_spec *mdr_msg_fileserve_get_ok = NULL;
const struct mdr_spec *mdr_msg_fileserve_put = NULL;
const struct mdr_spec *mdr_msg_fileserve_bytes = NULL;

static int
speccmp(struct mdr_spec *s1, struct mdr_spec *s2)
{
	if (s1->dcv < s2->dcv)
		return -1;
	if (s1->dcv > s2->dcv)
		return 1;
	return 0;
}

static int
speclabelcmp(struct mdr_spec *s1, struct mdr_spec *s2)
{
	return strcmp(s1->label, s2->label);
}

static char *const default_spec_paths[] = {
	MDR_SPEC_PATH,
	MDR_SPEC_DIR,
	NULL
};

/*
 * Indexed by enum mdr_type. These are the names the spec registry uses,
 * so mdr.spec(5) and anything rendering a decoded message agree on how a
 * type is spelled.
 */
static const char *type_names[] = {
	"",    /* 0 is not a type */

	"u8",
	"u16",
	"u32",
	"u64",

	"i8",
	"i16",
	"i32",
	"i64",

	"f32",
	"f64",

	"s",
	"b",
	"m",
	"rsvb",

	"au8",
	"au16",
	"au32",
	"au64",

	"ai8",
	"ai16",
	"ai32",
	"ai64",

	"af32",
	"af64",

	"as",
	"am",

	"rseq",
	"end_rseq"
};

const char *
mdr_type_name(uint8_t type)
{
	if (type < MDR_U8 || type > MDR_END_RSEQ)
		return NULL;
	return type_names[type];
}


/*
 * Both trees index the same struct mdr_spec allocations: by_id for
 * dispatching incoming traffic, by_label for name-addressable lookups.
 * A spec is in both or in neither.
 */
static struct {
	RB_HEAD(mdr_specs_by_id, mdr_spec)    by_id;
	RB_HEAD(mdr_specs_by_label, mdr_spec) by_label;
	size_t                                count;
} mdr_registry = {
	RB_INITIALIZER(&mdr_registry.by_id),
	RB_INITIALIZER(&mdr_registry.by_label),
	0
};

#pragma GCC visibility push(hidden)
RB_PROTOTYPE(mdr_specs_by_id, mdr_spec, entry, speccmp);
RB_GENERATE(mdr_specs_by_id, mdr_spec, entry, speccmp);
RB_PROTOTYPE(mdr_specs_by_label, mdr_spec, lentry, speclabelcmp);
RB_GENERATE(mdr_specs_by_label, mdr_spec, lentry, speclabelcmp);
#pragma GCC visibility pop


static uint64_t
mdr_size(const struct mdr *m)
{
	return be64buftoh(m->size);
}

static ptrdiff_t
mdr_tell(const struct mdr *m)
{
	return m->pos - m->buf;
}

static uint32_t
mdr_features(const struct mdr *m)
{
	return be32buftoh(m->features);
}

static int
mdr_can_fit(struct mdr *m, size_t n)
{
	uint8_t *tmp;

	if ((PTRDIFF_MAX - mdr_tell(m)) < n) {
		errno = EOVERFLOW;
		return 0;
	}

	if (m->buf_sz >= mdr_tell(m) + n)
		return 1;

	if (!m->dyn) {
		errno = EOVERFLOW;
		return 0;
	}

	if ((tmp = realloc(m->buf, mdr_tell(m) + n)) == NULL)
		return 0;

	m->buf_sz = mdr_tell(m) + n;
	if (tmp != m->buf) {
		m->pos = tmp + mdr_tell(m);

		m->size = (uint64_t *)(tmp +
		    ((uint8_t *)m->size - (uint8_t *)m->buf));
		m->features = (uint32_t *)(tmp +
		    ((uint8_t *)m->features - (uint8_t *)m->buf));
		m->dcv = (uint64_t *)(tmp +
		    ((uint8_t *)m->dcv - (uint8_t *)m->buf));

		if (mdr_features(m) & MDR_FSTREAMID)
			m->stream_id = (uint64_t *)(tmp +
			    ((uint8_t *)m->stream_id - (uint8_t *)m->buf));

		if (mdr_features(m) & MDR_FACCTID)
			m->acct_id = (uint64_t *)(tmp +
			    ((uint8_t *)m->acct_id - (uint8_t *)m->buf));

		if (mdr_features(m) & MDR_FTRACEID)
			m->trace_id = (uint8_t *)(tmp +
			    ((uint8_t *)m->trace_id - (uint8_t *)m->buf));

		m->buf = tmp;
	}

	return 1;
}

static ptrdiff_t
mdr_update_size(struct mdr *m)
{
	htobe64buf(m->size, mdr_tell(m));
	/*
	 * We return the size without trailing bytes to make
	 * it easy for callers to know where to start appending bytes
	 * in a buffer.
	 */
	return mdr_tell(m);
}

static ptrdiff_t
mdr_pack_num_nochk(struct mdr *m, uint8_t type, union mdr_num_v v)
{
	uint16_t u16;
	switch (type) {
	case MDR_U8:
	case MDR_I8:
		*(uint8_t *)m->pos = v.u8;
		m->pos += sizeof(uint8_t);
		break;
	case MDR_U16:
	case MDR_I16:
		u16 = htobe16(v.u16);
		memcpy(m->pos, &u16, sizeof(uint16_t));
		m->pos += sizeof(uint16_t);
		break;
	case MDR_U32:
	case MDR_I32:
	case MDR_F32:
		htobe32buf(m->pos, v.u32);
		m->pos += sizeof(uint32_t);
		break;
	case MDR_U64:
	case MDR_I64:
	case MDR_F64:
		htobe64buf(m->pos, v.u64);
		m->pos += sizeof(uint64_t);
		break;
	default:
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_update_size(m);
}

static ptrdiff_t
mdr_pack_bytes_nochk(struct mdr *m, const void *bytes, uint64_t bytes_sz)
{
	if (bytes_sz & 0x8000000000000000) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (bytes == NULL && bytes_sz != 0) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(m, bytes_sz +
	    ((bytes_sz <= 0x7f) ? sizeof(uint8_t) : sizeof(uint64_t))))
		return MDR_FAIL;

	/*
	 * Only store the byte string length as a single byte if the leading
	 * bit is zero. Otherwise use the full 8 bytes. This should prevent
	 * wasting 7 bytes for large numbers of small strings.
	 */
	if (bytes_sz <= 0x7f) {
		*(uint8_t *)m->pos = (uint8_t)bytes_sz;
		m->pos += sizeof(uint8_t);
	} else {
		htobe64buf(m->pos, bytes_sz | 0x8000000000000000);
		m->pos += sizeof(uint64_t);
	}

	memcpy(m->pos, bytes, bytes_sz);
	m->pos += bytes_sz;

	return mdr_update_size(m);
}

static ptrdiff_t
mdr_pack_str_nochk(struct mdr *m, const char *bytes)
{
	if (bytes == NULL)
		return mdr_pack_bytes_nochk(m, "", 1);
	else
		return mdr_pack_bytes_nochk(m, bytes, strlen(bytes) + 1);
}

static ptrdiff_t
mdr_pack_mdr(struct mdr *m, const struct mdr *src)
{
	if (src == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(m, mdr_size(src)))
		return MDR_FAIL;

	memcpy(m->pos, src->buf, mdr_size(src));
	m->pos += mdr_size(src);

	return mdr_update_size(m);
}

static ptrdiff_t
unpack_num_nochk(const void *bstart, const void *bend, uint8_t type, union mdr_num_v *v)
{
	const void *b = bstart;

	switch (type) {
	case MDR_U8:
	case MDR_I8:
		if (bend - b < sizeof(uint8_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		v->u8 = *(uint8_t *)b;
		b += sizeof(uint8_t);
		break;
	case MDR_U16:
	case MDR_I16:
		if (bend - b < sizeof(uint16_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		memcpy(&v->u16, b, sizeof(uint16_t));
		v->u16 = be16toh(v->u16);
		b += sizeof(uint16_t);
		break;
	case MDR_U32:
	case MDR_I32:
	case MDR_F32:
		if (bend - b < sizeof(uint32_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		memcpy(&v->u32, b, sizeof(uint32_t));
		v->u32 = be32toh(v->u32);
		b += sizeof(uint32_t);
		break;
	case MDR_U64:
	case MDR_I64:
	case MDR_F64:
		if (bend - b < sizeof(uint64_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		memcpy(&v->u64, b, sizeof(uint64_t));
		v->u64 = be64toh(v->u64);
		b += sizeof(uint64_t);
		break;
	default:
		errno = EINVAL;
		return MDR_FAIL;
	}
	return b - bstart;
}

static ptrdiff_t
mdr_unpack_num_nochk(struct mdr *m, uint8_t type, union mdr_num_v *v)
{
	ptrdiff_t inc;

	inc = unpack_num_nochk(m->pos, m->buf + m->buf_sz, type, v);
	if (inc == MDR_FAIL)
		return MDR_FAIL;

	m->pos += inc;
	return mdr_tell(m);
}

static ptrdiff_t
unpack_bytes_nochk(const uint8_t *bstart, const uint8_t *bend, const void **ref,
    uint64_t *bytes_sz)
{
	const uint8_t *b = bstart;

	if (bend - b < sizeof(uint8_t)) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	*bytes_sz = *(uint8_t *)b;
	if (*bytes_sz & 0x80) {
		if (bend - b < sizeof(uint64_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		*bytes_sz = be64buftoh(b) & 0x7fffffffffffffff;
		b += sizeof(uint64_t);

	} else
		b += sizeof(uint8_t);

	if (bend - b < *bytes_sz) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	if (ref != NULL) {
		if (*bytes_sz == 0)
			*ref = NULL;
		else
			*ref = b;
	}
	b += *bytes_sz;

	return b - bstart;
}

static ptrdiff_t
mdr_unpack_bytes_nochk(struct mdr *m, const void **ref, uint64_t *bytes_sz)
{
	ptrdiff_t inc;

	inc = unpack_bytes_nochk(m->pos, m->buf + m->buf_sz, ref, bytes_sz);
	if (inc == MDR_FAIL)
		return MDR_FAIL;

	m->pos += inc;

	return mdr_tell(m);
}

static ptrdiff_t
unpack_str_nochk(const uint8_t *bstart, const uint8_t *bend, const char **ref,
    uint64_t *len)
{
	ptrdiff_t inc;
	uint64_t  bytes_sz;

	inc = unpack_bytes_nochk(bstart, bend, (const void **)ref, &bytes_sz);
	if (inc == MDR_FAIL)
		return MDR_FAIL;

	/*
	 * A packed string can never be zero bytes; it should always
	 * at least pack a \0.
	 */
	if (bytes_sz == 0) {
		errno = EBADMSG;
		return MDR_FAIL;
	}

	if (len != NULL)
		*len = bytes_sz - 1;

	if ((*ref)[bytes_sz - 1] != '\0') {
		errno = EBADMSG;
		return MDR_FAIL;
	}

	return inc;
}

static ptrdiff_t
mdr_unpack_str_nochk(struct mdr *m, const char **ref, uint64_t *len)
{
	ptrdiff_t inc;

	inc = unpack_str_nochk(m->pos, m->buf + m->buf_sz, ref, len);
	if (inc == MDR_FAIL)
		return MDR_FAIL;

	m->pos += inc;

	return mdr_tell(m);
}

static ptrdiff_t
unpack_mdr(const void *bstart, const void *bend, struct umdr *dst)
{
	uint64_t    sz;
	uint32_t    features;
	const void *b = bstart;

	if (bend - b < (sizeof(uint64_t) + sizeof(uint32_t))) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	/*
	 * A message always starts with the size
	 */
	sz = be64buftoh(b);
	features = be32buftoh(b + sizeof(uint64_t));

	if (bend - b < sz) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	if (dst != NULL)
		if (umdr_init((struct umdr *)dst, b, sz,
		    features) == MDR_FAIL)
			return MDR_FAIL;
	b += sz;

	return b - bstart;
}

static ptrdiff_t
mdr_unpack_mdr(struct mdr *m, struct umdr *dst)
{
	ptrdiff_t inc;

	inc = unpack_mdr(m->pos, m->buf + m->buf_sz, dst);
	if (inc == MDR_FAIL)
		return MDR_FAIL;

	m->pos += inc;
	return mdr_tell(m);
}

static int
mdr_check_next_type(struct mdr *m, uint8_t type)
{
	if (m->spec == NULL) {
		errno = EINVAL;
		return 0;
	}

	if (m->fld_open) {
		errno = EBUSY;
		return 0;
	}

	if (m->spec_fld_idx >= m->spec->field_count) {
		errno = ERANGE;
		return 0;
	}

	if (m->spec->fields[m->spec_fld_idx].type != type) {
		errno = EINVAL;
		return 0;
	}
	m->spec_fld_idx++;
	return 1;
}

static int32_t
umdr_vec_anum(struct umdr_vec_ah *h, uint8_t type, void *dst, int32_t maxlen)
{
	const void *pos;
	int         i;

	if (h == NULL || dst == NULL || maxlen < 1) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	pos = h->p;

	switch (type) {
	case MDR_U8:
	case MDR_I8:
		memcpy(dst, pos, MIN(maxlen, h->length));
		return MIN(maxlen, h->length);
	case MDR_U16:
	case MDR_I16:
		memcpy(dst, pos, MIN(maxlen, h->length) * sizeof(uint16_t));
		for (i = 0; i < MIN(maxlen, h->length); i++)
			((uint16_t *)dst)[i] = be16toh(((uint16_t *)dst)[i]);
		break;
	case MDR_U32:
	case MDR_I32:
	case MDR_F32:
		memcpy(dst, pos, MIN(maxlen, h->length) * sizeof(uint32_t));
		for (i = 0; i < MIN(maxlen, h->length); i++)
			((uint32_t *)dst)[i] = be32toh(((uint32_t *)dst)[i]);
		break;
	case MDR_U64:
	case MDR_I64:
	case MDR_F64:
		memcpy(dst, pos, MIN(maxlen, h->length) * sizeof(uint64_t));
		for (i = 0; i < MIN(maxlen, h->length); i++)
			((uint64_t *)dst)[i] = be64toh(((uint64_t *)dst)[i]);
		break;
	default:
		errno = EINVAL;
		return MDR_FAIL;
	}

	return MIN(maxlen, h->length);
}

static int32_t
umdr_vec_asm(struct umdr_vec_ah *h, uint8_t type, void *dst, int32_t maxlen)
{
	int          i;
	uint64_t     sz;
	uint32_t     features;
	const void  *pos, *end;

	if (h == NULL || dst == NULL || maxlen < 1) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	pos = h->p;
	end = pos + h->size;

	for (i = 0; i < MIN(maxlen, h->length); i++) {
		if (type == MDR_S) {
			if (end - pos < sizeof(uint8_t)) {
				errno = EBADMSG;
				return MDR_FAIL;
			}
			sz = *(uint8_t *)pos;
			if (sz & 0x80) {
				if (end - pos < sizeof(uint64_t)) {
					errno = EBADMSG;
					return MDR_FAIL;
				}
				sz = be64buftoh(pos) & 0x7fffffffffffffff;
				pos += sizeof(uint64_t);
			} else
				pos += sizeof(uint8_t);

			if (sz == 0 || end - pos < sz) {
				errno = EBADMSG;
				return MDR_FAIL;
			}

			((const char **)dst)[i] = (const char *)pos;
			pos += sz;
			if (*((const char *)pos - 1) != '\0') {
				errno = EBADMSG;
				return MDR_FAIL;
			}
		} else if (type == MDR_M) {
			/*
			 * Need room for both the size prefix and the features
			 * word that follows it, since we read features below
			 * before umdr_init validates the rest of the header.
			 */
			if (end - pos < sizeof(uint64_t) + sizeof(uint32_t)) {
				errno = EBADMSG;
				return MDR_FAIL;
			}
			sz = be64buftoh(pos);
			if (end - pos < sz) {
				errno = EBADMSG;
				return MDR_FAIL;
			}

			features = be32buftoh(pos + sizeof(uint64_t));
			if (umdr_init(((struct umdr *)dst) + i,
			    pos, sz, features) == MDR_FAIL)
				return MDR_FAIL;
			pos += sz;
		}
	}

	/*
	 * For convience, if there is still room in the string array for
	 * a NULL pointer, add it.
	 */
	if (type == MDR_S && i < maxlen)
		((const char **)dst)[i] = NULL;

	return MIN(maxlen, h->length);
}

static ptrdiff_t
mdr_pack_num(struct mdr *m, uint8_t type, union mdr_num_v nv)
{
	size_t sz;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	switch (type) {
	case MDR_I8:
	case MDR_U8:
		sz = sizeof(uint8_t);
		break;
	case MDR_I16:
	case MDR_U16:
		sz = sizeof(uint16_t);
		break;
	case MDR_I32:
	case MDR_U32:
		sz = sizeof(uint32_t);
		break;
	case MDR_I64:
	case MDR_U64:
		sz = sizeof(uint64_t);
		break;
	case MDR_F32:
		sz = sizeof(float);
		break;
	case MDR_F64:
		sz = sizeof(double);
		break;
	default:
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(m, sz))
		return MDR_FAIL;

	if (!mdr_check_next_type(m, type))
		return MDR_FAIL;

	return mdr_pack_num_nochk(m, type, nv);
}

ptrdiff_t
pmdr_pack_str(struct pmdr *m, const char *bytes)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	if (!mdr_check_next_type(&m->m, MDR_S))
		return MDR_FAIL;
	return mdr_pack_str_nochk(&m->m, bytes);
}

ptrdiff_t
pmdr_pack_mdr_reserve(struct pmdr *m, void **dst, uint64_t req_sz)
{
	if (m == NULL || dst == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (req_sz < mdr_hdr_size(MDR_FNONE)) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * dst will become invalid if we grow our buffer.
	 * We cannot support a dst pointer with a dynamic buffer.
	 */
	if (m->m.dyn) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(&m->m, req_sz))
		return MDR_FAIL;

	if (!mdr_check_next_type(&m->m, MDR_M))
		return MDR_FAIL;

	*dst = m->m.pos;
	m->m.pos += req_sz;

	return mdr_update_size(&m->m);
}

ptrdiff_t
pmdr_pack_mdr_begin(struct pmdr *m, void **dst, uint64_t req_sz)
{
	if (m == NULL || dst == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (req_sz < mdr_hdr_size(MDR_FNONE)) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * dst will become invalid if we grow our buffer.
	 * We cannot support a dst pointer with a dynamic buffer.
	 */
	if (m->m.dyn) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(&m->m, req_sz))
		return MDR_FAIL;

	if (!mdr_check_next_type(&m->m, MDR_M))
		return MDR_FAIL;

	m->m.mdr_req_sz = req_sz;
	m->m.fld_open = MDR_M;

	*dst = m->m.pos;

	return pmdr_tell(m);
}

ptrdiff_t
pmdr_pack_mdr_finish(struct pmdr *m)
{
	uint64_t m_sz;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (m->m.fld_open != MDR_M) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(&m->m, sizeof(uint64_t)))
		return MDR_FAIL;

	m_sz = be64buftoh(m->m.pos);
	if (m_sz < mdr_hdr_size(MDR_FNONE)) {
		errno = EBADMSG;
		return MDR_FAIL;
	}
	if (m_sz > m->m.mdr_req_sz) {
		errno = EOVERFLOW;
		return MDR_FAIL;
	}
	m->m.pos += m_sz;
	m->m.mdr_req_sz = 0;
	m->m.fld_open = 0;

	return mdr_update_size(&m->m);
}

ptrdiff_t
pmdr_pack_u8(struct pmdr *m, uint8_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.u8 = v;
	return mdr_pack_num(&m->m, MDR_U8, nv);
}

ptrdiff_t
pmdr_pack_i8(struct pmdr *m, int8_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.i8 = v;
	return mdr_pack_num(&m->m, MDR_I8, nv);
}

ptrdiff_t
pmdr_pack_u16(struct pmdr *m, uint16_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.u16 = v;
	return mdr_pack_num(&m->m, MDR_U16, nv);
}

ptrdiff_t
pmdr_pack_i16(struct pmdr *m, int16_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.i16 = v;
	return mdr_pack_num(&m->m, MDR_I16, nv);
}

ptrdiff_t
pmdr_pack_u32(struct pmdr *m, uint32_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.u32 = v;
	return mdr_pack_num(&m->m, MDR_U32, nv);
}

ptrdiff_t
pmdr_pack_i32(struct pmdr *m, int32_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.i32 = v;
	return mdr_pack_num(&m->m, MDR_I32, nv);
}

ptrdiff_t
pmdr_pack_u64(struct pmdr *m, uint64_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.u64 = v;
	return mdr_pack_num(&m->m, MDR_U64, nv);
}

ptrdiff_t
pmdr_pack_i64(struct pmdr *m, int64_t v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.i64 = v;
	return mdr_pack_num(&m->m, MDR_I64, nv);
}

ptrdiff_t
pmdr_pack_f32(struct pmdr *m, float v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.f32 = v;
	return mdr_pack_num(&m->m, MDR_F32, nv);
}

ptrdiff_t
pmdr_pack_f64(struct pmdr *m, double v)
{
	union mdr_num_v nv;

	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	nv.f64 = v;
	return mdr_pack_num(&m->m, MDR_F64, nv);
}

static ptrdiff_t
mdr_unpack_num(struct mdr *m, uint8_t type, union mdr_num_v *nv)
{
	if (!mdr_check_next_type(m, type))
		return MDR_FAIL;

	return mdr_unpack_num_nochk(m, type, nv);
}

static ptrdiff_t
unpack_array(const void *bstart, const void *bend, uint8_t type,
    struct umdr_vec_ah *ah)
{
	uint32_t    packed_n;
	const void *b = bstart;

	if (bend - b < sizeof(uint8_t)) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	if (*(uint8_t *)b & 0x80) {
		if (bend - b < sizeof(uint32_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		packed_n = be32buftoh(b) & 0x7fffffff;
		b += sizeof(uint32_t);
	} else {
		packed_n = *(uint8_t *)b;
		b += sizeof(uint8_t);
	}

	ah->type = type;
	ah->length = packed_n;
	ah->p = b;
	/* Only relevant for string and mdr arrays */
	ah->size = 0;

	switch (type) {
	case MDR_AU8:
	case MDR_AI8:
		if (bend - b < (sizeof(uint8_t) * packed_n)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		b += sizeof(uint8_t) * packed_n;
		return b - bstart;
	case MDR_AU16:
	case MDR_AI16:
		if (bend - b < (sizeof(uint16_t) * packed_n)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		b += sizeof(uint16_t) * packed_n;
		return b - bstart;
	case MDR_AU32:
	case MDR_AI32:
	case MDR_AF32:
		if (bend - b < (sizeof(uint32_t) * packed_n)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		b += sizeof(uint32_t) * packed_n;
		return b - bstart;
	case MDR_AU64:
	case MDR_AI64:
	case MDR_AF64:
		if (bend - b < (sizeof(uint64_t) * packed_n)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		b += sizeof(uint64_t) * packed_n;
		return b - bstart;
	case MDR_AS:
	case MDR_AM:
		if (bend - b < sizeof(uint64_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		ah->size = be64buftoh(b);
		b += sizeof(uint64_t);
		ah->p = b;

		/*
		 * Make sure the packed array byte size cannot go beyond
		 * the MDR's size.
		 *
		 * For MDR arrays, make sure we have enough bytes left in our
		 * the containing MDR to at least handle the reported length
		 * times the minimum size of a MDR header.
		 */
		if (type == MDR_AS || type == MDR_AM) {
			if (bend - b < ah->size) {
				errno = EBADMSG;
				return MDR_FAIL;
			}
			if (type == MDR_AM &&
			    (bend - b) / mdr_hdr_size(0) < ah->length) {
				errno = EBADMSG;
				return MDR_FAIL;
			}
		}
		b += ah->size;
		break;
	default:
		errno = EAGAIN;
		return MDR_FAIL;
	}

	return b - bstart;
}

static ptrdiff_t
mdr_unpack_array(struct mdr *m, uint8_t type, struct umdr_vec_ah *ah)
{
	ptrdiff_t inc;

	if (!mdr_check_next_type(m, type))
		return MDR_FAIL;

	inc = unpack_array(m->pos, m->buf + m->buf_sz, type, ah);
	if (inc == MDR_FAIL)
		return MDR_FAIL;

	m->pos += inc;
	return mdr_tell(m);
}

static uint64_t
mdr_dcv(const struct mdr *m)
{
	return be64buftoh(m->dcv);
}

static ptrdiff_t
mdr_pack_rsvb_begin(struct mdr *m, void **dst, uint64_t req_sz)
{
	/*
	 * dst will become invalid if we grow our buffer.
	 * We cannot support a dst pointer with a dynamic buffer.
	 */
	if (m->dyn) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	if (dst == NULL || req_sz & 0x8000000000000000) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!mdr_can_fit(m, req_sz +
	    ((req_sz <= 0x7f) ? sizeof(uint8_t) : sizeof(uint64_t))))
		return MDR_FAIL;

	if (!mdr_check_next_type(m, MDR_B))
		return MDR_FAIL;

	/*
	 * Only store the byte string length as a single byte if the leading
	 * bit is zero. Otherwise use the full 8 bytes. This should prevent
	 * wasting 7 bytes for large numbers of small strings.
	 */
	if (req_sz <= 0x7f) {
		*dst = m->pos + sizeof(uint8_t);
		*(uint8_t *)m->pos = 0;
	} else {
		*dst = m->pos + sizeof(uint64_t);
		bzero(m->pos, sizeof(uint64_t));
	}

	m->fld_open = MDR_RSVB;
	m->rsvb_req_sz = req_sz;

	return mdr_tell(m);
}

static ptrdiff_t
mdr_pack_rsvb_finish(struct mdr *m, uint64_t actual_sz)
{
	/*
	 * Make sure we're not calling this function anywhere else but
	 * right after an mdr_pack_rsvb_begin().
	 */
	if (m->fld_open != MDR_RSVB) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	if (actual_sz > m->rsvb_req_sz) {
		errno = EOVERFLOW;
		return MDR_FAIL;
	}

	/*
	 * Only store the byte string length as a single byte if the leading
	 * bit is zero. Otherwise use the full 8 bytes. This should prevent
	 * wasting 7 bytes for large numbers of small strings.
	 */
	if (m->rsvb_req_sz <= 0x7f) {
		*(uint8_t *)m->pos = (uint8_t)actual_sz;
		m->pos += sizeof(uint8_t);
	} else {
		htobe64buf(m->pos, actual_sz | 0x8000000000000000);
		m->pos += sizeof(uint64_t);
	}

	m->pos += actual_sz;
	m->rsvb_req_sz = 0;
	m->fld_open = 0;

	return mdr_update_size(m);
}

static ptrdiff_t
mdr_pack_array(struct mdr *m, uint8_t type, int32_t n, void *a)
{
	int              i;
	ptrdiff_t        r;
	union mdr_num_v  nv;
	uint64_t         start_offset = 0;

	/*
	 * Callers can pass a negative value for the count of items
	 * in a string or message nul-terminated array. In that case we
	 * count how many items we have until we hit NULL.
	 */
	if (type == MDR_AS || type == MDR_AM) {
		if (n < 0)
			n = 0x7fffffff;
		for (i = 0; i < n; i++) {
			if (((void **)a)[i] == NULL) {
				n = i;
				break;
			}
		}
	}

	if (n <= 0x7f) {
		if (!mdr_can_fit(m, sizeof(uint8_t)))
			return MDR_FAIL;
		*(uint8_t *)m->pos = n;
		m->pos += sizeof(uint8_t);
	} else {
		if (!mdr_can_fit(m, sizeof(uint32_t)))
			return MDR_FAIL;
		htobe32buf(m->pos, n | 0x80000000);
		m->pos += sizeof(uint32_t);
	}

	if (type == MDR_AS || type == MDR_AM) {
		/*
		 * We pack the total size of the array data for those types so
		 * we can easily skip when unpacking. To be filled later.
		 */
		if (!mdr_can_fit(m, sizeof(uint64_t)))
			return MDR_FAIL;
		bzero(m->pos, sizeof(uint64_t));
		m->pos += sizeof(uint64_t);

		/*
		 * We can't use a pointer in the buffer directly as it could be
		 * realloc'd.
		 */
		start_offset = m->pos - m->buf;
	}

	switch (type) {
	case MDR_AU8:
	case MDR_AI8:
		if (!mdr_can_fit(m, sizeof(uint8_t) * n))
			return MDR_FAIL;
		break;
	case MDR_AU16:
	case MDR_AI16:
		if (!mdr_can_fit(m, sizeof(uint16_t) * n))
			return MDR_FAIL;
		break;
	case MDR_AU32:
	case MDR_AI32:
	case MDR_AF32:
		if (!mdr_can_fit(m, sizeof(uint32_t) * n))
			return MDR_FAIL;
		break;
	case MDR_AU64:
	case MDR_AI64:
	case MDR_AF64:
		if (!mdr_can_fit(m, sizeof(uint64_t) * n))
			return MDR_FAIL;
		break;
	default:
		/* Nothing, other types will check for available buffer */
		break;
	}

	for (i = 0; i < n; i++) {
		switch (type) {
		case MDR_AU8:
			nv.u8 = ((uint8_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_U8, nv);
			break;
		case MDR_AU16:
			nv.u16 = ((uint16_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_U16, nv);
			break;
		case MDR_AU32:
			nv.u32 = ((uint32_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_U32, nv);
			break;
		case MDR_AU64:
			nv.u64 = ((uint64_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_U64, nv);
			break;
		case MDR_AI8:
			nv.i8 = ((int8_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_I8, nv);
			break;
		case MDR_AI16:
			nv.i16 = ((int16_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_I16, nv);
			break;
		case MDR_AI32:
			nv.i32 = ((int32_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_I32, nv);
			break;
		case MDR_AI64:
			nv.i64 = ((int64_t *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_I64, nv);
			break;
		case MDR_AF32:
			nv.f32 = ((float *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_F32, nv);
			break;
		case MDR_AF64:
			nv.f64 = ((double *)a)[i];
			r = mdr_pack_num_nochk(m, MDR_F64, nv);
			break;
		case MDR_AS:
			r = mdr_pack_str_nochk(m, ((char **)a)[i]);
			break;
		case MDR_AM:
			r = mdr_pack_mdr(m, (struct mdr *)a + i);
			break;
		default:
			errno = EINVAL;
			return MDR_FAIL;
		}
		if (r == MDR_FAIL)
			return MDR_FAIL;
	}

	if (type == MDR_AS || type == MDR_AM) {
		/*
		 * We know the total bytes used by the array now, store it.
		 */
		htobe64buf(m->buf + (start_offset - sizeof(uint64_t)),
		    (m->pos - m->buf) - start_offset);
	}

	return mdr_update_size(m);
}

ptrdiff_t
pmdr_pack_array(struct pmdr *m, uint8_t type, int32_t n, void *a)
{
	if (m == NULL || type < MDR_AU8 || type > MDR_AM) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	if (!mdr_check_next_type(&m->m, type))
		return MDR_FAIL;
	return mdr_pack_array(&m->m, type, n, a);
}

static ptrdiff_t
mdr_unpack_bytes(struct mdr *m, const void **ref, uint64_t *bytes_sz)
{
	if (!mdr_check_next_type(m, MDR_B))
		return MDR_FAIL;

	return mdr_unpack_bytes_nochk(m, ref, bytes_sz);
}

static ptrdiff_t
mdr_unpack_str(struct mdr *m, const char **ref, uint64_t *len)
{
	if (!mdr_check_next_type(m, MDR_S))
		return MDR_FAIL;

	return mdr_unpack_str_nochk(m, ref, len);
}

static uint32_t
mdr_domain(const struct mdr *m)
{
	return (uint32_t)(be64buftoh(m->dcv) >> 32);
}

static uint16_t
mdr_code(const struct mdr *m)
{
	return (uint16_t)((be64buftoh(m->dcv) & 0x00000000ffff0000) >> 16);
}

static uint16_t
mdr_variant(const struct mdr *m)
{
	return (uint16_t)(be64buftoh(m->dcv) & 0x000000000000ffff);
}

static uint64_t
mdr_stream_id(const struct mdr *m)
{
	if (!(mdr_features(m) & MDR_FSTREAMID))
		return 0;
	return be64buftoh(m->stream_id);
}

static uint64_t
mdr_acct_id(const struct mdr *m)
{
	if (!(mdr_features(m) & MDR_FACCTID))
		return 0;
	return be64buftoh(m->acct_id);
}

static const uint8_t *
mdr_trace_id(const struct mdr *m)
{
	if (!(mdr_features(m) & MDR_FTRACEID))
		return NULL;
	return m->trace_id;
}

#define MDR_PRINT_FLD_WIDTH  16
#define MDR_PRINT_CONT_INDENT (4 + MDR_PRINT_FLD_WIDTH + 2)

static void
mdr_print_bytes(FILE *out, const void *bytes, uint64_t sz)
{
	const uint8_t *p = bytes;
	uint64_t       i;

	fprintf(out, "%" PRIu64 " byte(s)", sz);
	for (i = 0; i < sz; i++) {
		if (i % 16 == 0)
			fprintf(out, "\n%*s", MDR_PRINT_CONT_INDENT - 1, "");
		fprintf(out, " %02x", p[i]);
	}
	fprintf(out, "\n");
}

static int
mdr_print(FILE *out, const struct mdr *m)
{
	const char            *b;
	int                    i;
	const uint8_t         *trace_id, *t;
	const struct mdr_spec *spec;
	size_t                 n = 0, fi, f;
	char                   field[MDR_LABEL_MAX_LENGTH + 16];

	spec = mdr_get_spec(mdr_dcv(m));

	fprintf(out, "  %-18s: %" PRIu64 "\n",
	    "Size", mdr_size(m));
	if (spec == NULL)
		fprintf(out, "  %-18s: 0x%08x:0x%04x:0x%04x\n",
		    "DCV", mdr_domain(m), mdr_code(m), mdr_variant(m));
	else
		fprintf(out, "  %-18s: 0x%08x:0x%04x:0x%04x / %s\n",
		    "DCV/label", mdr_domain(m), mdr_code(m),
		    mdr_variant(m), spec->label);
	if (mdr_features(m) & MDR_FSTREAMID)
		fprintf(out, "  %-18s: %" PRIu64 "\n",
		    "Stream ID", mdr_stream_id(m));
	if (mdr_features(m) & MDR_FACCTID)
		fprintf(out, "  %-18s: %" PRIu64 "\n",
		    "Accounting ID", mdr_acct_id(m));
	if (mdr_features(m) & MDR_FTRACEID) {
		fprintf(out, "  %-18s: ", "Trace ID");
		trace_id = mdr_trace_id(m);
		for (i = 0, t = trace_id; i < 16; i++, t++)
			fprintf(out, "%02x", *t);
		fprintf(out, "\n");
	}
	fprintf(out, "  Payload (%" PRIu64 " bytes):\n",
	    mdr_size(m) - mdr_hdr_size(mdr_features(m)));

	if (spec == NULL) {
		for (b = m->buf + mdr_hdr_size(mdr_features(m)), i = 0;
		    b - (char *)m->buf < MIN(mdr_size(m), m->buf_sz);
		    b++, i++) {
			if (i % 8 == 0)
				fprintf(out, "\n   ");
			else if (i % 4 == 0)
				fprintf(out, " ");
			fprintf(out, " %02x", (unsigned char)*b);
		}
		fprintf(out, "\n");
		return 0;
	}

	if ((n = mdr_spec_vlen(spec)) == 0) {
		fprintf(out, "\n    (no fields)\n\n");
		return 0;
	}

	struct umdr_vec uv[n];
	struct umdr     um;

	if (umdr_init(&um, m->buf, m->buf_sz, MDR_FALL) == MDR_FAIL ||
	    umdr_unpack(&um, spec, uv, n) == MDR_FAIL)
		return MDR_FAIL;


	/*
	 * fi indexes the unpacked vector, f the spec fields. They advance
	 * together except across a repeated sequence, which spans several
	 * spec fields but a single vector slot.
	 */
	for (fi = 0, f = 0; fi < n && f < spec->field_count; fi++, f++) {
		if (spec->fields[f].label == NULL)
			snprintf(field, sizeof(field), "%s:[%zu]",
			    mdr_type_name(spec->fields[f].type), fi);
		else
			snprintf(field, sizeof(field), "%s:%s",
			    mdr_type_name(spec->fields[f].type),
			    spec->fields[f].label);

		fprintf(out, "    %-*s: ", MDR_PRINT_FLD_WIDTH, field);

		switch (uv[fi].type) {
		case MDR_U8:
			fprintf(out, "%u\n", uv[fi].v.u8);
			break;
		case MDR_U16:
			fprintf(out, "%u\n", uv[fi].v.u16);
			break;
		case MDR_U32:
			fprintf(out, "%" PRIu32 "\n", uv[fi].v.u32);
			break;
		case MDR_U64:
			fprintf(out, "%" PRIu64 "\n", uv[fi].v.u64);
			break;
		case MDR_I8:
			fprintf(out, "%d\n", uv[fi].v.i8);
			break;
		case MDR_I16:
			fprintf(out, "%d\n", uv[fi].v.i16);
			break;
		case MDR_I32:
			fprintf(out, "%" PRId32 "\n", uv[fi].v.i32);
			break;
		case MDR_I64:
			fprintf(out, "%" PRId64 "\n", uv[fi].v.i64);
			break;
		/*
		 * Enough digits to read the value back unchanged; this is
		 * a wire dump, not a report.
		 */
		case MDR_F32:
			fprintf(out, "%.9g\n", uv[fi].v.f32);
			break;
		case MDR_F64:
			fprintf(out, "%.17g\n", uv[fi].v.f64);
			break;
		case MDR_S:
			/*
			 * The unpacker has already verified the terminator,
			 * so this is a C string.
			 */
			// TODO: wrap
			fprintf(out, "%s\n", uv[fi].v.s.bytes);
			break;
		case MDR_B:
			mdr_print_bytes(out, uv[fi].v.b.bytes, uv[fi].v.b.sz);
			break;
		// TODO: missing arrays and RSEQ.
		default:
			fprintf(out, "<%s not rendered yet>\n",
			    mdr_type_name(uv[fi].type));
			break;
		}

		if (spec->fields[f].type == MDR_RSEQ) {
			while (f < spec->field_count &&
			    spec->fields[f].type != MDR_END_RSEQ)
				f++;
		}
	}

	return 0;
}

static ptrdiff_t
mdr_pack_rseq(struct mdr *m, uint32_t count, const struct pmdr_vec *src)
{
	const struct mdr_spec_field *tp;
	int                          i, types_start, r, cols;
	union mdr_num_v              nv;
	uint64_t                     start_offset;

	if (src == NULL || count > INT32_MAX) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!mdr_check_next_type(m, MDR_RSEQ))
		return MDR_FAIL;

	for (i = m->spec_fld_idx;
	    i < m->spec->field_count && m->spec->fields[i].type != MDR_END_RSEQ;
	    i++) {
		/*
		 * Don't allow MDR_RSEQ within MDR_RSEQ.
		 */
		if (m->spec->fields[i].type == MDR_RSEQ) {
			errno = EINVAL;
			return MDR_FAIL;
		}
	}

	if (i >= m->spec->field_count) {
		errno = ERANGE;
		return MDR_FAIL;
	}

	cols = i - m->spec_fld_idx;
	types_start = m->spec_fld_idx;
	m->spec_fld_idx = i + 1;

	/*
	 * An RSEQ's total element count should always be a multiple
	 * of the template's width.
	 */
	if (cols == 0 || count % cols != 0) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * Space for the spec size and item count
	 */
	if (count <= 0x7f) {
		if (!mdr_can_fit(m, sizeof(uint8_t)))
			return MDR_FAIL;
		*(uint8_t *)m->pos = count;
		m->pos += sizeof(uint8_t);
	} else {
		if (!mdr_can_fit(m, sizeof(uint32_t)))
			return MDR_FAIL;
		htobe32buf(m->pos, count | 0x80000000);
		m->pos += sizeof(uint32_t);
	}

	/*
	 * We pack the total size of the array data for those types so
	 * we can easily skip when unpacking. To be filled later.
	 */
	if (!mdr_can_fit(m, sizeof(uint64_t)))
		return MDR_FAIL;

	/* In case count is zero, zero the size here too. */
	bzero(m->pos, sizeof(uint64_t));
	m->pos += sizeof(uint64_t);

	/*
	 * We can't use a pointer in the buffer directly as it could be
	 * realloc'd.
	 */
	start_offset = m->pos - m->buf;

	for (i = 0; i < count;) {
		for (tp = m->spec->fields + types_start;
		    i < count && tp->type != MDR_END_RSEQ;
		    tp++, i++) {
			if (src[i].type != tp->type) {
				errno = EINVAL;
				return MDR_FAIL;
			}

			switch (tp->type) {
			case MDR_U8:
				if (!mdr_can_fit(m, sizeof(uint8_t)))
					return MDR_FAIL;
				nv.u8 = src[i].v.u8;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_U16:
				if (!mdr_can_fit(m, sizeof(uint16_t)))
					return MDR_FAIL;
				nv.u16 = src[i].v.u16;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_U32:
				if (!mdr_can_fit(m, sizeof(uint32_t)))
					return MDR_FAIL;
				nv.u32 = src[i].v.u32;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_U64:
				if (!mdr_can_fit(m, sizeof(uint64_t)))
					return MDR_FAIL;
				nv.u64 = src[i].v.u64;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_I8:
				if (!mdr_can_fit(m, sizeof(int8_t)))
					return MDR_FAIL;
				nv.i8 = src[i].v.i8;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_I16:
				if (!mdr_can_fit(m, sizeof(int16_t)))
					return MDR_FAIL;
				nv.i16 = src[i].v.i16;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_I32:
				if (!mdr_can_fit(m, sizeof(int32_t)))
					return MDR_FAIL;
				nv.i32 = src[i].v.i32;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_I64:
				if (!mdr_can_fit(m, sizeof(int64_t)))
					return MDR_FAIL;
				nv.i64 = src[i].v.i64;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_F32:
				if (!mdr_can_fit(m, sizeof(float)))
					return MDR_FAIL;
				nv.f32 = src[i].v.f32;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_F64:
				if (!mdr_can_fit(m, sizeof(double)))
					return MDR_FAIL;
				nv.f64 = src[i].v.f64;
				r = mdr_pack_num_nochk(m, tp->type, nv);
				break;
			case MDR_S:
				r = mdr_pack_str_nochk(m, src[i].v.s);
				break;
			case MDR_B:
				r = mdr_pack_bytes_nochk(m, src[i].v.b.bytes,
				    src[i].v.b.sz);
				break;
			case MDR_M:
				r = mdr_pack_mdr(m, &src[i].v.pmdr->m);
				break;
			case MDR_AU8:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.au8.length, src[i].v.au8.items);
				break;
			case MDR_AU16:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.au16.length, src[i].v.au16.items);
				break;
			case MDR_AU32:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.au32.length, src[i].v.au32.items);
				break;
			case MDR_AU64:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.au64.length, src[i].v.au64.items);
				break;
			case MDR_AI8:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.ai8.length, src[i].v.ai8.items);
				break;
			case MDR_AI16:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.ai16.length, src[i].v.ai16.items);
				break;
			case MDR_AI32:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.ai32.length, src[i].v.ai32.items);
				break;
			case MDR_AI64:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.ai64.length, src[i].v.ai64.items);
				break;
			case MDR_AF32:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.af32.length, src[i].v.af32.items);
				break;
			case MDR_AF64:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.af64.length, src[i].v.af64.items);
				break;
			case MDR_AS:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.as.length, src[i].v.as.items);
				break;
			case MDR_AM:
				r = mdr_pack_array(m, tp->type,
				    src[i].v.am.length,
				    (void *)src[i].v.am.items);
				break;
			default:
				errno = EINVAL;
				return MDR_FAIL;
			}
			if (r == MDR_FAIL)
				return MDR_FAIL;
		}
	}

	if (count > 0 && tp->type != MDR_END_RSEQ) {
		/*
		 * We should always end on MDR_END_RSEQ otherwise the
		 * sequence isn't complete.
		 */
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * Record how many bytes our RSEQ is using before its actual
	 * bytes.
	 */
	htobe64buf(m->buf + (start_offset - sizeof(uint64_t)),
	    (m->pos - m->buf) - start_offset);

	return mdr_update_size(m);
}

static ptrdiff_t
mdr_unpack_rseq(struct mdr *m, struct umdr_rseq_h *h)
{
	int    i, cols;
	size_t sz;

	if (m == NULL || h == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!mdr_check_next_type(m, MDR_RSEQ))
		return MDR_FAIL;

	for (i = m->spec_fld_idx;
	    i < m->spec->field_count && m->spec->fields[i].type != MDR_END_RSEQ;
	    i++) {
		if (m->spec->fields[i].type == MDR_RSEQ) {
			errno = EINVAL;
			return MDR_FAIL;
		}
	}

	if (i >= m->spec->field_count) {
		errno = ERANGE;
		return MDR_FAIL;
	}

	cols = i - m->spec_fld_idx;
	h->fields = m->spec->fields + m->spec_fld_idx;
	m->spec_fld_idx = i + 1;

	if (m->buf_sz - mdr_tell(m) < sizeof(uint8_t)) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	if (*(uint8_t *)m->pos & 0x80) {
		if (m->buf_sz - mdr_tell(m) < sizeof(uint32_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
		h->length = be32buftoh(m->pos) & 0x7fffffff;
		m->pos += sizeof(uint32_t);
	} else {
		h->length = *(uint8_t *)m->pos;
		m->pos += sizeof(uint8_t);
	}

	if (m->buf_sz - mdr_tell(m) < sizeof(uint64_t)) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	sz = be64buftoh(m->pos);
	m->pos += sizeof(uint64_t);
	if (m->buf_sz - mdr_tell(m) < sz) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	/*
	 * An RSEQ's total element count should always be a multiple
	 * of the template's width. Also, to avoid absurd allocations
	 * on the caller side, we should reject any RSEQ whose element
	 * count exceeds the recorded size since every element must use
	 * at least one byte.
	 */
	if (cols == 0 || h->length % cols != 0 || h->length > sz) {
		errno = EBADMSG;
		return MDR_FAIL;
	}

	h->p = m->pos;
	m->pos += sz;
	h->end = m->pos;

	return mdr_tell(m);
}

ptrdiff_t
pmdr_pack_rsvb_begin(struct pmdr *m, void **dst, uint64_t req_sz)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_pack_rsvb_begin(&m->m, dst, req_sz);
}

ptrdiff_t
pmdr_pack_rsvb_finish(struct pmdr *m, uint64_t actual_sz)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_pack_rsvb_finish(&m->m, actual_sz);
}

ptrdiff_t
pmdr_pack_rsvb(struct pmdr *m, void **dst, uint64_t req_sz)
{
	if (mdr_pack_rsvb_begin(&m->m, dst, req_sz) == MDR_FAIL)
		return MDR_FAIL;
	return mdr_pack_rsvb_finish(&m->m, req_sz);
}

const struct mdr_spec *
mdr_register_spec_internal(struct mdr_def *def)
{
	int              n, vec_sz = 0, in_repeat = 0;
	struct mdr_spec *spec;
	size_t           label_sz;
	size_t           label_bytes = 0;
	char            *label_p;

	if (def == NULL) {
		errno = EINVAL;
		return NULL;
	}

	for (n = 0; n < def->field_count; n++) {
		/*
		 * MDR_RSVB only makes sense during packing and is not
		 * a real field type. On the wire it is really MDR_B.
		 */
		if (def->fields[n].type == MDR_RSVB) {
			errno = EINVAL;
			return NULL;
		}

		if (!in_repeat) {
			if (def->fields[n].type == MDR_END_RSEQ) {
				errno = EINVAL;
				return NULL;
			}
			vec_sz++;
			if (def->fields[n].type == MDR_RSEQ) {
				in_repeat = 1;
				continue;
			}
		} else {
			if (def->fields[n].type == MDR_RSEQ) {
				errno = EINVAL;
				return NULL;
			} else if (def->fields[n].type == MDR_END_RSEQ) {
				in_repeat = 0;
				if (def->fields[n - 1].type == MDR_RSEQ) {
					/* Reject empty RSEQs */
					errno = EINVAL;
					return NULL;
				}
			}
		}
		if (def->fields[n].label[0] != '\0')
			label_bytes += strlen(def->fields[n].label) + 1;
	}

	if (in_repeat) {
		/*
		 * We don't allow unfinished sequences.
		 */
		errno = EINVAL;
		return NULL;
	}

	label_sz = strlen(def->label) + 1;

	spec = malloc(sizeof(struct mdr_spec) +
	    (n * sizeof(struct mdr_spec_field)) +
	    label_sz + label_bytes);
	if (spec == NULL)
		return NULL;

	spec->dcv = def->dcv;
	spec->field_count = n;
	spec->vec_size = vec_sz;
	spec->fields = (struct mdr_spec_field *)
	    ((char *)spec + sizeof(struct mdr_spec));
	spec->label = (char *)spec->fields +
	    (sizeof(struct mdr_spec_field) * spec->field_count);
	label_p = spec->label;
	label_p += strlcpy(spec->label, def->label, label_sz) + 1;

	for (n = 0; n < spec->field_count; n++) {
		spec->fields[n].type = def->fields[n].type;
		if (spec->fields[n].type == MDR_RSEQ ||
		    spec->fields[n].type == MDR_END_RSEQ ||
		    def->fields[n].label[0] == '\0') {
			spec->fields[n].label = NULL;
		} else {
			spec->fields[n].label = label_p;
			label_p += strlcpy(label_p, def->fields[n].label,
			    label_bytes) + 1;
		}
	}

	spec->base_sz = mdr_spec_base_sz(spec, 0);

	if (RB_INSERT(mdr_specs_by_id, &mdr_registry.by_id, spec) != NULL) {
		free(spec);
		errno = EEXIST;
		return NULL;
	}
	if (RB_INSERT(mdr_specs_by_label, &mdr_registry.by_label,
	    spec) != NULL) {
		RB_REMOVE(mdr_specs_by_id, &mdr_registry.by_id, spec);
		free(spec);
		errno = EEXIST;
		return NULL;
	}

	mdr_registry.count++;

	return spec;
}

const struct mdr_spec *
mdr_get_spec(uint64_t dcv)
{
	struct mdr_spec  key;
	struct mdr_spec *r;

	key.dcv = dcv;
	r = RB_FIND(mdr_specs_by_id, &mdr_registry.by_id, &key);
	if (r == NULL)
		errno = ENOENT;
	return r;
}

const struct mdr_spec *
mdr_get_spec_by_label(const char *label)
{
	struct mdr_spec  key;
	struct mdr_spec *r;

	if (label == NULL) {
		errno = EINVAL;
		return NULL;
	}

	key.label = (char *)label;
	r = RB_FIND(mdr_specs_by_label, &mdr_registry.by_label, &key);
	if (r == NULL)
		errno = ENOENT;
	return r;
}

void
mdr_clear_specs(void)
{
	struct mdr_spec *s, *next;

	for (s = RB_MIN(mdr_specs_by_id, &mdr_registry.by_id);
	    s != NULL; s = next) {
		next = RB_NEXT(mdr_specs_by_id, &mdr_registry.by_id, s);
		RB_REMOVE(mdr_specs_by_id, &mdr_registry.by_id, s);
		RB_REMOVE(mdr_specs_by_label, &mdr_registry.by_label, s);
		free(s);
	}
	mdr_registry.count = 0;
}

uint64_t
mdr_spec_base_sz(const struct mdr_spec *spec, uint64_t max_payload_bytes)
{
	int    i;
	size_t sz = mdr_hdr_size(MDR_FALL);

	if (spec == NULL) {
		errno = EINVAL;
		return UINT64_MAX;
	}

	for (i = 0; i < spec->field_count; i++) {
		switch (spec->fields[i].type) {
		case MDR_U8:
		case MDR_I8:
			sz += sizeof(uint8_t);
			break;
		case MDR_U16:
		case MDR_I16:
			sz += sizeof(uint16_t);
			break;
		case MDR_U32:
		case MDR_I32:
		case MDR_F32:
			sz += sizeof(uint32_t);
			break;
		case MDR_U64:
		case MDR_I64:
		case MDR_F64:
		case MDR_S:
		case MDR_B:
			/*
			 * We don't know how big the S/B payload may be,
			 * but we can at least assume the size prefix is
			 * up to uint64_t.
			 */
			sz += sizeof(uint64_t);
			break;
		case MDR_M:
			/*
			 * We can only know the maximum size of the MDR header.
			 * Let's assume the worst.
			 */
			sz += mdr_hdr_size(MDR_FALL);
			break;
		case MDR_AU8:
		case MDR_AU16:
		case MDR_AU32:
		case MDR_AU64:
		case MDR_AI8:
		case MDR_AI16:
		case MDR_AI32:
		case MDR_AI64:
		case MDR_AF32:
		case MDR_AF64:
		case MDR_AS:
		case MDR_AM:
		default:
			/*
			 * We don't know how big the array, or each element
			 * will be. All we can know is that there is the
			 * array size prefix.
			 */
			sz += sizeof(uint64_t);
			break;
		}
	}
	if (max_payload_bytes > UINT64_MAX - sz) {
		errno = EOVERFLOW;
		return UINT64_MAX;
	}
	return sz + max_payload_bytes;
}

size_t
mdr_spec_vlen(const struct mdr_spec *spec)
{
	if (spec == NULL) {
		errno = EINVAL;
		return SIZE_MAX;
	}
	/*
	 * vec_size, not field_count: a repeated sequence spans several
	 * entries in the type list but occupies a single pmdr_vec/umdr_vec
	 * slot. For specs without a sequence the two are equal.
	 */
	return spec->vec_size;
}

void *
pmdr_buf(struct pmdr *m)
{
	return m->m.buf;
}

const void *
umdr_buf(const struct umdr *m)
{
	return m->m.buf;
}

ptrdiff_t
pmdr_tell(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return -1;
	}
	return mdr_tell(&m->m);
}

ptrdiff_t
pmdr_avail(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return -1;
	}
	return m->m.buf_sz - mdr_tell(&m->m);
}

ptrdiff_t
umdr_tell(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return -1;
	}
	return mdr_tell(&m->m);
}

uint64_t
pmdr_size(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return UINT64_MAX;
	}
	return mdr_size(&m->m);
}

uint64_t
umdr_size(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return UINT64_MAX;
	}
	return mdr_size(&m->m);
}

uint32_t
pmdr_features(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_features(&m->m);
}

uint32_t
umdr_features(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_features(&m->m);
}

uint64_t
mdr_mkdcv(uint32_t domain, uint16_t code, uint16_t variant)
{
	uint64_t dcv = 0;
	dcv |= (uint64_t)domain << 32;
	dcv |= (uint64_t)code << 16;
	dcv |= (uint64_t)variant;
	return dcv;
}

int
pmdr_print(FILE *out, const struct pmdr *pm)
{
	if (out == NULL || pm == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_print(out, &pm->m);
}

int
umdr_print(FILE *out, const struct umdr *pm)
{
	if (out == NULL || pm == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_print(out, &pm->m);
}

uint64_t
pmdr_dcv(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_dcv(&m->m);
}

uint64_t
umdr_dcv(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_dcv(&m->m);
}

uint32_t
pmdr_domain(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_domain(&m->m);
}

uint32_t
umdr_domain(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_domain(&m->m);
}

uint16_t
pmdr_code(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_code(&m->m);
}

uint16_t
umdr_code(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_code(&m->m);
}

uint16_t
pmdr_variant(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_variant(&m->m);
}

uint16_t
umdr_variant(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_variant(&m->m);
}

uint64_t
pmdr_stream_id(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_stream_id(&m->m);
}

uint64_t
umdr_stream_id(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_stream_id(&m->m);
}

uint64_t
pmdr_acct_id(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_acct_id(&m->m);
}

uint64_t
umdr_acct_id(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdr_acct_id(&m->m);
}

const uint8_t *
pmdr_trace_id(const struct pmdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return NULL;
	}
	return mdr_trace_id(&m->m);
}

const uint8_t *
umdr_trace_id(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return NULL;
	}
	return mdr_trace_id(&m->m);
}

int
pmdr_dcv_match(const struct pmdr *m, uint64_t dcv, uint64_t mask)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return (be64buftoh(m->m.dcv) & mask) == (dcv & mask);
}

int
umdr_dcv_match(const struct umdr *m, uint64_t dcv, uint64_t mask)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return (be64buftoh(m->m.dcv) & mask) == (dcv & mask);
}

void
pmdr_free(struct pmdr *m)
{
	if (m == NULL)
		return;
	if (m->m.dyn)
		free(m->m.buf);
	bzero(m, sizeof(struct pmdr));
}

size_t
mdr_hdr_size(uint32_t features)
{
	size_t n;
	/*
	 * Header format is as follows, all integers in big-endian:
	 *  - size:       uint64_t
	 *  - features:   uint32_t
	 *  - domain:     uint32_t
	 *  - code:       uint16_t
	 *  - variant:    uint16_t
	 *  - stream_id:  uint64_t           (optional)
	 *  - acct_id:    uint64_t           (optional)
	 *  - trace_id:   union mdr_trace_id (optional)
	 */
	n = sizeof(uint64_t) +
	    (2 * sizeof(uint32_t)) +
	    (2 * sizeof(uint16_t));
	if (features & MDR_FSTREAMID)
		n += sizeof(uint64_t);
	if (features & MDR_FACCTID)
		n += sizeof(uint64_t);
	if (features & MDR_FTRACEID)
		n += sizeof(union mdr_trace_id);
	return n;
}

uint64_t
umdr_pending(const struct umdr *m)
{
	if (m == NULL) {
		errno = EINVAL;
		return UINT64_MAX;
	}
	if (m->m.buf_sz >= umdr_size(m))
		return 0;
	return umdr_size(m) - m->m.buf_sz;
}

/*
 * When 'pm' and 'buf' is not NULL and buf_sz is large enough to contain
 * the MDR header, this never fails.
 */
ptrdiff_t
pmdr_init(struct pmdr *pm, void *buf, size_t buf_sz, uint32_t features)
{
	struct mdr *m;

	if (pm == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	m = &pm->m;

	if (buf != NULL) {
		if (buf_sz < mdr_hdr_size(features)) {
			errno = EOVERFLOW;
			return MDR_FAIL;
		}
		m->buf = buf;
		m->buf_sz = buf_sz;
		m->dyn = 0;
	} else {
		if ((m->buf = malloc(mdr_hdr_size(features) + buf_sz)) == NULL)
			return MDR_FAIL;
		m->buf_sz = mdr_hdr_size(features) + buf_sz;
		m->dyn = 1;
	}

	m->spec = NULL;
	m->spec_fld_idx = 0;
	m->fld_open = 0;
	m->rsvb_req_sz = 0;
	m->mdr_req_sz = 0;
	m->pos = m->buf;
	m->accept_features = features;

	m->size = (uint64_t *)m->pos;
	m->pos += sizeof(*m->size);

	m->features = (uint32_t *)m->pos;
	m->pos += sizeof(*m->features);

	m->dcv = (uint64_t *)m->pos;
	m->pos += sizeof(*m->dcv);

	if (features & MDR_FSTREAMID) {
		m->stream_id = (uint64_t *)m->pos;
		m->pos += sizeof(*m->stream_id);
		bzero(m->stream_id, sizeof(uint64_t));
	} else
		m->stream_id = NULL;

	if (features & MDR_FACCTID) {
		m->acct_id = (uint64_t *)m->pos;
		m->pos += sizeof(*m->acct_id);
		bzero(m->acct_id, sizeof(uint64_t));
	} else
		m->acct_id = NULL;

	if (features & MDR_FTRACEID) {
		m->trace_id = (uint8_t *)m->pos;
		m->pos += sizeof(union mdr_trace_id);
		bzero(m->trace_id, sizeof(union mdr_trace_id));
	} else
		m->trace_id = NULL;

	htobe32buf(m->features, features);
	bzero(m->dcv, sizeof(uint64_t));

	return mdr_update_size(m);
}

ptrdiff_t
pmdr_pack_begin(struct pmdr *pm, const struct mdr_spec *spec)
{
	struct mdr *m;

	if (pm == NULL || spec == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	m = &pm->m;

	m->pos = m->buf + mdr_hdr_size(mdr_features(m));
	m->spec = spec;
	m->spec_fld_idx = 0;
	m->fld_open = 0;
	m->rsvb_req_sz = 0;
	m->mdr_req_sz = 0;
	htobe64buf(m->dcv, spec->dcv);

	return mdr_tell(m);
}

ptrdiff_t
pmdr_pack_some(struct pmdr *pm, struct pmdr_vec *pvec, size_t pvec_sz)
{
	ptrdiff_t   r;
	int         i;
	struct mdr *m;

	if (pm == NULL || pm->m.spec == NULL ||
	    (pvec == NULL && pvec_sz > 0)) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	m = &pm->m;

	for (i = 0;
	    i < pvec_sz && m->spec_fld_idx < m->spec->field_count; i++) {
		/*
		 * Arrays don't do their own type check and don't advance
		 * the index.
		 */
		if (pvec[i].type >= MDR_AU8 && pvec[i].type <= MDR_AM)
			if (!mdr_check_next_type(m, pvec[i].type))
				return MDR_FAIL;

		union mdr_num_v nv;
		switch (pvec[i].type) {
		case MDR_U8:
			nv.u8 = pvec[i].v.u8;
			r = mdr_pack_num(m, MDR_U8, nv);
			break;
		case MDR_U16:
			nv.u16 = pvec[i].v.u16;
			r = mdr_pack_num(m, MDR_U16, nv);
			break;
		case MDR_U32:
			nv.u32 = pvec[i].v.u32;
			r = mdr_pack_num(m, MDR_U32, nv);
			break;
		case MDR_U64:
			nv.u64 = pvec[i].v.u64;
			r = mdr_pack_num(m, MDR_U64, nv);
			break;
		case MDR_I8:
			nv.i8 = pvec[i].v.i8;
			r = mdr_pack_num(m, MDR_I8, nv);
			break;
		case MDR_I16:
			nv.i16 = pvec[i].v.i16;
			r = mdr_pack_num(m, MDR_I16, nv);
			break;
		case MDR_I32:
			nv.i32 = pvec[i].v.i32;
			r = mdr_pack_num(m, MDR_I32, nv);
			break;
		case MDR_I64:
			nv.i64 = pvec[i].v.i64;
			r = mdr_pack_num(m, MDR_I64, nv);
			break;
		case MDR_F32:
			nv.f32 = pvec[i].v.f32;
			r = mdr_pack_num(m, MDR_F32, nv);
			break;
		case MDR_F64:
			nv.f64 = pvec[i].v.f64;
			r = mdr_pack_num(m, MDR_F64, nv);
			break;
		case MDR_B:
			if (!mdr_check_next_type(m, MDR_B))
				goto fail;
			r = mdr_pack_bytes_nochk(m, pvec[i].v.b.bytes,
			    pvec[i].v.b.sz);
			break;
		case MDR_S:
			if (!mdr_check_next_type(m, MDR_S))
				goto fail;
			r = mdr_pack_str_nochk(m, pvec[i].v.s);
			break;
		case MDR_RSVB:
			if (mdr_pack_rsvb_begin(m, pvec[i].v.rsvb.dst,
			    pvec[i].v.rsvb.sz) == MDR_FAIL)
				goto fail;
			r = mdr_pack_rsvb_finish(m, pvec[i].v.rsvb.sz);
			break;
		case MDR_M:
			if (!mdr_check_next_type(m, MDR_M))
				goto fail;
			r = mdr_pack_mdr(m, &pvec[i].v.pmdr->m);
			break;
		case MDR_AU8:
			r = mdr_pack_array(m, MDR_AU8,
			    pvec[i].v.au8.length,
			    pvec[i].v.au8.items);
			break;
		case MDR_AU16:
			r = mdr_pack_array(m, MDR_AU16,
			    pvec[i].v.au16.length,
			    pvec[i].v.au16.items);
			break;
		case MDR_AU32:
			r = mdr_pack_array(m, MDR_AU32,
			    pvec[i].v.au32.length,
			    pvec[i].v.au32.items);
			break;
		case MDR_AU64:
			r = mdr_pack_array(m, MDR_AU64,
			    pvec[i].v.au64.length,
			    pvec[i].v.au64.items);
			break;
		case MDR_AI8:
			r = mdr_pack_array(m, MDR_AI8,
			    pvec[i].v.ai8.length,
			    pvec[i].v.ai8.items);
			break;
		case MDR_AI16:
			r = mdr_pack_array(m, MDR_AI16,
			    pvec[i].v.ai16.length,
			    pvec[i].v.ai16.items);
			break;
		case MDR_AI32:
			r = mdr_pack_array(m, MDR_AI32,
			    pvec[i].v.ai32.length,
			    pvec[i].v.ai32.items);
			break;
		case MDR_AI64:
			r = mdr_pack_array(m, MDR_AI64,
			    pvec[i].v.ai64.length,
			    pvec[i].v.ai64.items);
			break;
		case MDR_AF32:
			r = mdr_pack_array(m, MDR_AF32,
			    pvec[i].v.af32.length,
			    pvec[i].v.af32.items);
			break;
		case MDR_AF64:
			r = mdr_pack_array(m, MDR_AF64,
			    pvec[i].v.af64.length,
			    pvec[i].v.af64.items);
			break;
		case MDR_AS:
			r = mdr_pack_array(m, MDR_AS,
			    pvec[i].v.as.length,
			    pvec[i].v.as.items);
			break;
		case MDR_AM:
			r = mdr_pack_array(m, MDR_AM,
			    pvec[i].v.am.length,
			    (void *)pvec[i].v.am.items);
			break;
		case MDR_RSEQ:
			r = mdr_pack_rseq(m, pvec[i].v.rseq.length,
			    pvec[i].v.rseq.items);
			break;
		default:
			errno = EINVAL;
			goto fail;
		}
		if (r == MDR_FAIL)
			goto fail;
	}

	return mdr_tell(m);
fail:
	m->spec = NULL;
	return MDR_FAIL;
}

ptrdiff_t
pmdr_pack_finish(struct pmdr *pm)
{
	struct mdr *m;

	if (pm == NULL || pm->m.spec == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	m = &pm->m;

	if (m->fld_open) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	if (m->spec_fld_idx < m->spec->field_count) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	return mdr_update_size(m);
}

ptrdiff_t
pmdr_pack(struct pmdr *pm, const struct mdr_spec *spec, struct pmdr_vec *pvec,
    size_t pvec_sz)
{
	if (pmdr_pack_begin(pm, spec) == MDR_FAIL)
		return MDR_FAIL;
	if (pmdr_pack_some(pm, pvec, pvec_sz) == MDR_FAIL)
		return MDR_FAIL;
	return pmdr_pack_finish(pm);
}

/*
 * umdr_init0 must be called first on umdst.
 */
ptrdiff_t
umdr_copy(struct umdr *umdst, const struct umdr *umsrc)
{
	struct mdr       *dst;
	const struct mdr *src;

	if (umdst == NULL || umsrc == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	dst = &umdst->m;
	src = &umsrc->m;

	if ((mdr_features(src) | dst->accept_features)
	    != dst->accept_features) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	if (src->buf_sz > dst->buf_sz) {
		errno = EOVERFLOW;
		return MDR_FAIL;
	}
	memcpy(dst->buf, src->buf, src->buf_sz);

	dst->spec = src->spec;
	dst->spec_fld_idx = 0;
	dst->rsvb_req_sz = 0;
	dst->mdr_req_sz = 0;
	dst->pos = dst->buf;

	dst->size = (uint64_t *)dst->pos;
	dst->pos += sizeof(*dst->size);

	dst->features = (uint32_t *)dst->pos;
	dst->pos += sizeof(*dst->features);

	dst->dcv = (uint64_t *)dst->pos;
	dst->pos += sizeof(*dst->dcv);

	if (mdr_features(dst) & MDR_FSTREAMID) {
		dst->stream_id = (uint64_t *)dst->pos;
		dst->pos += sizeof(*dst->stream_id);
	} else
		dst->stream_id = NULL;

	if (mdr_features(dst) & MDR_FACCTID) {
		dst->acct_id = (uint64_t *)dst->pos;
		dst->pos += sizeof(*dst->acct_id);
	} else
		dst->acct_id = NULL;

	if (mdr_features(dst) & MDR_FTRACEID) {
		dst->trace_id = (uint8_t *)dst->pos;
		dst->pos += sizeof(union mdr_trace_id);
	} else
		dst->trace_id = NULL;

	return mdr_tell(dst);
}

ptrdiff_t
pmdr_set_stream_id(struct pmdr *m, uint64_t id)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!(mdr_features(&m->m) & MDR_FSTREAMID)) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	htobe64buf(m->m.stream_id, id);
	return mdr_update_size(&m->m);
}

ptrdiff_t
pmdr_set_acct_id(struct pmdr *m, uint64_t id)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!(mdr_features(&m->m) & MDR_FACCTID)) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	htobe64buf(m->m.acct_id, id);
	return mdr_update_size(&m->m);
}

ptrdiff_t
pmdr_set_trace_id(struct pmdr *m, const union mdr_trace_id *id)
{
	if (m == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (!(mdr_features(&m->m) & MDR_FTRACEID)) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	memcpy(m->m.trace_id, id, sizeof(union mdr_trace_id));
	return mdr_update_size(&m->m);
}

static ssize_t
mdr_fill_read(void *buf, size_t sz, void *args)
{
	if (args == NULL) {
		errno = EINVAL;
		return -1;
	}
	return read(*(int *)args, buf, sz);
}

/*
 * fd must be blocking
 */
ptrdiff_t
mdr_buf_from_fd(int fd, void *buf, size_t sz)
{
	ptrdiff_t r;
	uint64_t  offset = 0;
again:
	r = mdr_fill(buf, sz, &offset, &mdr_fill_read, &fd);
	if (r == -1) {
		if (errno == EINTR || errno == EAGAIN)
			goto again;
		return -1;
	}
	if (r == 0)
		return 0;

	return r;
}

static ssize_t
mdr_fill_read_BIO(void *buf, size_t sz, void *args)
{
	int  r;
	BIO *b = args;

	if (args == NULL) {
		errno = EINVAL;
		return -1;
	}
again:
	errno = 0;
	r = BIO_read(b, buf, sz);
	if (r > 0)
		return r;

	/*
	 * On SSL BIOs, EINTR will not set the retry flag so BIO_should_retry
	 * won't catch it. So we handle it ourselves.
	 */
	if (errno == EINTR)
		goto again;

	if (BIO_should_retry(b))
		goto again;
	if (r == 0)
		return 0;
	return -1;
}

/*
 * BIO must be blocking
 */
ptrdiff_t
mdr_buf_from_BIO(BIO *b, void *buf, size_t sz)
{
	ptrdiff_t r;
	uint64_t  offset = 0;
again:
	r = mdr_fill(buf, sz, &offset, &mdr_fill_read_BIO, b);
	if (r == -1) {
		if (errno == EAGAIN)
			goto again;
		return -1;
	}
	if (r == 0)
		return 0;

	return r;
}

ptrdiff_t
mdr_fill(void *buf, size_t buf_sz, uint64_t *offset,
    ssize_t(*readcb)(void *, size_t, void *), void *args)
{
	int       r;
	uint64_t  sz;

	if (readcb == NULL || buf == NULL || offset == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (buf_sz < mdr_hdr_size(0)) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (*offset < sizeof(uint64_t)) {
		r = readcb(buf + *offset, sizeof(uint64_t) - *offset, args);
		if (r == -1)
			return MDR_FAIL;
		else if (r == 0)
			return 0;
		*offset += r;

		if (*offset < sizeof(uint64_t)) {
			errno = EAGAIN;
			return MDR_FAIL;
		}
	}

	sz = be64buftoh(buf);
	if (sz > buf_sz) {
		errno = EOVERFLOW;
		return MDR_FAIL;
	}

	if (*offset >= sz)
		return sz;

	r = readcb(buf + *offset, sz - *offset, args);
	if (r == -1) {
		return -1;
	} else if (r == 0) {
		return 0;
	}

	*offset += r;

	if (*offset < sz) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	return sz;
}

ptrdiff_t
umdr_init(struct umdr *um, const void *buf, size_t buf_sz,
    uint32_t accept_features)
{
	struct mdr *m;

	if (um == NULL || buf == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	m = &um->m;

	if (buf_sz < mdr_hdr_size(0)) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	m->buf = (void *)buf;
	m->buf_sz = buf_sz;
	m->pos = m->buf;
	m->dyn = 0;
	m->spec = NULL;
	m->spec_fld_idx = 0;
	m->fld_open = 0;
	m->rsvb_req_sz = 0;
	m->mdr_req_sz = 0;
	m->accept_features = accept_features;

	m->size = (uint64_t *)m->pos;
	m->pos += sizeof(*m->size);

	if (mdr_size(m) > PTRDIFF_MAX) {
		errno = EOVERFLOW;
		return MDR_FAIL;
	}

	/*
	 * Make sure we never try to unpack bytes past
	 * the end of our message.
	 */
	if (m->buf_sz > mdr_size(m))
		m->buf_sz = mdr_size(m);

	m->features = (uint32_t *)m->pos;
	m->pos += sizeof(*m->features);

	/*
	 * A message size that doesn't have enough bytes for our header
	 * with optional fields is definitely bad.
	 */
	if (mdr_size(m) < mdr_hdr_size(mdr_features(m))) {
		errno = EBADMSG;
		return MDR_FAIL;
	}

	/*
	 * Return an error if we're trying to support feature bits that
	 * have no definition in this implementation.
	 */
	if ((accept_features | MDR_FALL) != MDR_FALL) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	/*
	 * Return an error if we don't want, or cannot handle some of the
	 * features in the unpacked MDR.
	 */
	if ((mdr_features(m) | accept_features) != accept_features) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	if (buf_sz < mdr_hdr_size(mdr_features(m))) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	m->dcv = (uint64_t *)m->pos;
	m->pos += sizeof(*m->dcv);

	if (mdr_features(m) & MDR_FSTREAMID) {
		m->stream_id = (uint64_t *)m->pos;
		m->pos += sizeof(*m->stream_id);
	} else
		m->stream_id = NULL;

	if (mdr_features(m) & MDR_FACCTID) {
		m->acct_id = (uint64_t *)m->pos;
		m->pos += sizeof(*m->acct_id);
	} else
		m->acct_id = NULL;

	if (mdr_features(m) & MDR_FTRACEID) {
		m->trace_id = (uint8_t *)m->pos;
		m->pos += sizeof(union mdr_trace_id);
	} else
		m->trace_id = NULL;

	return mdr_tell(m);
}

/*
 * Only unpacks the mdr header without looking past standard fields (not
 * extra features). Useful when we only wish to initialize the buffer
 * to receive data, such as when using umdr_copy. The destination must
 * be initialized with umdr_init0().
 */
ptrdiff_t
umdr_init0(struct umdr *um, const void *buf, size_t buf_sz,
    uint32_t accept_features)
{
	struct mdr *m;

	if (um == NULL || buf == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * Return an error if we're trying to support feature bits that
	 * have no definition in this implementation.
	 */
	if ((accept_features | MDR_FALL) != MDR_FALL) {
		errno = ENOTSUP;
		return MDR_FAIL;
	}

	m = &um->m;

	if (buf_sz < mdr_hdr_size(accept_features)) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	m->buf = (void *)buf;
	m->buf_sz = buf_sz;
	m->pos = m->buf;
	m->dyn = 0;
	m->spec = NULL;
	m->spec_fld_idx = 0;
	m->fld_open = 0;
	m->rsvb_req_sz = 0;
	m->mdr_req_sz = 0;
	m->accept_features = accept_features;

	m->size = (uint64_t *)m->pos;
	m->pos += sizeof(*m->size);

	m->features = (uint32_t *)m->pos;
	m->pos += sizeof(*m->features);

	m->dcv = (uint64_t *)m->pos;
	m->pos += sizeof(*m->dcv);

	bzero(m->size, sizeof(uint64_t));
	bzero(m->features, sizeof(uint32_t));
	bzero(m->dcv, sizeof(uint64_t));

	return mdr_tell(m);
}

ptrdiff_t
umdr_unpack(struct umdr *um, const struct mdr_spec *spec, struct umdr_vec *uvec,
    size_t uvec_sz)
{
	ptrdiff_t   r;
	int         i;
	struct mdr *m;

	if (um == NULL || (uvec == NULL && uvec_sz > 0)) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	m = &um->m;
	m->pos = m->buf + mdr_hdr_size(mdr_features(m));

	if (spec == NULL) {
		if ((m->spec = mdr_get_spec(mdr_dcv(m))) == NULL) {
			if (errno == ENOENT)
				errno = ENOTSUP;
			return MDR_FAIL;
		}
	} else
		m->spec = spec;

	if (uvec_sz < m->spec->vec_size) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	for (i = 0; i < uvec_sz &&
	    m->spec_fld_idx < m->spec->field_count; i++) {
		uvec[i].type = m->spec->fields[m->spec_fld_idx].type;

		union mdr_num_v nv;
		switch (uvec[i].type) {
		case MDR_U8:
			r = mdr_unpack_num(m, MDR_U8, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.u8 = nv.u8;
			break;
		case MDR_U16:
			r = mdr_unpack_num(m, MDR_U16, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.u16 = nv.u16;
			break;
		case MDR_U32:
			r = mdr_unpack_num(m, MDR_U32, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.u32 = nv.u32;
			break;
		case MDR_U64:
			r = mdr_unpack_num(m, MDR_U64, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.u64 = nv.u64;
			break;
		case MDR_I8:
			r = mdr_unpack_num(m, MDR_I8, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.i8 = nv.i8;
			break;
		case MDR_I16:
			r = mdr_unpack_num(m, MDR_I16, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.i16 = nv.i16;
			break;
		case MDR_I32:
			r = mdr_unpack_num(m, MDR_I32, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.i32 = nv.i32;
			break;
		case MDR_I64:
			r = mdr_unpack_num(m, MDR_I64, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.i64 = nv.i64;
			break;
		case MDR_F32:
			r = mdr_unpack_num(m, MDR_F32, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.f32 = nv.f32;
			break;
		case MDR_F64:
			r = mdr_unpack_num(m, MDR_F64, &nv);
			if (r != MDR_FAIL)
				uvec[i].v.f64 = nv.f64;
			break;
		case MDR_B:
			r = mdr_unpack_bytes(m, &uvec[i].v.b.bytes,
			    &uvec[i].v.b.sz);
			break;
		case MDR_S:
			r = mdr_unpack_str(m, &uvec[i].v.s.bytes,
			    &uvec[i].v.s.sz);
			break;
		case MDR_M:
			if (!mdr_check_next_type(m, MDR_M))
				return MDR_FAIL;
			r =  mdr_unpack_mdr(m, &uvec[i].v.m);
			break;
		case MDR_AU8:
			r = mdr_unpack_array(m, MDR_AU8, &uvec[i].v.au8);
			break;
		case MDR_AU16:
			r = mdr_unpack_array(m, MDR_AU16, &uvec[i].v.au16);
			break;
		case MDR_AU32:
			r = mdr_unpack_array(m, MDR_AU32, &uvec[i].v.au32);
			break;
		case MDR_AU64:
			r = mdr_unpack_array(m, MDR_AU64, &uvec[i].v.au64);
			break;
		case MDR_AI8:
			r = mdr_unpack_array(m, MDR_AI8, &uvec[i].v.ai8);
			break;
		case MDR_AI16:
			r = mdr_unpack_array(m, MDR_AI16, &uvec[i].v.ai16);
			break;
		case MDR_AI32:
			r = mdr_unpack_array(m, MDR_AI32, &uvec[i].v.ai32);
			break;
		case MDR_AI64:
			r = mdr_unpack_array(m, MDR_AI64, &uvec[i].v.ai64);
			break;
		case MDR_AF32:
			r = mdr_unpack_array(m, MDR_AF32, &uvec[i].v.af32);
			break;
		case MDR_AF64:
			r = mdr_unpack_array(m, MDR_AF64, &uvec[i].v.af64);
			break;
		case MDR_AS:
			r = mdr_unpack_array(m, MDR_AS, &uvec[i].v.as);
			break;
		case MDR_AM:
			r = mdr_unpack_array(m, MDR_AM, &uvec[i].v.am);
			break;
		case MDR_RSEQ:
			r = mdr_unpack_rseq(m, &uvec[i].v.rseq);
			break;
		default:
			errno = EINVAL;
			return MDR_FAIL;
		}
		if (r == MDR_FAIL)
			return MDR_FAIL;
	}

	return mdr_tell(m);
}

uint8_t
umdr_vec_atype(struct umdr_vec_ah *h)
{
	/*
	 * Exceptionally use abort() here since we don't provide
	 * another way to communicate the error.
	 */
	if (h == NULL)
		abort();
	return h->type;
}

uint32_t
umdr_vec_alen(struct umdr_vec_ah *h)
{
	/*
	 * Exceptionally use abort() here since we don't provide
	 * another way to communicate the error.
	 */
	if (h == NULL)
		abort();
	return h->length;
}

int32_t
umdr_vec_au8(struct umdr_vec_ah *h, uint8_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_U8, dst, maxlen);
}

int32_t
umdr_vec_au16(struct umdr_vec_ah *h, uint16_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_U16, dst, maxlen);
}

int32_t
umdr_vec_au32(struct umdr_vec_ah *h, uint32_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_U32, dst, maxlen);
}

int32_t
umdr_vec_au64(struct umdr_vec_ah *h, uint64_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_U64, dst, maxlen);
}

int32_t
umdr_vec_ai8(struct umdr_vec_ah *h, int8_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_I8, dst, maxlen);
}

int32_t
umdr_vec_ai16(struct umdr_vec_ah *h, int16_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_I16, dst, maxlen);
}

int32_t
umdr_vec_ai32(struct umdr_vec_ah *h, int32_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_I32, dst, maxlen);
}

int32_t
umdr_vec_ai64(struct umdr_vec_ah *h, int64_t *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_I64, dst, maxlen);
}

int32_t
umdr_vec_af32(struct umdr_vec_ah *h, float *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_F32, dst, maxlen);
}

int32_t
umdr_vec_af64(struct umdr_vec_ah *h, double *dst, int32_t maxlen)
{
	return umdr_vec_anum(h, MDR_F64, dst, maxlen);
}

int32_t
umdr_vec_as(struct umdr_vec_ah *h, const char **dst,
    int32_t maxlen)
{
	return umdr_vec_asm(h, MDR_S, dst, maxlen);
}

int32_t
umdr_vec_am(struct umdr_vec_ah *h, struct umdr *dst, int32_t maxlen)
{
	return umdr_vec_asm(h, MDR_M, dst, maxlen);
}

int32_t
umdr_rseq(struct umdr_rseq_h *h, struct umdr_vec *dst, int32_t maxlen)
{
	const struct mdr_spec_field *tp;
	uint32_t                     count;
	int                          i;
	ptrdiff_t                    r;
	union mdr_num_v              nv;
	const void                  *p;

	if (h == NULL || maxlen < 0) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	p = h->p;
	count = MIN(h->length, maxlen);

	for (i = 0; i < count;) {
		for (tp = h->fields; i < count && tp->type != MDR_END_RSEQ;
		    tp++, i++) {
			dst[i].type = tp->type;
			switch (tp->type) {
			case MDR_U8:
			case MDR_I8:
				r = unpack_num_nochk(p, h->end, tp->type, &nv);
				if (r == MDR_FAIL)
					return MDR_FAIL;
				dst[i].v.u8 = nv.u8;
				break;
			case MDR_U16:
			case MDR_I16:
				r = unpack_num_nochk(p, h->end, tp->type, &nv);
				if (r == MDR_FAIL)
					return MDR_FAIL;
				dst[i].v.u16 = nv.u16;
				break;
			case MDR_U32:
			case MDR_I32:
			case MDR_F32:
				r = unpack_num_nochk(p, h->end, tp->type, &nv);
				if (r == MDR_FAIL)
					return MDR_FAIL;
				dst[i].v.u32 = nv.u32;
				break;
			case MDR_U64:
			case MDR_I64:
			case MDR_F64:
				r = unpack_num_nochk(p, h->end, tp->type, &nv);
				if (r == MDR_FAIL)
					return MDR_FAIL;
				dst[i].v.u64 = nv.u64;
				break;
			case MDR_B:
				r = unpack_bytes_nochk(p, h->end,
				    &dst[i].v.b.bytes, &dst[i].v.b.sz);
				break;
			case MDR_S:
				r = unpack_str_nochk(p, h->end,
				    &dst[i].v.s.bytes, &dst[i].v.s.sz);
				break;
			case MDR_M:
				r = unpack_mdr(p, h->end, &dst[i].v.m);
				break;
			case MDR_AU8:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.au8);
				break;
			case MDR_AI8:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.ai8);
				break;
			case MDR_AU16:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.au16);
				break;
			case MDR_AI16:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.ai16);
				break;
			case MDR_AU32:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.au32);
				break;
			case MDR_AI32:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.ai32);
				break;
			case MDR_AF32:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.af32);
				break;
			case MDR_AU64:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.au64);
				break;
			case MDR_AI64:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.ai64);
				break;
			case MDR_AF64:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.af64);
				break;
			case MDR_AS:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.as);
				break;
			case MDR_AM:
				r = unpack_array(p, h->end, tp->type,
				    &dst[i].v.am);
				break;
			default:
				errno = EINVAL;
				return MDR_FAIL;
			}
			if (r == MDR_FAIL)
				return MDR_FAIL;
			p += r;
		}
	}

	return h->length;
}

static int
reg_tree_cmp(const FTSENT **f1, const FTSENT **f2)
{
	return strcmp(f1[0]->fts_name, f2[0]->fts_name);
}

int
mdr_load_specs(char *const *paths, void(*errfn)(const char *))
{
	FTS        *f;
	FTSENT     *fe;
	int         st = 0;
	char        errmsg[128];
	const char *spec_name;
	int         len, r;
	int         saved_errno = 0;

	if (paths == NULL || paths[0] == NULL)
		/*
		 * fts_open() accepts char pointer array whith NULL as its
		 * first pointer, but fts_read() cannot handle this. A caller
		 * that means "the defaults" passes NULL, so an array is a
		 * mistake worth handling.
		 */
		paths = default_spec_paths;

	f = fts_open(paths, FTS_LOGICAL|FTS_NOCHDIR|FTS_NOSTAT, &reg_tree_cmp);
	if (f == NULL) {
		saved_errno = errno;
		snprintf(errmsg, sizeof(errmsg),
		    "fts_open: %s", strerror(errno));
		goto fail;
	}

	errno = 0;
	while ((fe = fts_read(f))) {
		switch (fe->fts_info) {
		case FTS_ERR:
		case FTS_DNR:
		case FTS_NS:
			saved_errno = fe->fts_errno;
			snprintf(errmsg, sizeof(errmsg), "%s: %s",
			    fe->fts_path, strerror(fe->fts_errno));
			st = MDR_FAIL;
			break;
		case FTS_DC:
			saved_errno = ELOOP;
			snprintf(errmsg, sizeof(errmsg),
			    "%s: directory cycle", fe->fts_path);
			st = MDR_FAIL;
			break;
		default:
			break;
		}
		if (st == MDR_FAIL)
			break;

		/*
		 * Only leaves are candidates; FTS_NOSTAT reports them as
		 * FTS_NSOK. Skipping directories keeps us from handing one
		 * named *.spec to fopen().
		 */
		if (fe->fts_info != FTS_F && fe->fts_info != FTS_NSOK)
			continue;

		len = strlen(fe->fts_name);
		if (len < strlen(MDR_SPEC_SUFFIX) + 1)
			continue;
		if (strcmp(fe->fts_name + (len - strlen(MDR_SPEC_SUFFIX)),
		    MDR_SPEC_SUFFIX) != 0)
			continue;
		if ((r = mdr_reg_load_def(fe->fts_path, errfn)) != 0) {
			/*
			 * Only r == -1 (fopen) leaves a meaningful errno;
			 * the lexer clears errno on every token, so parse
			 * failures get one assigned here.
			 */
			if (r == -1) {
				saved_errno = errno;
				snprintf(errmsg, sizeof(errmsg),
				    "mdr_reg_load_def: %s", strerror(errno));
			} else if (r == 2) {
				saved_errno = ENOMEM;
				strlcpy(errmsg, "mdr_reg_load_def: memory "
				    "exhausted while parsing", sizeof(errmsg));
			} else {
				saved_errno = EINVAL;
				strlcpy(errmsg, "mdr_reg_load_def: "
				    "configuration not valid", sizeof(errmsg));
			}
			st = MDR_FAIL;
			break;
		}
	}

	/*
	 * fts_read() itself failed; errors reported through an FTSENT are
	 * already handled above and leave errmsg set. fts_read() sets errno
	 * to 0 when the walk completes, so a stale errno from a successful
	 * mdr_reg_load_def() can't trip this.
	 */
	if (st == 0 && errno != 0) {
		saved_errno = errno;
		snprintf(errmsg, sizeof(errmsg),
		    "fts_read: %s", strerror(errno));
		st = MDR_FAIL;
	}

	fts_close(f);
	mdr_reg_load_finish();
	if (st == MDR_FAIL)
		goto fail;

	if ((mdr_msg_null = mdr_get_spec(MDR_DCV_MDR_NULL)) == NULL) {
		spec_name = "MDR_DCV_MDR_NULL";
		goto notfound;
	}
	if ((mdr_msg_ping = mdr_get_spec(MDR_DCV_MDR_PING)) == NULL) {
		spec_name = "MDR_DCV_MDR_PING";
		goto notfound;
	}
	if ((mdr_msg_pong = mdr_get_spec(MDR_DCV_MDR_PONG)) == NULL) {
		spec_name = "MDR_DCV_MDR_PONG";
		goto notfound;
	}
	if ((mdr_msg_ok = mdr_get_spec(MDR_DCV_MDR_OK)) == NULL) {
		spec_name = "MDR_DCV_MDR_OK";
		goto notfound;
	}
	if ((mdr_msg_error = mdr_get_spec(MDR_DCV_MDR_ERROR)) == NULL) {
		spec_name = "MDR_DCV_MDR_ERROR";
		goto notfound;
	}

	if ((mdr_msg_mdrd_bein = mdr_get_spec(MDR_DCV_MDRD_BEIN)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BEIN";
		goto notfound;
	}
	if ((mdr_msg_mdrd_beout =
	    mdr_get_spec(MDR_DCV_MDRD_BEOUT)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BEOUT";
		goto notfound;
	}
	if ((mdr_msg_mdrd_beout_empty =
	    mdr_get_spec(MDR_DCV_MDRD_BEOUT_EMPTY)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BEOUT_EMPTY";
		goto notfound;
	}
	if ((mdr_msg_mdrd_beclose =
	    mdr_get_spec(MDR_DCV_MDRD_BECLOSE)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BECLOSE";
		goto notfound;
	}
	if ((mdr_msg_mdrd_besesserr =
	    mdr_get_spec(MDR_DCV_MDRD_BESESSERR)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BESESSERR";
		goto notfound;
	}
	if ((mdr_msg_mdrd_bebackoff =
	    mdr_get_spec(MDR_DCV_MDRD_BEBACKOFF)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BEBACKOFF";
		goto notfound;
	}
	if ((mdr_msg_mdrd_beresume =
	    mdr_get_spec(MDR_DCV_MDRD_BERESUME)) == NULL) {
		spec_name = "MDR_DCV_MDRD_BERESUME";
		goto notfound;
	}

	if ((mdr_msg_fileserve_get =
	    mdr_get_spec(MDR_DCV_FILESERVE_GET)) == NULL) {
		spec_name = "MDR_DCV_FILESERVE_GET";
		goto notfound;
	}
	if ((mdr_msg_fileserve_get_ok =
	    mdr_get_spec(MDR_DCV_FILESERVE_GET_OK)) == NULL) {
		spec_name = "MDR_DCV_FILESERVE_GET_OK";
		goto notfound;
	}
	if ((mdr_msg_fileserve_put =
	    mdr_get_spec(MDR_DCV_FILESERVE_PUT)) == NULL) {
		spec_name = "MDR_DCV_FILESERVE_PUT";
		goto notfound;
	}
	if ((mdr_msg_fileserve_bytes =
	    mdr_get_spec(MDR_DCV_FILESERVE_BYTES)) == NULL) {
		spec_name = "MDR_DCV_FILESERVE_BYTES";
		goto notfound;
	}

	return 0;
notfound:
	if (errfn != NULL) {
		snprintf(errmsg, sizeof(errmsg),
		    "spec %s not found", spec_name);
		errfn(errmsg);
	} else
		warnx("spec %s not found", spec_name);
	errno = ENOENT;
	return MDR_FAIL;
fail:
	/*
	 * Cleanup and errfn may clobber errno; report the one saved where
	 * the failure happened.
	 */
	if (errfn != NULL) {
		errfn(errmsg);
	} else
		warnx("%s", errmsg);
	errno = saved_errno;
	return MDR_FAIL;
}
