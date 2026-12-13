/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <openssl/x509.h>
#include <sys/param.h>
#include <sys/time.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mdr/mdr.h>
#include <mdr/mdrd.h>
#include <mdr/util.h>
#include <mdr/idxdllist.h>
#include <poll.h>

static int
session_cmp(const void *a1, const void *a2)
{
	struct mdrd_besession *s1 = (struct mdrd_besession *)a1;
	struct mdrd_besession *s2 = (struct mdrd_besession *)a2;
	return (s1->id < s2->id) ? -1 : s1->id > s2->id;
}

static void
session_free(void *data)
{
	struct mdrd_besession *s;

	if (data == NULL)
		return;

	s = (struct mdrd_besession *)data;
	if (s->cert != NULL)
		X509_free(s->cert);
	if (s->data != NULL && s->free_data != NULL)
		s->free_data(s->data);
	free(s);
}

/*
 * Read an unsigned decimal size from the environment variable 'name' into
 * *v, or use 'def' if it is unset. Empty, negative or malformed values
 * fail with EINVAL, values that don't fit with ERANGE.
 */
static int
env_u64(const char *name, uint64_t def, uint64_t *v)
{
	const char *e;
	char       *end;

	if ((e = getenv(name)) == NULL) {
		*v = def;
		return 0;
	}
	if (e[0] == '\0' || e[0] == '-') {
		errno = EINVAL;
		return MDR_FAIL;
	}
	errno = 0;
	*v = strtoull(e, &end, 10);
	if (*end != '\0') {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return (errno) ? MDR_FAIL : 0;
}

int
mdrd_backend_init(struct mdrd_backend *mdrb, int in_fd, int out_fd)
{
	/*
	 * We need the following messages for mdrd to function at
	 * a minimum (not just in this function).
	 */
	if (mdr_msg_mdrd_bein == NULL || mdr_msg_mdrd_beout == NULL ||
	    mdr_msg_error == NULL) {
		errno = ENOMSG;
		return MDR_FAIL;
	}

	bzero(mdrb, sizeof(struct mdrd_backend));

	if (env_u64("MDRD_MAX_CERT_SIZE", MDRD_MAX_CERT_SIZE_DEFAULT,
	    &mdrb->max_cert_size) == MDR_FAIL)
		return MDR_FAIL;
	if (env_u64("MDRD_MAX_CLIENT_MSG_SIZE",
	    MDRD_MAX_CLIENT_MSG_SIZE_DEFAULT,
	    &mdrb->max_client_msg_size) == MDR_FAIL)
		return MDR_FAIL;
	if (env_u64("MDRD_MAX_BACKEND_MSG_SIZE",
	    MDRD_MAX_BACKEND_MSG_SIZE_DEFAULT,
	    &mdrb->max_backend_msg_size) == MDR_FAIL)
		return MDR_FAIL;
	if (mdrb->max_backend_msg_size < MDRD_MAX_BACKEND_MSG_SIZE_LBOUND) {
		errno = ERANGE;
		return MDR_FAIL;
	}

	mdrb->in_fd = in_fd;
	mdrb->in_bufsz = sizeof(struct sockaddr_in6) +
	    mdrb->max_client_msg_size;
	if (UINT64_MAX - mdrb->in_bufsz < mdr_msg_mdrd_bein->base_sz) {
		errno = ERANGE;
		return MDR_FAIL;
	}
	mdrb->in_bufsz += mdr_msg_mdrd_bein->base_sz;
	if (UINT64_MAX - mdrb->in_bufsz < mdrb->max_cert_size) {
		errno = ERANGE;
		return MDR_FAIL;
	}
	mdrb->in_bufsz += mdrb->max_cert_size;
	mdrb->in_buf = malloc(mdrb->in_bufsz);
	if (mdrb->in_buf == NULL)
		return MDR_FAIL;

	mdrb->out_fd = out_fd;
	mdrb->out_bufsz = mdr_msg_mdrd_beout->base_sz;
	if (UINT64_MAX - mdrb->out_bufsz < mdrb->max_backend_msg_size) {
		free(mdrb->in_buf);
		errno = ERANGE;
		return MDR_FAIL;
	}
	mdrb->out_bufsz += mdrb->max_backend_msg_size;
	mdrb->out_buf = malloc(mdrb->out_bufsz);
	if (mdrb->out_buf == NULL) {
		free(mdrb->in_buf);
		return MDR_FAIL;
	}

	mdrb->uv = calloc(mdr_msg_mdrd_bein->vec_size, sizeof(struct umdr_vec));
	if (mdrb->uv == NULL) {
		free(mdrb->in_buf);
		free(mdrb->out_buf);
		return MDR_FAIL;
	}

	mdrb->pvlen =
	    MAX(mdr_msg_ok->vec_size,
	    MAX(mdr_msg_mdrd_beout->vec_size, mdr_msg_error->vec_size));
	mdrb->pv = calloc(mdrb->pvlen, sizeof(struct pmdr_vec));
	if (mdrb->pv == NULL) {
		free(mdrb->uv);
		free(mdrb->in_buf);
		free(mdrb->out_buf);
		return MDR_FAIL;
	}

	idxdllist_init(&mdrb->sessions, &session_cmp);

	return 0;
}

int
mdrd_backend_free(struct mdrd_backend *mdrb,
    void(*cb)(struct mdrd_besession *, void *), void *cbargs)
{
	int purged;

	if (mdrb == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	purged = mdrd_purge_all_sessions(mdrb, cb, cbargs);
	free(mdrb->in_buf);
	free(mdrb->out_buf);
	free(mdrb->uv);
	free(mdrb->pv);
	return purged;
}

/*
 * Free every session unconditionally, running cb (if given) on each before
 * session_free releases it. Unlike mdrd_purge_sessions, it also frees the
 * session referenced by mrh (if any), clearing mrh->session so the handle
 * stays safe to reuse. Pass mrh NULL if no live recvhdl references these
 * sessions. Meant to replace mdrd_purge_sessions{,_cb}, which will be retired.
 */
int
mdrd_purge_all_sessions(struct mdrd_backend *mdrb,
    void(*cb)(struct mdrd_besession *, void *), void *cbargs)
{
	struct mdrd_besession *s;
	int                    purged = 0;

	while ((s = idxdllist_last(&mdrb->sessions)) != NULL) {
		if (cb != NULL)
			cb(s, cbargs);
		if (s == mdrb->session)
			mdrb->session = NULL;
		idxdllist_removek(&mdrb->sessions, s);
		session_free(s);
		purged++;
	}
	return purged;
}

/*
 * We don't call the umdr/pmdr_init() functions here,
 * we leave the choice of buffer and flags to the caller.
 */
int
mdrd_unpack_beclose(struct umdr *m, uint64_t *id)
{
	struct umdr_vec uv[1];

	if (umdr_unpack(m, mdr_msg_mdrd_beclose, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL)
		return MDR_FAIL;
	*id = uv[0].v.u64;

	return 0;
}

int
mdrd_unpack_bein(struct umdr *m, uint64_t *id, int *fd, struct sockaddr *peer,
    socklen_t *slen, struct umdr *msg, X509 **peer_cert)
{
	uint64_t             cert_len;
	const unsigned char *p;
	const uint8_t       *peer_addr;
	size_t               peer_addr_sz;
	uint16_t             port;
	struct sockaddr_in6 *peer6;
	struct sockaddr_in  *peer4;
	struct umdr_vec      uv[6];

	if (id == NULL || fd == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (umdr_unpack(m, mdr_msg_mdrd_bein, uv, UMDRVECLEN(uv)) == MDR_FAIL)
		return MDR_FAIL;

	*id = uv[0].v.u64;
	*fd = uv[1].v.i32;
	peer_addr = uv[2].v.b.bytes;
	peer_addr_sz = uv[2].v.b.sz;
	port = uv[3].v.u16;
	p = uv[4].v.b.bytes;
	cert_len = uv[4].v.b.sz;
	if (msg != NULL)
		umdr_copy(msg, &uv[5].v.m);

	if (peer != NULL && slen != NULL) {
		if (peer_addr_sz == 16) {
			peer6 = (struct sockaddr_in6 *)peer;
			if (*slen >= sizeof(struct sockaddr_in6)) {
				*slen = sizeof(struct sockaddr_in6);
				peer6->sin6_family = AF_INET6;
				peer6->sin6_port = htons(port);
				memcpy(peer6->sin6_addr.s6_addr, peer_addr,
				    sizeof(peer6->sin6_addr.s6_addr));
				/* We don't carry the following info */
				peer6->sin6_flowinfo = 0;
				peer6->sin6_scope_id = 0;
			}
		} else {
			peer4 = (struct sockaddr_in *)peer;
			if (*slen >= sizeof(struct sockaddr_in)) {
				*slen = sizeof(struct sockaddr_in);
				peer4->sin_family = AF_INET;
				peer4->sin_port = htons(port);
				memcpy(&peer4->sin_addr.s_addr, peer_addr,
				    sizeof(peer4->sin_addr.s_addr));
			}
		}
	}

	if (peer_cert != NULL) {
		if (cert_len == 0) {
			*peer_cert = NULL;
			return 0;
		}
		*peer_cert = d2i_X509(NULL, &p, cert_len);
		if (*peer_cert == NULL) {
			errno = EBADMSG;
			return MDR_FAIL;
		}
	}

	return 0;
}

int
mdrd_unpack_besesserr(struct umdr *m, uint64_t *id)
{
	struct umdr_vec uv[1];

	if (umdr_unpack(m, mdr_msg_mdrd_besesserr, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL)
		return MDR_FAIL;
	*id = uv[0].v.u64;

	return 0;
}

int
mdrd_unpack_bebackoff(struct umdr *m, uint64_t *id)
{
	struct umdr_vec uv[1];

	if (umdr_unpack(m, mdr_msg_mdrd_bebackoff, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL)
		return MDR_FAIL;
	*id = uv[0].v.u64;

	return 0;
}

int
mdrd_unpack_beresume(struct umdr *m, uint64_t *id)
{
	struct umdr_vec uv[1];

	if (umdr_unpack(m, mdr_msg_mdrd_beresume, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL)
		return MDR_FAIL;
	*id = uv[0].v.u64;

	return 0;
}

int
mdrd_backend_flush(struct mdrd_backend *mdrb)
{
	int r;

	if (mdrb == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (mdrb->out_msgsz == 0)
		return 0;

	if (!mdrb->out_finalized) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	/*
	 * Before accepting any new message we have to make sure we
	 * have space in our buffer to reply. On a short write or EAGAIN we
	 * tell the caller that the output buffer must be flushed before we can
	 * accept anything else. Other write errors are reported as-is.
	 */
	r = write(mdrb->out_fd, mdrb->out_buf + mdrb->out_offset,
	    mdrb->out_msgsz - mdrb->out_offset);
	if (r == -1)
		return MDR_FAIL;

	mdrb->out_offset += r;

	if (mdrb->out_offset < mdrb->out_msgsz) {
		errno = EAGAIN;
		return MDR_FAIL;
	}

	mdrb->out_msgsz = 0;
	mdrb->out_offset = 0;
	mdrb->out_finalized = 0;

	return 0;
}

uint64_t
mdrd_backend_pending(struct mdrd_backend *mdrb)
{
	if (mdrb == NULL) {
		errno = EINVAL;
		return 0;
	}

	if (!mdrb->out_finalized)
		return 0;

	return mdrb->out_msgsz;
}

int
mdrd_beout_error(const struct mdrd_besession *sess, uint32_t beout_flags,
    uint32_t errcode, const char *errdesc)
{
	struct pmdr      pm;
	struct pmdr_vec  pv[mdr_msg_error->vec_size];
	void            *dst;
	uint64_t         dstsz;

	if (sess == NULL || sess->be == NULL || errdesc == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (mdrd_beout_begin(sess, beout_flags, &dst, &dstsz) == MDR_FAIL)
		return MDR_FAIL;

	pmdr_init(&pm, dst, dstsz, MDR_FNONE);
	pv[0].type = MDR_U32;
	pv[0].v.u32 = errcode;
	pv[1].type = MDR_S;
	pv[1].v.s = errdesc;
	if (pmdr_pack(&pm, mdr_msg_error, pv, PMDRVECLEN(pv)) == MDR_FAIL ||
	    mdrd_beout_finish(sess) == MDR_FAIL) {
		mdrd_beout_abort(sess);
		return MDR_FAIL;
	}

	if (mdrd_backend_flush(sess->be) == MDR_FAIL &&
	    errno != EINTR && errno != EAGAIN)
		return MDR_FAIL;

	return 0;
}

int
mdrd_beout_ok(const struct mdrd_besession *sess, uint32_t beout_flags)
{
	struct pmdr  pm;
	void        *dst;
	uint64_t     dstsz;

	if (sess == NULL || sess->be == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (mdrd_beout_begin(sess, beout_flags, &dst, &dstsz) == MDR_FAIL)
		return MDR_FAIL;

	pmdr_init(&pm, dst, dstsz, MDR_FNONE);
	if (pmdr_pack(&pm, mdr_msg_ok, NULL, 0) == MDR_FAIL ||
	    mdrd_beout_finish(sess) == MDR_FAIL) {
		mdrd_beout_abort(sess);
		return MDR_FAIL;
	}

	if (mdrd_backend_flush(sess->be) == MDR_FAIL &&
	    errno != EINTR && errno != EAGAIN)
		return MDR_FAIL;

	return 0;
}

/*
 * Ask mdrd to close the client connection without sending it anything
 * further. Bytes already queued for the client are still delivered
 * before the close. Like mdrd_beout_finish() with MDRD_BEOUT_FCLOSE,
 * the session is freed once the message is flushed.
 */
int
mdrd_beout_close(const struct mdrd_besession *sess)
{
	if (sess == NULL || sess->be == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (mdr_msg_mdrd_beout_empty == NULL) {
		errno = ENOMSG;
		return MDR_FAIL;
	}

	if (sess->be->out_finalized) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	if (mdrd_beout_abort(sess) == MDR_FAIL)
		return MDR_FAIL;

	sess->be->out_flags = MDRD_BEOUT_FCLOSE;

	pmdr_init(&sess->be->pm, sess->be->out_buf, sess->be->out_bufsz,
	    MDR_FNONE);
	sess->be->pv[0].type = MDR_U64;
	sess->be->pv[0].v.u64 = sess->id;
	sess->be->pv[1].type = MDR_I32;
	sess->be->pv[1].v.i32 = sess->fd;
	sess->be->pv[2].type = MDR_U32;
	sess->be->pv[2].v.u32 = MDRD_BEOUT_FCLOSE;
	if (pmdr_pack(&sess->be->pm, mdr_msg_mdrd_beout_empty,
	    sess->be->pv, 3) == MDR_FAIL)
		return MDR_FAIL;

	/* Override our const here, we own this internal field. */
	((struct mdrd_besession *)sess)->must_free = 1;

	sess->be->out_finalized = 1;
	sess->be->out_msgsz = pmdr_size(&sess->be->pm);
	return 0;
}

int
mdrd_beout_begin(const struct mdrd_besession *sess, uint32_t beout_flags,
    void **msg_dst, uint64_t *msg_dst_sz)
{
	uint64_t dsz;

	if (sess == NULL || sess->be == NULL || msg_dst == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (sess->be->out_finalized) {
		errno = EBUSY;
		return MDR_FAIL;
	}
	/*
	 * As long as the offset is zero and the message is not finalized, we
	 * can just overwrite and prepare a new message. When it's above zero
	 * it means it's already in-flight and we have to finish sending it.
	 */
	if (mdrd_beout_abort(sess) == MDR_FAIL)
		return MDR_FAIL;

	sess->be->out_flags = beout_flags;

	pmdr_init(&sess->be->pm, sess->be->out_buf, sess->be->out_bufsz,
	    MDR_FNONE);

	if (pmdr_pack_begin(&sess->be->pm, mdr_msg_mdrd_beout) == MDR_FAIL)
		return MDR_FAIL;
	sess->be->pv[0].type = MDR_U64;
	sess->be->pv[0].v.u64 = sess->id;
	sess->be->pv[1].type = MDR_I32;
	sess->be->pv[1].v.i32 = sess->fd;
	sess->be->pv[2].type = MDR_U32;
	sess->be->pv[2].v.u32 = beout_flags;
	if (pmdr_pack_some(&sess->be->pm, sess->be->pv, 3) == MDR_FAIL)
		return MDR_FAIL;

	dsz = MIN(pmdr_avail(&sess->be->pm), sess->be->max_backend_msg_size);

	if (pmdr_pack_mdr_begin(&sess->be->pm, msg_dst, dsz) == MDR_FAIL)
		return MDR_FAIL;

	sess->be->out_msgsz = pmdr_size(&sess->be->pm);

	if (msg_dst_sz != NULL)
		*msg_dst_sz = dsz;

	return 0;
}

int
mdrd_beout_finish(const struct mdrd_besession *sess)
{
	if (sess == NULL || sess->be == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	if (sess->be->out_msgsz == 0) {
		errno = ENOENT;
		return MDR_FAIL;
	}

	if (sess->be->out_finalized) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	if (pmdr_pack_mdr_finish(&sess->be->pm) == MDR_FAIL ||
	    pmdr_pack_finish(&sess->be->pm) == MDR_FAIL)
		return MDR_FAIL;

	if (sess->be->out_flags & MDRD_BEOUT_FCLOSE)
		/* Override our const here, we own this internal field. */
		((struct mdrd_besession *)sess)->must_free = 1;

	sess->be->out_finalized = 1;
	sess->be->out_msgsz = pmdr_size(&sess->be->pm);
	return 0;
}

int
mdrd_beout_abort(const struct mdrd_besession *sess)
{
	if (sess == NULL || sess->be == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}
	return mdrd_backend_abort(sess->be);
}

int
mdrd_backend_abort(struct mdrd_backend *mdrb)
{
	if (mdrb == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * We can't abort halfway through sending message. We have
	 * to finish.
	 */
	if (mdrb->out_offset > 0) {
		errno = EBUSY;
		return MDR_FAIL;
	}

	mdrb->out_msgsz = 0;
	mdrb->out_finalized = 0;
	return 0;
}

static ssize_t
mdrd_fill(void *buf, size_t sz, void *fd)
{
	return read(*(int *)fd, buf, sz);
}

static int
elapsed_ms_since(struct timespec *ts)
{
	struct timespec now, elapsed;

	clock_gettime(CLOCK_MONOTONIC, &now);
	timespecsub(&now, ts, &elapsed);
	return (elapsed.tv_sec * 1000) + (elapsed.tv_nsec / 1000000);
}

static void
clear_session(struct mdrd_backend *mdrb, struct mdrd_besession *sess)
{
	if (sess != NULL) {
		idxdllist_removek(&mdrb->sessions, sess);
		session_free(sess);
		mdrb->session = NULL;
	}
}

static int
send_mdr_error(struct mdrd_backend *mdrb, uint32_t errcode, const char *errdesc)
{
	struct pmdr pm;

	if (mdrd_backend_abort(mdrb) == MDR_FAIL)
		return MDR_FAIL;

	pmdr_init(&pm, mdrb->out_buf, mdrb->out_bufsz, MDR_FNONE);
	mdrb->pv[0].type = MDR_U32;
	mdrb->pv[0].v.u32 = errcode;
	mdrb->pv[1].type = MDR_S;
	mdrb->pv[1].v.s = errdesc;
	if (pmdr_pack(&pm, mdr_msg_error, mdrb->pv, mdrb->pvlen) == MDR_FAIL)
		return MDR_FAIL;

	mdrb->out_msgsz = pmdr_size(&pm);
	mdrb->out_finalized = 1;

	return 0;
}

ptrdiff_t
mdrd_recv(struct mdrd_backend *mdrb, int timeout_ms)
{
	int                    r;
	ptrdiff_t              c;
	char                   errmsg[64];
	struct mdrd_besession *sess = NULL, needle, tmpsess;
	struct umdr            um;
	int                    remaining_ms;

	uint64_t               id;
	int                    fd;
	const uint8_t         *peer;
	size_t                 peer_sz;
	uint16_t               port;
	const uint8_t         *crt_bytes;
	size_t                 crt_len;

	struct sockaddr_in    *peer4;
	struct pollfd          pfd;
	struct timespec        start;

	int                    (*cb)(struct mdrd_besession *) = NULL;

	clock_gettime(CLOCK_MONOTONIC, &start);

	if (mdrb == NULL) {
		errno = EINVAL;
		return MDR_FAIL;
	}

	/*
	 * If the session in our previous call needs to be freed because
	 * we saw MDRD_BEOUT_FCLOSE set on a response, do it here.
	 * We then set the session to NULL in either case because the next
	 * message may be tied to another session.
	 */
	if (mdrb->session != NULL) {
		if (mdrb->session->must_free) {
			idxdllist_removek(&mdrb->sessions, mdrb->session);
			session_free(mdrb->session);
		}
		mdrb->session = NULL;
	}
	mdrb->msg = NULL;
again:
	if (mdrd_backend_flush(mdrb) == MDR_FAIL) {
		if (errno == EINTR)
			goto again;
		return MDR_FAIL;
	}

	pfd.fd = mdrb->in_fd;
	pfd.events = POLLIN;
	pfd.revents = 0;

	/*
	 * Don't poll if the user is already handling non-blocking,
	 * which they could signal us by passing 0 for timeout_ms.
	 */
	if (timeout_ms != 0) {
		/*
		 * Block until data arrives or the caller's deadline. A
		 * negative timeout_ms blocks indefinitely. remaining_ms is
		 * recomputed against a fixed deadline each pass so
		 * EINTR/EAGAIN retries don't lose time.
		 */
		if (timeout_ms >= 0) {
			remaining_ms = timeout_ms - elapsed_ms_since(&start);
			if (remaining_ms < 0)
				remaining_ms = 0;
		} else
			remaining_ms = -1;

		r = poll(&pfd, 1, remaining_ms);

		if (r == -1) {
			if (errno != EINTR)
				return MDR_FAIL;
			goto again;
		}

		if (r == 0) {
			errno = ETIMEDOUT;
			return MDR_FAIL;
		}
	}

	if ((c = mdr_fill(mdrb->in_buf, mdrb->in_bufsz, &mdrb->in_offset,
	    &mdrd_fill, &mdrb->in_fd)) == -1) {
		if (errno != EAGAIN || timeout_ms == 0)
			return MDR_FAIL;
		goto again;
	}

	if (c == 0)
		return 0;

	/*
	 * We have a full message, reset offset and do initial processing.
	 */
	mdrb->in_offset = 0;

	if (umdr_init(&um, mdrb->in_buf, c, MDR_FNONE) == MDR_FAIL) {
		snprintf(errmsg, sizeof(errmsg), "failed on umdr_init (%d)",
		    errno);
		if (send_mdr_error(mdrb, MDR_ERR_BEFAIL, errmsg) == MDR_FAIL)
			return MDR_FAIL;
		goto again;
	}

	if (!umdr_dcv_match(&um, MDR_DOMAIN_MDRD, MDR_MASK_D)) {
		if (send_mdr_error(mdrb, MDR_ERR_NOTSUPP,
		    "message is not MDR_DOMAIN_MDRD") == MDR_FAIL)
			return MDR_FAIL;
		goto again;
	}

	switch (umdr_dcv(&um)) {
	case MDR_DCV_MDRD_BECLOSE:
		cb = mdrb->close_cb;
		r = mdrd_unpack_beclose(&um, &id);
		break;
	case MDR_DCV_MDRD_BESESSERR:
		cb = mdrb->session_err_cb;
		r = mdrd_unpack_besesserr(&um, &id);
		break;
	case MDR_DCV_MDRD_BEBACKOFF:
		cb = mdrb->backoff_cb;
		r = mdrd_unpack_bebackoff(&um, &id);
		break;
	case MDR_DCV_MDRD_BERESUME:
		cb = mdrb->resume_cb;
		r = mdrd_unpack_beresume(&um, &id);
		break;
	case MDR_DCV_MDRD_BEIN:
		r = umdr_unpack(&um, mdr_msg_mdrd_bein,
		    mdrb->uv, mdr_msg_mdrd_bein->vec_size);
		break;
	default:
		if (send_mdr_error(mdrb, MDR_ERR_NOTSUPP,
		    "unsupported message") == MDR_FAIL)
			return MDR_FAIL;
		goto again;
	}

	if (r == MDR_FAIL) {
		if (send_mdr_error(mdrb, MDR_ERR_BADMSG,
		    "unsupported message, or bad format") == MDR_FAIL)
			return MDR_FAIL;
		goto again;
	}

	/*
	 * For BEIN id is still unset here.
	 */
	if (umdr_dcv(&um) == MDR_DCV_MDRD_BEIN)
		id = mdrb->uv[0].v.u64;

	needle.id = id;
	sess = idxdllist_lookup(&mdrb->sessions, &needle);

	switch (umdr_dcv(&um)) {
	case MDR_DCV_MDRD_BECLOSE:
	case MDR_DCV_MDRD_BESESSERR:
		if (cb != NULL)
			cb(sess);
		clear_session(mdrb, sess);
		goto again;
	case MDR_DCV_MDRD_BEBACKOFF:
	case MDR_DCV_MDRD_BERESUME:
		if (cb == NULL)
			xlog(LOG_NOTICE, NULL, "%s: received %s message "
			    "for client id %" PRIu64 ", but no callback set",
			    __func__,
			    (umdr_dcv(&um) == MDR_DCV_MDRD_BEBACKOFF)
			    ? "backoff"
			    : "resume", id);
		else if (cb(sess) == -1)
			clear_session(mdrb, sess);
		goto again;
	}

	fd = mdrb->uv[1].v.i32;
	peer = mdrb->uv[2].v.b.bytes;
	peer_sz = mdrb->uv[2].v.b.sz;
	port = mdrb->uv[3].v.u16;
	crt_bytes = mdrb->uv[4].v.b.bytes;
	crt_len = mdrb->uv[4].v.b.sz;
	mdrb->msg = &mdrb->uv[5].v.m;

	if (sess == NULL) {
		sess = malloc(sizeof(struct mdrd_besession));
		if (sess == NULL) {
			/*
			 * We only use the session for id/fd in beout,
			 * so just use static storage for that purpose.
			 */
			bzero(&tmpsess, sizeof(tmpsess));
			tmpsess.be = mdrb;
			tmpsess.id = id;
			tmpsess.fd = fd;
			mdrd_beout_error(&tmpsess, MDRD_BEOUT_FCLOSE,
			    MDR_ERR_BEFAIL, "mdrd session creation failed");
			goto again;
		}
		sess->id = id;
		sess->fd = fd;
		sess->is_new = 1;
		sess->must_free = 0;

		if (peer_sz == 16) {
			sess->peer_len = sizeof(struct sockaddr_in6);
			sess->peer.sin6_family = AF_INET6;
			sess->peer.sin6_port = htons(port);
			memcpy(sess->peer.sin6_addr.s6_addr, peer,
			    sizeof(sess->peer.sin6_addr.s6_addr));
			/* We don't carry the following info */
			sess->peer.sin6_flowinfo = 0;
			sess->peer.sin6_scope_id = 0;
		} else if (peer_sz == 4) {
			sess->peer_len = sizeof(struct sockaddr_in);
			peer4 = (struct sockaddr_in *)&sess->peer;
			peer4->sin_family = AF_INET;
			peer4->sin_port = htons(port);
			memcpy(&peer4->sin_addr.s_addr, peer,
			    sizeof(peer4->sin_addr.s_addr));
		} else {
			bzero(&sess->peer, sizeof(sess->peer));
			sess->peer_len = 0;
		}

		if (crt_len == 0)
			sess->cert = NULL;
		else
			sess->cert = d2i_X509(NULL, &crt_bytes, crt_len);

		sess->data = NULL;
		sess->free_data = NULL;
		if (idxdllist_insert_head(&mdrb->sessions, sess) == -1) {
			mdrd_beout_error(sess, MDRD_BEOUT_FCLOSE,
			    MDR_ERR_BEFAIL, "mdrd session creation failed");
			session_free(sess);
			goto again;
		}
	} else
		sess->is_new = 0;

	sess->be = mdrb;
	mdrb->session = sess;
	return c;
}

void
mdrd_besession_set_data(struct mdrd_besession *s, void *data,
    void(*free_data)(void *))
{
	s->data = data;
	s->free_data = free_data;
}
