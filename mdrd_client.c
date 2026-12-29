/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/param.h>
#include <sys/queue.h>
#include <sys/time.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <mdr/mdr.h>
#include <mdr/tlsev.h>
#include <mdr/util.h>
#include <mdr/mdrd.h>
#include <mdr/idxheap.h>
#include "mdrd_client.h"

extern struct mdrd_conf         mdrd_conf;
extern struct tlsev_fd          backend_writer;
extern pid_t                    backend_pid;
extern struct tlsev_listener    listener;
extern struct listener_counters listener_counters;
extern volatile sig_atomic_t    shutdown_triggered;

static struct idxheap client_priq;

TAILQ_HEAD(client_msgq, client_msg);

struct client_msg {
	struct umdr              msg;
	int                      complete;
	ptrdiff_t                len;
	char                    *buf;
	size_t                   buf_sz;
	struct timespec          complete_at;
	TAILQ_ENTRY(client_msg)  entry;
};

struct client {
	struct tlsev       *t;
	struct client_msgq  msgq;
	size_t              msgq_len;
	size_t              msgq_bytes;
	int                 send_cert;
	int                 backed_off;
	int                 bad_domain_logged;
};

static struct {
	int                writer_id; /* id of client who owns the request */
	int                writer_fd; /* fd of client who owns the request */
	char              *buf;
	size_t             buf_sz;
	uint64_t           length;
	uint64_t           offset;

	struct client_msg *in_flight_msg;
	uint64_t           msg_offset;
} backend_sendbox = { 0, -1, NULL, 0, 0, 0, NULL, 0 };

static struct {
	char   *buf;
	size_t  buf_sz;
	char   *start;
	char   *end;
} backend_ctrl_fifo = { NULL, 0, NULL, NULL };

static char     *backend_beout_buf = NULL;
static uint64_t  backend_beout_bufsz = 0;
static uint64_t  backend_beout_offset = 0;

/*
 * idxheap is a max-heap. Entries with the smallest message queue
 * should have the heavier weight.
 */
static int
client_priq_cmp(const void *a1, const void *a2)
{
	struct client *c1 = (struct client *)a1;
	struct client *c2 = (struct client *)a2;

	if (c1->msgq_len < c2->msgq_len)
		return 1;
	if (c1->msgq_len > c2->msgq_len)
		return -1;
	return 0;
}

static void client_dequeue_msg(struct client *, struct client_msg *, int);

/*
 * Account for the time a message spent between being fully received
 * and being completely written to the backend. This is the
 * head-of-line delay clients see when the backend is busy.
 */
static void
count_dispatch_wait(const struct client_msg *msg)
{
	struct timespec now, wait;
	uint64_t        us;

	clock_gettime(CLOCK_MONOTONIC, &now);
	timespecsub(&now, &msg->complete_at, &wait);
	us = (uint64_t)wait.tv_sec * 1000000 + wait.tv_nsec / 1000;

	listener_counters.messages_dispatched++;
	listener_counters.dispatch_wait_us_sum += us;
	if (us > listener_counters.dispatch_wait_us_max)
		listener_counters.dispatch_wait_us_max = us;
}
static int error_reply(struct tlsev *, enum mdr_err_code, const char *);

static int
client_priq_match(const void *a1, const void *a2)
{
	struct client *c1 = (struct client *)a1;
	struct client *c2 = (struct client *)a2;

	return tlsev_id(c1->t) == tlsev_id(c2->t);
}

static uint32_t
client_priq_hash(const void *c)
{
	return tlsev_id(((struct client *)c)->t);
}

int
mdrd_client_init(void)
{
	backend_sendbox.buf_sz = mdr_spec_base_sz(mdr_msg_mdrd_bein,
	    mdrd_conf.max_client_msg_size + mdrd_conf.max_cert_size);
	backend_sendbox.buf = malloc(backend_sendbox.buf_sz);
	if (backend_sendbox.buf == NULL)
		return -1;

	/*
	 * BECLOSE messages are pretty important and normally you can't
	 * have more than one per active client. So let's size our control
	 * FIFO to that and make sure we block other message types when
	 * we get close to being full.
	 */
	backend_ctrl_fifo.buf_sz = (2 * mdrd_conf.max_clients + 1) *
	    mdr_spec_base_sz(mdr_msg_mdrd_beclose, 0);
	backend_ctrl_fifo.buf = malloc(backend_ctrl_fifo.buf_sz);
	if (backend_ctrl_fifo.buf == NULL) {
		free(backend_sendbox.buf);
		return -1;
	}
	backend_ctrl_fifo.start = backend_ctrl_fifo.buf;
	backend_ctrl_fifo.end = backend_ctrl_fifo.buf;

	backend_beout_bufsz = mdr_spec_base_sz(mdr_msg_mdrd_beout,
	    mdrd_conf.max_backend_msg_size);
	backend_beout_buf = malloc(backend_beout_bufsz);
	if (backend_beout_buf == NULL) {
		free(backend_ctrl_fifo.buf);
		free(backend_sendbox.buf);
		return -1;
	}

	return idxheap_init(&client_priq, mdrd_conf.max_clients / 2,
	    &client_priq_cmp, &client_priq_match, NULL, &client_priq_hash);
}

void
mdrd_client_shutdown(void)
{
	free(backend_beout_buf);
	free(backend_ctrl_fifo.buf);
	free(backend_sendbox.buf);
	idxheap_free(&client_priq);
}

static ptrdiff_t
be_ctrl_available()
{
	if (backend_ctrl_fifo.end < backend_ctrl_fifo.start)
		return backend_ctrl_fifo.start - backend_ctrl_fifo.end;
	else
		return backend_ctrl_fifo.buf_sz -
		    (backend_ctrl_fifo.end - backend_ctrl_fifo.start);
}

static int
enqueue_be_ctrl_msg(struct pmdr *pm)
{
	/*
	 * We need to keep one spare byte to make sure start/end never
	 * cross.
	 */
	if (pmdr_size(pm) >= be_ctrl_available()) {
		errno = EAGAIN;
		return -1;
	}

	if (pmdr_dcv(pm) != MDR_DCV_MDRD_BECLOSE &&
	    be_ctrl_available() <= backend_ctrl_fifo.buf_sz / 2) {
		errno = EAGAIN;
		return -1;
	}

	if (backend_ctrl_fifo.end < backend_ctrl_fifo.start) {
		memcpy(backend_ctrl_fifo.end, pmdr_buf(pm), pmdr_size(pm));
		backend_ctrl_fifo.end += pmdr_size(pm);
	} else {
		ptrdiff_t w = MIN(
		    (backend_ctrl_fifo.buf + backend_ctrl_fifo.buf_sz)
		    - backend_ctrl_fifo.end,
		    pmdr_size(pm));
		memcpy(backend_ctrl_fifo.end, pmdr_buf(pm), w);
		backend_ctrl_fifo.end += w;
		if (pmdr_size(pm) - w > 0) {
			memcpy(backend_ctrl_fifo.buf, pmdr_buf(pm) + w,
			    pmdr_size(pm) - w);
			backend_ctrl_fifo.end = backend_ctrl_fifo.buf +
			    (pmdr_size(pm) - w);
		}
	}

	/*
	 * Poll TLSEV_WRITE on backend_writer so we send errors
	 * immediately without having to wait for a poll sleep task.
	 */
	backend_writer.evfilter |= TLSEV_WRITE;
	if (tlsev_fd_set(&listener, &backend_writer) == -1)
		return -1;

	return 0;
}

static ptrdiff_t
dequeue_be_ctrl_msg(char *buf, size_t sz)
{
	uint64_t  m_sz_be, m_sz, m_remain;
	ptrdiff_t w;

	if (backend_ctrl_fifo.start == backend_ctrl_fifo.end)
		return 0;

	/*
	 * The control fifo will never contain torn messages,
	 * so if it's non-zero, it's guaranteed we can read the
	 * full message.
	 */
	if (backend_ctrl_fifo.start < backend_ctrl_fifo.end) {
		memcpy(&m_sz_be, backend_ctrl_fifo.start, sizeof(m_sz_be));
		backend_ctrl_fifo.start += sizeof(m_sz_be);
	} else {
		w = MIN(
		    (backend_ctrl_fifo.buf + backend_ctrl_fifo.buf_sz)
		    - backend_ctrl_fifo.start,
		    sizeof(m_sz_be));
		memcpy(&m_sz_be, backend_ctrl_fifo.start, w);
		backend_ctrl_fifo.start += w;
		if (sizeof(m_sz_be) - w > 0) {
			memcpy(((char *)&m_sz_be) + w, backend_ctrl_fifo.buf,
			    sizeof(m_sz_be) - w);
			backend_ctrl_fifo.start = backend_ctrl_fifo.buf +
			    (sizeof(m_sz_be) - w);
		}
	}
	m_sz = be64toh(m_sz_be);

	/* Sanity check; we always size the sendbox larger than a uint64_t. */
	if (sz < m_sz)
		abort();

	memcpy(buf, &m_sz_be, sizeof(m_sz_be));
	buf += sizeof(m_sz_be);

	/* We already advanced by the size header. */
	m_remain = m_sz - sizeof(m_sz);

	if (backend_ctrl_fifo.start < backend_ctrl_fifo.end) {
		w = MIN(backend_ctrl_fifo.end - backend_ctrl_fifo.start,
		    m_remain);
		memcpy(buf, backend_ctrl_fifo.start, w);
		backend_ctrl_fifo.start += w;
	} else {
		w = MIN(
		    (backend_ctrl_fifo.buf + backend_ctrl_fifo.buf_sz)
		    - backend_ctrl_fifo.start, m_remain);
		memcpy(buf, backend_ctrl_fifo.start, w);
		backend_ctrl_fifo.start += w;
		buf += w;
		m_remain -= w;
		if (m_remain > 0) {
			memcpy(buf, backend_ctrl_fifo.buf, m_remain);
			backend_ctrl_fifo.start = backend_ctrl_fifo.buf +
			    m_remain;
		}
	}

	return m_sz;
}

void
client_close_cb(struct tlsev *t, void *data)
{
	struct pmdr        bemsg;
	struct pmdr_vec    pv[1];
	char               buf[mdr_hdr_size(0) + sizeof(uint64_t)];
	struct client     *c = (struct client *)data;
	struct client_msg *m, *m2;

	pmdr_init(&bemsg, buf, sizeof(buf), MDR_FNONE);
	pv[0].type = MDR_U64;
	pv[0].v.u64 = tlsev_id(t);
	if (pmdr_pack(&bemsg, mdr_msg_mdrd_beclose, pv,
	    PMDRVECLEN(pv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: pmdr_pack", __func__);
	} else {
		if (enqueue_be_ctrl_msg(&bemsg) == -1)
			xlog_strerror(LOG_ERR, errno,
			    "%s: enqueue_be_ctrl_msg", __func__);
	}

	idxheap_removek(&client_priq, c);
	m = TAILQ_FIRST(&c->msgq);
	while (m != NULL) {
		m2 = TAILQ_NEXT(m, entry);
		free(m->buf);
		free(m);
		m = m2;
	}
	free(c);
}

static void
client_dequeue_msg(struct client *c, struct client_msg *msg, int dealloc)
{
	struct client_msg *m;

	TAILQ_REMOVE(&c->msgq, msg, entry);
	c->msgq_len--;
	c->msgq_bytes -= msg->len;
	if (dealloc) {
		free(msg->buf);
		free(msg);
	}

	/*
	 * Remove a client from the queue if it has no completed message
	 * awaiting dequeuing. The dispatch function relies on having at least
	 * one complete message.
	 */
	if ((m = TAILQ_FIRST(&c->msgq)) == NULL || !m->complete)
		idxheap_removek(&client_priq, c);
	else
		idxheap_update(&client_priq, c);

	if (tlsev_held(c->t) &&
	    c->msgq_bytes <= (mdrd_conf.max_recv_queue_size / 2)) {
		if (tlsev_hold(c->t, 0) == -1) {
			/*
			 * Reads stay off, so this client would sit dead
			 * until the session timeout; send it an error and
			 * close it instead. The reply also guarantees a
			 * pending write, which the drain needs to complete.
			 */
			xlog_strerror(LOG_ERR, errno, "%s: tlsev_hold",
			    __func__);
			error_reply(c->t, MDR_ERR_FAIL, "failed");
			tlsev_drain(c->t);
			return;
		}
		listener_counters.client_unholds++;
		xlog(LOG_INFO, NULL, "%s: reenabling reads for "
		    "client %" PRIu64, __func__, tlsev_id(c->t));
	}
}

static ptrdiff_t
pack_bein(struct pmdr *m, uint64_t id, int fd, struct sockaddr_in6 *peer,
    struct umdr *msg, X509 *peer_cert)
{
	int              cert_len = 0;
	unsigned char   *cert_buf;
	struct pmdr_vec  pv[5];
	void            *msgdst;

	if (peer_cert != NULL) {
		cert_len = i2d_X509(peer_cert, NULL);
		if (cert_len < 0) {
			xlog(LOG_ERR, NULL, "%s: i2d_X509() < 0", __func__);
			return -1;
		}
	}

	if (cert_len > mdrd_conf.max_cert_size) {
		xlog(LOG_ERR, NULL, "%s: X509 length above limit: "
		    "%d > %" PRIu64, __func__, cert_len,
		    mdrd_conf.max_cert_size);
		return -1;
	}

	pmdr_init(m, backend_sendbox.buf, backend_sendbox.buf_sz, MDR_FNONE);
	if (pmdr_pack_begin(m, mdr_msg_mdrd_bein) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: pmdr_pack_begin", __func__);
		return -1;
	}
	pv[0].type = MDR_U64;
	pv[0].v.u64 = id;
	pv[1].type = MDR_I32;
	pv[1].v.i32 = fd;
	pv[2].type = MDR_B;
	pv[2].v.b.bytes = (peer->sin6_family == AF_INET6)
	    ? peer->sin6_addr.s6_addr
	    : (uint8_t *)&(((struct sockaddr_in *)peer)->sin_addr.s_addr);
	pv[2].v.b.sz = (peer->sin6_family == AF_INET6) ? 16 : 4;
	pv[3].type = MDR_U16;
	pv[3].v.u16 = (peer->sin6_family == AF_INET6)
	    ? ntohs(peer->sin6_port)
	    : ntohs(((struct sockaddr_in *)peer)->sin_port);
	pv[4].type = MDR_RSVB;
	pv[4].v.rsvb.dst = (void **)&cert_buf;
	pv[4].v.rsvb.sz = cert_len;
	if (pmdr_pack_some(m, pv, PMDRVECLEN(pv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: mdr_pack_some", __func__);
		return -1;
	}
	if (peer_cert != NULL)
		i2d_X509(peer_cert, &cert_buf);

	/*
	 * We don't actually copy the message payload. In order to avoid
	 * another memory copy, we're just reserving the space and
	 * the caller will start copying the message after having sent
	 * the BEIN-specific fields. We return the byte count for the BEIN
	 * fields at the end of this function so the caller knows how many
	 * bytes to send before sending the actual client message.
	 * This is a bit of a hack, but worth it.
	 */
	if (pmdr_pack_mdr_reserve(m, &msgdst, umdr_size(msg)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno,
		    "%s: pmdr_pack_mdr_reserve()", __func__);
		return -1;
	}

	return pmdr_size(m) - umdr_size(msg);
}

static int
error_reply(struct tlsev *t, enum mdr_err_code errcode, const char *errdesc)
{
	struct pmdr     pm;
	char            pbuf[mdr_spec_base_sz(mdr_msg_error, strlen(errdesc))];
	struct pmdr_vec pv[2];

	pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
	pv[0].type = MDR_U32;
	pv[0].v.u32 = errcode;
	pv[1].type = MDR_S;
	pv[1].v.s = errdesc;
	if (pmdr_pack(&pm, mdr_msg_error, pv, PMDRVECLEN(pv)) == MDR_FAIL)
		return -1;
	if (tlsev_reply(t, pmdr_buf(&pm), pmdr_size(&pm)) <= 0)
		return -1;
	return 0;
}

static int
client_add_bytes(struct client *c, const char *buf, size_t n,
    struct xerr *e)
{
	void              *tmp;
	struct client_msg *m;
	uint64_t           sz_hdr, cp;

	if (c->msgq_bytes > mdrd_conf.max_recv_queue_size &&
	    !tlsev_held(c->t)) {
		if (tlsev_hold(c->t, 1) == -1)
			return XERRF(e, XLOG_ERRNO, errno, "tlsev_hold");
		listener_counters.client_holds++;
		xlog(LOG_NOTICE, NULL, "%s: client %" PRIu64 " reached "
		    "incoming queued bytes limit (%" PRIu64 "); "
		    "disabling reads", __func__,
		    tlsev_id(c->t), mdrd_conf.max_recv_queue_size);
	}

	/*
	 * Check to see if we already have a partial message. If so,
	 * add the remaining bytes it owns.
	 */
	m = TAILQ_LAST(&c->msgq, client_msgq);
	if (m != NULL && !m->complete) {
		/*
		 * m->buf_sz is at least mdr_hdr_size(0) at this point (~20
		 * bytes).
		 */
		if (m->len < sizeof(sz_hdr)) {
			if (m->len + n < sizeof(sz_hdr)) {
				/*
				 * We don't have enough bytes to get the
				 * mdr size header, so just return for now.
				 */
				memcpy(m->buf + m->len, buf, n);
				m->len += n;
				c->msgq_bytes += n;
				return 0;
			}
			memcpy(m->buf + m->len, buf, sizeof(sz_hdr) - m->len);
		}
		sz_hdr = be64buftoh(m->buf);
		if (sz_hdr < mdr_hdr_size(0))
			return XERRF(e, XLOG_APP, XLOG_BADMSG,
			    "mdr declared size (%" PRIu64 ") is less than "
			    "the minimum header size (%" PRIu64 ")",
			    sz_hdr, mdr_hdr_size(0));
		if (sz_hdr > mdrd_conf.max_client_msg_size)
			return XERRF(e, XLOG_APP, XLOG_RANGE,
			    "mdr size is above our configured "
			    "maximum size of %" PRIu64 " bytes",
			    mdrd_conf.max_client_msg_size);
		if (sz_hdr > m->buf_sz) {
			tmp = realloc(m->buf, sz_hdr);
			if (tmp == NULL)
				return XERRF(e, XLOG_ERRNO, errno, "malloc");
			m->buf = tmp;
			m->buf_sz = sz_hdr;
		}
	} else {
		m = malloc(sizeof(struct client_msg));
		if (m == NULL)
			return XERRF(e, XLOG_ERRNO, errno, "malloc");

		if (n >= sizeof(uint64_t)) {
			sz_hdr = be64buftoh(buf);
			if (sz_hdr < mdr_hdr_size(0)) {
				free(m);
				return XERRF(e, XLOG_APP, XLOG_BADMSG,
				    "mdr declared size (%" PRIu64 ") is less "
				    "than the minimum header size (%"
				    PRIu64 ")", sz_hdr, mdr_hdr_size(0));
			}
			if (sz_hdr > mdrd_conf.max_client_msg_size) {
				free(m);
				return XERRF(e, XLOG_APP, XLOG_RANGE,
				    "mdr size is above our configured "
				    "maximum size of %" PRIu64 " bytes",
				    mdrd_conf.max_client_msg_size);
			}
		} else {
			/*
			 * Reserve at least enough space for a MDR header
			 * if we don't yet have enough bytes to know the
			 * mdr size.
			 */
			sz_hdr = mdr_hdr_size(0);
		}

		m->buf = malloc(sz_hdr);
		if (m->buf == NULL) {
			free(m);
			return XERRF(e, XLOG_ERRNO, errno, "malloc");
		}
		m->buf_sz = sz_hdr;
		m->complete = 0;
		m->len = 0;

		TAILQ_INSERT_TAIL(&c->msgq, m, entry);
		c->msgq_len++;
		idxheap_update(&client_priq, c);
	}

	cp = MIN(sz_hdr - m->len, n);
	memcpy(m->buf + m->len, buf, cp);
	m->len += cp;
	if (m->len >= sz_hdr) {
		/* m->len will normally never exceed sz_hdr, but just in case */
		m->complete = 1;
		clock_gettime(CLOCK_MONOTONIC, &m->complete_at);
		listener_counters.messages_in++;
		if (idxheap_insert(&client_priq, c) == -1) {
			if (errno != EEXIST)
				return XERRF(e, XLOG_ERRNO, errno,
				    "idxheap_insert");
		}
	}
	c->msgq_bytes += cp;

	if (n <= cp)
		return 0;
	else
		return client_add_bytes(c, buf + cp, n - cp, e);
}

/*
 * Message is coming from remote client, we're passing it to the
 * backend.
 */
int
client_msg_in_cb(struct tlsev *t, const char *buf, size_t n, void **data)
{
	struct client *c = (struct client *)(*data);
	struct xerr    e;
	int            r;

	if (c == NULL) {
		*data = malloc(sizeof(struct client));
		if (*data == NULL) {
			xlog_strerror(LOG_ERR, errno, "%s: malloc", __func__);
			error_reply(t, MDR_ERR_FAIL, "failed");
			return -1;
		}
		c = (struct client *)(*data);
		c->t = t;
		TAILQ_INIT(&c->msgq);
		c->msgq_len = 0;
		c->msgq_bytes = 0;
		c->send_cert = 1;
		c->backed_off = 0;
		c->bad_domain_logged = 0;
	}

	if (client_add_bytes(c, buf, n, xerrz(&e)) == -1) {
		xlog(LOG_ERR, &e, __func__);
		if (xerr_is(&e, XLOG_APP, XLOG_RANGE)) {
			error_reply(c->t, MDR_ERR_SZEX,
			    "maximum message size exceeded");
		} else if (e.sp == XLOG_ERRNO) {
			error_reply(t, MDR_ERR_BEFAIL, "backend failed");
		} else {
			error_reply(t, MDR_ERR_FAIL, "failed");
		}
		return -1;
	}

	while ((r = client_dispatch_msg())) {
		if (r == -1)
			return -1;
	}

	return 0;
}

/*
 * Returns -1 on error, 0 when no messages are pending or the pipe is
 * full, 1 otherwise.
 */
int
client_dispatch_msg(void)
{
	struct client     *c;
	struct client_msg *msg;
	int                i;
	ssize_t            r;
	struct timespec    ts;
	struct pmdr        bein;
	ptrdiff_t          bein_bytes;
	struct tlsev      *t;
	ptrdiff_t          dq_sz;

	/*
	 * First send anything from the sendbox if there are any bytes left.
	 * This block will handle the outer message (BEIN) without the
	 * actual embedded message which is instead directly copied
	 * from the incoming payload in the next block.
	 */
	while (backend_sendbox.offset < backend_sendbox.length) {
		r = write(backend_writer.fd,
		    backend_sendbox.buf + backend_sendbox.offset,
		    backend_sendbox.length - backend_sendbox.offset);
		if (r == -1) {
			if (errno == EINTR)
				continue;
			if (errno == EWOULDBLOCK) {
				backend_writer.evfilter |= TLSEV_WRITE;
				if (tlsev_fd_set(&listener,
				    &backend_writer) == -1)
					return -1;
				return 0;
			}

			xlog_strerror(LOG_ERR, errno, "%s: write", __func__);
			if (backend_sendbox.writer_fd == -1)
				return -1;

			if ((t = tlsev_get(&listener,
			    backend_sendbox.writer_fd)) == NULL) {
				xlog(LOG_ERR, NULL,
				    "%s: tlsev_get on fd %d not found; cannot "
				    "send error reply", __func__,
				    backend_sendbox.writer_fd);
			} else if (backend_sendbox.writer_id != tlsev_id(t)) {
				xlog(LOG_ERR, NULL,
				    "%s: cannot send error reply on fd %d; "
				    "ID differs", __func__,
				    backend_sendbox.writer_fd);
			} else
				error_reply(t, MDR_ERR_BEFAIL,
				    "backend failure");
			return -1;

		}
		backend_sendbox.offset += r;
	}

	/*
	 * Send any remaining bytes from in_flight_msg which points directly
	 * into the client's payload.
	 */
	while (backend_sendbox.in_flight_msg != NULL &&
	    backend_sendbox.msg_offset <
	    umdr_size(&backend_sendbox.in_flight_msg->msg)) {
		r = write(backend_writer.fd,
		    umdr_buf(&backend_sendbox.in_flight_msg->msg) +
		    backend_sendbox.msg_offset,
		    umdr_size(&backend_sendbox.in_flight_msg->msg) -
		    backend_sendbox.msg_offset);
		if (r == -1) {
			if (errno == EINTR)
				continue;
			if (errno == EWOULDBLOCK) {
				backend_writer.evfilter |= TLSEV_WRITE;
				if (tlsev_fd_set(&listener,
				    &backend_writer) == -1)
					return -1;
				return 0;
			}

			xlog_strerror(LOG_ERR, errno, "%s: write", __func__);
			if (backend_sendbox.writer_fd == -1)
				return -1;

			if ((t = tlsev_get(&listener,
			    backend_sendbox.writer_fd)) == NULL) {
				xlog(LOG_ERR, NULL,
				    "%s: tlsev_get on fd %d not found; cannot "
				    "send error reply", __func__,
				    backend_sendbox.writer_fd);
			} else if (backend_sendbox.writer_id != tlsev_id(t)) {
				xlog(LOG_ERR, NULL,
				    "%s: cannot send error reply on fd %d; "
				    "ID differs", __func__,
				    backend_sendbox.writer_fd);
			} else
				error_reply(t, MDR_ERR_BEFAIL,
				    "backend failure");
			return -1;

		}
		backend_sendbox.msg_offset += r;
	}

	if (backend_sendbox.in_flight_msg != NULL) {
		count_dispatch_wait(backend_sendbox.in_flight_msg);
		free(backend_sendbox.in_flight_msg->buf);
		free(backend_sendbox.in_flight_msg);
		backend_sendbox.in_flight_msg = NULL;
	}

	/* All bytes sent; don't monitor for writes anymore. */
	backend_writer.evfilter &= ~TLSEV_WRITE;
	if (tlsev_fd_set(&listener, &backend_writer) == -1)
		return -1;

	/*
	 * Then send control messages if any.
	 */
	dq_sz = dequeue_be_ctrl_msg(backend_sendbox.buf,
	    backend_sendbox.buf_sz);
	if (dq_sz == -1) {
		xlog_strerror(LOG_ERR, errno,
		    "%s: dequeue_be_ctrl_msg", __func__);
		return -1;
	}

	if (dq_sz > 0) {
		backend_sendbox.writer_fd = -1;
		backend_sendbox.writer_id = 0;
		backend_sendbox.offset = 0;
		backend_sendbox.length = dq_sz;
		return 1;
	}

	/*
	 * And lastly, dispatch a new message once we've sent already
	 * in-flight messages.
	 *
	 * Clients in the heap are guaranteed to have at least one
	 * message that is ready to process.
	 */
	c = idxheap_top(&client_priq);
	if (c == NULL)
		return 0;
	msg = TAILQ_FIRST(&c->msgq);

	/*
	 * At this point we're guaranteed to have a complete message.
	 * Meaning if we get EAGAIN, it guarantees that we got garbage
	 * from the client.
	 */
	if (umdr_init(&msg->msg, msg->buf, msg->len, MDR_FNONE) == MDR_FAIL) {
		switch (errno) {
		case EAGAIN:
			error_reply(c->t, MDR_ERR_BADMSG, "bad message");
			idxheap_removek(&client_priq, c);
			tlsev_drain(c->t);
			client_dequeue_msg(c, msg, 1);
			break;
		case ENOTSUP:
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_init", __func__);
			error_reply(c->t, MDR_ERR_NOTSUPP,
			    "mdr extension not supported");
			client_dequeue_msg(c, msg, 1);
			break;
		case EBADMSG:
		case EOVERFLOW:
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_init", __func__);
			error_reply(c->t, MDR_ERR_BADMSG,
			    "invalid message header");

			/*
			 * Don't attempt to process this client anymore.
			 * We're probably out of sync and won't be able
			 * to recover message framing.
			 */
			idxheap_removek(&client_priq, c);
			tlsev_drain(c->t);
			client_dequeue_msg(c, msg, 1);
			break;
		default:
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_init", __func__);
			error_reply(c->t, MDR_ERR_BEFAIL, "backend failure");
			tlsev_drain(c->t);
			client_dequeue_msg(c, msg, 1);
		}
		return 1;
	}

	if (umdr_size(&msg->msg) != msg->len) {
		xlog(LOG_ERR, NULL, "%s: umdr_size (%" PRIu64 ") != "
		    "msg->len (%td)", __func__,
		    umdr_size(&msg->msg), msg->len);
		error_reply(c->t, MDR_ERR_BEFAIL, "backend failure");
		/*
		 * Safe to just kill this client; this is a bug on our end.
		 */
		idxheap_removek(&client_priq, c);
		tlsev_drain(c->t);
		client_dequeue_msg(c, msg, 1);
		return 1;
	}

	for (i = 0; mdrd_conf.allowed_mdr_domains &&
	    mdrd_conf.allowed_mdr_domains[i] != NULL; i++) {
		if (umdr_domain(&msg->msg) ==
		    *mdrd_conf.allowed_mdr_domains[i])
			break;
	}

	/*
	 * Not having configured allowed_mdr_domains means we allow
	 * everything.
	 */
	if (mdrd_conf.allowed_mdr_domains &&
	    mdrd_conf.allowed_mdr_domains[i] == NULL) {
		if (error_reply(c->t, MDR_ERR_NOTSUPP,
		    "unsupported domain") == -1) {
			tlsev_drain(c->t);
			xlog_strerror(LOG_ERR, errno,
			    "%s: error_reply", __func__);
		}
		listener_counters.messages_in_rejected++;
		if (!c->bad_domain_logged) {
			c->bad_domain_logged = 1;
			xlog(LOG_ERR, NULL,
			    "%s: domain not allowed", __func__);
		}
		client_dequeue_msg(c, msg, 1);
		return 1;
	}

	/*
	 * Note pack_bein() will not actually pack 'msg->msg', only reserve
	 * space as the last field. It will then return the count of bytes used
	 * by only the BEIN fields. We can copy this many bytes from bein to
	 * the pipe, and then directly copy bytes from msg->msg, thus avoiding
	 * an extra copy.
	 */
	if ((bein_bytes = pack_bein(&bein, tlsev_id(c->t), tlsev_fd(c->t),
	    tlsev_peer(c->t), &msg->msg,
	    (c->send_cert) ? tlsev_peer_cert(c->t) : NULL)) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: pack_bein", __func__);
		error_reply(c->t, MDR_ERR_BEFAIL, "backend failure");
		client_dequeue_msg(c, msg, 1);
		return -1;
	}

	backend_sendbox.writer_fd = tlsev_fd(c->t);
	backend_sendbox.writer_id = tlsev_id(c->t);
	backend_sendbox.length = bein_bytes;
	backend_sendbox.offset = 0;
	backend_sendbox.in_flight_msg = msg;
	backend_sendbox.msg_offset = 0;
	/*
	 * backend_sendbox owns msg from here on.
	 */
	client_dequeue_msg(c, msg, 0);

	/*
	 * We only sent the cert the first time; backend should
	 * remember it.
	 */
	c->send_cert = 0;

	/*
	 * Useful for debugging backends, to give time to attach
	 * with a debugger.
	 */
	if (mdrd_conf.dbg_delay_to_backend_seconds > 0) {
		xlog(LOG_NOTICE, NULL, "holding before passing "
		    "message to our child (pid %u)", backend_pid);
		ts.tv_sec = mdrd_conf.dbg_delay_to_backend_seconds;
		ts.tv_nsec = 0;
		nanosleep(&ts, NULL);
	}

	return 1;
}

static ssize_t
mdrd_fill_read(void *buf, size_t sz, void *args)
{
	return read(*(int *)args, buf, sz);
}

/*
 * A message comes from our backend, destined for the remote client.
 */
int
backend_msg_in_cb(struct tlsev_fd *tfd, uint8_t evtype, void *unused)
{
	struct umdr      beout;
	struct pmdr      reply;
	char             reply_buf[32];
	struct tlsev    *t;
	struct client   *c;
	uint64_t         id;
	int              tlsfd, r;
	uint32_t         beout_flags;
	struct pmdr_vec  pv[mdr_msg_mdrd_besesserr->vec_size];
	struct umdr_vec  uv[MAX(mdr_msg_mdrd_beout->vec_size,
	    mdr_msg_error->vec_size)];
again:
	r = mdr_fill(backend_beout_buf, backend_beout_bufsz,
	    &backend_beout_offset, &mdrd_fill_read, &tfd->fd);
	if (r == -1) {
		if (errno == EINTR)
			goto again;
		if (errno == EAGAIN)
			return 1;
		goto fail;
	}

	if (r == 0) {
		xlog(LOG_NOTICE, NULL,
		    "%s: mdr_fill: EOF from backend, shutting down", __func__);
		goto fail;
	}

	backend_beout_offset = 0;

	if (umdr_init(&beout, backend_beout_buf, r, MDR_FNONE) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_init", __func__);
		goto fail;
	}

	switch (umdr_dcv(&beout)) {
	case MDR_DCV_MDR_ERROR:
		if (umdr_unpack(&beout, mdr_msg_error,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_unpack/mdr_msg_error", __func__);
			goto fail;
		}
		xlog(LOG_ERR, NULL,
		    "%s: error from backend: code=%u, msg=%s",
		    __func__, uv[0].v.u32, uv[1].v.s.bytes);
		return 1;
	case MDR_DCV_MDRD_BEOUT:
		if (umdr_unpack(&beout, mdr_msg_mdrd_beout,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_unpack/mdr_msg_mdrd_beout", __func__);
			goto fail;
		}
		break;
	case MDR_DCV_MDRD_BEOUT_EMPTY:
		if (umdr_unpack(&beout, mdr_msg_mdrd_beout_empty,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_unpack/mdr_msg_mdrd_beout_empty",
			    __func__);
			goto fail;
		}
		break;
	default:
		xlog(LOG_ERR, NULL,
		    "%s: unknown message from backend: 0x%" PRIx64,
		    __func__, umdr_dcv(&beout));
		goto fail;
	}

	id = uv[0].v.u64;
	tlsfd = uv[1].v.i32;
	beout_flags = uv[2].v.u32;

	pmdr_init(&reply, reply_buf, sizeof(reply_buf), MDR_FNONE);

	if ((t = tlsev_get(&listener, tlsfd)) == NULL) {
		xlog(LOG_ERR, NULL,
		    "%s: tlsev_get on fd %d not found", __func__, tlsfd);
		pv[0].type = MDR_U64;
		pv[0].v.u64 = id;
		if (pmdr_pack(&reply, mdr_msg_mdrd_besesserr,
		    pv, PMDRVECLEN(pv)) == MDR_FAIL) {
			xlog(LOG_ERR, NULL,
			    "%s: pmdr_pack/mdr_msg_mdrd_besesserr", __func__);
			return 1;
		}

		if (enqueue_be_ctrl_msg(&reply) == -1)
			xlog_strerror(LOG_ERR, errno,
			    "%s: enqueue_be_ctrl_msg", __func__);

		return 1;
	}

	if (tlsev_id(t) != id) {
		xlog(LOG_ERR, NULL,
		    "%s: received beout from backend for a client that is "
		    "gone on fd %d", __func__, tlsfd);
		pv[0].type = MDR_U64;
		pv[0].v.u64 = id;
		if (pmdr_pack(&reply, mdr_msg_mdrd_besesserr,
		    pv, PMDRVECLEN(pv)) == MDR_FAIL) {
			xlog(LOG_ERR, NULL,
			    "%s: pmdr_pack/mdr_msg_mdrd_besesserr", __func__);
			return 1;
		}

		if (enqueue_be_ctrl_msg(&reply) == -1)
			xlog_strerror(LOG_ERR, errno,
			    "%s: enqueue_be_ctrl_msg", __func__);

		return 1;
	}

	if (umdr_dcv(&beout) == MDR_DCV_MDRD_BEOUT_EMPTY) {
		if (beout_flags & MDRD_BEOUT_FCLOSE)
			tlsev_drain(t);
		return 1;
	}

	if ((r = tlsev_reply(t, umdr_buf(&uv[3].v.m),
	    umdr_size(&uv[3].v.m))) <= 0 ||
	    beout_flags & MDRD_BEOUT_FCLOSE)
		tlsev_drain(t);

	listener_counters.messages_out++;

	c = (struct client *)tlsev_cb_data(t);
	if (c != NULL && !c->backed_off &&
	    tlsev_outbufsz(t) > mdrd_conf.max_send_queue_size) {
		xlog(LOG_NOTICE, NULL, "%s: client %" PRIu64 " reached queued "
		    "outgoing bytes limit (%" PRIu64 ")", __func__,
		    tlsev_id(t), mdrd_conf.max_send_queue_size);

		pv[0].type = MDR_U64;
		pv[0].v.u64 = id;
		if (pmdr_pack(&reply, mdr_msg_mdrd_bebackoff,
		    pv, PMDRVECLEN(pv)) == MDR_FAIL) {
			xlog(LOG_ERR, NULL,
			    "%s: pmdr_pack/mdr_msg_mdrd_bebackoff", __func__);
			return 1;
		}

		/*
		 * On enqueue failure, leave backed_off unset so the next
		 * message retries the backoff.
		 */
		if (enqueue_be_ctrl_msg(&reply) == -1) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: enqueue_be_ctrl_msg", __func__);
		} else {
			c->backed_off = 1;
			listener_counters.backend_backoffs++;
		}
	}

	return 1;
fail:
	/*
	 * We completely shutdown when getting something we can't properly
	 * decode from the backend because chances are we may not be able to
	 * recover.
	 */
	tlsev_shutdown(&listener);
	shutdown_triggered = 1;
	return 0;
}

/*
 * A backed-off client's outgoing buffer fully drained; tell the
 * backend it can send messages for this session again.
 */
void
client_outbuf_drained_cb(struct tlsev *t, void *data)
{
	struct client   *c = (struct client *)data;
	struct pmdr      reply;
	char             reply_buf[32];
	struct pmdr_vec  pv[1];

	if (c == NULL || !c->backed_off)
		return;

	pmdr_init(&reply, reply_buf, sizeof(reply_buf), MDR_FNONE);
	pv[0].type = MDR_U64;
	pv[0].v.u64 = tlsev_id(t);
	if (pmdr_pack(&reply, mdr_msg_mdrd_beresume,
	    pv, PMDRVECLEN(pv)) == MDR_FAIL) {
		xlog(LOG_ERR, NULL,
		    "%s: pmdr_pack/mdr_msg_mdrd_beresume", __func__);
		goto fail;
	}

	if (enqueue_be_ctrl_msg(&reply) == -1) {
		xlog_strerror(LOG_ERR, errno,
		    "%s: enqueue_be_ctrl_msg", __func__);
		goto fail;
	}

	c->backed_off = 0;
	listener_counters.backend_resumes++;
	xlog(LOG_DEBUG, NULL, "%s: resuming beouts for client %" PRIu64,
	    __func__, tlsev_id(t));
	return;
fail:
	/*
	 * We could not tell the backend to resume this session, so it
	 * would stay silent forever. Dispose of the client; the error
	 * reply gives the drain a pending write to complete on.
	 */
	error_reply(t, MDR_ERR_FAIL, "failed");
	tlsev_drain(t);
}
