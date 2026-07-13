/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/param.h>
#include <sys/queue.h>
#include <errno.h>
#include <unistd.h>
#include <mdr/mdr.h>
#include <mdr/tlsev.h>
#include <mdr/util.h>
#include <mdr/mdrd.h>
#include "mdrd_client.h"

extern struct mdrd_conf         mdrd_conf;
extern int                      backend_wfd;
extern pid_t                    backend_pid;
extern struct tlsev_listener    listener;
extern struct listener_counters listener_counters;
extern volatile sig_atomic_t    shutdown_triggered;

struct idxheap client_priq;

TAILQ_HEAD(client_msgq, client_msg);

struct client_msg {
	struct umdr              msg;
	int                      complete;
	ptrdiff_t                len;
	char                    *buf;
	size_t                   buf_sz;
	ptrdiff_t                woffset;
	TAILQ_ENTRY(client_msg)  entry;
};

struct client {
	struct tlsev       *t;
	struct client_msgq  msgq;
	size_t              msgq_len;
	size_t              msgq_bytes;
	int                 send_cert;
};

struct client *mid_msg_client = NULL;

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

static void client_dequeue_msg(struct client *, struct client_msg *);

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
	return idxheap_init(&client_priq, mdrd_conf.max_clients / 2,
	    &client_priq_cmp, &client_priq_match, NULL, &client_priq_hash);
}

void
mdrd_client_shutdown(void)
{
	idxheap_free(&client_priq);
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
		if (writeall(backend_wfd, pmdr_buf(&bemsg),
		    pmdr_size(&bemsg)) == -1)
			xlog_strerror(LOG_ERR, errno, "%s: writeall", __func__);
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
client_dequeue_msg(struct client *c, struct client_msg *msg)
{
	TAILQ_REMOVE(&c->msgq, msg, entry);
	c->msgq_len--;
	c->msgq_bytes -= msg->len;
	free(msg->buf);
	free(msg);
	if (c->msgq_len == 0)
		idxheap_removek(&client_priq, c);
	else
		idxheap_update(&client_priq, c);
}

static int
pack_bein(struct pmdr *m, uint64_t id, int fd, struct sockaddr_in6 *peer,
    struct umdr *msg, X509 *peer_cert)
{
	int              cert_len = 0;
	unsigned char   *cert_buf;
	struct pmdr_vec  pv[6];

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
	pv[4].type = MDR_M;
	pv[4].v.umdr = msg;
	pv[5].type = MDR_RSVB;
	pv[5].v.rsvb.dst = (void **)&cert_buf;
	pv[5].v.rsvb.sz = cert_len;
	if (pmdr_pack(m, mdr_msg_mdrd_bein, pv, PMDRVECLEN(pv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: mdr_pack", __func__);
		return -1;
	}
	if (peer_cert != NULL)
		i2d_X509(peer_cert, &cert_buf);

	return 0;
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
	uint64_t           mlen, cp;

	m = TAILQ_LAST(&c->msgq, client_msgq);
	if (m != NULL && !m->complete) {
		/*
		 * m->buf_sz is at least mdr_hdr_size(0) at this point (~20
		 * bytes).
		 */
		if (m->len < sizeof(mlen)) {
			if (m->len + n < sizeof(mlen)) {
				memcpy(m->buf + m->len, buf, n);
				m->len += n;
				c->msgq_bytes += n;
				return 0;
			}
			memcpy(m->buf + m->len, buf, sizeof(mlen) - m->len);
			mlen = be64toh(*(uint64_t *)buf);
			if (mlen > mdrd_conf.max_payload_size)
				return XERRF(e, XLOG_APP, XLOG_RANGE,
				    "mdr size is above our configured "
				    "maximum size of %" PRIu64 " bytes",
				    mdrd_conf.max_payload_size);
		}
		if (mlen > m->buf_sz) {
			tmp = realloc(m->buf, mlen);
			if (tmp == NULL)
				return XERRF(e, XLOG_ERRNO, errno, "malloc");
			m->buf = tmp;
			m->buf_sz = mlen;
		}
	} else {
		if (c->msgq_bytes > mdrd_conf.max_queued_bytes)
			return XERRF(e, XLOG_APP, XLOG_LIMITED,
			    "maximum queued bytes for client %" PRIu64 " exceeds "
			    "configured maximum size of %" PRIu64 " bytes",
			    tlsev_id(c->t), mdrd_conf.max_queued_bytes);

		m = malloc(sizeof(struct client_msg));
		if (m == NULL)
			return XERRF(e, XLOG_ERRNO, errno, "malloc");

		if (n >= sizeof(uint64_t)) {
			mlen = be64toh(*(uint64_t *)buf);
			if (mlen > mdrd_conf.max_payload_size) {
				free(m);
				return XERRF(e, XLOG_APP, XLOG_RANGE,
				    "mdr size is above our configured "
				    "maximum size of %" PRIu64 " bytes",
				    mdrd_conf.max_payload_size);
			}
		} else
			mlen = MIN(n, mdr_hdr_size(0));

		m->buf = malloc(mlen);
		if (m->buf == NULL) {
			free(m);
			return XERRF(e, XLOG_ERRNO, errno, "malloc");
		}
		m->buf_sz = mlen;
		m->complete = 0;
		m->len = 0;
		m->woffset = 0;

		TAILQ_INSERT_TAIL(&c->msgq, m, entry);
		c->msgq_len++;
		idxheap_update(&client_priq, c);
	}

	cp = MIN(mlen - m->len, n);
	memcpy(m->buf + m->len, buf, cp);
	m->len += cp;
	if (m->len >= mlen) {
		/* m->len will normally never exceed mlen, but just in case */
		m->complete = 1;
		listener_counters.messages_in++;
		if (idxheap_insert(&client_priq, c) == -1)
			return XERRF(e, XLOG_ERRNO, errno, "idxheap_insert");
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
	}

	if (client_add_bytes(c, buf, n, xerrz(&e)) == -1) {
		xlog(LOG_ERR, &e, __func__);
		if (xerr_is(&e, XLOG_APP, XLOG_LIMITED)) {
			error_reply(c->t, MDR_ERR_BACKOFF, "backoff");
			return 0;
		} else if (xerr_is(&e, XLOG_APP, XLOG_RANGE)) {
			error_reply(c->t, MDR_ERR_SZEX,
			    "maximum message size exceeded");
		} else
			error_reply(t, MDR_ERR_FAIL, "failed");
		return -1;
	}

	while ((r = client_dispatch_msg()))
		/* Nothing */;

	if (r == -1)
		return -1;

	return 0;
}

/*
 * Returns 0 when no messages are pending or the pipe is full, 1 otherwise.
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
	char               bein_buf[mdrd_conf.max_payload_size +
	    mdrd_conf.max_cert_size + 128]; /* 128 bytes for bein itself */

	/*
	 * If we hit a short write on the backend pipe, we will resume
	 * that request, ignoring the client_priq.
	 */
	if (mid_msg_client != NULL) {
		c = idxheap_lookup(&client_priq, mid_msg_client);
		if (c == NULL) {
			mid_msg_client = NULL;
		} else {
			msg = TAILQ_FIRST(&c->msgq);
			goto resume;
		}
	}

	/*
	 * Clients in the heap are guaranteed to have at least one
	 * message that is ready to process.
	 */
	c = idxheap_top(&client_priq);
	if (c == NULL)
		return 0;
	msg = TAILQ_FIRST(&c->msgq);

	if (umdr_init(&msg->msg, msg->buf, msg->len, MDR_FNONE) == MDR_FAIL) {
		switch (errno) {
		case EAGAIN:
			idxheap_removek(&client_priq, c);
			break;
		case ENOTSUP:
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_init", __func__);
			error_reply(c->t, MDR_ERR_NOTSUPP,
			    "mdr extension not supported");
			client_dequeue_msg(c, msg);
			break;
		case EBADMSG:
		case EOVERFLOW:
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_init", __func__);
			error_reply(c->t, MDR_ERR_BADMSG,
			    "invalid message header");

			client_dequeue_msg(c, msg);

			/*
			 * Don't attempt to process this client anymore.
			 * We're probably out of sync and won't be able
			 * to recover message framing.
			 */
			idxheap_removek(&client_priq, c);
			tlsev_drain(c->t);
			break;
		default:
			xlog_strerror(LOG_ERR, errno,
			    "%s: umdr_init", __func__);
			error_reply(c->t, MDR_ERR_BEFAIL, "backend failure");
			client_dequeue_msg(c, msg);
			tlsev_drain(c->t);
		}
		return 1;
	}

	if (umdr_pending(&msg->msg) > 0) {
		idxheap_removek(&client_priq, c);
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
		xlog(LOG_ERR, NULL,
		    "%s: domain not allowed", __func__);
		client_dequeue_msg(c, msg);
		return 1;
	}

resume:
	pmdr_init(&bein, bein_buf, sizeof(bein_buf), MDR_FNONE);
	if (pack_bein(&bein, tlsev_id(c->t), tlsev_fd(c->t), tlsev_peer(c->t),
	    &msg->msg, (c->send_cert) ? tlsev_peer_cert(c->t) : NULL) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: pack_bein", __func__);
		error_reply(c->t, MDR_ERR_BEFAIL, "backend failure");
		return -1;
	}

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

again:
	r = write(backend_wfd, pmdr_buf(&bein), pmdr_size(&bein));
	if (r == -1) {
		if (errno == EINTR)
			goto again;
		if (errno == EWOULDBLOCK)
			return 0;
		error_reply(c->t, MDR_ERR_BEFAIL, "backend failure");
		xlog_strerror(LOG_ERR, errno, "%s: write", __func__);
		return -1;

	}

	if (r < pmdr_size(&bein)) {
		msg->woffset += r;
		mid_msg_client = c;
		return 0;
	}

	client_dequeue_msg(c, msg);
	mid_msg_client = NULL;

	/*
	 * We only sent the cert the first time; backend should
	 * remember it.
	 */
	c->send_cert = 0;

	return 1;
}

/*
 * A message comes from our backend, destined for the remote client.
 */
int
backend_msg_in_cb(int fd)
{
	struct umdr      beout;
	struct pmdr      reply;
	char             beout_buf[mdrd_conf.max_payload_size + 64];
	char             reply_buf[32];
	struct tlsev    *t;
	uint64_t         id;
	int              tlsfd, r;
	uint32_t         beout_flags;
	struct umdr_vec  uv[4];
	struct pmdr_vec  pv[1];

	if ((r = mdr_buf_from_fd(fd, beout_buf,
	    sizeof(beout_buf))) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno,
		    "%s: mdr_buf_from_fd", __func__);
		goto fail;
	}

	if (r == 0) {
		xlog(LOG_ERR, NULL,
		    "%s: mdr_buf_from_fd: EOF from backend", __func__);
		goto fail;
	}

	// TODO: we need an "out" queue of messages tied to a tlsev,
	// that we can retry during listener_tasks. When our outqueue
	// is full we could send a backoff message to the backend
	// for this session ID.

	if (umdr_init(&beout, beout_buf, r, MDR_FNONE) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno,
		    "%s: umdr_init/beout", __func__);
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
		goto fail;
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
		    "%s: tlsev_get on fd %d not found", __func__, fd);
		pv[0].type = MDR_U64;
		pv[0].v.u64 = id;
		if (pmdr_pack(&reply, mdr_msg_mdrd_besesserr,
		    pv, PMDRVECLEN(pv)) == MDR_FAIL) {
			xlog(LOG_ERR, NULL,
			    "%s: pmdr_pack/mdr_msg_mdrd_besesserr", __func__);
			return 1;
		}
		// TODO: possible deadlock with full buffer, we should
		// somehow queue this, same place as when we get stuff
		// from clients.
		if (writeall(backend_wfd, pmdr_buf(&reply),
		    pmdr_size(&reply)) == -1) {
			xlog_strerror(LOG_ERR, errno, "%s: writeall", __func__);
		}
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
		// TODO: possible deadlock with full buffer, we should
		// somehow queue this, same place as when we get stuff
		// from clients.
		if (writeall(backend_wfd, pmdr_buf(&reply),
		    pmdr_size(&reply)) == -1) {
			xlog_strerror(LOG_ERR, errno, "%s: writeall", __func__);
		}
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

	/*
	 * TODO: backend could overflow us here. We should cap how many
	 * bytes pending we have and create a message to tell our backend
	 * to stop pause message for this client.
	 *
	 * Check the result of tlsev_outbufsz(t) and determine what's
	 * acceptable.
	 *
	 * This only matters in a "streaming" situation where we don't
	 * have 1:1 requests/replies. We'll need a message serial number
	 * to properly inform the backend where to resme.
	 * The code above assumes we get a "beout" from the backend,
	 * always, so it's not yet able to support this kind of streaming.
	 */

	return 1;
fail:
	/*
	 * We completely shutdown when getting we can't properly decode
	 * from the backend because chances are we may not be able to
	 * recover.
	 */
	tlsev_shutdown(&listener);
	shutdown_triggered = 1;
	return 0;
}
