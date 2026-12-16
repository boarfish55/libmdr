/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/types.h>
#ifndef __linux__
#include <sys/event.h>
#include <sys/time.h>
#else
#include <sys/epoll.h>
#endif
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <strings.h>
#include <stdio.h>
#include <unistd.h>
#include <mdr/tlsev.h>
#include <mdr/idxdllist.h>

static int tlsev_data_idx = -1;

static int      tlsev_peer_tree_cmp(struct tlsev_peer *, struct tlsev_peer *);
static int      tlsev_fd_cmp(const void *, const void *);
static int      tlsev_grow_events_buffer(struct tlsev_listener *);
static int      bio_pending_x(BIO *);
#ifndef __linux__
static int      kq_ev_set(struct tlsev_listener *, int, short, u_short, void *);
#endif
static long     tlsev_bio_read_cb(BIO *, int, const char *, size_t, int,
                    long, int, size_t *);
static int      tlsev_close(struct tlsev *);
static int      tlsev_in(struct tlsev_listener *, struct tlsev *,
                    struct xerr *);
static int      tlsev_out(struct tlsev_listener *, struct tlsev *,
                    struct xerr *);
static int      tlsev_toggle_listen(struct tlsev_listener *, int);
static int      tlsev_new_client(struct tlsev_listener *, int,
                    struct sockaddr *, socklen_t);
static int      tlsev_ev_read(struct tlsev_listener *, struct tlsev *);
static int      tlsev_ev_write(struct tlsev_listener *, struct tlsev *);
static int      tlsev_accept(struct tlsev_fd *, uint8_t, void *);
static int      tlsev_do_bytes(struct tlsev_fd *, uint8_t, void *);

static struct tlsev_peer *tlsev_peer_tree_find(struct tlsev_listener *,
                              struct sockaddr *);
static struct tlsev      *tlsev_create(struct tlsev_listener *, int, SSL_CTX *,
                              struct sockaddr *, socklen_t, struct xerr *);

static int
tlsev_peer_tree_cmp(struct tlsev_peer *p1, struct tlsev_peer *p2)
{
	if (p1->sa_family - p2->sa_family != 0)
		return p1->sa_family - p2->sa_family;

	if (p1->sa_family == AF_INET) {
		if (p1->addr.v4.s_addr > p2->addr.v4.s_addr)
			return 1;
		else if (p1->addr.v4.s_addr < p2->addr.v4.s_addr)
			return -1;
		return 0;
	}
	return memcmp(&p1->addr.v6.s6_addr, &p2->addr.v6.s6_addr,
	    sizeof(p1->addr.v6.s6_addr));
}

/* internal tree; keep its generated symbols out of the exported ABI */
#pragma GCC visibility push(hidden)
RB_PROTOTYPE(tlsev_peer_tree, tlsev_peer, entry, tlsev_peer_tree_cmp);
RB_GENERATE(tlsev_peer_tree, tlsev_peer, entry, tlsev_peer_tree_cmp);
#pragma GCC visibility pop

/*
 * Key comparator for the tlsev_store index. The store is keyed by fd;
 * recency is carried by list position, not by the comparator, so
 * timeouts are handled by moving a touched entry to the head and
 * expiring from the tail (see tlsev_in/tlsev_out and the purge loop).
 */
static int
tlsev_fd_cmp(const void *k1, const void *k2)
{
	return ((struct tlsev *)k1)->tfd.fd - ((struct tlsev *)k2)->tfd.fd;
}

static int
tlsev_grow_events_buffer(struct tlsev_listener *l)
{
	void *tmp;
	int   new_max = l->max_events + 1000;

#ifndef __linux__
	tmp = reallocarray(l->events, sizeof(struct kevent), new_max);
	if (tmp == NULL)
		return -1;
	if (tmp != l->events)
		l->events = (struct kevent *)tmp;
#else
	tmp = reallocarray(l->events, sizeof(struct epoll_event), new_max);
	if (tmp == NULL)
		return -1;
	if (tmp != l->events)
		l->events = (struct epoll_event *)tmp;
#endif
	l->max_events = new_max;
	return 0;
}

static int
bio_pending_x(BIO *b)
{
	int r = BIO_pending(b);
	/*
	 * For BIO_s_mem(3), BIO_pending returning an error would normally
	 * indicate an programming error.
	 */
	if (r < 0)
		abort();
	return r;
}

#ifndef __linux__
static int
kq_ev_set(struct tlsev_listener *l, int fd, short filter, u_short flags,
    void *udata)
{
	void *tmp;
	int   new_max;

	if (l->chn + 1 >= l->max_ch) {
		new_max = l->chn + 1000;
		xlog(LOG_NOTICE, NULL, "expanding kqueue changelist array "
		    "to %d", new_max);
		tmp = reallocarray(l->ch, sizeof(struct kevent), new_max);
		if (tmp == NULL)
			return -1;
		if (tmp != l->ch)
			l->ch = (struct kevent *)tmp;
		l->max_ch = new_max;
	}

	EV_SET(&l->ch[l->chn++], fd, filter, flags, 0, 0, udata);
	return 0;
}
#endif

static long
tlsev_bio_read_cb(BIO *b, int oper, const char *data, size_t len, int argi,
    long argl, int ret, size_t *read_bytes)
{
	struct tlsev *t;

	if (oper != (BIO_CB_READ|BIO_CB_RETURN))
		return ret;

	t = (struct tlsev *)BIO_get_callback_arg(b);

	if (t != NULL) {
		xlog(LOG_DEBUG, NULL,
		    "%s: %zu/%zu bytes read/requested on fd %d",
		    __func__, *read_bytes, len, t->tfd.fd);

		t->tlswant = (len - *read_bytes < 1)
		    ? 1
		    : len - *read_bytes;
	}

	return ret;
}


static struct tlsev_peer *
tlsev_peer_tree_find(struct tlsev_listener *l, struct sockaddr *peer)
{
	struct tlsev_peer find;

	find.sa_family = peer->sa_family;
	if (find.sa_family == AF_INET)
		find.addr.v4.s_addr =
		    ((struct sockaddr_in *)peer)->sin_addr.s_addr;
	else
		memcpy(&find.addr.v6.s6_addr,
		    &((struct sockaddr_in6 *)peer)->sin6_addr.s6_addr,
		    sizeof(find.addr.v6.s6_addr));
	return RB_FIND(tlsev_peer_tree, &l->peer_tree, &find);
}

static struct tlsev *
tlsev_create(struct tlsev_listener *l, int fd, SSL_CTX *ctx,
    struct sockaddr *peer, socklen_t peerlen, struct xerr *e)
{
	struct tlsev      *t = NULL;
	struct tlsev_peer *p = NULL;
	int                nodelay = (l->socket_nodelay) ? 1 : 0;

	if ((p = tlsev_peer_tree_find(l, peer)) != NULL) {
		if (p->count >= l->max_conn_per_ip) {
			XERRF(e, XLOG_APP, XLOG_LIMITED,
			    "client IP reached max allowed connections");
			return NULL;
		}
		p->count++;
	}

	/* Need to set non-blocking so SSL_accept() does not block */
	if (fcntl(fd, F_SETFL, O_NONBLOCK) == -1) {
		XERRF(e, XLOG_ERRNO, errno, "fcntl");
		goto fail;
	}

	if (nodelay && setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
	    &nodelay, sizeof(nodelay)) == -1) {
		XERRF(e, XLOG_ERRNO, errno, "setsockopt");
		goto fail;
	}

	if ((t = malloc(sizeof(struct tlsev))) == NULL) {
		XERRF(e, XLOG_ERRNO, errno, "malloc");
		goto fail;
	}

	bzero(t, sizeof(struct tlsev));
	t->id = l->next_id++;
	t->tfd.fd = fd;
	t->listener = l;
	bzero(&t->peer_addr, sizeof(t->peer_addr));
	memcpy(&t->peer_addr, peer, peerlen);
	t->peer_len = peerlen;

	if ((t->r = BIO_new(BIO_s_mem())) == NULL) {
		XERRF(e, XLOG_SSL, ERR_get_error(), "BIO_new");
		goto fail;
	}
	if ((t->w = BIO_new(BIO_s_mem())) == NULL) {
		BIO_free(t->r);
		XERRF(e, XLOG_SSL, ERR_get_error(), "BIO_new");
		goto fail;
	}

	if ((t->ssl = SSL_new(ctx)) == NULL) {
		BIO_free(t->w);
		BIO_free(t->r);
		XERRF(e, XLOG_SSL, ERR_get_error(), "SSL_new");
		goto fail;
	}
	SSL_set_ex_data(t->ssl, tlsev_data_idx, t);
	/*
	 * Once we assign the BIOs to our SSL object, ownership is transferred
	 * and SSL_free() will take care of freeing them.
	 */
	SSL_set_bio(t->ssl, t->r, t->w);
	SSL_set_accept_state(t->ssl);

	if (l->use_rcv_lowat) {
		BIO_set_callback_ex(t->r, &tlsev_bio_read_cb);
		BIO_set_callback_arg(t->r, (char *)t);
	} else
		t->rcvlowat = 0;

	clock_gettime(CLOCK_MONOTONIC, &t->last_used_at);

	if (p == NULL) {
		if ((p = malloc(sizeof(struct tlsev_peer))) == NULL) {
			XERRF(e, XLOG_ERRNO, errno, "malloc");
			goto fail;
		}

		p->sa_family = t->peer_addr.sin6_family;
		if (p->sa_family == AF_INET)
			p->addr.v4.s_addr =
			    ((struct sockaddr_in *)peer)->sin_addr.s_addr;
		else
			memcpy(&p->addr.v6.s6_addr,
			    &((struct sockaddr_in6 *)peer)->sin6_addr.s6_addr,
			    sizeof(p->addr.v6.s6_addr));
		p->count = 1;
		RB_INSERT(tlsev_peer_tree, &l->peer_tree, p);
	}

	if (idxdllist_insert_head(&l->tlsev_store, t) == -1) {
		XERRF(e, XLOG_ERRNO, errno, "idxdllist_insert_head");
		goto fail;
	}

	return t;
fail:
	if (p != NULL) {
		if (--p->count == 0) {
			RB_REMOVE(tlsev_peer_tree, &l->peer_tree, p);
			free(p);
		}
	}
	if (t != NULL) {
		if (t->ssl != NULL)
			SSL_free(t->ssl);
		free(t);
	}
	return NULL;
}

static int
tlsev_close(struct tlsev *t)
{
	int                r;
	struct tlsev_peer *p;

	if (t->closed)
		return 0;

	/*
	 * Remove from store and lookup tree, close fd. But free'ing needs
	 * to wait until we have received all polling events, at the end of
	 * the polling cycle.
	 */
	if ((struct tlsev *)idxdllist_removek(&t->listener->tlsev_store,
	    t) != t)
		abort();

	if ((p = tlsev_peer_tree_find(t->listener,
	    (struct sockaddr *)&t->peer_addr)) != NULL) {
		if (--p->count == 0) {
			RB_REMOVE(tlsev_peer_tree, &t->listener->peer_tree, p);
			free(p);
		}
	} else {
		xlog(LOG_ERR, NULL, "tlsev_close: could not find peer "
		    "in tlsev_peer_tree for fd %d", t->tfd.fd);
	}
	xlog(LOG_DEBUG, NULL, "closing fd %d", t->tfd.fd);
	if (t->listener->client_cb_data_free != NULL &&
	    t->client_cb_data != NULL) {
		t->listener->client_cb_data_free(t, t->client_cb_data);
		t->client_cb_data = NULL;
	}
	if ((r = close(t->tfd.fd)) == -1)
		xlog_strerror(LOG_ERR, errno, "close: %d", t->tfd.fd);
	t->listener->active_clients--;
	t->closed = 1;
	TAILQ_INSERT_TAIL(&t->listener->closed, t, closed_entry);
	return r;
}

static void
tlsev_free(struct tlsev *t)
{
	if (t->retry_buf != NULL)
		free(t->retry_buf);
	if (t->peer_cert != NULL)
		X509_free(t->peer_cert);
	SSL_free(t->ssl);
	free(t);
}

static int
tlsev_in(struct tlsev_listener *l, struct tlsev *t, struct xerr *e)
{
	int  r;
	/*
	 * TLS 1.2 records are 16KB max + expansions up to 2KB.
	 * TLS 1.3 can go above this wih record size limit extension
	 * but let's keep it reasonable.
	 */
	char buf[TLSEV_IO_SIZE];

	if (!t->drain) {
		clock_gettime(CLOCK_MONOTONIC, &t->last_used_at);
		if (idxdllist_move_head(&l->tlsev_store, t) == NULL)
			xlog(LOG_ERR, NULL, "%s: idxdllist_move_head: "
			    "returned NULL for fd %d", __func__, t->tfd.fd);
	}
again:
	if ((r = read(t->tfd.fd, buf, sizeof(buf))) == -1) {
		if (errno == EINTR)
			goto again;
		return XERRF(e, XLOG_ERRNO, errno, "read");
	} else if (r == 0) {
		t->peer_eof = 1;
		return XERRF(e, XLOG_APP, XLOG_EOF, "read EOF");
	}

	l->counters.raw_bytes_in += r;
	xlog(LOG_DEBUG, NULL, "%s: %d bytes read on fd %d",
	    __func__, r, t->tfd.fd);

	/*
	 * Writes to a BIO_s_mem will write the entire data or fail on
	 * malloc. Short writes will never occur.
	 */
	if (BIO_write(t->r, buf, r) <= 0)
		return XERRF(e, XLOG_SSL, ERR_get_error(), "BIO_write");

	if (!SSL_is_init_finished(t->ssl)) {
		if ((r = SSL_accept(t->ssl)) <= 0) {
			r = SSL_get_error(t->ssl, r);
			switch (r) {
			case SSL_ERROR_WANT_READ:
			case SSL_ERROR_WANT_WRITE:
				return 0;
			case SSL_ERROR_ZERO_RETURN:
				t->peer_eof = 1;
				tlsev_drain(t);
				return 0;
			case SSL_ERROR_SYSCALL:
				return XERRF(e, XLOG_ERRNO,
				    errno, "SSL_accept");
			case SSL_ERROR_SSL:
				return XERRF(e, XLOG_SSL, ERR_get_error(),
				    "SSL_accept");
			default:
				return XERRF(e, XLOG_APP, XLOG_FAIL,
				    "SSL_accept unhandled error");
			}
		}
		t->peer_cert = SSL_get_peer_certificate(t->ssl);
	}

	/*
	 * Normally the same buffer we used for the raw bytes should be
	 * large enough to drain the underlying BIO_s_mem, since we
	 * don't have the TLS overhead.
	 */
	do {
		/*
		 * SSL_read will only process a single TLS record. The next
		 * record in the read BIO will only be processed if SSL_read
		 * needs to fetch more bytes. So it's important to loop on
		 * BIO_pending() in addition to SSL_pending() below, since
		 * SSL_pending() will not report unprocessed bytes, so we
		 * could end up with full unprocessed records in the BIO but
		 * ignore them. LibreSSL does not have SSL_has_pending() hence
		 * why we do BIO_pending() instead in addition.
		 */
		if ((r = SSL_read(t->ssl, buf, sizeof(buf))) <= 0) {
			r = SSL_get_error(t->ssl, r);
			switch (r) {
			case SSL_ERROR_WANT_READ:
			case SSL_ERROR_WANT_WRITE:
				/*
				 * SSL_read on a BIO_mem can't return
				 * SSL_ERROR_WANT_WRITE. But leave the label
				 * anyway for completeness. Even if that were
				 * the case, we check for pending writes
				 * in tlsev_ev_read() so that would be handled.
				 */
				return 0;
			case SSL_ERROR_ZERO_RETURN:
				t->peer_eof = 1;
				tlsev_drain(t);
				return 0;
			default:
				return XERRF(e, XLOG_SSL, r, "SSL_read");
			}
		}
		l->counters.ssl_bytes_in += r;

		/*
		 * client_msg_in_cb() must return >=0 when it needs more bytes
		 * or -1 on error.
		 * Once drain is called, just discard the application bytes,
		 * we're shutting down.
		 */
		if (!t->drain &&
		    l->client_msg_in_cb(t, buf, r, &t->client_cb_data) == -1)
			return XERRF(e, XLOG_APP, XLOG_CALLBACK_ERR,
			    "t->client_cb_data failed");
	} while (SSL_pending(t->ssl) > 0 || BIO_pending(t->r));

	return 0;
}

/*
 * Returns 0 on success, -1 on error.
 */
static int
tlsev_out(struct tlsev_listener *l, struct tlsev *t, struct xerr *e)
{
	ssize_t  r;
	int      pending;
	char    *bio_data;

	clock_gettime(CLOCK_MONOTONIC, &t->last_used_at);
	if (idxdllist_move_head(&l->tlsev_store, t) == NULL)
		xlog(LOG_ERR, NULL, "%s: idxdllist_move_head: returned NULL "
		    "for fd %d", __func__, t->tfd.fd);

	/*
	 * If we had any pending bytes in our retry_buf, try to
	 * send them now before we pull more from our read BIO.
	 */
	if (t->retry_buf != NULL) {
again:
		r = write(t->tfd.fd, t->retry_buf_pos, t->retry_len);
		if (r == -1) {
			if (errno == EAGAIN)
				return 0;
			if (errno == EINTR)
				goto again;
			return XERRF(e, XLOG_ERRNO, errno, "write");
		}

		xlog(LOG_DEBUG, NULL, "%s: wrote %zd bytes on fd %d",
		    __func__, r, t->tfd.fd);

		l->counters.raw_bytes_out += r;

		if (r < t->retry_len) {
			t->retry_len -= r;
			t->retry_buf_pos += r;
			/*
			 * Return immediately if we weren't even able
			 * to send all our retry_buf; no sense in trying
			 * to get more bytes from our read BIO.
			 */
			return 0;
		} else {
			t->retry_len = 0;
			free(t->retry_buf);
			t->retry_buf = NULL;
			t->retry_buf_pos = NULL;
		}
	}

	/*
	 * BIO_s_mem BIOs are not efficient with small reads followed by
	 * writes. It is best to completely drain it before any further
	 * writes happen to it and thus cause needless memory copies.
	 *
	 * We borrow a pointer to the BIO's data so we can "peek" and
	 * send as much as we can. Any remaining data we'll read out
	 * and store in our retry_buf.
	 */
	if ((pending = BIO_get_mem_data(t->w, &bio_data)) < 0)
		return XERRF(e, XLOG_APP, XLOG_FAIL,
		    "BIO_get_mem_data() unexpectedly returned %d", pending);

	/*
	 * Both t->w and retry_buf have been drained.
	 */
	if (pending == 0)
		return 0;
again2:
	r = write(t->tfd.fd, bio_data, pending);
	if (r == -1) {
		if (errno == EAGAIN)
			return 0;
		if (errno == EINTR)
			goto again2;
		return XERRF(e, XLOG_ERRNO, errno, "write");
	}

	xlog(LOG_DEBUG, NULL, "%s: wrote %zd bytes on fd %d",
	    __func__, r, t->tfd.fd);

	l->counters.raw_bytes_out += r;

	if (r < pending) {
		/*
		 * On a short write, our TCP output buffer is likely
		 * full. Save the remaining bytes into retry_buf
		 * and try again later.
		 */
		pending -= r;
		if ((t->retry_buf = malloc(pending)) == NULL)
			return XERRF(e, XLOG_ERRNO, errno, "malloc");

		t->retry_buf_pos = t->retry_buf;
		memcpy(t->retry_buf, bio_data + r, pending);
		t->retry_len = pending;
	}

	/*
	 * BIO_reset() is faster than BIO_read() as it does a memset()
	 * instead of memcpy() on the internal buffer. In both cases,
	 * subsequent writes to the BIO will not need to move data to
	 * the start of the buffer.
	 */
	BIO_reset(t->w);
	return 0;
}

static int
tlsev_toggle_listen(struct tlsev_listener *l, int on)
{
	int i;
#ifdef __linux__
	struct epoll_event   ev;
#endif

#ifdef __linux__
	for (i = 0; i < l->lsock_len; i++) {
		if (on) {
			bzero(&ev, sizeof(ev));
			ev.events = EPOLLIN|EPOLLEXCLUSIVE;
			ev.data.ptr = &l->lsock[i];
		}
		if (epoll_ctl(l->epollfd,
		    (on) ? EPOLL_CTL_ADD : EPOLL_CTL_DEL,
		    l->lsock[i].fd,
		    (on) ? &ev : NULL) == -1) {
			xlog_strerror(LOG_ERR, errno, "epoll_ctl: lsock");
			return -1;
		}
	}
#else
	for (i = 0; i < l->lsock_len; i++)
		if (kq_ev_set(l, l->lsock[i].fd, EVFILT_READ,
		    (on) ? EV_ENABLE : EV_DISABLE, &l->lsock[i]) == -1) {
			xlog_strerror(LOG_ERR, errno, "kq_ev_set");
			return -1;
		}
#endif
	return 0;
}

static int
tlsev_new_client(struct tlsev_listener *l, int fd,
    struct sockaddr *peer, socklen_t peerlen)
{
	char               hbuf[NI_MAXHOST], sbuf[NI_MAXSERV];
	struct xerr        e;
	struct tlsev      *t;
	struct tlsev_peer *p;

	if (getnameinfo(peer, peerlen, hbuf, sizeof(hbuf),
	    sbuf, sizeof(sbuf), NI_NUMERICHOST | NI_NUMERICSERV) == 0)
		xlog(LOG_INFO, NULL, "new connection from %s:%s (fd %d)",
		    hbuf, sbuf, fd);

	if ((t = tlsev_create(l, fd, l->ctx, peer, peerlen,
	    xerrz(&e))) == NULL) {
		xlog(LOG_ERR, &e, "tlsev_create");
		return -1;
	}

	t->tfd.evfilter = TLSEV_READ;
	t->tfd.cb = &tlsev_do_bytes;
	t->tfd.args = t;
	if (tlsev_fd_set(l, &t->tfd) == -1) {
		xlog_strerror(LOG_ERR, errno, "tlsev_fd_set");
		goto fail;
	}

	l->active_clients++;
	l->counters.client_accepts++;

	if (l->accepting) {
		if (l->active_clients >= l->max_clients) {
			l->counters.max_clients_reached++;
			xlog(LOG_WARNING, NULL, "max_clients reached (%d); "
			    "not accepting new connections", l->active_clients);
			l->accepting = 0;
			if (tlsev_toggle_listen(l, 0))
				l->shutdown_triggered = 1;
		}
	}
	return 0;
fail:
	if ((struct tlsev *)idxdllist_removek(&l->tlsev_store, t) != t)
		abort();
	if ((p = tlsev_peer_tree_find(l,
	    (struct sockaddr *)&t->peer_addr)) != NULL) {
		if (--p->count == 0) {
			RB_REMOVE(tlsev_peer_tree, &l->peer_tree, p);
			free(p);
		}
	}
	SSL_free(t->ssl);
	free(t);
	return -1;
}

static int
tlsev_reads_update(struct tlsev *t)
{
	if (!t->reads_paused && !t->held)
		t->tfd.evfilter |= TLSEV_READ;
	else
		t->tfd.evfilter &= ~TLSEV_READ;
	return tlsev_fd_set(t->listener, &t->tfd);
}

static int
tlsev_ev_read(struct tlsev_listener *l, struct tlsev *t)
{
	int         r;
	struct xerr e;

	if ((r = tlsev_in(l, t, xerrz(&e))) == -1) {
		if (xerr_is(&e, XLOG_APP, XLOG_CALLBACK_ERR)) {
			xlog(LOG_WARNING, &e, "fd=%d", t->tfd.fd);
			tlsev_close(t);
			return -1;
		} else if (!xerr_is(&e, XLOG_APP, XLOG_EOF)) {
			xlog(LOG_ERR, &e, "fd=%d", t->tfd.fd);
			tlsev_close(t);
			return -1;
		}
		/*
		 * Don't close just yet for EOF,
		 * check how many pending writes
		 * we have and drain if necessary.
		 */
		xlog(LOG_DEBUG, NULL,
		    "remote is shutting down on fd %d", t->tfd.fd);
	}

	if (t->tlswant != t->rcvlowat) {
		/*
		 * Most of the time a TLS record is limited to 2^14 bytes.
		 * We probably don't want to make our low watermark higher
		 * than this anyway.
		 */
		t->rcvlowat = (t->tlswant > (1<<14)) ? 1<<14 : t->tlswant;
		xlog(LOG_DEBUG, NULL, "%s: updating SO_RCVLOWAT to %d on fd %d",
		    __func__, t->rcvlowat, t->tfd.fd);
		if (setsockopt(t->tfd.fd, SOL_SOCKET, SO_RCVLOWAT,
		    &t->rcvlowat, sizeof(t->rcvlowat)) == -1)
			xlog_strerror(LOG_ERR, errno, "setsockopt: %d", t->tfd.fd);
	}

	/*
	 * If we processed an SSL handshake in tlsev_in() above, we may
	 * have bytes to send out, so start polling for write.
	 */
	if (tlsev_outbufsz(t) > 0) {
		t->tfd.evfilter |= TLSEV_WRITE;
		if (tlsev_fd_set(t->listener, &t->tfd) == -1) {
			tlsev_close(t);
			return -1;
		}
	}

	/* We got EOF from the client */
	if (r == -1) {
		if (!t->wr_closed) {
			xlog(LOG_DEBUG, NULL, "%s: remote is shutting down "
			    "but we yet to close fd %d for writing; "
			    "%zu outgoing bytes pending",
			    __func__, t->tfd.fd, tlsev_outbufsz(t));
			tlsev_drain(t);
		} else
			tlsev_close(t);
	}
	return 0;
}

static int
tlsev_ev_write(struct tlsev_listener *l, struct tlsev *t)
{
	struct xerr e;

	if (tlsev_out(l, t, xerrz(&e)) == -1) {
		xlog(LOG_ERR, &e, "write on fd %d", t->tfd.fd);
		tlsev_close(t);
		return -1;
	}

	xlog(LOG_DEBUG, NULL, "outbufsz=%zu on fd %d",
	    tlsev_outbufsz(t), t->tfd.fd);

	/*
	 * We have no more bytes to send; consider stopping polling
	 * for writes.
	 */
	if (tlsev_outbufsz(t) == 0) {
		if (t->drain) {
			if (!t->ssl_shutdown) {
				/*
				 * SSL_shutdown will add bytes to our
				 * SSL object. Keep writes enabled and return;
				 * we'll be back here later for completing the
				 * shutdown for writes.
				 */
				t->ssl_shutdown = 1;
				if (SSL_is_init_finished(t->ssl)) {
					/*
					 * Don't call SSL_shutdown during TLS
					 * handshake.
					 */
					ERR_clear_error();
					if (SSL_shutdown(t->ssl) < 0)
						ERR_clear_error();
					else if (tlsev_outbufsz(t) > 0)
						return 0;
					/*
					 * If we have no pending bytes, we can
					 * immediately fall through to SHUT_WR.
					 */
				}
			}

			/*
			 * Shutdown writes. We may still have bytes to
			 * read from the SSL channel so don't close the fd
			 * yet.
			 */
			if (shutdown(t->tfd.fd, SHUT_WR) == -1) {
				/*
				 * We'll get ENOTCONN if we already closed
				 * because our peer closed before us. Log it
				 * in debug only.
				 */
				xlog_strerror((errno == ENOTCONN)
				    ? LOG_DEBUG : LOG_ERR, errno,
				    "%s: shutdown on fd %d",
				    __func__, t->tfd.fd);
				tlsev_close(t);
				return -1;
			}
			t->wr_closed = 1;

			/*
			 * Lastly, if the peer already closed it end, we can
			 * close the tlsev here.
			 */
			if (t->peer_eof) {
				tlsev_close(t);
				return -1;
			}
		}

		xlog(LOG_DEBUG, NULL, "no pending bytes; disabling writes "
		    "on fd %d", t->tfd.fd);

		t->tfd.evfilter &= ~TLSEV_WRITE;
		if (tlsev_fd_set(t->listener, &t->tfd) == -1) {
			tlsev_close(t);
			return -1;
		}

		if (t->reads_paused || (t->wr_closed && t->held)) {
			/*
			 * If reads were paused because we had pending data, we
			 * can now resume them since we have nothing else to
			 * send.
			 */
			t->reads_paused = 0;
			if (t->wr_closed)
				t->held = 0;
			if (tlsev_reads_update(t) == -1) {
				tlsev_close(t);
				return -1;
			}
		}

		if (!t->drain && l->outbuf_drained_cb != NULL)
			l->outbuf_drained_cb(t, t->client_cb_data);
	} else {
		/*
		 * If after coming out of writing back to the client we still
		 * have buffered data that couldn't make it to the socket
		 * buffer, and reads weren't already blocked, block them now.
		 * In other words, don't drain the incoming TCP buffer to
		 * send pressure back to the client.
		 */
		if (!t->reads_paused) {
			t->reads_paused = 1;
			if (tlsev_reads_update(t) == -1) {
				tlsev_close(t);
				return -1;
			}
			l->counters.read_pauses++;
			xlog(LOG_DEBUG, NULL, "pausing reads for fd %d", t->tfd.fd);
		}
		/*
		 * Return an error so the caller knows not to further process
		 * this fd.
		 */
		return -1;
	}
	return 0;
}

int
tlsev_init(struct tlsev_listener *l, int *lsock, size_t lsock_len,
    uint32_t max_clients, SSL_CTX *ctx,
    int (*client_msg_in_cb)(struct tlsev *, const char *, size_t, void **),
    void (*client_cb_data_free)(struct tlsev *, void *))
{
	int                n;
#ifndef __linux__
	struct kevent      ch[lsock_len];
#else
	struct epoll_event ev;
#endif
	if (client_msg_in_cb == NULL || l == NULL || ctx == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (tlsev_data_idx == -1) {
		errno = 0;
		tlsev_data_idx = SSL_get_ex_new_index(0, "tlsev_idx",
		    NULL, NULL, NULL);
		if (tlsev_data_idx == -1) {
			return -1;
		}
	}

	bzero(l, sizeof(struct tlsev_listener));
	l->ctx = ctx;
	l->lsock_len = lsock_len;
	l->socket_timeout_min = 0;
	l->socket_timeout_max = 0;
	l->socket_nodelay = 1;
	l->next_id = 1;
	l->client_msg_in_cb = client_msg_in_cb;
	l->client_cb_data_free = client_cb_data_free;

	if (max_clients < 1)
		max_clients = 1;
	if (max_clients > TLSEV_MAX_CLIENTS)
		max_clients = TLSEV_MAX_CLIENTS;
	l->max_clients = max_clients;
	l->max_conn_per_ip = TLSEV_DEFAULT_MAX_CONN_PER_IP;
#ifdef __OpenBSD__
	l->use_rcv_lowat = 0;
#else
	l->use_rcv_lowat = 1;
#endif
	l->accepting = 1;

	for (n = 0; n < lsock_len; n++)
		if (fcntl(lsock[n], F_SETFL, O_NONBLOCK) == -1)
			return -1;

	if (idxdllist_init(&l->tlsev_store, &tlsev_fd_cmp))
		return -1;

	RB_INIT(&l->peer_tree);
	TAILQ_INIT(&l->closed);
	l->lsock = reallocarray(NULL, sizeof(struct tlsev_fd), l->lsock_len);
	if (l->lsock == NULL)
		return -1;
#ifndef __linux__
	l->max_events = l->max_clients + l->lsock_len;
	l->max_ch = l->max_events;
	l->ch = reallocarray(NULL, sizeof(struct kevent), l->max_ch);
	if (l->ch == NULL) {
		free(l->lsock);
		return -1;
	}
	l->events = malloc(sizeof(struct kevent) * l->max_events);
	if (l->events == NULL) {
		free(l->lsock);
		free(l->ch);
		return -1;
	}
	if ((l->kq = kqueue()) == -1) {
		free(l->lsock);
		free(l->ch);
		free(l->events);
		return -1;
	}
	for (n = 0; n < l->lsock_len; n++) {
		bzero(&l->lsock[n], sizeof(struct tlsev_fd));
		l->lsock[n].fd = lsock[n];
		l->lsock[n].evfilter = TLSEV_READ;
		l->lsock[n].saved_evfilter = TLSEV_READ;
		l->lsock[n].cb = &tlsev_accept;
		l->lsock[n].args = l;
		EV_SET(&ch[n], l->lsock[n].fd, EVFILT_READ, EV_ADD,
		    0, 0, &l->lsock[n]);
	}
	if (kevent(l->kq, ch, l->lsock_len, NULL, 0, NULL) == -1) {
		free(l->lsock);
		free(l->ch);
		free(l->events);
		close(l->kq);
		return -1;
	}
#else
	/* Up to max_clients events, plus listening socket */
	l->max_events = l->max_clients + l->lsock_len;
	l->events = malloc(sizeof(struct epoll_event) * l->max_events);
	if (l->events == NULL) {
		free(l->lsock);
		return -1;
	}
	if ((l->epollfd = epoll_create1(0)) == -1) {
		free(l->lsock);
		free(l->events);
		return -1;
	}
	for (n = 0; n < l->lsock_len; n++) {
		bzero(&l->lsock[n], sizeof(struct tlsev_fd));
		l->lsock[n].fd = lsock[n];
		l->lsock[n].evfilter = TLSEV_READ;
		l->lsock[n].saved_evfilter = TLSEV_READ;
		l->lsock[n].cb = &tlsev_accept;
		l->lsock[n].args = l;

		bzero(&ev, sizeof(ev));
		ev.events = EPOLLIN|EPOLLEXCLUSIVE;
		ev.data.ptr = &l->lsock[n];
		if (epoll_ctl(l->epollfd, EPOLL_CTL_ADD,
		    l->lsock[n].fd, &ev) == -1) {
			free(l->lsock);
			free(l->events);
			close(l->epollfd);
			return -1;
		}
	}
#endif
	return 0;
}

int
tlsev_set_socket_timeouts(struct tlsev_listener *l, int min, int max)
{
	if (l == NULL) {
		errno = EINVAL;
		return -1;
	}

	if (min < 0 || max < 0 || max < min) {
		errno = EINVAL;
		return -1;
	}

	l->socket_timeout_min = min;
	l->socket_timeout_max = max;

	return 0;
}

int
tlsev_set_socket_nodelay(struct tlsev_listener *l, int enable)
{
	if (l == NULL) {
		errno = EINVAL;
		return -1;
	}

	l->socket_nodelay = enable;

	return 0;
}

int
tlsev_set_max_conns_per_ip(struct tlsev_listener *l, uint16_t n)
{
	if (l == NULL) {
		errno = EINVAL;
		return -1;
	}

	if (n < 1) {
		errno = EINVAL;
		return -1;
	}

	l->max_conn_per_ip = n;

	return 0;
}

size_t
tlsev_outbufsz(struct tlsev *t)
{
	size_t pending = bio_pending_x(t->w);
	return pending + t->retry_len;
}

int
tlsev_auto_rcv_lowat(struct tlsev_listener *l, int on)
{
	if (l == NULL) {
		errno = EINVAL;
		return -1;
	}

	l->use_rcv_lowat = on;
	return 0;
}

int
tlsev_set_outbuf_drained_cb(struct tlsev_listener *l,
    void (*cb)(struct tlsev *, void *))
{
	if (l == NULL) {
		errno = EINVAL;
		return -1;
	}

	l->outbuf_drained_cb = cb;
	return 0;
}

void *
tlsev_cb_data(struct tlsev *t)
{
	return t->client_cb_data;
}

int
tlsev_fd_set(struct tlsev_listener *l, struct tlsev_fd *tfd)
{
#ifndef __linux__
	struct kevent       ch[2];
	int                 n = 0;
#else
	int                 op;
	struct epoll_event  ev;
#endif
	if (l == NULL || tfd == NULL) {
		errno = EINVAL;
		goto fail;
	}
	if (tfd->evfilter == tfd->saved_evfilter)
		return 0;
#ifndef __linux__
	if (!(tfd->saved_evfilter & TLSEV_READ) &&
	    (tfd->evfilter & TLSEV_READ))
		EV_SET(&ch[n++], tfd->fd, EVFILT_READ, EV_ADD, 0, 0, tfd);
	else if ((tfd->saved_evfilter & TLSEV_READ) &&
	    !(tfd->evfilter & TLSEV_READ))
		EV_SET(&ch[n++], tfd->fd, EVFILT_READ, EV_DELETE, 0, 0, 0);

	if (!(tfd->saved_evfilter & TLSEV_WRITE) &&
	    (tfd->evfilter & TLSEV_WRITE))
		EV_SET(&ch[n++], tfd->fd, EVFILT_WRITE, EV_ADD, 0, 0, tfd);
	else if ((tfd->saved_evfilter & TLSEV_WRITE) &&
	    !(tfd->evfilter & TLSEV_WRITE))
		EV_SET(&ch[n++], tfd->fd, EVFILT_WRITE, EV_DELETE, 0, 0, 0);

	if (kevent(l->kq, ch, n, NULL, 0, NULL) == -1)
		goto fail;
#else
	bzero(&ev, sizeof(ev));
	if (tfd->evfilter & TLSEV_READ)
		ev.events |= EPOLLIN;
	if (tfd->evfilter & TLSEV_WRITE)
		ev.events |= EPOLLOUT;

	if (ev.events == 0)
		op = EPOLL_CTL_DEL;
	else if (tfd->saved_evfilter)
		op = EPOLL_CTL_MOD;
	else
		op = EPOLL_CTL_ADD;

	ev.data.ptr = tfd;
	if (epoll_ctl(l->epollfd, op, tfd->fd, &ev) == -1)
		goto fail;
#endif
	tfd->saved_evfilter = tfd->evfilter;
	return 0;
fail:
	tfd->evfilter = tfd->saved_evfilter;
	return -1;
}

void
tlsev_destroy(struct tlsev_listener *l)
{
	struct tlsev *t;

	while ((t = idxdllist_first(&l->tlsev_store)) != NULL)
		tlsev_close(t);
	while ((t = TAILQ_FIRST(&l->closed)) != NULL) {
		TAILQ_REMOVE(&l->closed, t, closed_entry);
		tlsev_free(t);
	}

	if (l->events)
		free(l->events);
	if (l->lsock)
		free(l->lsock);
#ifndef __linux__
	if (l->ch)
		free(l->ch);
	close(l->kq);
#else
	close(l->epollfd);
#endif
}

X509 *
tlsev_peer_cert(struct tlsev *t)
{
	return t->peer_cert;
}

struct sockaddr_in6 *
tlsev_peer(struct tlsev *t)
{
	return &t->peer_addr;
}

uint64_t
tlsev_id(struct tlsev *t)
{
	return t->id;
}

int
tlsev_fd(struct tlsev *t)
{
	return t->tfd.fd;
}

struct tlsev *
tlsev_get(struct tlsev_listener *l, int fd)
{
	struct tlsev key;
	key.tfd.fd = fd;
	return idxdllist_lookup(&l->tlsev_store, &key);
}

struct tlsev *
tlsev_get_by_ctx(X509_STORE_CTX *ctx)
{
	SSL *ssl;

	ssl = X509_STORE_CTX_get_ex_data(ctx,
	    SSL_get_ex_data_X509_STORE_CTX_idx());
	return (struct tlsev *)SSL_get_ex_data(ssl, tlsev_data_idx);
}

int
tlsev_reply(struct tlsev *t, const unsigned char *buf, int len)
{
	int r;

	if (t->closed || t->ssl_shutdown) {
		errno = EPIPE;
		return -1;
	}

	errno = 0;
	if ((r = SSL_write(t->ssl, buf, len)) <= 0) {
		xlog(LOG_ERR, NULL, "%s: SSL_write: %s", __func__,
		    ERR_error_string(SSL_get_error(t->ssl, r), NULL));
		/*
		 * Per SSL_write, either we have more than INT_MAX buffered, or
		 * malloc failure. Latter is more likely.
		 */
		if (((size_t)bio_pending_x(t->w) + len) > INT_MAX)
			errno = EOVERFLOW;
		else
			errno = ENOMEM;
		return -1;
	}

	t->listener->counters.ssl_bytes_out += r;

	/*
	 * Start polling for write if we previously had no pending writes,
	 * meaning polling would have been turned off...
	 */
	t->tfd.evfilter |= TLSEV_WRITE;
	if (tlsev_fd_set(t->listener, &t->tfd) == -1)
		return -1;

	/*
	 * Then update wpending with the new amount of raw bytes pending.
	 */
	xlog(LOG_DEBUG, NULL, "%s: fd %d outbufsz=%zu", __func__,
	    t->tfd.fd, tlsev_outbufsz(t));
	return tlsev_outbufsz(t);
}

void
tlsev_drain(struct tlsev *t)
{
	if (t->closed)
		return;

	t->drain = 1;
	/*
	 * With no buffered output, no write event would ever fire to
	 * complete the drain. Arm writes so the next loop iteration
	 * picks it up and closes (with SSL_shutdown). Closing here directly is
	 * not an option since callers may still hold references to t.
	 */
	if (tlsev_outbufsz(t) == 0) {
		t->tfd.evfilter |= TLSEV_WRITE;
		if (tlsev_fd_set(t->listener, &t->tfd) == -1)
			xlog_strerror(LOG_ERR, errno, "%s: fd %d will only "
			    "close on timeout", __func__, t->tfd.fd);
	}
}

int
tlsev_held(struct tlsev *t)
{
	return t->held;
}

int
tlsev_hold(struct tlsev *t, int on)
{
	if (t->closed) {
		errno = EBADF;
		return -1;
	}
	t->held = on;
	return tlsev_reads_update(t);
}

static int
tlsev_accept(struct tlsev_fd *tfd, uint8_t evtype, void *args)
{
	struct sockaddr_in6    peer;
	socklen_t              peerlen;
	int                    fd;
	struct tlsev_listener *l = (struct tlsev_listener *)args;

	peerlen = sizeof(peer);
again:
	if ((fd = accept(tfd->fd, (struct sockaddr *)&peer, &peerlen)) == -1) {
		switch (errno) {
		case EINTR:
			goto again;
		case EWOULDBLOCK:
			break;
		case EMFILE:
			if (l->active_clients < 1)
				l->max_clients = 1;
			else
				l->max_clients = l->active_clients;

			xlog_strerror(LOG_ERR, errno, "fd limit reached; "
			    "dropping max_clients to %d", l->max_clients);

			l->counters.file_ulimit_hits++;
			break;
		case ENFILE:
			/*
			 * We use LOG_DEBUG because this
			 * could be very noisy over syslog.
			 */
			xlog_strerror(LOG_DEBUG, errno, "system fd limit "
			    "reached; active_clients is %d", l->active_clients);
			l->counters.sys_ulimit_hits++;
			break;
		case ECONNABORTED:
			l->counters.accept_conn_aborted++;
			break;
		default:
			xlog_strerror(LOG_ERR, errno, "accept");
		}
		return -1;
	}

	if (tlsev_new_client(l, fd, (struct sockaddr *)&peer, peerlen) == -1) {
		close(fd);
		return -1;
	}

	return 1;
}

static int
tlsev_do_bytes(struct tlsev_fd *tfd, uint8_t evtype, void *args)
{
	struct tlsev *t = (struct tlsev *)args;

	if (t->closed)
		return 1;

	/*
	 * We process writes before reads to keep our
	 * buffers small if possible.
	 */
	if (evtype & TLSEV_WRITE) {
		/*
		 * If tlsev_ev_write() returns -1, either
		 * there was an issue with the socket or we
		 * paused reads and should skip them.
		 */
		if (tlsev_ev_write(t->listener, t) == -1)
			return 1;
	}

	/*
	 * We check if the tlsev was closed during the write step above.
	 */
	if (t->closed)
		return 1;

	if ((evtype & TLSEV_READ) && !t->held)
		tlsev_ev_read(t->listener, t);

	return 1;
}

static int
tlsev_poll(struct tlsev_listener *l)
{
	uint8_t              evtype;
	int                  nev = 0;
	time_t               time_diff_ns;
#ifndef __linux__
	struct timespec      kev_timeout = {1, 0};
#endif
	struct tlsev_fd     *tfd;
	int                  n, timeout;
	size_t               i;
	struct tlsev        *t;
	struct timespec      now;
	int                  status = 0;

	if (!l->accepting && l->active_clients < l->max_clients) {
		xlog(LOG_NOTICE, NULL, "active_clients=%d; "
		    "accepting new connections", l->active_clients);
		l->accepting = 1;
		if (tlsev_toggle_listen(l, 1) == -1) {
			tlsev_toggle_listen(l, 0);
			l->shutdown_triggered = 1;
		}
	}

#ifdef __linux__
	nev = epoll_wait(l->epollfd, l->events, l->max_events, 1000);
#else
	nev = kevent(l->kq, l->ch, l->chn, l->events, l->max_events,
	    &kev_timeout);
	l->chn = 0;
#endif

	if (nev == l->max_events && tlsev_grow_events_buffer(l) == -1)
		xlog_strerror(LOG_WARNING, errno, "pending events buffer "
		    "resize failed; current size  is %d", l->max_events);

	if (nev == -1) {
		if (errno != EINTR) {
#ifdef __linux__
			xlog_strerror(LOG_ERR, errno, "epoll_wait");
#else
			xlog_strerror(LOG_ERR, errno, "kevent");
#endif
			status = -1;
			goto end;
		}
		if (l->shutdown_triggered && l->lsock_len > 0) {
#ifdef __linux__
			/*
			 * epoll registrations follow the open file
			 * description, not the fd. Our listening sockets are
			 * shared with other processes through fork(), so
			 * close() alone would leave them registered and we
			 * could get events for a closed (or reused)
			 * descriptor. kqueue drops kevents on close(), so this
			 * is Linux-only.
			 */
			if (l->accepting)
				tlsev_toggle_listen(l, 0);
#endif
			for (i = 0; i < l->lsock_len; i++)
				close(l->lsock[i].fd);
			l->lsock_len = 0;
		}
		goto end;
	}

	clock_gettime(CLOCK_MONOTONIC, &now);
	time_diff_ns = ((now.tv_sec * 1000000000) + now.tv_nsec) -
	    ((l->last_purge.tv_sec * 1000000000) + l->last_purge.tv_nsec);
	if (time_diff_ns >= 1000000000) {
		l->last_purge.tv_sec = now.tv_sec;
		l->last_purge.tv_nsec = now.tv_nsec;

		timeout = l->socket_timeout_max -
		    ((l->socket_timeout_max - l->socket_timeout_min) *
		     l->active_clients / l->max_clients);

		t = idxdllist_last(&l->tlsev_store);
		while (t != NULL) {
			if (now.tv_sec < t->last_used_at.tv_sec + timeout ||
			    (now.tv_sec == t->last_used_at.tv_sec + timeout &&
			     now.tv_nsec <= t->last_used_at.tv_nsec))
				break;
			l->counters.session_timeouts++;
			xlog(LOG_NOTICE, NULL, "timeout reached for "
			    "fd %d after %llds; closing socket", t->tfd.fd,
			    (long long)(now.tv_sec - t->last_used_at.tv_sec));
			tlsev_close(t);
			t = idxdllist_last(&l->tlsev_store);
		}
	}

	for (n = 0; n < nev; n++) {
		evtype = TLSEV_NONE;
#ifdef __linux__
		tfd = (struct tlsev_fd *)l->events[n].data.ptr;
		if (l->events[n].events & EPOLLIN)
			evtype |= TLSEV_READ;
		if (l->events[n].events & EPOLLOUT)
			evtype |= TLSEV_WRITE;
		/*
		 * Make sure to run at least one of our handlers on error.
		 * The handlers will handle cleanup.
		 */
		if (l->events[n].events & (EPOLLERR|EPOLLHUP))
			evtype |= tfd->saved_evfilter;
#else
		tfd = (struct tlsev_fd *)l->events[n].udata;
		if (l->events[n].filter == EVFILT_READ)
			evtype = TLSEV_READ;
		else if (l->events[n].filter == EVFILT_WRITE)
			evtype = TLSEV_WRITE;
#endif
		if (tfd == NULL) {
			xlog(LOG_ERR, NULL, "no data for fd; skipping");
			continue;
		}
		if (tfd->cb == NULL) {
			xlog(LOG_ERR, NULL, "no callback for fd; skipping");
			continue;
		}

		if (tfd->cb(tfd, evtype, tfd->args) <= 0) {
			if (tfd->cb == &tlsev_accept) {
				if (errno == EWOULDBLOCK && nev == 1) {
					/*
					 * Track how many times we wake up just
					 * for an accept() we didn't handle.
					 */
					l->counters.wasted_accepts++;
				}
				continue;
			}
			/*
			 * Stop monitoring a descriptor on callback failure.
			 */
			tfd->evfilter = TLSEV_NONE;
			if (tlsev_fd_set(l, tfd) == -1)
				xlog_strerror(LOG_ERR, errno, "tlsev_fd_set");
		}
	}
end:
	while ((t = TAILQ_FIRST(&l->closed)) != NULL) {
		TAILQ_REMOVE(&l->closed, t, closed_entry);
		tlsev_free(t);
	}
	return status;
}

int
tlsev_run(struct tlsev_listener *l,
    int(*tasks)(struct tlsev_listener *, void *), void *task_args)
{
	clock_gettime(CLOCK_MONOTONIC, &l->last_purge);
	while (!l->shutdown_triggered || l->active_clients > 0) {
		if (tlsev_poll(l) == -1)
			return -1;
		if (tasks != NULL && !tasks(l, task_args))
			return -1;
	}
	return 0;
}

void
tlsev_shutdown(struct tlsev_listener *l)
{
	l->shutdown_triggered = 1;
}

void
tlsev_dump_counters(struct tlsev_listener *l, struct tlsev_counters *c)
{
	l->counters.active_clients = l->active_clients;
	memcpy(c, &l->counters, sizeof(struct tlsev_counters));
	bzero(&l->counters, sizeof(struct tlsev_counters));
}
