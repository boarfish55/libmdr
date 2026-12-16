/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#ifndef TLSEV_H
#define TLSEV_H

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/queue.h>
#include <sys/tree.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <netdb.h>
#include <signal.h>
#include <mdr/idxdllist.h>
#include <mdr/xlog.h>

#define TLSEV_IO_SIZE     65536      /* Must be no larger than INT_MAX,
					and really no larger than the
					ulimit stack space */
#define TLSEV_MAX_CLIENTS 1000000000

/*
 * Default per-peer connection cap applied by tlsev_init() until the
 * caller overrides it with tlsev_set_max_conns_per_ip(). Conservative
 * on purpose so a single source address cannot monopolize max_clients.
 */
#define TLSEV_DEFAULT_MAX_CONN_PER_IP 100

__BEGIN_DECLS

struct tlsev;

struct tlsev_fd {
	int      fd;
#define TLSEV_NONE   0x00
#define TLSEV_READ   0x01
#define TLSEV_WRITE  0x02
	uint8_t  evfilter;
	uint8_t  saved_evfilter;
	/*
	 * Callback should return -1 on error if errno is set, 0 on an error
	 * that's handled internally, or normal backend termination. Otherwise
	 * a positive value is returned to indicate we should keep processing.
	 */
	int      (*cb)(struct tlsev_fd *, uint8_t, void *);
	void    *args;
};

struct tlsev_peer {
	union {
		struct in_addr  v4;
		struct in6_addr v6;
	} addr;

	sa_family_t          sa_family;
	int                  count;
	RB_ENTRY(tlsev_peer) entry;
};
RB_HEAD(tlsev_peer_tree, tlsev_peer);

struct tlsev_counters {
	uint64_t raw_bytes_in;
	uint64_t raw_bytes_out;
	uint64_t ssl_bytes_in;
	uint64_t ssl_bytes_out;
	uint64_t client_accepts;
	uint64_t read_pauses;
	uint64_t wasted_accepts;
	uint64_t accept_conn_aborted;
	uint64_t file_ulimit_hits;
	uint64_t sys_ulimit_hits;
	uint64_t active_clients;
	uint64_t max_clients_reached;
	uint64_t session_timeouts;
};

struct tlsev_listener {
	SSL_CTX                *ctx;
	struct tlsev_fd        *lsock;
	size_t                  lsock_len;
	int                     socket_timeout_min;
	int                     socket_timeout_max;
	int                     socket_nodelay;
	int                     tlsev_data_idx;
	uint64_t                next_id;
	struct idxdllist        tlsev_store;
	struct tlsev_peer_tree  peer_tree;
	/*
	 * Closed but not yet freed; see tlsev_close(). Emptied at the
	 * end of every tlsev_poll() iteration.
	 */
	TAILQ_HEAD(, tlsev)     closed;
	struct timespec         last_purge;
	volatile sig_atomic_t   shutdown_triggered;


	struct tlsev_counters   counters;
	int                     active_clients;
	int                     accepting;
	uint32_t                max_clients;
	uint16_t                max_conn_per_ip;
	int                     use_rcv_lowat;

#ifdef __linux__
	int                     epollfd;
	struct epoll_event     *events;
#else
	int                     kq;
	/*
	 * This needs to be here so we can resize it when we add new
	 * fd callbacks.
	 */
	struct kevent          *events;
	struct kevent          *ch;
	int                     chn;
	int                     max_ch;
#endif
	int                     max_events;

	int  (*client_msg_in_cb)(struct tlsev *, const char *, size_t, void **);
	void (*client_cb_data_free)(struct tlsev *, void *);

	/*
	 * Invoked from the event loop whenever a client's outgoing
	 * buffer transitions to empty, with the client's cb data as
	 * second argument. Not called when the client is draining,
	 * since it is about to be closed.
	 */
	void (*outbuf_drained_cb)(struct tlsev *, void *);
};

struct tlsev {
	struct tlsev_listener *listener;
	uint64_t               id;
	struct tlsev_fd        tfd;
	int                    rcvlowat;
	int                    tlswant;

	/*
	 * Reads are paused to cause backpressure. This is set after a partial
	 * write to the raw socket after reading from our BIO, meaning the
	 * TCP send buffer is full.
	 */
	int                    reads_paused;

	/*
	 * Caller requested that we pause reads. In effect this is like
	 * reads_paused but is decided by the user if they wish to implement
	 * their own throttling.
	 */
	int                    held;

	/*
	 * drain is set when we want to send all pending data to the peer
	 * before closing.
	 */
	int                    drain;

	/*
	 * SSL_shutdown was called to issue a TLS close_notify. This means
	 * we no longer have pending writes, besides the close_notify itself
	 */
	int                    ssl_shutdown;

	/*
	 * A shutdown(SHUT_WR) was issued on the socket. All that's left
	 * is to wait for the read() == 0 from the client.
	 */
	int                    wr_closed;

	/* peer_eof is set when we see the end of the stream from our peer */
	int                    peer_eof;

	struct timespec        last_used_at;

	/*
	 * closed is set when close() was called on the socket. That socket
	 * is then added to a TAILQ to free up resources after we're done
	 * doing I/O.
	 */
	int                    closed;
	TAILQ_ENTRY(tlsev)     closed_entry;

	SSL                   *ssl;
	BIO                   *r;
	BIO                   *w;
	/*
	 * How many bytes are ready to be sent out to the client in
	 * the w BIO.
	 */
	struct sockaddr_in6    peer_addr;
	socklen_t              peer_len;
	X509                  *peer_cert;

	/*
	 * We cannot put bytes back into a read BIO, so when sending bytes
	 * back out to a client, if we get a short write, we have to store
	 * the bytes in retry_buf. In low-traffic situations it shouldn't
	 * be used.
	 */
	char                  *retry_buf;
	char                  *retry_buf_pos;
	ssize_t                retry_len;

	void                  *client_cb_data;
};

int                  tlsev_init(struct tlsev_listener *, int *, size_t,
                         uint32_t, SSL_CTX *, int (*in_cb)(struct tlsev *,
			 const char *, size_t, void **),
                         void (*in_cb_data_free)(struct tlsev *, void *));
int                  tlsev_set_socket_timeouts(struct tlsev_listener *,
                         int, int);
int                  tlsev_set_socket_nodelay(struct tlsev_listener *, int);
int                  tlsev_set_max_conns_per_ip(struct tlsev_listener *,
                         uint16_t);
int                  tlsev_auto_rcv_lowat(struct tlsev_listener *, int);
int                  tlsev_set_outbuf_drained_cb(struct tlsev_listener *,
                         void (*)(struct tlsev *, void *));
int                  tlsev_fd_set(struct tlsev_listener *, struct tlsev_fd *);
void                 tlsev_destroy(struct tlsev_listener *);
int                  tlsev_run(struct tlsev_listener *,
                         int(*)(struct tlsev_listener *, void *), void *);
void                 tlsev_shutdown(struct tlsev_listener *);
X509                *tlsev_peer_cert(struct tlsev *);
struct sockaddr_in6 *tlsev_peer(struct tlsev *);
int                  tlsev_reply(struct tlsev *, const unsigned char *, int);
void                 tlsev_drain(struct tlsev *);
int                  tlsev_hold(struct tlsev *, int);
int                  tlsev_held(struct tlsev *);
size_t               tlsev_outbufsz(struct tlsev *);
uint64_t             tlsev_id(struct tlsev *);
int                  tlsev_fd(struct tlsev *);
void                *tlsev_cb_data(struct tlsev *);
struct tlsev *       tlsev_get(struct tlsev_listener *, int);
struct tlsev *       tlsev_get_by_ctx(X509_STORE_CTX *);
void                 tlsev_dump_counters(struct tlsev_listener *,
                         struct tlsev_counters *);

__END_DECLS

#endif
