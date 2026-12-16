/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#ifndef MDR_MDRD_H
#define MDR_MDRD_H

#include <openssl/x509.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdint.h>
#include <mdr/mdr.h>
#include <mdr/tlsev.h>

#define MDRD_MAX_CERT_SIZE_DEFAULT         8192ULL
#define MDRD_MAX_CLIENT_MSG_SIZE_DEFAULT  16384ULL
#define MDRD_MAX_BACKEND_MSG_SIZE_DEFAULT 16384ULL

/*
 * 512 is chosen for the size of a mdr_msg_error plus enough space for
 * at least a 256-byte message.
 */
#define MDRD_MAX_BACKEND_MSG_SIZE_LBOUND    512ULL

/* Backend response flags */
#define MDRD_BEOUT_FNONE  0x00000000
#define MDRD_BEOUT_FCLOSE 0x00000001  /* Client connection should be closed */

__BEGIN_DECLS

struct mdrd_besession;

struct mdrd_backend
{
	int                    in_fd;
	void                  *in_buf;
	uint64_t               in_bufsz;
	/*
	 * We need the umdr_vec here so the message doesn't
	 * go out of scope.
	 *
	 * 'in_offset' is used to track how many bytes
	 * we've received so far for our message and where to
	 * pick up on the next iteration.
	 */
	uint64_t               in_offset;
	struct umdr           *msg;
	struct umdr_vec       *uv;

	int                    pvlen;
	struct pmdr_vec       *pv;
	struct pmdr            pm;
	int                    out_fd;
	uint32_t               out_flags;
	void                  *out_buf;
	uint64_t               out_bufsz;
	int                    out_finalized; /* Tracks if final size was
						 computed. */
	uint64_t               out_msgsz;     /* Tracks how many bytes to be
						 sent. Zero means no message
						 queued, in which case 
					         finalized will also be zero. */
	uint64_t               out_offset;    /* Tracks current send offset;
						 will be zero when no message
						 is queued. */

	int                    (*close_cb)(struct mdrd_besession *);
	int                    (*session_err_cb)(struct mdrd_besession *);
	int                    (*backoff_cb)(struct mdrd_besession *);
	int                    (*resume_cb)(struct mdrd_besession *);

	/*
	 * From env
	 */
	uint64_t               max_client_msg_size;
	uint64_t               max_backend_msg_size;
	uint64_t               max_cert_size;

	struct mdrd_besession *session;
	struct idxdllist       sessions;
};

struct mdrd_besession
{
	uint64_t             id;
	int                  fd;
	int                  is_new;
	X509                *cert;
	struct sockaddr_in6  peer;
	socklen_t            peer_len;
	void                *data;
	void                 (*free_data)(void *);
	int                  must_free;
	struct mdrd_backend *be;
};

struct listener_counters {
	/*
	 * The remaining counters are aggregated as we get updates from
	 * the pipes (see counter_pipes below).
	 */
	uint64_t              messages_in;
	uint64_t              messages_in_rejected;
	uint64_t              messages_out;
	uint64_t              client_holds;
	uint64_t              client_unholds;
	uint64_t              backend_backoffs;
	uint64_t              backend_resumes;

	/*
	 * Dispatch wait: time from a client message being fully received
	 * to it being completely written to the backend, in microseconds.
	 * Sum and count give the average; max is the worst case seen.
	 */
	uint64_t              messages_dispatched;
	uint64_t              dispatch_wait_us_sum;
	uint64_t              dispatch_wait_us_max;
	struct tlsev_counters tlsev;
};

struct mdrd_conf {
	char *uid;
	char *gid;
	int   enable_coredumps;

	char  counters_sock[PATH_MAX];
	char  pid_file[PATH_MAX];
	char  ca_file[PATH_MAX];
	char  cert_file[PATH_MAX];
	char  crl_file[PATH_MAX];
	char  crl_path[PATH_MAX];
	char  key_file[PATH_MAX];
	int   require_client_cert;
	int   monitor_ssl_files;

	uint64_t crl_scan_interval_sec;
	uint64_t port;
	uint64_t listen_backlog;
	uint64_t prefork;
	uint64_t max_clients;
	uint64_t max_conn_per_ip;
	uint64_t max_recv_queue_size;
	uint64_t max_send_queue_size;
	uint64_t socket_timeout_min;
	uint64_t socket_timeout_max;
	int      socket_nodelay;
	uint64_t max_client_msg_size;
	uint64_t max_backend_msg_size;
	uint64_t max_cert_size;
	int      use_rcv_lowat;
	int      so_debug;
	uint64_t rcvbuf;
	uint64_t sndbuf;

	uint64_t **allowed_mdr_domains;
	uint64_t   dbg_delay_to_backend_seconds;
	char     **spec_paths;

	char **backend_argv;
	char  *backend_uid;
	char  *backend_gid;
	char   backend_promises[LINE_MAX];
	char **backend_unveils;
};

int       mdrd_backend_init(struct mdrd_backend *, int, int);
int       mdrd_backend_free(struct mdrd_backend *,
              void(*)(struct mdrd_besession *, void *), void *);
int       mdrd_backend_flush(struct mdrd_backend *);
uint64_t  mdrd_backend_pending(struct mdrd_backend *);
int       mdrd_backend_abort(struct mdrd_backend *);
ptrdiff_t mdrd_recv(struct mdrd_backend *, int);
void      mdrd_besession_set_data(struct mdrd_besession *, void *,
              void(*)(void *));
int       mdrd_purge_all_sessions(struct mdrd_backend *,
              void(*)(struct mdrd_besession *, void *), void *);

int mdrd_unpack_beclose(struct umdr *, uint64_t *);
int mdrd_unpack_bein(struct umdr *, uint64_t *, int *, struct sockaddr *,
        socklen_t *, struct umdr *, X509 **);
int mdrd_unpack_besesserr(struct umdr *, uint64_t *);
int mdrd_unpack_bebackoff(struct umdr *, uint64_t *);
int mdrd_unpack_beresume(struct umdr *, uint64_t *);
int mdrd_beout_error(const struct mdrd_besession *, uint32_t, uint32_t,
        const char *);
int mdrd_beout_ok(const struct mdrd_besession *, uint32_t);
int mdrd_beout_begin(const struct mdrd_besession *, uint32_t, void **,
        uint64_t *);
int mdrd_beout_finish(const struct mdrd_besession *);
int mdrd_beout_abort(const struct mdrd_besession *);
int mdrd_beout_close(const struct mdrd_besession *);

__END_DECLS

#endif
