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

/* Backend response flags */
#define MDRD_BEOUT_FNONE  0x00000000
#define MDRD_BEOUT_FCLOSE 0x00000001  /* Client connection should be closed */

__BEGIN_DECLS

struct mdrd_besession;

struct mdrd_recvhdl
{
	/*
	 * User-provided fields
	 */
	void                  *buf;
	size_t                 bufsz;
	int                    (*close_cb)(struct mdrd_besession *);
	int                    (*session_err_cb)(struct mdrd_besession *);
	int                    (*backoff_cb)(struct mdrd_besession *);
	int                    (*resume_cb)(struct mdrd_besession *);

	/*
	 * We need the umdr_vec here so the message doesn't
	 * go out of scope.
	 *
	 * We gave 6 items in the umdr_vec for a mdrd_bein
	 * message. 'offset' is used to track how many bytes
	 * we've received so far for our message and where to
	 * pick up on the next iteration.
	 */
	struct umdr_vec        uv[6];
	size_t                 offset;

	/* Read fields */
	struct umdr           *msg;
	struct mdrd_besession *session;
};

struct mdrd_besession
{
	uint64_t                     id;
	int                          fd;
	int                          is_new;
	X509                        *cert;
	struct sockaddr_in6          peer;
	socklen_t                    peer_len;
	void                        *data;
	void                         (*free_data)(void *);
	struct timespec              last_seen;
	int                          must_free;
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
	uint64_t max_queued_bytes;
	uint64_t socket_timeout_min;
	uint64_t socket_timeout_max;
	uint64_t max_payload_size;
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

ptrdiff_t mdrd_recv(struct mdrd_recvhdl *, int);
void      mdrd_besession_set_data(struct mdrd_besession *, void *,
              void(*)(void *));
int       mdrd_purge_sessions_cb(struct mdrd_recvhdl *, time_t,
              void(*)(struct mdrd_besession *, void *), void *);
int       mdrd_purge_all_sessions(struct mdrd_recvhdl *,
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
int mdrd_beout(const struct mdrd_besession *, uint32_t, const struct pmdr *);

__END_DECLS

#endif
