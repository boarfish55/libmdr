/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/file.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <fcntl.h>
#include <stdio.h>
#include <err.h>
#include <errno.h>
#include <inttypes.h>
#include <netdb.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <mdr/mdr.h>
#include <mdr/mdrd.h>
#include <mdr/util.h>
#include <mdr/xlog.h>

#define PROGRAM "mdrd_backend_fileserve"

/*
 * A simple mdrd echo backend; it echoes back the nested mdr that's
 * contained inside the backend incoming message.
 *
 * If the client did not have a cert, it will return a CERTFAIL error.
 */

X509_STORE_CTX      *ctx;
X509_STORE          *store;

enum op_type {
	OP_NONE = 0,
	OP_PUT,
	OP_GET
};

struct session {
	struct mdrd_besession *besess;
	enum op_type           op;
	int                    fd;
	uint64_t               fsize;
	int                    backoff;
	int                    linked;
	TAILQ_ENTRY(session)   entry;
};

TAILQ_HEAD(session_list, session) active_gets =
    TAILQ_HEAD_INITIALIZER(active_gets);

static void
free_session(void *data)
{
	struct session *s = (struct session *)data;
	/*
	 * A session still linked here died mid-transfer (client gone, or
	 * teardown): its fd is still open. Close it and unlink.
	 */
	if (s->linked) {
		close(s->fd);
		TAILQ_REMOVE(&active_gets, s, entry);
	}
	free(data);
}

static void
usage()
{
	fprintf(stderr, "Usage: " PROGRAM " [-r <registry>] "
	    "<CA file> <CRL file>\n");
	exit(1);
}

static void
get(struct mdrd_recvhdl *mrh)
{
	struct umdr_vec  uv[1];
	struct pmdr_vec  pv[1];
	struct pmdr      pm;
	char             pbuf[mdr_spec_base_sz(mdr_msg_fileserve_get_ok, 0)];
	const char      *fpath;
	struct session  *s = (struct session *)mrh->session->data;
	struct stat      st;

	if (s->op != OP_NONE) {
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE, MDR_ERR_FAIL,
		    "other operation in progress");
		return;
	}

	if (umdr_unpack(mrh->msg, mdr_msg_fileserve_get, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_unpack", __func__);
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE, MDR_ERR_BEFAIL,
		    "backend failed");
		return;
	}
	fpath = uv[0].v.s.bytes;

	s->fd = open(fpath, O_RDONLY);
	if (s->fd == -1) {
		if (errno == ENOENT || errno == EPERM) {
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "no such file");
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: open: %s",
			    __func__, fpath);
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
		}
		return;
	}
	if (flock(s->fd, LOCK_EX|LOCK_NB) == -1) {
		if (errno == EWOULDBLOCK) {
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "file is busy");
			close(s->fd);
			return;
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: flock", __func__);
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
			close(s->fd);
			return;
		}
	}
	if (fstat(s->fd, &st) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: fstat", __func__);
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		close(s->fd);
		return;
	}
	s->fsize = st.st_size;

	pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
	pv[0].type = MDR_U64;
	pv[0].v.u64 = st.st_size;
	if (pmdr_pack(&pm, mdr_msg_fileserve_get_ok, pv,
	    PMDRVECLEN(pv)) == MDR_FAIL)
		err(1, "pmdr_pack");
	if (mdrd_beout(mrh->session, MDRD_BEOUT_FNONE, &pm) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: mdrd_beout", __func__);
		close(s->fd);
		return;
	}
	TAILQ_INSERT_TAIL(&active_gets, s, entry);
	s->linked = 1;
	s->op = OP_GET;
}

static void
put(struct mdrd_recvhdl *mrh)
{
	struct umdr_vec  uv[3];
	const char      *fpath;
	uint8_t          fflags;
	int              oflags = O_CREAT|O_WRONLY|O_TRUNC;
	struct session  *s = (struct session *)mrh->session->data;

	if (s->op != OP_NONE) {
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE, MDR_ERR_FAIL,
		    "other operation in progress");
		return;
	}

	if (umdr_unpack(mrh->msg, mdr_msg_fileserve_put, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_unpack", __func__);
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE, MDR_ERR_BEFAIL,
		    "backend failed");
		return;
	}
	fpath = uv[0].v.s.bytes;
	s->fsize = uv[1].v.u64;
	fflags = uv[2].v.u8;

	if (!(fflags & MDR_FILESERVE_PUT_OVERWRITE))
		oflags |= O_EXCL;
	s->fd = open(fpath, oflags, 0666);
	if (s->fd == -1) {
		if (errno == EEXIST) {
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "file already exists");
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: open: %s",
			    __func__, fpath);
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
		}
		return;
	}
	if (flock(s->fd, LOCK_EX|LOCK_NB) == -1) {
		if (errno == EWOULDBLOCK) {
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "file is busy");
			close(s->fd);
			return;
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: flock", __func__);
			mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
			close(s->fd);
			return;
		}
	}
	if (mdrd_beout_ok(mrh->session, MDRD_BEOUT_FNONE) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: mdrd_beout_ok", __func__);
		close(s->fd);
		return;
	}
	s->op = OP_PUT;
}

static void
end_get(struct session *s)
{
	close(s->fd);
	s->linked = 0;
	s->op = OP_NONE;
	TAILQ_REMOVE(&active_gets, s, entry);
}

static int
do_sends()
{
	struct session  *s, *tmp;
	struct pmdr      pm;
	struct pmdr_vec  pv[1];
	ssize_t          r;
	char             buf[12288];
	char             pbuf[mdr_spec_base_sz(mdr_msg_fileserve_bytes, 12288)];
	int              more = 0;

	TAILQ_FOREACH_SAFE(s, &active_gets, entry, tmp) {
		if (s->backoff)
			continue;
again:
		r = read(s->fd, buf, MIN(sizeof(buf), s->fsize));
		if (r == -1) {
			if (errno == EINTR)
				goto again;
			xlog_strerror(LOG_ERR, errno, "%s: read", __func__);
			mdrd_beout_error(s->besess, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
			end_get(s);
			continue;
		}
		if (r == 0) {
			if (s->fsize > 0) {
				xlog(LOG_ERR, NULL, "%s: file truncated while "
				    "sending", __func__);
				mdrd_beout_error(s->besess, MDRD_BEOUT_FNONE,
				    MDR_ERR_BEFAIL,
				    "file truncated while sending");
			}
			end_get(s);
			xlog(LOG_NOTICE, NULL, "%s: send complete", __func__);
			continue;
		}

		pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
		pv[0].type = MDR_B;
		pv[0].v.b.bytes = buf;
		pv[0].v.b.sz = r;
		if (pmdr_pack(&pm, mdr_msg_fileserve_bytes, pv,
		    PMDRVECLEN(pv)) == MDR_FAIL)
			err(1, "pmdr_pack");

		if (mdrd_beout(s->besess, MDRD_BEOUT_FNONE, &pm) == -1) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: mdrd_beout", __func__);
			end_get(s);
			continue;
		}
		s->fsize -= r;
		more = 1;
	}
	return more;
}

static void
bytes(struct mdrd_recvhdl *mrh)
{
	struct umdr_vec  uv[1];
	struct session  *s = (struct session *)mrh->session->data;
	ssize_t          r;
	const uint8_t   *p;
	size_t           rem;
	off_t            offset;

	if (s->op != OP_PUT) {
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE, MDR_ERR_FAIL,
		    "no put in progress");
		return;
	}

	if (umdr_unpack(mrh->msg, mdr_msg_fileserve_bytes, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_unpack", __func__);
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE, MDR_ERR_BEFAIL,
		    "backend failed");
		goto fail;
	}
	p = uv[0].v.b.bytes;
	rem = uv[0].v.b.sz;
again:
	r = write(s->fd, p, rem);
	if (r == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: write", __func__);
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		goto fail;
	} else if (r < rem) {
		p += r;
		rem -= r;
		goto again;
	}

	if ((offset = lseek(s->fd, 0, SEEK_CUR)) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: lseek", __func__);
		mdrd_beout_error(mrh->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		goto fail;
	}

	if (offset >= s->fsize) {
		s->op = OP_NONE;
		xlog(LOG_NOTICE, NULL, "%s: upload complete (sz=%" PRIu64 ")",
		    __func__, s->fsize);
		close(s->fd);
		if (mdrd_beout_ok(mrh->session, MDRD_BEOUT_FNONE) == -1) {
			xlog_strerror(LOG_ERR, errno, "%s: mdrd_beout_ok", __func__);
			return;
		}
	}
	return;
fail:
	s->op = OP_NONE;
	close(s->fd);
}

static int
backoff_cb(struct mdrd_besession *bs)
{
	if (bs == NULL)
		return 0;

	((struct session *)bs->data)->backoff = 1;
	return 0;
}

static int
resume_cb(struct mdrd_besession *bs)
{
	if (bs == NULL)
		return 0;

	((struct session *)bs->data)->backoff = 0;
	return 0;
}

static void
process_messages()
{
	int                  r;
	char                 hbuf[NI_MAXHOST], sbuf[NI_MAXSERV];
	X509_NAME           *name;
	char                 subject[LINE_MAX];
	struct mdrd_recvhdl  mrh;
	struct session      *s;
	int                  timeout_ms = 100;
	char                 buf[mdr_spec_base_sz(mdr_msg_mdrd_bein,
	    16384    /* Max payload size */
	    + 4096   /* Max cert size */
	    + sizeof(struct sockaddr_in6))];

	/*
	 * mdrd_recv() will populate mrh->msg and mrh->session. It uses
	 * the supplied buffer to store the data read from STDIN. The buffer
	 * will be reused on the next call of mdrd_recv(), which means
	 * mrh->msg will no longer be valid. It should be copied if we wish
	 * to access it later, or if mrh goes out of scope.
	 *
	 * mrh->session will also be reset to another session on the next
	 * call to mdrd_recv().
	 *
	 * The supplied buffer should be large enough to hold the maximum
	 * payload size we're willing to accept, plus the maximum X509 cert
	 * size we allow, plus the BEIN headers. See above for a helper to
	 * allocate.
	 *
	 * mdrd_recv() will block on STDIN until either:
	 * 
	 *   - the timeout (ms) is reached, in which case MDR_FAIL will be
	 *     returned and errno will be set to ETIMEDOUT
	 *   - STDIN is closed, which will cause mdrd_recv() to return 0
	 *   - a complete message is available; the return value will be
	 *     the message size.
	 *
	 * mrh->session contains a few useful fields, such as:
	 *   - id: the unique ID (unique per mdrd instance) of the client
	 *         session; In theory, it could wrap around as this is a
	 *         uint64_t.
	 *   - is_new: will be set to 1 when this is the first message we've
	 *             received from this client. Useful if we wish to do things
	 *             like certificate validation only once instead of every
	 *             message.
	 *   - cert: an X509 pointer for the client session's cert
	 *   - peer: a sockaddr_in6 (or sockaddr_in) with the client's address
	 *   - peer_len: the length of the peer structure
	 */
	bzero(&mrh, sizeof(mrh));
	mrh.buf = buf;
	mrh.bufsz = sizeof(buf);
	mrh.backoff_cb = &backoff_cb;
	mrh.resume_cb = &resume_cb;
	for (;;) {
		if ((r = mdrd_recv(&mrh, timeout_ms)) == MDR_FAIL) {
			if (errno == ETIMEDOUT) {
				if (do_sends())
					timeout_ms = 0;
				else
					timeout_ms = 100;
				continue;
			}

			/* Any other error */
			xlog_strerror(LOG_ERR, errno,
			    "%s: mdrd_recv", __func__);
			continue;
		}

		if (r == 0) {
			xlog(LOG_NOTICE, NULL, "mdrd closed stdin, exiting");
			break;
		}

		if (do_sends())
			timeout_ms = 0;
		else
			timeout_ms = 100;

		if ((r = getnameinfo((struct sockaddr *)&mrh.session->peer,
		    mrh.session->peer_len, hbuf, sizeof(hbuf), sbuf,
		    sizeof(sbuf), NI_NUMERICHOST | NI_NUMERICSERV)) != 0)
			xlog(LOG_ERR, NULL, "getnameinfo: %s", gai_strerror(r));

		xlog(LOG_DEBUG, NULL, "received message for id %" PRIu64
		    ", size=%" PRIu64 ", from %s:%s",
		    mrh.session->id, umdr_size(mrh.msg), hbuf, sbuf);

		if (mrh.session->is_new) {
			xlog(LOG_NOTICE, NULL, "new session for id %" PRIu64,
			    mrh.session->id);
			if (mrh.session->cert == NULL) {
				if (mdrd_beout_error(mrh.session,
				    MDRD_BEOUT_FCLOSE, MDR_ERR_CERTFAIL,
				    "no certificate") == MDR_FAIL) {
					xlog_strerror(LOG_ERR, errno,
					    "mdr_beout_error");
					exit(1);
				}
				continue;
			}

			name = X509_get_subject_name(mrh.session->cert);
			if (X509_NAME_oneline(name, subject,
			    sizeof(subject)) != NULL) {
				xlog(LOG_NOTICE, NULL,
				    "request from subject %s", subject);
			}

			/* Verify the cert */
			if (!X509_STORE_CTX_init(ctx, store,
			    mrh.session->cert, NULL)) {
				xlog(LOG_ERR, NULL, "X509_STORE_CTX_init: %s",
				    ERR_error_string(ERR_get_error(), NULL));
				exit(1);
			}

			if ((r = X509_verify_cert(ctx)) <= 0) {
				xlog(LOG_ERR, NULL, "X509_verify_cert: %s",
				    ERR_error_string(ERR_get_error(), NULL));
				if (mdrd_beout_error(mrh.session,
				    MDRD_BEOUT_FCLOSE, MDR_ERR_CERTFAIL,
				    "verify failed") == MDR_FAIL) {
					xlog_strerror(LOG_ERR, errno,
					    "mdr_beout_error");
					exit(1);
				}
				exit(1);
			}
			X509_STORE_CTX_cleanup(ctx);

			s = malloc(sizeof(struct session));
			if (s == NULL) {
				xlog_strerror(LOG_ERR, errno,
				    "%s: malloc", __func__);
				mdrd_beout_error(mrh.session,
				    MDRD_BEOUT_FCLOSE, MDR_ERR_BEFAIL,
				    "backend failed");
				continue;
			}
			bzero(s, sizeof(struct session));
			mdrd_besession_set_data(mrh.session, s, free_session);
			s->besess = mrh.session;
		}

		switch (umdr_dcv(mrh.msg)) {
		case MDR_DCV_FILESERVE_GET:
			get(&mrh);
			break;
		case MDR_DCV_FILESERVE_PUT:
			put(&mrh);
			break;
		case MDR_DCV_FILESERVE_BYTES:
			bytes(&mrh);
			break;
		default:
			xlog(LOG_ERR, NULL, "%s: message not supported (%" PRIx64 ")",
			    __func__, umdr_dcv(mrh.msg));
		}
	}

	r = mdrd_purge_all_sessions(&mrh, NULL, NULL);
	xlog(LOG_NOTICE, NULL, "ending recv loop, purging %d sessions", r);
}

int
main(int argc, char **argv)
{
	struct sigaction  act;
	X509_LOOKUP      *lookup;
	int               c, nspecs = 0;
	char            **specs;

	if ((specs = calloc(argc + 1, sizeof(char *))) == NULL)
		err(1, "calloc");

	while ((c = getopt(argc, argv, "r:")) != -1) {
		switch (c) {
		case 'r':
			specs[nspecs++] = optarg;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;

	if (argc < 2)
		usage();

	/*
	 * We're disabling TERM/INT because we instead rely on
	 * STDIN to close to end our loop.
	 */
	sigemptyset(&act.sa_mask);
	act.sa_flags = 0;
	act.sa_handler = SIG_IGN;
	if (sigaction(SIGINT, &act, NULL) == -1 ||
	    sigaction(SIGTERM, &act, NULL) == -1)
		return -1;

	xlog_init2(PROGRAM, LOG_USER, NULL, NULL, 1);

	if (mdr_load_specs((nspecs > 0) ? specs : NULL, NULL) == MDR_FAIL)
		errx(1, "failed to load the mdr spec registry");
	free(specs);

	if ((ctx = X509_STORE_CTX_new()) == NULL) {
		xlog(LOG_ERR, NULL, "X509_STORE_CTX_init: %s",
		    ERR_error_string(ERR_get_error(), NULL));
		exit(1);
	}

	if ((store = X509_STORE_new()) == NULL) {
		xlog(LOG_ERR, NULL, "X509_STORE_new: %s",
		    ERR_error_string(ERR_get_error(), NULL));
		exit(1);
	}

	if ((lookup = X509_STORE_add_lookup(store,
	    X509_LOOKUP_file())) == NULL) {
		xlog(LOG_ERR, NULL, "X509_STORE_add_lookup: %s",
		    ERR_error_string(ERR_get_error(), NULL));
		exit(1);
	}

	if (!X509_load_cert_file(lookup, argv[0],
	    X509_FILETYPE_PEM)) {
		xlog(LOG_ERR, NULL, "X509_load_cert_file: %s",
		    ERR_error_string(ERR_get_error(), NULL));
		exit(1);
	}

	if (!X509_load_crl_file(lookup, argv[1], X509_FILETYPE_PEM)) {
		xlog(LOG_ERR, NULL, "X509_load_crl_file: %s",
		    ERR_error_string(ERR_get_error(), NULL));
		exit(1);
	}

	umask(022);
	process_messages();
	X509_STORE_CTX_free(ctx);
	X509_STORE_free(store);
	mdr_clear_specs();
	return 0;
}
