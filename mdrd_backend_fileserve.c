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
#include <poll.h>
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

X509_STORE_CTX *ctx;
X509_STORE     *store;
int             try_sends = 0;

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
send_error(const struct mdrd_besession *sess, uint32_t beout_flags,
    uint32_t errcode, const char *errdesc)
{
	if (mdrd_beout_error(sess, beout_flags, errcode, errdesc) != MDR_FAIL)
		return;

	xlog_strerror(LOG_ERR, errno, "%s: mdrd_beout_error", __func__);
	exit(1);
}

static void
get(struct mdrd_backend *mdrb)
{
	struct umdr_vec  uv[1];
	struct pmdr_vec  pv[1];
	struct pmdr      pm;
	const char      *fpath;
	struct session  *s = (struct session *)mdrb->session->data;
	struct stat      st;
	void            *msgdst;
	uint64_t         msgdst_sz;

	if (s->op != OP_NONE) {
		send_error(mdrb->session, MDRD_BEOUT_FNONE, MDR_ERR_FAIL,
		    "other operation in progress");
		return;
	}

	if (umdr_unpack(mdrb->msg, mdr_msg_fileserve_get, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_unpack", __func__);
		send_error(mdrb->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		return;
	}
	fpath = uv[0].v.s.bytes;

	s->fd = open(fpath, O_RDONLY);
	if (s->fd == -1) {
		if (errno == ENOENT || errno == EPERM) {
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "no such file");
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: open: %s",
			    __func__, fpath);
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
		}
		return;
	}
	if (flock(s->fd, LOCK_SH|LOCK_NB) == -1) {
		if (errno == EWOULDBLOCK) {
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "file is busy");
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: flock", __func__);
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
		}
		close(s->fd);
		return;
	}
	if (fstat(s->fd, &st) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: fstat", __func__);
		send_error(mdrb->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		close(s->fd);
		return;
	}
	s->fsize = st.st_size;

	if (mdrd_beout_begin(mdrb->session, MDRD_BEOUT_FNONE,
	    &msgdst, &msgdst_sz) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "mdrd_beout_begin");
		exit(1);
	}

	pmdr_init(&pm, msgdst, msgdst_sz, MDR_FNONE);
	pv[0].type = MDR_U64;
	pv[0].v.u64 = st.st_size;
	if (pmdr_pack(&pm, mdr_msg_fileserve_get_ok, pv,
	    PMDRVECLEN(pv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: pmdr_pack", __func__);
		exit(1);
	}

	if (mdrd_beout_finish(mdrb->session) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "mdrd_beout_finish");
		exit(1);
	}

	TAILQ_INSERT_TAIL(&active_gets, s, entry);
	s->linked = 1;
	s->op = OP_GET;
	try_sends = 1;
}

static void
put(struct mdrd_backend *mdrb)
{
	struct umdr_vec  uv[3];
	const char      *fpath;
	uint8_t          fflags;
	int              oflags = O_CREAT|O_WRONLY;
	struct session  *s = (struct session *)mdrb->session->data;

	if (s->op != OP_NONE) {
		send_error(mdrb->session, MDRD_BEOUT_FNONE, MDR_ERR_FAIL,
		    "other operation in progress");
		return;
	}

	if (umdr_unpack(mdrb->msg, mdr_msg_fileserve_put, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_unpack", __func__);
		send_error(mdrb->session, MDRD_BEOUT_FNONE, MDR_ERR_BEFAIL,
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
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "file already exists");
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: open: %s",
			    __func__, fpath);
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
		}
		return;
	}
	if (flock(s->fd, LOCK_EX|LOCK_NB) == -1) {
		if (errno == EWOULDBLOCK) {
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_FAIL, "file is busy");
		} else {
			xlog_strerror(LOG_ERR, errno, "%s: flock", __func__);
			send_error(mdrb->session, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
		}
		close(s->fd);
		return;
	}
	if (ftruncate(s->fd, 0) == -1) {
		xlog_strerror(LOG_ERR, errno, "%s: ftruncate", __func__);
		send_error(mdrb->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		close(s->fd);
		return;
	}
	if (s->fsize == 0) {
		/*
		 * Nothing to upload; the file is already created and
		 * truncated. Our OK completes the PUT and no BYTES
		 * message follows.
		 */
		close(s->fd);
		xlog(LOG_NOTICE, NULL, "%s: upload complete (sz=0)", __func__);
		if (mdrd_beout_ok(mdrb->session, MDRD_BEOUT_FNONE) == -1)
			xlog_strerror(LOG_ERR, errno, "%s: mdrd_beout_ok",
			    __func__);
		return;
	}
	if (mdrd_beout_ok(mdrb->session, MDRD_BEOUT_FNONE) == -1) {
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

static void
do_sends()
{
	struct session  *s, *tmp;
	struct pmdr      pm;
	ssize_t          r;
	void            *msgdst;
	uint64_t         msgdst_sz;
	void            *rdst;
	uint64_t         chunk_sz;

	try_sends = 0;
	TAILQ_FOREACH_SAFE(s, &active_gets, entry, tmp) {
		if (s->backoff)
			continue;

		if (s->fsize == 0) {
			end_get(s);
			xlog(LOG_NOTICE, NULL, "%s: send complete", __func__);
			continue;
		}

		if (mdrd_beout_begin(s->besess, MDRD_BEOUT_FNONE,
		    &msgdst, &msgdst_sz) == MDR_FAIL) {
			if (errno == EBUSY)
				break;
			xlog_strerror(LOG_ERR, errno,
			    "%s: mdrd_beout_begin", __func__);
			exit(1);
		}

		/*
		 * Attempt to pack the MDR now with reserved space in
		 * the buffer. If we do a short read, we can repack but
		 * that shouldn't be common.
		 */
		pmdr_init(&pm, msgdst, msgdst_sz, MDR_FNONE);
		pmdr_pack_begin(&pm, mdr_msg_fileserve_bytes);

		/*
		 * Fit as many 4K blocks in the space left after the
		 * message header and the byte count.
		 */
		chunk_sz = ((pmdr_avail(&pm) - 8) / 4096) * 4096;
		if (chunk_sz == 0)
			chunk_sz = pmdr_avail(&pm) - 8;
		if (pmdr_pack_rsvb_begin(&pm, &rdst, chunk_sz) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: pmdr_pack_rsvb_begin", __func__);
			exit(1);
		}
read_again:
		r = read(s->fd, rdst, MIN(chunk_sz, s->fsize));
		if (r == -1) {
			if (errno == EINTR)
				goto read_again;
			xlog_strerror(LOG_ERR, errno, "%s: read", __func__);
			mdrd_beout_abort(s->besess);
			send_error(s->besess, MDRD_BEOUT_FNONE,
			    MDR_ERR_BEFAIL, "backend failed");
			end_get(s);
			continue;
		}
		if (r == 0) {
			/*
			 * File was definitely truncated, otherwise we
			 * would've read the exact byte amount.
			 */
			mdrd_beout_abort(s->besess);
			xlog(LOG_ERR, NULL, "%s: file truncated while "
			    "sending", __func__);
			send_error(s->besess,
			    MDRD_BEOUT_FNONE, MDR_ERR_BEFAIL,
			    "file truncated while sending");
			end_get(s);
			continue;
		}

		if (pmdr_pack_rsvb_finish(&pm, r) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: pmdr_pack_rsvb_finish", __func__);
			exit(1);
		}

		if (pmdr_pack_finish(&pm) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: pmdr_pack_finish", __func__);
			exit(1);
		}

		if (mdrd_beout_finish(s->besess) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: mdrd_beout_begin", __func__);
			exit(1);
		}

		s->fsize -= r;
		try_sends = 1;

		/*
		 * Put this client back at the end so we are fair with
		 * all clients.
		 */
		TAILQ_REMOVE(&active_gets, s, entry);
		TAILQ_INSERT_TAIL(&active_gets, s, entry);

		/*
		 * Then break since we can't queue more than one message.
		 */
		break;
	}
}

static void
bytes(struct mdrd_backend *mdrb)
{
	struct umdr_vec  uv[1];
	struct session  *s = (struct session *)mdrb->session->data;
	ssize_t          r;
	const uint8_t   *p;
	size_t           rem;

	if (s->op != OP_PUT) {
		send_error(mdrb->session, MDRD_BEOUT_FNONE, MDR_ERR_FAIL,
		    "no put in progress");
		return;
	}

	if (umdr_unpack(mdrb->msg, mdr_msg_fileserve_bytes, uv,
	    UMDRVECLEN(uv)) == MDR_FAIL) {
		xlog_strerror(LOG_ERR, errno, "%s: umdr_unpack", __func__);
		send_error(mdrb->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		goto fail;
	}
	p = uv[0].v.b.bytes;
	rem = uv[0].v.b.sz;

	/*
	 * s->fsize counts the bytes still expected. Refuse anything
	 * beyond what the PUT announced.
	 */
	if (rem > s->fsize) {
		xlog(LOG_ERR, NULL, "%s: client sent %zu bytes, only %" PRIu64
		    " remaining", __func__, rem, s->fsize);
		send_error(mdrb->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_FAIL, "more bytes than announced");
		goto fail;
	}
again:
	r = write(s->fd, p, rem);
	if (r == -1) {
		if (errno == EINTR)
			goto again;
		xlog_strerror(LOG_ERR, errno, "%s: write", __func__);
		send_error(mdrb->session, MDRD_BEOUT_FNONE,
		    MDR_ERR_BEFAIL, "backend failed");
		goto fail;
	} else if (r < rem) {
		p += r;
		rem -= r;
		s->fsize -= r;
		goto again;
	}
	s->fsize -= r;

	if (s->fsize == 0) {
		s->op = OP_NONE;
		xlog(LOG_NOTICE, NULL, "%s: upload complete", __func__);
		close(s->fd);
		if (mdrd_beout_ok(mdrb->session, MDRD_BEOUT_FNONE) == -1) {
			xlog_strerror(LOG_ERR, errno,
			    "%s: mdrd_beout_ok", __func__);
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

	xlog(LOG_NOTICE, NULL, "%s: backing off for session %" PRIu64,
	    __func__, bs->id);
	((struct session *)bs->data)->backoff = 1;
	return 0;
}

static int
resume_cb(struct mdrd_besession *bs)
{
	if (bs == NULL)
		return 0;

	xlog(LOG_NOTICE, NULL, "%s: resuming session %" PRIu64,
	    __func__, bs->id);
	((struct session *)bs->data)->backoff = 0;
	try_sends = 1;
	return 0;
}

static void
process_messages()
{
	int                  r;
	char                 hbuf[NI_MAXHOST], sbuf[NI_MAXSERV];
	X509_NAME           *name;
	char                 subject[LINE_MAX];
	struct mdrd_backend  mdrb;
	struct session      *s;
	int                  timeout_ms = 100;
	struct pollfd        pfds[2];
	int                  nfds;

	if (fcntl(0, F_SETFL, O_NONBLOCK) == -1 ||
	    fcntl(1, F_SETFL, O_NONBLOCK) == -1) {
		xlog_strerror(LOG_ERR, errno, "fcntl");
		exit(1);
	}

	if (mdrd_backend_init(&mdrb, 0, 1) == -1) {
		xlog_strerror(LOG_ERR, errno, "mdrd_backend_init");
		exit(1);
	}

	mdrb.resume_cb = &resume_cb;
	mdrb.backoff_cb = &backoff_cb;

	for (;;) {
		nfds = 0;
		/*
		 * Don't read new requests if we have anything
		 * left in our send buffer, otherwise we won't
		 * be able to issue errors.
		 */
		pfds[nfds].fd = 0;
		pfds[nfds].events = POLLIN;
		pfds[nfds].revents = 0;
		nfds++;
		if (mdrd_backend_pending(&mdrb) || try_sends) {
			pfds[nfds].fd = 1;
			pfds[nfds].events = POLLOUT;
			pfds[nfds].revents = 0;
			nfds++;
		}

		r = poll(pfds, nfds, timeout_ms);
		if (r <= 0) {
			if (r == -1)
				xlog_strerror(LOG_ERR, errno,
				    "%s: poll", __func__);
			continue;
		}

		/*
		 * Drain our buffer before reading. We'll need
		 * the buffer to store possible errors from mdrd_recv().
		 */
		if (nfds > 1) {
			if (!mdrd_backend_pending(&mdrb)) {
				do_sends();
			} else if (mdrd_backend_flush(&mdrb) == MDR_FAIL) {
				if (errno != EAGAIN && errno != EINTR) {
					xlog_strerror(LOG_ERR, errno,
					    "%s: mdrd_backend_flush", __func__);
					exit(1);
				}
				continue;
			}
		}

		/*
		 * We pass a zero timeout ot mdrd_recv() meaning
		 * we handle polling ourselves. This way we can
		 * monitor for the receiver's buffer and only
		 * send if there's buffer space.
		 *
		 * mdrd_recv() will return EAGAIN if either:
		 *   - it didn't get enough bytes to form a full
		 *     incoming message
		 *   - there was pending data to be sent that
		 *     could not be flushed, which is needed
		 *     to make space for possible error responses.
		 */
		if ((r = mdrd_recv(&mdrb, 0)) == MDR_FAIL) {
			if (errno != EAGAIN && errno != EINTR) {
				xlog_strerror(LOG_ERR, errno,
				    "%s: mdrd_recv", __func__);
				break;
			}
			continue;
		}

		if (r == 0) {
			xlog(LOG_NOTICE, NULL, "mdrd closed stdin, exiting");
			break;
		}

		if ((r = getnameinfo((struct sockaddr *)&mdrb.session->peer,
		    mdrb.session->peer_len, hbuf, sizeof(hbuf), sbuf,
		    sizeof(sbuf), NI_NUMERICHOST | NI_NUMERICSERV)) != 0)
			xlog(LOG_ERR, NULL, "getnameinfo: %s", gai_strerror(r));

		xlog(LOG_DEBUG, NULL, "received message for id %" PRIu64
		    ", size=%" PRIu64 ", from %s:%s",
		    mdrb.session->id, umdr_size(mdrb.msg), hbuf, sbuf);

		if (mdrb.session->is_new) {
			xlog(LOG_NOTICE, NULL, "new session for id %" PRIu64,
			    mdrb.session->id);
			if (mdrb.session->cert == NULL) {
				if (mdrd_beout_error(mdrb.session,
				    MDRD_BEOUT_FCLOSE, MDR_ERR_CERTFAIL,
				    "no certificate") == MDR_FAIL) {
					xlog_strerror(LOG_ERR, errno,
					    "mdr_beout_error");
					exit(1);
				}
				continue;
			}

			name = X509_get_subject_name(mdrb.session->cert);
			if (X509_NAME_oneline(name, subject,
			    sizeof(subject)) != NULL) {
				xlog(LOG_NOTICE, NULL,
				    "request from subject %s", subject);
			}

			/* Verify the cert */
			if (!X509_STORE_CTX_init(ctx, store,
			    mdrb.session->cert, NULL)) {
				xlog(LOG_ERR, NULL, "X509_STORE_CTX_init: %s",
				    ERR_error_string(ERR_get_error(), NULL));
				exit(1);
			}

			if ((r = X509_verify_cert(ctx)) <= 0) {
				xlog(LOG_ERR, NULL, "X509_verify_cert: %s",
				    ERR_error_string(ERR_get_error(), NULL));
				if (mdrd_beout_error(mdrb.session,
				    MDRD_BEOUT_FCLOSE, MDR_ERR_CERTFAIL,
				    "verify failed") == MDR_FAIL) {
					xlog_strerror(LOG_ERR, errno,
					    "mdr_beout_error");
					exit(1);
				}
				X509_STORE_CTX_cleanup(ctx);
				continue;
			}
			X509_STORE_CTX_cleanup(ctx);

			s = malloc(sizeof(struct session));
			if (s == NULL) {
				xlog_strerror(LOG_ERR, errno,
				    "%s: malloc", __func__);
				mdrd_beout_error(mdrb.session,
				    MDRD_BEOUT_FCLOSE, MDR_ERR_BEFAIL,
				    "backend failed");
				continue;
			}
			bzero(s, sizeof(struct session));
			mdrd_besession_set_data(mdrb.session, s, free_session);
			s->besess = mdrb.session;
		}

		switch (umdr_dcv(mdrb.msg)) {
		case MDR_DCV_FILESERVE_GET:
			get(&mdrb);
			break;
		case MDR_DCV_FILESERVE_PUT:
			put(&mdrb);
			break;
		case MDR_DCV_FILESERVE_BYTES:
			bytes(&mdrb);
			break;
		default:
			xlog(LOG_ERR, NULL,
			    "%s: message not supported (%" PRIx64 ")",
			    __func__, umdr_dcv(mdrb.msg));
		}
	}

	r = mdrd_backend_free(&mdrb, NULL, NULL);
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
