/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/param.h>
#include <openssl/err.h>
#include <openssl/x509.h>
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

/*
 * A simple mdrd echo backend; it echoes back the nested mdr that's
 * contained inside the backend incoming message.
 *
 * If the client did not have a cert, it will return a CERTFAIL error.
 */

X509_STORE_CTX *ctx;
X509_STORE     *store;

static void
usage()
{
	fprintf(stderr, "Usage: mdrd_backend_echo [-r <registry>] "
	    "<CA file> <CRL file>\n");
	exit(1);
}

static void
process_messages()
{
	int                  r;
	char                 hbuf[NI_MAXHOST], sbuf[NI_MAXSERV];
	X509_NAME           *name;
	char                 subject[LINE_MAX];
	struct mdrd_backend  mdrb;
	void                *msgdst;
	uint64_t             dstsz;

	/*
	 * mdrd_recv() will populate mdrb.msg and mdrb.session. It uses
	 * its own buffer to store the data read from the incoming pipe. The
	 * buffer is reused on every call meaning mdrb.msg is invalidated on
	 * each mdrd_recv() invocation and should be copied if we wish to
	 * access it later, or if mdrb goes out of scope.
	 *
	 * mdrb.session will also be reset to another session on the next
	 * call to mdrd_recv().
	 *
	 * The fd passed to mdrd_backed_init() can be blocking or non-blocking.
	 * If blocking, mdrd_recv() will block until either:
	 * 
	 *   - the timeout (ms) is reached, in which case MDR_FAIL will be
	 *     returned and errno will be set to ETIMEDOUT
	 *   - the fd is closed, which will cause mdrd_recv() to return 0
	 *   - a complete message is available; the return value will be
	 *     the message size.
	 *
	 * mdrb.session contains a few useful fields, such as:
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
	if (mdrd_backend_init(&mdrb, 0, 1) == -1) {
		xlog_strerror(LOG_ERR, errno, "mdrd_backend_init");
		exit(1);
	}

	for (;;) {
		if ((r = mdrd_recv(&mdrb, 5000)) == MDR_FAIL) {
			if (errno == ETIMEDOUT) {
				xlog(LOG_NOTICE, NULL, "no message received, "
				    "performing routine tasks...");
				continue;
			}

			/* Any other error */
			xlog_strerror(LOG_ERR, errno, "mdrd_recv");
			exit(1);
		}

		if (r == 0) {
			xlog(LOG_NOTICE, NULL, "mdrd closed stdin, exiting");
			break;
		}

		if ((r = getnameinfo((struct sockaddr *)&mdrb.session->peer,
		    mdrb.session->peer_len, hbuf, sizeof(hbuf), sbuf,
		    sizeof(sbuf), NI_NUMERICHOST | NI_NUMERICSERV)) != 0)
			xlog(LOG_ERR, NULL, "getnameinfo: %s", gai_strerror(r));

		xlog(LOG_NOTICE, NULL, "received message for id %" PRIu64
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
					    "mdrd_beout_error");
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
				    "verify failed") == MDR_FAIL)
					xlog_strerror(LOG_ERR, errno,
					    "mdr_beout_error");
				X509_STORE_CTX_cleanup(ctx);
				continue;
			}
			X509_STORE_CTX_cleanup(ctx);
		}

		if (mdrd_beout_begin(mdrb.session, MDRD_BEOUT_FNONE,
		    &msgdst, &dstsz) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno, "mdrd_beout_begin");
			continue;
		}
		if (umdr_size(mdrb.msg) > dstsz) {
			if (mdrd_beout_error(mdrb.session,
			    MDRD_BEOUT_FCLOSE, MDR_ERR_SZEX,
			    "reply cannot fit in buffer") == MDR_FAIL) {
				xlog_strerror(LOG_ERR, errno,
				    "mdr_beout_error");
				exit(1);
			}
			continue;
		}
		memcpy(msgdst, umdr_buf(mdrb.msg), umdr_size(mdrb.msg));
		if (mdrd_beout_finish(mdrb.session) == MDR_FAIL) {
			xlog_strerror(LOG_ERR, errno, "mdrd_beout_finish");
			exit(1);
		}
	}

	r = mdrd_backend_free(&mdrb, NULL, NULL);
	xlog(LOG_NOTICE, NULL, "ending recv loop, purging %d sessions", r);
}

static void
errfn(const char *s)
{
	xlog(LOG_ERR, NULL, "failed to load the mdr spec registry: %s", s);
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

	xlog_init2("mdrd_backend_echo", LOG_USER, NULL, NULL, 1);

	if (mdr_load_specs((nspecs > 0) ? specs : NULL, errfn) == MDR_FAIL)
		exit(1);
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

	process_messages();
	X509_STORE_CTX_free(ctx);
	X509_STORE_free(store);
	mdr_clear_specs();
	return 0;
}
