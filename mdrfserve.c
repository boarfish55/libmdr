/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <ctype.h>
#include <err.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <mdr/mdr.h>
#include <mdr/mdrd.h>

#define PROGRAM "mdrfserve"

/*
 * mdrd rejects client messages larger than its max_client_msg_size and
 * never sends anything larger than max_backend_msg_size, both counting
 * the MDR header. We assume the server runs with the defaults.
 */
#define MAX_SEND_MSG_SIZE MDRD_MAX_CLIENT_MSG_SIZE_DEFAULT
#define MAX_RECV_MSG_SIZE MDRD_MAX_BACKEND_MSG_SIZE_DEFAULT

int insecure = 0;
int overwrite = 0;
int rcvbuf = 0;
int get_delay = 0;

static void
usage()
{
	printf(PROGRAM ": [-hi] "
	    "[-B <rcvbuf>] [-r <registry>] "
	    "[-k <key> -c <cert> -C <capath>] "
	    "<src> <dst>\n"
	    "\n"
	    "  -r           spec file or directory to load instead of "
	    "the default;\n"
	    "               repeat to load several, in lexicographic "
	    "order\n");
}

/*
 * Print elapsed time, size and throughput for a finished transfer.
 */
static void
print_status(const struct timespec *start, uint64_t bytes)
{
	struct timespec now;
	double          secs;

	clock_gettime(CLOCK_MONOTONIC, &now);
	secs = (double)(now.tv_sec - start->tv_sec) +
	    (double)(now.tv_nsec - start->tv_nsec) / 1e9;
	fprintf(stderr, "%" PRIu64 " bytes in %.3fs (%.0f bytes/s)\n",
	    bytes, secs, (secs > 0) ? bytes / secs : 0);
}

static void
ssl_err()
{
	fprintf(stderr, "ssl_err:\n");
	ERR_print_errors_fp(stderr);
	exit(1);
}

static int
msend(BIO *b, struct pmdr *pm)
{
	int r;

	if ((r = BIO_write(b, pmdr_buf(pm), pmdr_size(pm))) == -1)
		ssl_err();
	else if (r < pmdr_size(pm))
		errx(1, "short write");

	return r;
}

static int
mrecv(BIO *b, char *buf, size_t buf_sz)
{
	int r;

	errno = 0;
        if ((r = mdr_buf_from_BIO(b, buf, buf_sz)) < 1)
		ssl_err();
	return r;
}

static void
get(BIO *b, const char *src, const char *dst)
{
	int              fd, r;
	struct pmdr      pm;
	struct pmdr_vec  pv[1];
	char             pbuf[MAX_SEND_MSG_SIZE];
	struct umdr      um;
	struct umdr_vec  uv[3];
	char             ubuf[MAX_RECV_MSG_SIZE];
	off_t            fsize;
	off_t            offset;
	struct timespec  ts = { get_delay / 1000, (get_delay % 1000) * 1000000};
	struct timespec  start;

	fd = open(dst, O_CREAT|O_WRONLY|O_TRUNC, 0666);
	if (fd == -1)
		err(1, "open");

	pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
	pv[0].type = MDR_S;
	pv[0].v.s = src;
	if (pmdr_pack(&pm, mdr_msg_fileserve_get, pv, PMDRVECLEN(pv))
	    == MDR_FAIL)
		err(1, "pmdr_pack");
	msend(b, &pm);

	r = mrecv(b, ubuf, sizeof(ubuf));
	if (umdr_init(&um, ubuf, r, MDR_FNONE) == MDR_FAIL)
		err(1, "umdr_init");

	switch (umdr_dcv(&um)) {
	case MDR_DCV_FILESERVE_GET_OK:
		break;
	case MDR_DCV_MDR_ERROR:
		if (umdr_unpack(&um, mdr_msg_error,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL)
			err(1, "umdr_unpack");
		errx(1, "%s: %s", __func__, uv[1].v.s.bytes);
	default:
		errx(1, "%s: unknown message", __func__);
	}

	if (umdr_unpack(&um, mdr_msg_fileserve_get_ok,
	    uv, UMDRVECLEN(uv)) == MDR_FAIL)
		err(1, "umdr_unpack");
	fsize = uv[0].v.u64;

	if (get_delay > 0)
		nanosleep(&ts, NULL);

	clock_gettime(CLOCK_MONOTONIC, &start);
	for (offset = 0; offset < fsize; offset += r) {
		r = mrecv(b, ubuf, sizeof(ubuf));
		if (umdr_init(&um, ubuf, r, MDR_FNONE) == MDR_FAIL)
			err(1, "umdr_init");

		switch (umdr_dcv(&um)) {
		case MDR_DCV_FILESERVE_BYTES:
			break;
		case MDR_DCV_MDR_ERROR:
			if (umdr_unpack(&um, mdr_msg_error,
			    uv, UMDRVECLEN(uv)) == MDR_FAIL)
				err(1, "umdr_unpack");
			errx(1, "%s: %s", __func__, uv[1].v.s.bytes);
		default:
			errx(1, "%s: unknown message", __func__);
		}

		if (umdr_unpack(&um, mdr_msg_fileserve_bytes,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL)
			err(1, "umdr_unpack");
again:
		r = write(fd, uv[0].v.b.bytes, uv[0].v.b.sz);
		if (r == -1) {
			if (errno == EINTR)
				goto again;
			err(1, "write");
		}
	}
	print_status(&start, offset);

	close(fd);
}

static void
put(BIO *b, const char *src, const char *dst)
{
	int              fd, r;
	struct pmdr      pm;
	struct pmdr_vec  pv[3];
	char             pbuf[MAX_SEND_MSG_SIZE];
	struct umdr      um;
	struct umdr_vec  uv[3];
	char             ubuf[MAX_RECV_MSG_SIZE];
	void            *rdst;
	uint64_t         chunk_sz;
	struct stat      st;
	off_t            offset;
	struct timespec  start;

	fd = open(src, O_RDONLY);
	if (fd == -1)
		err(1, "open");
	if (fstat(fd, &st) == -1)
		err(1, "fstat");

	pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
	pv[0].type = MDR_S;
	pv[0].v.s = dst;
	pv[1].type = MDR_U64;
	pv[1].v.u64 = st.st_size;
	pv[2].type = MDR_U8;
	pv[2].v.u8 = (overwrite) ? MDR_FILESERVE_PUT_OVERWRITE : 0;
	if (pmdr_pack(&pm, mdr_msg_fileserve_put, pv, PMDRVECLEN(pv))
	    == MDR_FAIL)
		err(1, "pmdr_pack");
	msend(b, &pm);

	r = mrecv(b, ubuf, sizeof(ubuf));
	if (umdr_init(&um, ubuf, r, MDR_FNONE) == MDR_FAIL)
		err(1, "umdr_init");
	switch (umdr_dcv(&um)) {
	case MDR_DCV_MDR_OK:
		break;
	case MDR_DCV_MDR_ERROR:
		if (umdr_unpack(&um, mdr_msg_error,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL)
			err(1, "umdr_unpack");
		errx(1, "%s: %s", __func__, uv[1].v.s.bytes);
	default:
		errx(1, "%s: unknown message", __func__);
	}

	clock_gettime(CLOCK_MONOTONIC, &start);

	/* For an empty file, the server's first OK completes the PUT. */
	if (st.st_size == 0) {
		print_status(&start, 0);
		close(fd);
		return;
	}

	for (offset = 0; offset < st.st_size; offset += r) {
		/*
		 * Read straight into the reserved bytes field, using
		 * whatever room is left after the header and the
		 * 8-byte length prefix.
		 */
		pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
		if (pmdr_pack_begin(&pm, mdr_msg_fileserve_bytes) == MDR_FAIL)
			err(1, "pmdr_pack_begin");
		chunk_sz = MIN(pmdr_avail(&pm) - sizeof(uint64_t),
		    (uint64_t)(st.st_size - offset));
		if (pmdr_pack_rsvb_begin(&pm, &rdst, chunk_sz) == MDR_FAIL)
			err(1, "pmdr_pack_rsvb_begin");
read_again:
		r = read(fd, rdst, chunk_sz);
		if (r == -1) {
			if (errno == EINTR)
				goto read_again;
			err(1, "read");
		}
		if (r == 0)
			break;
		if (pmdr_pack_rsvb_finish(&pm, r) == MDR_FAIL)
			err(1, "pmdr_pack_rsvb_finish");
		if (pmdr_pack_finish(&pm) == MDR_FAIL)
			err(1, "pmdr_pack_finish");
		msend(b, &pm);
	}
	if (offset < st.st_size)
		errx(1, "EOF before reaching initial file size");

	r = mrecv(b, ubuf, sizeof(ubuf));
	if (umdr_init(&um, ubuf, r, MDR_FNONE) == MDR_FAIL)
		err(1, "umdr_init");
	switch (umdr_dcv(&um)) {
	case MDR_DCV_MDR_OK:
		break;
	case MDR_DCV_MDR_ERROR:
		if (umdr_unpack(&um, mdr_msg_error,
		    uv, UMDRVECLEN(uv)) == MDR_FAIL)
			err(1, "umdr_unpack");
		errx(1, "%s: %s", __func__, uv[1].v.s.bytes);
	default:
		errx(1, "%s: unknown message", __func__);
	}
	print_status(&start, offset);

	close(fd);
}

static void
do_tls(int op_put, const char *host, uint16_t port, const char *src,
    const char *dst, const char *key_path, const char *crt_path,
    const char *ca_path)
{
	SSL_CTX *ctx;
	BIO     *b;
	SSL     *ssl;
	char     target[NI_MAXHOST + NI_MAXSERV];
	int      fd;
	int      nodelay = 1;

	if ((ctx = SSL_CTX_new(TLS_client_method())) == NULL)
		ssl_err();

	if (insecure)
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	else
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

	if (ca_path == NULL && !SSL_CTX_set_default_verify_paths(ctx))
		ssl_err();
	else if (ca_path != NULL &&
	    !SSL_CTX_load_verify_locations(ctx, ca_path, NULL))
		ssl_err();

	if (key_path != NULL && crt_path != NULL) {
		if (SSL_CTX_use_PrivateKey_file(ctx, key_path,
		    SSL_FILETYPE_PEM) != 1)
			ssl_err();
		if (SSL_CTX_use_certificate_file(ctx, crt_path,
		    SSL_FILETYPE_PEM) != 1)
			ssl_err();
	}

	if ((b = BIO_new_ssl_connect(ctx)) == NULL)
		ssl_err();

	BIO_get_ssl(b, &ssl);
	if (ssl == NULL)
		ssl_err();

	// TODO: eventually add X509_VERIFY_PARAM_set1_ip_asc for IP-literal
	// targets
	if (!SSL_set1_host(ssl, host))
		ssl_err();
	if (!SSL_set_tlsext_host_name(ssl, host))
		ssl_err();

	SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);

	snprintf(target, sizeof(target), "%s:%u", host, port);
	BIO_set_conn_hostname(b, target);

	if (BIO_do_connect(b) <= 0)
		ssl_err();

	fd = BIO_get_fd(b, NULL);

	/*
	 * Each message is written as whole TLS records; don't let Nagle
	 * hold back the tail of a message while waiting on a delayed ACK.
	 */
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
	    &nodelay, sizeof(nodelay)) == -1)
		err(1, "setsockopt");

	if (rcvbuf > 0) {
		if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF,
		    &rcvbuf, sizeof(rcvbuf)) == -1)
			err(1, "setsockopt");
	}

	if (BIO_do_handshake(b) <= 0)
		ssl_err();

	if (op_put) {
		put(b, src, dst);
	} else {
		get(b, src, dst);
	}

	BIO_free_all(b);
	SSL_CTX_free(ctx);
}

int
main(int argc, char **argv)
{
	int            opt;
	char          *p;
	const char    *key_path = NULL;
	const char    *crt_path = NULL;
	const char    *ca_path = NULL;
	char           host[NI_MAXHOST + NI_MAXSERV];
	int            op_put;
	uint16_t       port = 9792;
	char         **specs;
	int            nspecs = 0;

	if ((specs = calloc(argc + 1, sizeof(char *))) == NULL)
		err(1, "calloc");

	while ((opt = getopt(argc, argv, "hk:c:C:B:ip:oD:r:")) != -1) {
		switch (opt) {
		case 'h':
			usage();
			exit(0);
		case 'r':
			specs[nspecs++] = optarg;
			break;
		case 'k':
			key_path = optarg;
			break;
		case 'c':
			crt_path = optarg;
			break;
		case 'C':
			ca_path = optarg;
			break;
		case 'B':
			rcvbuf = atoi(optarg);
			break;
		case 'D':
			get_delay = atoi(optarg);
			break;
		case 'p':
			port = atoi(optarg);
			break;
		case 'i':
			insecure = 1;
			break;
		case 'o':
			overwrite = 1;
			break;
		default:
			usage();
			exit(1);
		}
	}

	if (argc - optind < 2) {
		usage();
		exit(1);
	}

	if (mdr_load_specs((nspecs > 0) ? specs : NULL, NULL) == MDR_FAIL)
		errx(1, "failed to load the mdr spec registry");
	free(specs);

	if ((p = strchr(argv[optind], ':'))) {
		op_put = 0;
		strlcpy(host, argv[optind],
		    MIN(sizeof(host), (p - argv[optind]) + 1));
		do_tls(op_put, host, port, p + 1, argv[optind + 1],
		    key_path, crt_path, ca_path);
	} else if ((p = strchr(argv[optind + 1], ':'))) {
		op_put = 1;
		strlcpy(host, argv[optind + 1],
		    MIN(sizeof(host), (p - argv[optind + 1]) + 1));
		do_tls(op_put, host, port, argv[optind], p + 1,
		    key_path, crt_path, ca_path);
	} else {
		usage();
		exit(1);
	}

	mdr_clear_specs();
	return 0;
}
