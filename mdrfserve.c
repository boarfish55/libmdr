/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

#define PROGRAM "mdrfserve"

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
	char             pbuf[16384*2];
	struct umdr      um;
	struct umdr_vec  uv[3];
	char             ubuf[16384*2];
	off_t            fsize;
	off_t            offset;
	struct timespec  ts = { get_delay / 1000, (get_delay % 1000) * 1000000};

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

	close(fd);
}

static void
put(BIO *b, const char *src, const char *dst)
{
	int              fd, r;
	struct pmdr      pm;
	struct pmdr_vec  pv[3];
	char             pbuf[16384*2];
	struct umdr      um;
	struct umdr_vec  uv[3];
	char             ubuf[16384*2];
	char             buf[12288];
	struct stat      st;
	off_t            offset;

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

	for (offset = 0; offset < st.st_size; offset += r) {
		r = read(fd, buf, sizeof(buf));
		if (r == -1) {
			if (errno == EINTR) {
				r = 0;
				continue;
			}
			err(1, "read");
		}
		if (r == 0)
			break;
		pmdr_init(&pm, pbuf, sizeof(pbuf), MDR_FNONE);
		pv[0].type = MDR_B;
		pv[0].v.b.bytes = buf;
		pv[0].v.b.sz = r;
		if (pmdr_pack(&pm, mdr_msg_fileserve_bytes, pv, 1) == MDR_FAIL)
			err(1, "pmdr_pack");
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

	if (rcvbuf > 0) {
		fd = BIO_get_fd(b, NULL);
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
