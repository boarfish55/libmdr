/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <ctype.h>
#include <err.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <mdr/mdr.h>
#include <mdr/util.h>

/*
 * An operand may begin with '-' for negative values of i8, i16, f32, etc.
 * BSD getopt() follows POSIX in that processing stops as soon as it runs into
 * a non-option argument. GNU getopt however reorders argv so that all
 * non-options are at the end, so we restore POSIX behavior with '+'.
 * See getopt(3).
 */
#ifdef __OpenBSD__
#define MDRC_OPTSTRING "hdit:k:c:C:n:D:B:r:S:A:T:"
#else
#define MDRC_OPTSTRING "+hdit:k:c:C:n:D:B:r:S:A:T:"
#endif

const char            *program = "mdrc";
const struct mdr_spec *m_spec;

int debug = 0;
int delay = 0;
int insecure = 0;
int repeat = 1;
int rcvbuf = 0;

static void
usage()
{
	printf("usage: %s [-hi] [-A acct_id] [-B rcvbuf] [-C ca_file] "
	    "[-c cert_file]\n"
	    "            [-D delay_ms] [-k key_file] [-n count] "
	    "[-r spec_path]\n"
	    "            [-S stream_id] [-T trace_id] "
	    "[-t host:port | -t -]\n"
	    "            <label|domain:code:variant> [format [arg ...]]\n"
	    "       %s [-r spec_path] -\n"
	    "\n"
	    "  <label>      message label from the spec registry, "
	    "e.g. mdr.error\n"
	    "  <d:c:v>      message DCV, decimal or 0x-prefixed hex\n"
	    "  [format]     ':'-separated field types, one per field: "
	    "u8-u64, i8-i64,\n"
	    "               f32, f64, s, b (hex) or m (hex, packed "
	    "message); omit it\n"
	    "               (or pass '-') for a message with no fields\n"
	    "  -A           set the accounting ID, decimal or 0x-prefixed "
	    "hex\n"
	    "  -B           socket receive buffer size (SO_RCVBUF)\n"
	    "  -C           CA file to verify the server against, instead "
	    "of the\n"
	    "               system default\n"
	    "  -c           client certificate (PEM); needs -k\n"
	    "  -D           send one byte at a time, sleeping this many "
	    "ms after each\n"
	    "  -h           print this help\n"
	    "  -i           do not verify the server certificate\n"
	    "  -k           client private key (PEM); needs -c\n"
	    "  -n           send the message this many times\n"
	    "  -r           spec file or directory to load instead of "
	    "the default;\n"
	    "               repeat to load several, in lexicographic "
	    "order\n"
	    "  -S           set the stream ID, decimal or 0x-prefixed hex\n"
	    "  -T           set the 16-byte trace ID, as 32 hex digits; "
	    "the bytes may\n"
	    "               be written plain, 0x-prefixed, or each one "
	    "prefixed by 'x'\n"
	    "  -t           send over TLS to host:port and print the "
	    "reply; '-' writes\n"
	    "               the packed message to standard output "
	    "instead\n"
	    "\n"
	    "Without -t, the packed message is only printed. A single '-' "
	    "in place\n"
	    "of the message reads messages from standard input and prints "
	    "them.\n",
	    program, program);
}

static uint64_t
parse_u64(const char *s, uint64_t max, const char *what)
{
	unsigned long long  ull;
	char               *end;

	/*
	 * strtoull() accepts a leading minus sign and negates the result.
	 */
	if (*s == '-')
		errx(1, "invalid %s: %s", what, s);

	errno = 0;
	ull = strtoull(s, &end, 0);
	if (errno != 0 || end == s || *end != '\0')
		errx(1, "invalid %s: %s", what, s);
	if (ull > max)
		errx(1, "%s out of range: %s", what, s);
	return ull;
}

static const struct mdr_spec *
lookup_spec(char *msgcode)
{
	const struct mdr_spec *spec;
	uint32_t               domain;
	uint16_t               code, variant;
	char                  *p;

	if (strchr(msgcode, ':') == NULL) {
		if ((spec = mdr_get_spec_by_label(msgcode)) == NULL)
			errx(1, "message \"%s\" not found in registry",
			    msgcode);
		return spec;
	}

	if ((p = strtok(msgcode, ":")) == NULL)
		errx(1, "invalid message id");
	domain = parse_u64(p, UINT32_MAX, "domain");

	if ((p = strtok(NULL, ":")) == NULL)
		errx(1, "invalid message id");
	code = parse_u64(p, UINT16_MAX, "code");

	if ((p = strtok(NULL, ":")) == NULL)
		errx(1, "invalid message id");
	variant = parse_u64(p, UINT16_MAX, "variant");

	spec = mdr_get_spec(mdr_mkdcv(domain, code, variant));
	if (spec == NULL)
		errx(1, "message (0x%08x:0x%04x:0x%04x) not found in registry",
		    domain, code, variant);
	return spec;
}

static void
pack(struct pmdr *m, const char *spec, const char **args, int count)
{
	int               finish = 0;
	const char       *p, *prev;
	char             *end;
	uint8_t           bytes[1024];
	const char      **a;
	uint64_t          bits;
	uint64_t          u64;
	int64_t           i64;
	float             f32;
	double            f64;
	uint64_t          sz;
	int               i;
	struct pmdr_vec   pv[count];
	int               pvi = 0;
	struct pmdr       subm[count];
	unsigned char    *subm_bytes[count];

	bzero(subm_bytes, sizeof(subm_bytes));

	/*
	 * A uint64 can render up to 20 digits, plus one for the 'b'
	 * prefix and the terminating NUL byte.
	 */
	char        spbuf[22];

	/*
	 * Possible types in spec:
	 *   u8, u16, u32, u64
	 *   i8, i16, i32, i64
	 *   f32, f64
	 *   b, s, m
	 */
	for (p = spec, prev = spec, a = args;
	    !finish && a - args < count; p++) {
		if (*p == '\0')
			finish = 1;

		if (*p != ':' && *p != '\0')
			continue;

		/*
		 * strlcpy() reports the length of the whole source, which
		 * here is the rest of the format, so the token length has
		 * to be checked on its own.
		 */
		if ((size_t)(p - prev) >= sizeof(spbuf))
			errx(1, "invalid format spec");
		memcpy(spbuf, prev, p - prev);
		spbuf[p - prev] = '\0';

		if (strcmp(spbuf, "m") == 0) {
			if ((sz = hex2bin(bytes, sizeof(bytes), *a)) == -1)
				errx(1, "hex2bin");
			if ((subm_bytes[pvi] = malloc(sz)) == NULL)
				err(1, "malloc");
			memcpy(subm_bytes[pvi], bytes, sz);
			if (pmdr_init(&subm[pvi], subm_bytes[pvi],
			    sz, MDR_FNONE) == MDR_FAIL)
				err(1, "umdr_init");
			pv[pvi].type = MDR_M;
			pv[pvi].v.pmdr = &subm[pvi];
		} else if (strcmp(spbuf, "b") == 0) {
			if ((sz = hex2bin(bytes, sizeof(bytes), *a)) == -1)
				errx(1, "hex2bin");
			if ((subm_bytes[pvi] = malloc(sz)) == NULL)
				err(1, "malloc");
			memcpy(subm_bytes[pvi], bytes, sz);
			pv[pvi].type = MDR_B;
			pv[pvi].v.b.bytes = subm_bytes[pvi];
			pv[pvi].v.b.sz = sz;
		} else if (strcmp(spbuf, "s") == 0) {
			pv[pvi].type = MDR_S;
			pv[pvi].v.s = *a;
		} else if (spbuf[0] == 'u' || spbuf[0] == 'i') {
			if (strlen(spbuf) < 2)
				errx(1, "invalid format spec");

			errno = 0;
			bits = strtoull(spbuf + 1, &end, 10);
			if (errno || *end != '\0')
				errx(1, "invalid format spec");

			if (spbuf[0] == 'i') {
				errno = 0;
				i64 = strtoll(*a, &end, 10);
				if (errno || *end != '\0')
					err(1, "invalid value");
			} else {
				errno = 0;
				u64 = strtoull(*a, &end, 10);
				if (errno || *end != '\0')
					err(1, "invalid value");
			}

			switch (bits) {
			case 8:
				if (spbuf[0] == 'i') {
					if (i64 > INT8_MAX || i64 < INT8_MIN)
						errx(1, "invalid value");
					pv[pvi].type = MDR_I8;
					pv[pvi].v.i8 = i64;
				} else {
					if (u64 > UINT8_MAX)
						errx(1, "invalid value");
					pv[pvi].type = MDR_U8;
					pv[pvi].v.u8 = u64;
				}
				break;
			case 16:
				if (spbuf[0] == 'i') {
					if (i64 > INT16_MAX || i64 < INT16_MIN)
						errx(1, "invalid value");
					pv[pvi].type = MDR_I16;
					pv[pvi].v.i16 = i64;
				} else {
					if (u64 > UINT16_MAX)
						errx(1, "invalid value");
					pv[pvi].type = MDR_U16;
					pv[pvi].v.u16 = u64;
				}
				break;
			case 32:
				if (spbuf[0] == 'i') {
					if (i64 > INT32_MAX || i64 < INT32_MIN)
						errx(1, "invalid value");
					pv[pvi].type = MDR_I32;
					pv[pvi].v.i32 = i64;
				} else {
					if (u64 > UINT32_MAX)
						errx(1, "invalid value");
					pv[pvi].type = MDR_U32;
					pv[pvi].v.u32 = u64;
				}
				break;
			case 64:
				if (spbuf[0] == 'i') {
					pv[pvi].type = MDR_I64;
					pv[pvi].v.i64 = i64;
				} else {
					pv[pvi].type = MDR_U64;
					pv[pvi].v.u64 = u64;
				}
				break;
			default:
				errx(1, "invalid format spec");
			}
		} else if (spbuf[0] == 'f') {
			if (strlen(spbuf) < 3)
				errx(1, "invalid format spec");

			errno = 0;
			bits = strtoull(spbuf + 1, &end, 10);
			if (errno || *end != '\0')
				errx(1, "invalid format spec");

			switch (bits) {
			case 32:
				errno = 0;
				f32 = strtof(*a, &end);
				if (errno || *end != '\0')
					err(1, "invalid value");
				pv[pvi].type = MDR_F32;
				pv[pvi].v.f32 = f32;
				break;
			case 64:
				errno = 0;
				f64 = strtod(*a, &end);
				if (errno || *end != '\0')
					err(1, "invalid value");
				pv[pvi].type = MDR_F64;
				pv[pvi].v.f64 = f64;
				break;
			default:
				errx(1, "invalid format spec");
			}
		} else {
			/* Unknown type specifier */
			errx(1, "invalid format spec");
		}
		a++;
		pvi++;
		prev = p + 1;
	}
	if (pmdr_pack(m, m_spec, pv, count) == MDR_FAIL)
		err(1, "pmdr_pack");
	for (i = 0; i < count; i++)
		if (subm_bytes[i] != NULL)
			free(subm_bytes[i]);
}

static void
ssl_err()
{
	fprintf(stderr, "ssl_err:\n");
	ERR_print_errors_fp(stderr);
	exit(1);
}

static void
do_tls(struct pmdr *m, const char *target, const char *key_path,
    const char *crt_path, const char *ca_path)
{
	SSL_CTX         *ctx;
	BIO             *b;
	SSL             *ssl;
	int              i, j, r, len;
	int              fd;
	int              nodelay = 1;
	char            *buf, *p;
	size_t           buf_sz;
	struct umdr      reply;
	struct timespec  delay_ns;
	char             host[256];

	if (pmdr_size(m) >= INT_MAX)
		errx(1, "payload too large for sending");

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

	strlcpy(host, target, sizeof(host));
	if ((p = strrchr(host, ':')) != NULL)
		*p = '\0';
	// TODO: eventually add X509_VERIFY_PARAM_set1_ip_asc for IP-literal
	// targets
	if (!SSL_set1_host(ssl, host))
		ssl_err();
	if (!SSL_set_tlsext_host_name(ssl, host))
		ssl_err();

	SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);

	BIO_set_conn_hostname(b, target);

	if (BIO_do_connect(b) <= 0)
		ssl_err();

	fd = BIO_get_fd(b, NULL);

	/*
	 * Each request is written as whole TLS records; don't let Nagle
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

	for (i = 0; i < repeat; i++) {
		if (i > 0)
			printf("\n");
		printf("Sent:\n");
		if (pmdr_print(stdout, m) == MDR_FAIL)
			warn("pmdr_print");

		if (delay == 0) {
			if ((r = BIO_write(b, pmdr_buf(m), pmdr_size(m))) == -1)
				ssl_err();
			else if (r < pmdr_size(m))
				errx(1, "short write: %d < %" PRIu64, r,
				    pmdr_size(m));
		} else {
			for (j = 0; j < pmdr_size(m); j++) {
				delay_ns.tv_sec = delay / 1000;
				delay_ns.tv_nsec = (delay % 1000) * 1000000;
				if ((r = BIO_write(b, pmdr_buf(m) + j, 1)) == -1)
					ssl_err();
				else if (r < 1)
					errx(1, "short write: %d < 1", r);
				nanosleep(&delay_ns, NULL);
			}
		}

		buf_sz = 4096;
		if ((buf = malloc(buf_sz)) == NULL)
			err(1, "malloc");
		for (len = 0;;) {
			r = BIO_read(b, buf + len, buf_sz - len);
			if (r <= 0 && !BIO_should_retry(b))
				ssl_err();
			len += r;
			/*
			 * We re-init everytime in case our buffer
			 * moved after realloc() below.
			 */
			/*
			 * MDR_FALL: this is a debugging client, so accept
			 * and display whatever features a message carries
			 * rather than rejecting it.
			 */
			if (umdr_init(&reply, buf, len, MDR_FALL)
			    == MDR_FAIL) {
				if (errno == EAGAIN)
					continue;
				else
					err(1, "mdr_init_unpack");
			}
			if (!umdr_pending(&reply))
				break;
			if (buf_sz >= umdr_size(&reply))
				continue;
			if (umdr_size(&reply) >= INT_MAX)
				errx(1, "payload too large for receiving");
			buf_sz = umdr_size(&reply);
			buf = realloc(buf, buf_sz);
			if (buf == NULL)
				err(1, "realloc");
		}
		printf("Received:\n");
		if (umdr_print(stdout, &reply) == MDR_FAIL)
			warn("umdr_print");
		free(buf);
		printf("\n");
	}
	pmdr_free(m);
	BIO_free_all(b);
	SSL_CTX_free(ctx);
}

static void
do_stdin()
{
	ssize_t      r;
	char        *buf;
	size_t       buf_sz = 4096, len = 0;
	uint64_t     msg_sz;
	struct umdr  reply;

	if ((buf = malloc(buf_sz)) == NULL)
		err(1, "malloc");

	for (;;) {
		/*
		 * A single read() may return several messages, or the tail
		 * of one and the head of the next, so decode every complete
		 * message in the buffer and keep whatever is left over for
		 * the next read.
		 */
		while (len > 0) {
			/*
			 * MDR_FALL: this is a debugging client, so accept
			 * and display whatever features a message carries
			 * rather than rejecting it.
			 */
			if (umdr_init(&reply, buf, len, MDR_FALL)
			    == MDR_FAIL) {
				if (errno == EAGAIN)
					break;
				err(1, "umdr_init");
			}
			msg_sz = umdr_size(&reply);
			if (umdr_pending(&reply)) {
				if (msg_sz <= buf_sz)
					break;
				if (msg_sz >= INT_MAX)
					errx(1, "payload too large for "
					    "receiving");
				if ((buf = realloc(buf, msg_sz)) == NULL)
					err(1, "realloc");
				buf_sz = msg_sz;
				break;
			}
			printf("\nReceived:\n");
			if (umdr_print(stdout, &reply) == MDR_FAIL)
				warn("umdr_print");
			len -= msg_sz;
			memmove(buf, buf + msg_sz, len);
		}

		r = read(0, buf + len, buf_sz - len);
		if (r == -1)
			err(1, "read");
		if (r == 0)
			break;
		len += r;
	}
	if (len > 0)
		warnx("%zu trailing bytes: truncated message at end of input",
		    len);
	free(buf);
}

static void
do_stdout(struct pmdr *m)
{
	int i, r;

	if (pmdr_size(m) >= INT_MAX)
		errx(1, "payload too large for sending");

	for (i = 0; i < repeat; i++) {
		if (i > 0)
			fprintf(stderr, "\n");
		fprintf(stderr, "Sent:\n");
		if (pmdr_print(stderr, m) == MDR_FAIL)
			warn("pmdr_print");

		if ((r = write(1, pmdr_buf(m), pmdr_size(m))) == -1)
			err(1, "write");
		else if (r < pmdr_size(m))
			errx(1, "short write: %d < %" PRIu64, r, pmdr_size(m));
	}
	pmdr_free(m);
}

int
main(int argc, char **argv)
{
	int                  opt;
	char                *format, *spec;
	int                  count, r;
	const char          *target = NULL;
	const char          *key_path = NULL;
	const char          *crt_path = NULL;
	const char          *ca_path = NULL;
	char               **specs;
	int                  nspecs = 0;
	struct pmdr          m;
	uint32_t             features = MDR_FNONE;
	uint64_t             stream_id;
	uint64_t             acct_id;
	union mdr_trace_id   trace_id;
	const char          *trace_id_s;

	/*
	 * -r may be repeated; there cannot be more of them than there are
	 * arguments, so size the list once and skip growing it. The extra
	 * slot keeps the NULL terminator calloc() gave us.
	 */
	specs = calloc(argc + 1, sizeof(char *));
	if (specs == NULL)
		err(1, "calloc");

	while ((opt = getopt(argc, argv, MDRC_OPTSTRING)) != -1) {
		switch (opt) {
		case 'h':
			usage();
			exit(0);
		case 'd':
			debug = 1;
			break;
		case 'D':
			delay = atoi(optarg);
			break;
		case 't':
			target = optarg;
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
		case 'r':
			specs[nspecs++] = optarg;
			break;
		case 'n':
			repeat = atoi(optarg);
			break;
		case 'i':
			insecure = 1;
			break;
		case 'S':
			features |= MDR_FSTREAMID;
			stream_id = parse_u64(optarg, UINT64_MAX, "stream ID");
			break;
		case 'A':
			features |= MDR_FACCTID;
			acct_id = parse_u64(optarg, UINT64_MAX,
			    "accounting ID");
			break;
		case 'T':
			features |= MDR_FTRACEID;
			trace_id_s = optarg;
			break;
		default:
			usage();
			exit(1);
		}
	}

	if (optind >= argc) {
		usage();
		exit(1);
	}

	if ((key_path == NULL) != (crt_path == NULL))
		errx(1, "-c and -k must be given together");

	if (mdr_load_specs(nspecs > 0 ? specs : NULL, NULL) == MDR_FAIL)
		errx(1, "failed to load the spec registry");
	free(specs);

	if (strcmp(argv[optind], "-") == 0) {
		do_stdin();
		return 0;
	}

	m_spec = lookup_spec(argv[optind++]);

	/*
	 * The format is optional for a message with no fields; '-' is also
	 * accepted there, matching how the spec files write it.
	 */
	if (optind >= argc) {
		format = NULL;
		count = 0;
	} else {
		format = argv[optind++];
		if (strlen(format) < 1) {
			usage();
			exit(1);
		}
		if (strcmp(format, "-") == 0) {
			count = 0;
		} else {
			for (count = 1, spec = strchr(format, ':');
			    spec != NULL; count++)
				spec = strchr(spec + 1, ':');
		}
	}

	if (count != (int)mdr_spec_vlen(m_spec))
		errx(1, "%s takes %zu field(s), format has %d",
		    m_spec->label, mdr_spec_vlen(m_spec), count);

	if (argc - optind != count) {
		usage();
		exit(1);
	}

	r = pmdr_init(&m, NULL, 0, features);
	if (r == MDR_FAIL)
		err(1, "mdr_init_pack");
	if (features & MDR_FSTREAMID)
		pmdr_set_stream_id(&m, stream_id);
	if (features & MDR_FACCTID)
		pmdr_set_acct_id(&m, acct_id);
	if (features & MDR_FTRACEID) {
		if (hex2bin(trace_id.u8, sizeof(trace_id.u8), trace_id_s)
		    != sizeof(trace_id.u8))
			errx(1, "trace ID must be 16 bytes (32 hex digits)");
		pmdr_set_trace_id(&m, &trace_id);
	}

	if (count > 0)
		pack(&m, format, (const char **)argv + optind, count);
	else if (pmdr_pack(&m, m_spec, NULL, 0) == MDR_FAIL)
		err(1, "pmdr_pack");

	if (target == NULL) {
		if (pmdr_print(stdout, &m) == MDR_FAIL)
			warn("pmdr_print");
		pmdr_free(&m);
		mdr_clear_specs();
		return 0;
	} else if (strcmp(target, "-") == 0) {
		do_stdout(&m);
		mdr_clear_specs();
		return 0;
	}

	do_tls(&m, target, key_path, crt_path, ca_path);
	mdr_clear_specs();
	return 0;
}
