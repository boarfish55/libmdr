/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#ifndef MDR_XLOG_H
#define MDR_XLOG_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <syslog.h>

/*
 * printf-style format checking. __printflike comes from <sys/cdefs.h>
 * on the BSDs and from libbsd on Linux; fall back to the raw attribute
 * on other GCC/Clang, or to nothing where it isn't understood.
 */
#ifndef __printflike
#if defined(__GNUC__) || defined(__clang__)
#define __printflike(fmtarg, firstvararg) \
	__attribute__((__format__(__printf__, fmtarg, firstvararg)))
#else
#define __printflike(fmtarg, firstvararg)
#endif
#endif

__BEGIN_DECLS

enum xerr_space {
	XLOG_NONE = 0,
	XLOG_APP,      /* App-internal error */
	XLOG_ERRNO,    /* Standard errno code used internally only */
	XLOG_SSL,      /* SSL error codes */
	XLOG_EAI,      /* getaddrinfo() error codes */
	XLOG_DB,       /* DB error (generic, can be used for any integer-based
	                  error codes from databases, such as SQLite; messge
                          substitution occurs */

	XLOG_SP_USER_DEFINED = 65536 /* Users can define their own error space
	                                from this point */
};

enum {
	XLOG_SUCCESS = 0,
	XLOG_FAIL,         /* Non-specific failure */
	XLOG_EOF,          /* EOF on a pipe/socket */
	XLOG_DENIED,       /* Operation was denied */
	XLOG_LIMITED,      /* Operation was throttled or a limit was reached */
	XLOG_INVALID,      /* An invalid value was obtained */
	XLOG_BADMSG,       /* Message is malformed */
	XLOG_NOTFOUND,     /* Entity not found */
	XLOG_IO,           /* IO error */
	XLOG_OVERFLOW,     /* Value too large for container */
	XLOG_RANGE,        /* Value exceeds allowed range */
	XLOG_SHORTIO,      /* Short read/write */
	XLOG_BUSY,         /* Resource is busy */
	XLOG_NOTSUP,       /* Function/feature not implemented or supported */
	XLOG_TIMEOUT,      /* Operation timed out */
	XLOG_WOULDBLOCK,   /* Operation would block but is set non-blocking */
	XLOG_CALLBACK_ERR, /* A callback encountered an error the current
	                      context is unaware of (look for callback's own
	                      error handling) */

	XLOG_USER_DEFINED = 65536 /* Users can define their own errors
	                             from this point */
};

#define XLOG_ALL     0xFFFF

typedef uint16_t xlog_mask_t;

extern const struct module_dbg_map_entry {
	char        *name;
	xlog_mask_t  flag;
} module_dbg_map[];

#define XERR_MAX_DEPTH     8
#define XERR_MAX_MSG_LEN 128

struct xerr {
	enum xerr_space  sp;
	int64_t          code;
	uint8_t          depth;
	char             msg[XERR_MAX_MSG_LEN];
	const char      *stack[XERR_MAX_DEPTH];
};
#define XERR_INITIALIZER { 0, 0, 0, "", {0} }

/*
 * Zero the structure; common usage pattern is to zero the structure
 * each time we pass it to a function, e.g.:
 *
 *   struct xerr e;
 *   ...
 *   some_function(xerrz(&e));
 */
struct xerr *xerrz(struct xerr *);

/*
 * Fills the xlog_err structure with an application-specific error code, as
 * well as the underlying library's or OS's context-specific error.
 * Formats an error message appropriate to the situation.
 * Returns -1 if either err or c_err is non-zero, or 0 if both are 0 as well.
 * As such, it can be used directly as part of the caller's return.
 *
 * If 'c_err' is non-zero, strerror_l() is called to fill the 'c_msg' field.
 * If fmt is non-NULL, 'msg' is filled up with the appropriate string.
 * 
 */
#define XERRF(e, sp, code, fmt, ...) \
    xerrf(e, sp, code, __func__, fmt, ##__VA_ARGS__)
int  xerrf(struct xerr *, int, int, const char *, const char *, ...);

/*
 * Returns non-zero if any error is contained in the xlog_err structure.
 */
int  xerr_fail(const struct xerr *);

int  xerr_is(const struct xerr *, int, int);

int  xlog_init(const char *, const char *, const char *, int);
int  xlog_init2(const char *, int, const char *, const char *, int);

void xlog_dbg(xlog_mask_t, const char *, ...) __printflike(2, 3);
void xlog(int, const struct xerr *, const char *, ...) __printflike(3, 4);
void xlog_strerror(int, int, const char *, ...) __printflike(3, 4);
void xerr_print(const struct xerr *);
int  xerr_strfmt(char *, size_t, const struct xerr *);

int  xerr_push(struct xerr *, const char *);
#define XERR_PREPENDFN(e) xerr_push(e, __func__)
#define XERR_PUSH(e) xerr_push(e, __func__)

__END_DECLS

#endif
