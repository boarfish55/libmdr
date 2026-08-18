/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
%{
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <mdr/mdr.h>
#include "mdr_reg.h"

/* Nothing here should is part of the library ABI. */
#pragma GCC visibility push(hidden)

static int yyparse();
static int yylex(void);

static char  reg_path[PATH_MAX + 1];
static int   lineno = 1;
static int   midline = 0;
static FILE *reg;
static char  buf[PATH_MAX + 1];
static char *bufp = buf;
static int   in_rseq = 0;

struct mdr_domain {
	RB_ENTRY(mdr_domain) ientry;
	RB_ENTRY(mdr_domain) lentry;
	uint32_t             domain;
	char                 label[MDR_DOMAIN_MAX_LENGTH + 1];
	char                 def_path[PATH_MAX + 1];
};

static struct {
	RB_HEAD(mdr_domains_by_id, mdr_domain) by_id;
	RB_HEAD(mdr_domains_by_label, mdr_domain) by_label;
} mdr_domains = {
	RB_INITIALIZER(&mdr_domains.by_id),
	RB_INITIALIZER(&mdr_domains.by_label)
};

static int
domainidcmp(struct mdr_domain *d1, struct mdr_domain *d2)
{
	if (d1->domain < d2->domain)
		return -1;
	if (d1->domain > d2->domain)
		return 1;
	return 0;
}

static int
domainlabelcmp(struct mdr_domain *d1, struct mdr_domain *d2)
{
	return strcmp(d1->label, d2->label);
}

RB_PROTOTYPE(mdr_domains_by_id, mdr_domain, ientry, domainidcmp);
RB_GENERATE(mdr_domains_by_id, mdr_domain, ientry, domainidcmp);
RB_PROTOTYPE(mdr_domains_by_label, mdr_domain, lentry, domainlabelcmp);
RB_GENERATE(mdr_domains_by_label, mdr_domain, lentry, domainlabelcmp);

static enum {
	ST_NONE,
	ST_SP,
	ST_WORD,
	ST_HEX,
	ST_COMMENT
} state = ST_NONE;

static struct mdr_def_long reg_entry = { 0, "", NULL, 0, 0 };

static void
mdr_reg_error_default(const char *msg) {
	fprintf(stderr, "%s\n", msg);
}

static void (*mdr_reg_error)(const char *) = mdr_reg_error_default;
%}

%union {
	char     word[MDR_LABEL_MAX_LENGTH + 1];
	uint64_t hex;
}

%token ERROR ':' '[' ']' WORD HEX SP NL COMMENT
%token <word> WORD
%token <hex>  HEX
%start registry
%%

registry :
	specs
	;
specs :
	spec specs
	|
	;
spec :
	WORD SP HEX SP WORD
	  { if (!mdr_reg_new_domain($1, $3, $5)) YYABORT; }
	  spec_end
	| HEX ':' HEX ':' HEX SP WORD SP
	  { if (!mdr_reg_new_spec($1, $3, $5, $7)) YYABORT; }
	  fields
	  { if (!mdr_reg_save_spec()) YYABORT; }
	  spec_end
	| spec_end
	| ERROR { YYABORT; }
	;
spec_end :
	NL { lineno++; midline = 0; }
	| SP NL { lineno++; midline = 0; }
	| SP COMMENT NL { lineno++; midline = 0; }
	| COMMENT NL { lineno++; midline = 0; }
	;
fields :
	field ',' fields
	| field
	| '-'
	;
field :
	WORD ':' WORD
	  { if (!mdr_reg_add_field($1, $3)) YYABORT; }
	| WORD
	  { if (!mdr_reg_add_field($1, NULL)) YYABORT; }
	| '['
	  { if (!mdr_reg_start_rseq()) YYABORT; }
	  fields
	  ']'
	  { if (!mdr_reg_end_rseq()) YYABORT; }
	;
%%

static int
yyerror(const char *fmt, ...)
{
	char    body[256];
	char    msg[PATH_MAX + sizeof(body) + 128];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(body, sizeof(body), fmt, ap);
	va_end(ap);

	snprintf(msg, sizeof(msg), "mdr_reg: %s:%d: %s",
	    reg_path, lineno, body);
	mdr_reg_error(msg);
	return 0;
}

static int
lex_eof(void)
{
	if (ferror(reg)) {
		yyerror("%s", strerror(errno));
		return ERROR;
	}
	if (midline) {
		yyerror("no newline at the end of the file");
		return ERROR;
	}
	return 0;
}

static int
yylex()
{
	int   c;
	char *endptr;
read:
	if (bufp - buf >= sizeof(buf)) {
		yyerror("token too long");
		return ERROR;
	}

	errno = 0;
	c = getc(reg);
	if (c == EOF)
		return lex_eof();
	midline = 1;
	/*
	 * Make sure ungetc() below is only called once for an iteration so
	 * we can rely on the guaranteed non-failure for single-char pushback.
	 */

	switch (state) {
	case ST_COMMENT:
		if (c == '\n') {
			ungetc(c, reg);
			state = ST_NONE;
			return COMMENT;
		}
		goto read;
	case ST_SP:
		if (c != ' ' && c != '\t') {
			ungetc(c, reg);
			state = ST_NONE;
			return SP;
		}
		goto read;
	case ST_WORD:
		if (!isalnum(c) && c != '.' && c != '-' && c != '_') {
			*bufp = '\0';
			if (strlcpy(yylval.word, buf, sizeof(yylval.word)) >=
			    sizeof(yylval.word)) {
				yyerror("word exceeds %lu characters",
				    sizeof(yylval.word) - 1);
				return ERROR;
			}
			bufp = buf;
			state = ST_NONE;
			ungetc(c, reg);
			return WORD;
		}
		*bufp++ = c;
		goto read;
	case ST_HEX:
		if (c == 'x' || isdigit(c) || (c >= 'a' && c <= 'f') ||
		    (c >= 'A' && c <= 'F')) {
			*bufp++ = c;
			goto read;
		}

		state = ST_NONE;
		ungetc(c, reg);
		*bufp = '\0';
		if (strlen(buf) < 3 || buf[1] != 'x') {
			yyerror("invalid hex");
			return ERROR;
		}

		errno = 0;
		yylval.hex = strtoul(buf, &endptr, 16);
		if (errno || *endptr != '\0') {
			yyerror("invalid hex");
			return ERROR;
		}
		bufp = buf;
		return HEX;
	case ST_NONE:
	default:
		if (c == '\n')
			return NL;

		if (c == ' ' || c == '\t') {
			state = ST_SP;
			goto read;
		}

		if (c == ':' || c == '[' || c == ']' || c == '-' || c == ',')
			return c;

		if (c == '#') {
			state = ST_COMMENT;
			goto read;
		}

		if (isalpha(c)) {
			state = ST_WORD;
			ungetc(c, reg);
			goto read;
		}

		if (c == '0') {
			state = ST_HEX;
			ungetc(c, reg);
			goto read;
		}

		yyerror("unknown parser state");
		return ERROR;
	}
	return 0;
}

static int
mdr_reg_new_domain(const char *keyword, uint64_t hex, const char *label)
{
	struct mdr_domain *d, *by_id, *by_label, needle;

	if (strcmp(keyword, "domain") != 0) {
		yyerror("unknown keyword");
		return 0;
	}

	if (hex > UINT32_MAX) {
		yyerror("invalid domain");
		return 0;
	}

	needle.domain = hex;
	if (strlcpy(needle.label, label, sizeof(needle.label)) >=
	    sizeof(needle.label)) {
		yyerror("domain too long");
		return 0;
	}


	by_id = RB_FIND(mdr_domains_by_id, &mdr_domains.by_id, &needle);
	by_label = RB_FIND(mdr_domains_by_label, &mdr_domains.by_label,
	    &needle);

	/* Check if we just redefined the same domain, which is ok. */
	if (by_id != NULL && by_id == by_label)
		return 1;

	if (by_id != NULL) {
		yyerror("domain ID already in use by domain labeled %s in %s",
		    by_id->label, by_id->def_path);
		return 0;
	}

	if (by_label != NULL) {
		yyerror("domain already defined in %s", by_label->def_path);
		return 0;
	}

	d = malloc(sizeof(struct mdr_domain));
	if (d == NULL) {
		yyerror("malloc failed");
		return 0;
	}
	strlcpy(d->def_path, reg_path, sizeof(d->def_path));
	d->domain = hex;
	strlcpy(d->label, label, sizeof(d->label));

	RB_INSERT(mdr_domains_by_id, &mdr_domains.by_id, d);
	RB_INSERT(mdr_domains_by_label, &mdr_domains.by_label, d);

	return 1;
}

static int
mdr_reg_new_spec(uint64_t h1, uint64_t h2, uint64_t h3, const char *label)
{
	struct mdr_domain *d, needle;
	int                n;

	if (reg_entry.fields != NULL) {
		free(reg_entry.fields);
		reg_entry.fields = NULL;
	}

	if (h1 > UINT32_MAX) {
		yyerror("invalid domain");
		return 0;
	}
	if (h2 > UINT16_MAX) {
		yyerror("invalid code");
		return 0;
	}
	if (h3 > UINT16_MAX) {
		yyerror("invalid variant");
		return 0;
	}

	needle.domain = h1;
	d = RB_FIND(mdr_domains_by_id, &mdr_domains.by_id, &needle);
	if (d == NULL) {
		yyerror("unknown domain ID 0x%" PRIx64, h1);
		return 0;
	}

	n = strlen(d->label);
	if (strncmp(d->label, label, n) != 0 ||
	    (label[n] != '\0' && label[n] != '.')) {
		yyerror("message label prefix does not match domain label %s",
		    d->label);
		return 0;
	}

	reg_entry.dcv = MDR_DCV(h1, h2, h3);
	strlcpy(reg_entry.label, label, sizeof(reg_entry.label));
	reg_entry.field_count = 0;
	return 1;
}

static int
mdr_reg_add_field_by_type(uint8_t type, const char *label)
{
	void *tmp;

	if (reg_entry.fields == NULL) {
		reg_entry.fields = calloc(sizeof(struct mdr_def_field), 16);
		if (reg_entry.fields == NULL) {
			yyerror("calloc failed");
			return 0;
		}
		reg_entry.field_cap = 16;
	} else if (reg_entry.field_count == reg_entry.field_cap) {
		tmp = reallocarray(reg_entry.fields, reg_entry.field_cap * 2,
		    sizeof(struct mdr_def_field));
		if (tmp == NULL) {
			yyerror("reallocarray failed");
			return 0;
		}
		reg_entry.fields = tmp;
		reg_entry.field_cap *= 2;
	}

	reg_entry.fields[reg_entry.field_count].type = type;
	if (label == NULL)
		reg_entry.fields[reg_entry.field_count].label[0] = '\0';
	else
		strlcpy(reg_entry.fields[reg_entry.field_count].label, label,
		    sizeof(reg_entry.fields[reg_entry.field_count].label));
	reg_entry.field_count++;
	return 1;
}

static int
mdr_reg_start_rseq()
{
	if (in_rseq) {
		yyerror("nested RSEQ not supported");
		return 0;
	}
	if (!mdr_reg_add_field_by_type(MDR_RSEQ, ""))
		return 0;
	in_rseq = 1;
	return 1;
}

static int
mdr_reg_end_rseq()
{
	if (!in_rseq) {
		yyerror("no RSEQ started");
		return 0;
	}
	if (!mdr_reg_add_field_by_type(MDR_END_RSEQ, ""))
		return 0;
	in_rseq = 0;
	return 1;
}

static int
mdr_reg_add_field(const char *type, const char *label)
{
	int         i;
	const char *name;

	for (i = MDR_U8; i < MDR_LAST; i++) {
		if ((name = mdr_type_name(i)) == NULL)
			continue;
		if (strcmp(name, type) != 0)
			continue;

		/*
		 * Some types may not be used in a spec. MDR_RSVB is MDR_B
		 * on the wire, and RSEQ/END_RSEQ is specified by '[' and ']'.
		 */
		if (i == MDR_RSVB || i == MDR_RSEQ || i == MDR_END_RSEQ) {
			yyerror("type \"%s\" cannot be used in a spec", type);
			return 0;
		}

		return mdr_reg_add_field_by_type(i, label);
	}
	yyerror("unknown type \"%s\"", type);
	return 0;
}

static int
mdr_reg_save_spec()
{
	if (mdr_register_spec_internal(&reg_entry) == NULL) {
		if (errno == EEXIST) {
			yyerror("spec DCV or label already exists");
		} else {
			yyerror("%s", strerror(errno));
		}
		return 0;
	}

	return 1;
}

int
mdr_reg_load_def(const char *path, void(*errfn)(const char *))
{
	int r;

	/* Reset lexer state */
	state = ST_NONE;
	bufp = buf;
	lineno = 1;
	midline = 0;
	in_rseq = 0;

	if (errfn != NULL)
		mdr_reg_error = errfn;
	else
		mdr_reg_error = mdr_reg_error_default;

	strlcpy(reg_path, path, sizeof(reg_path));

	if ((reg = fopen(reg_path, "r")) == NULL)
		return -1;

	r = yyparse();
	free(reg_entry.fields);
	bzero(&reg_entry, sizeof(reg_entry));
	fclose(reg);
	return r;
}

void
mdr_reg_load_finish(void)
{
	struct mdr_domain *d, *next;

	for (d = RB_MIN(mdr_domains_by_id, &mdr_domains.by_id);
	    d != NULL; d = next) {
		next = RB_NEXT(mdr_domains_by_id, &mdr_domains.by_id, d);
		RB_REMOVE(mdr_domains_by_id, &mdr_domains.by_id, d);
	}
	for (d = RB_MIN(mdr_domains_by_label, &mdr_domains.by_label);
	    d != NULL; d = next) {
		next = RB_NEXT(mdr_domains_by_label, &mdr_domains.by_label, d);
		RB_REMOVE(mdr_domains_by_label, &mdr_domains.by_label, d);
		free(d);
	}
}

#pragma GCC visibility pop
