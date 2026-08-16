/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
%{
#include <ctype.h>
#include <errno.h>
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

static const char *type_names[] = {
	"",    /* 0 is not a type */

	"u8",
	"u16",
	"u32",
	"u64",

	"i8",
	"i16",
	"i32",
	"i64",

	"f32",
	"f64",

	"s",
	"b",
	"m",
	"rsvb",

	"au8",
	"au16",
	"au32",
	"au64",

	"ai8",
	"ai16",
	"ai32",
	"ai64",

	"af32",
	"af64",

	"as",
	"am",

	"",
	""
};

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

%token ERROR ':' '[' ']' WORD HEX SP NL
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
	{ if (!mdr_reg_new_domain($1, $3, $5)) YYERROR; } NL { lineno++; }
	| HEX ':' HEX ':' HEX SP WORD SP
	  { if (!mdr_reg_new_spec($1, $3, $5, $7)) YYERROR; }
	  fields
	  { if (!mdr_reg_save_spec()) YYERROR; }
	  NL { lineno++; }
	| NL { lineno++; }
	| ERROR
	{ YYABORT; }
	;
fields :
	field ',' fields
	| field
	| '-'
	;
field :
	WORD ':' WORD
	{ if (!mdr_reg_add_field($1, $3)) YYERROR; }
	| WORD
	{ if (!mdr_reg_add_field($1, NULL)) YYERROR; }
	| '['
	  { if (!mdr_reg_start_rseq()) YYERROR; }
	  fields
	  ']'
	  { if (!mdr_reg_end_rseq()) YYERROR; }
	;
%%

static int
yyerror(const char *fmt, ...)
{
	char    linefmt[LINE_MAX];
	char    msg[LINE_MAX];
	va_list ap;

	snprintf(linefmt, sizeof(linefmt), "mdr_reg: %s at line %d",
	    fmt, lineno);
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), linefmt, ap);
	va_end(ap);
	mdr_reg_error(msg);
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

	c = getc(reg);

	switch (state) {
	case ST_COMMENT:
		if (c == EOF)
			return (ferror(reg)) ? ERROR : 0;

		if (c == '\n') {
			if (ungetc(c, reg) == EOF)
				return (ferror(reg)) ? ERROR : 0;
			state = ST_NONE;
		}
		goto read;
	case ST_SP:
		if (c != ' ' && c != '\t') {
			state = ST_NONE;
			if (ungetc(c, reg) == EOF)
				return (ferror(reg)) ? ERROR : 0;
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
			if (ungetc(c, reg) == EOF)
				return (ferror(reg)) ? ERROR : 0;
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
		if (c != EOF && ungetc(c, reg) == EOF)
			return (ferror(reg)) ? ERROR : 0;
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
		if (c == EOF)
			return (ferror(reg)) ? ERROR : 0;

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
			if (ungetc(c, reg) == EOF)
				return (ferror(reg)) ? ERROR : 0;
			goto read;
		}

		if (c == '0') {
			state = ST_HEX;
			if (ungetc(c, reg) == EOF)
				return (ferror(reg)) ? ERROR : 0;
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
	char               errmsg[PATH_MAX + 256];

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
		snprintf(errmsg, sizeof(errmsg),
		    "domain ID already in use by domain labeled %s in %s",
		    by_id->label, by_id->def_path);
		yyerror(errmsg);
		return 0;
	}

	if (by_label != NULL) {
		snprintf(errmsg, sizeof(errmsg),
		    "domain already defined in %s", by_label->def_path);
		yyerror(errmsg);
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
	char               errmsg[256];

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
		snprintf(errmsg, sizeof(errmsg),
		    "unknown domain ID 0x%" PRIx64, h1);
		yyerror(errmsg);
		return 0;
	}

	n = strlen(d->label);
	if (strncmp(d->label, label, n) != 0 ||
	    (label[n] != '\0' && label[n] != '.')) {
		snprintf(errmsg, sizeof(errmsg),
		    "message label prefix does not match domain label %s",
		    d->label);
		yyerror(errmsg);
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
	int i;

	for (i = MDR_U8; type_names[i][0] != '\0'; i++) {
		if (strcmp(type_names[i], type) == 0)
			return mdr_reg_add_field_by_type(i, label);
	}
	yyerror("unknown type");
	return 0;
}

static int
mdr_reg_save_spec()
{
	char errmsg[256];

	if (mdr_register_spec_internal(&reg_entry) == NULL) {
		if (errno == EEXIST) {
			yyerror("spec DCV or label already exists");
		} else {
			strerror_r(errno, errmsg, sizeof(errmsg));
			yyerror(errmsg);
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
