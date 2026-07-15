/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#ifndef IDXDLLIST_H
#define IDXDLLIST_H

#include <sys/tree.h>
#include <stdint.h>

__BEGIN_DECLS

struct idxdllist_item {
	void                     *data;
	struct idxdllist_item    *prev;
	struct idxdllist_item    *next;
	RB_ENTRY(idxdllist_item)  entry;

	/* We copy the cmp pointer here so RB can use it. */
	int (*cmp)(const void *, const void *);
};

RB_HEAD(idxdllist_tree, idxdllist_item);

struct idxdllist {
	struct idxdllist_item *lhead;
	struct idxdllist_item *ltail;
	struct idxdllist_tree  t;
	size_t                 length;

	int      (*cmp)(const void *, const void *);
};

int   idxdllist_init(struct idxdllist *,
          int (*cmp)(const void *, const void *));
int   idxdllist_insert_tail(struct idxdllist *, void *);
int   idxdllist_insert_head(struct idxdllist *, void *);
void *idxdllist_first(struct idxdllist *);
void *idxdllist_last(struct idxdllist *);
void *idxdllist_lookup(struct idxdllist *, const void *);
void *idxdllist_removek(struct idxdllist *, void *);
void *idxdllist_move_head(struct idxdllist *, const void *);
void *idxdllist_move_tail(struct idxdllist *, const void *);

__END_DECLS

#endif
