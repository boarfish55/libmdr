/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#include <errno.h>
#include <stdlib.h>
#include <strings.h>
#include <mdr/idxdllist.h>

static int
idxdllist_tree_cmp(const void *a1, const void *a2)
{
	struct idxdllist_item *i1 = (struct idxdllist_item *)a1;
	struct idxdllist_item *i2 = (struct idxdllist_item *)a2;
	return i1->cmp(i1->data, i2->data);
}

#pragma GCC visibility push(hidden)
RB_PROTOTYPE(idxdllist_tree, idxdllist_item, entry, idxdllist_tree_cmp);
RB_GENERATE(idxdllist_tree, idxdllist_item, entry, idxdllist_tree_cmp);
#pragma GCC visibility pop

int
idxdllist_init(struct idxdllist *ll, int (*cmp)(const void *, const void *))
{
	if (ll == NULL || cmp == NULL) {
		errno = EINVAL;
		return -1;
	}
	ll->lhead = NULL;
	ll->ltail = NULL;
	ll->length = 0;
	ll->cmp = cmp;
	RB_INIT(&ll->t);
	return 0;
}

static struct idxdllist_item *
idxdllist_insert_pre(struct idxdllist *ll, void *data)
{
	struct idxdllist_item *i;

	if (ll == NULL || data == NULL) {
		errno = EINVAL;
		return NULL;
	}

	i = malloc(sizeof(struct idxdllist_item));
	if (i == NULL)
		return NULL;

	i->data = data;
	i->cmp = ll->cmp;
	if (RB_INSERT(idxdllist_tree, &ll->t, i) != NULL) {
		errno = EEXIST;
		free(i);
		return NULL;
	}
	ll->length++;
	return i;
}

int
idxdllist_insert_tail(struct idxdllist *ll, void *data)
{
	struct idxdllist_item *i;

	if ((i = idxdllist_insert_pre(ll, data)) == NULL)
		return -1;

	i->next = NULL;
	if (ll->ltail == NULL) {
		ll->lhead = i;
		ll->ltail = i;
		i->prev = NULL;
	} else {
		i->prev = ll->ltail;
		ll->ltail->next = i;
		ll->ltail = i;
	}
	return 0;
}

int
idxdllist_insert_head(struct idxdllist *ll, void *data)
{
	struct idxdllist_item *i;

	if ((i = idxdllist_insert_pre(ll, data)) == NULL)
		return -1;

	i->prev = NULL;
	if (ll->lhead == NULL) {
		ll->lhead = i;
		ll->ltail = i;
		i->next = NULL;
	} else {
		i->next = ll->lhead;
		ll->lhead->prev = i;
		ll->lhead = i;
	}
	return 0;
}

void *
idxdllist_lookup(struct idxdllist *ll, const void *key)
{
	struct idxdllist_item k, *i;

	if (ll == NULL || key == NULL) {
		errno = EINVAL;
		return NULL;
	}

	k.data = (void *)key;
	k.cmp = ll->cmp;

	if ((i = RB_FIND(idxdllist_tree, &ll->t, &k)) == NULL)
		return NULL;
	return i->data;
}

void *
idxdllist_first(struct idxdllist *ll)
{
	if (ll == NULL) {
		errno = EINVAL;
		return NULL;
	}

	if (ll->lhead != NULL)
		return ll->lhead->data;

	return NULL;
}

void *
idxdllist_last(struct idxdllist *ll)
{
	if (ll == NULL) {
		errno = EINVAL;
		return NULL;
	}

	if (ll->ltail != NULL)
		return ll->ltail->data;

	return NULL;
}

void *
idxdllist_removek(struct idxdllist *ll, void *key)
{
	struct idxdllist_item  k, *i;
	void                  *data;

	if (ll == NULL || key == NULL) {
		errno = EINVAL;
		return NULL;
	}

	k.data = key;
	k.cmp = ll->cmp;
	if ((i = RB_FIND(idxdllist_tree, &ll->t, &k)) == NULL)
		return NULL;
	RB_REMOVE(idxdllist_tree, &ll->t, i);
	if (i->prev != NULL)
		i->prev->next = i->next;
	else
		ll->lhead = i->next;
	if (i->next != NULL)
		i->next->prev = i->prev;
	else
		ll->ltail = i->prev;
	ll->length--;
	data = i->data;
	free(i);
	return data;
}

/*
 * Move the element keyed by 'key' to the head of the list without
 * touching the tree: the key is unchanged, so its tree position is
 * unchanged. Used to record recency (LRU) in O(log n) for the find
 * and O(1) for the relink, with no allocation. Returns the payload,
 * or NULL if not found or on error.
 */
void *
idxdllist_move_head(struct idxdllist *ll, const void *key)
{
	struct idxdllist_item  k, *i;

	if (ll == NULL || key == NULL) {
		errno = EINVAL;
		return NULL;
	}

	k.data = (void *)key;
	k.cmp = ll->cmp;
	if ((i = RB_FIND(idxdllist_tree, &ll->t, &k)) == NULL)
		return NULL;

	/* Already at the head: nothing to relink. */
	if (i->prev == NULL)
		return i->data;

	/* Unlink from current position (i has a prev, so it isn't head). */
	i->prev->next = i->next;
	if (i->next != NULL)
		i->next->prev = i->prev;
	else
		ll->ltail = i->prev;

	/* Splice at the head (lhead is non-NULL: i wasn't the head). */
	i->prev = NULL;
	i->next = ll->lhead;
	ll->lhead->prev = i;
	ll->lhead = i;
	return i->data;
}

/*
 * Move the element keyed by 'key' to the tail of the list without
 * touching the tree, mirroring idxdllist_move_head. Returns the
 * payload, or NULL if not found or on error.
 */
void *
idxdllist_move_tail(struct idxdllist *ll, const void *key)
{
	struct idxdllist_item  k, *i;

	if (ll == NULL || key == NULL) {
		errno = EINVAL;
		return NULL;
	}

	k.data = (void *)key;
	k.cmp = ll->cmp;
	if ((i = RB_FIND(idxdllist_tree, &ll->t, &k)) == NULL)
		return NULL;

	/* Already at the tail: nothing to relink. */
	if (i->next == NULL)
		return i->data;

	/* Unlink from current position (i has a next, so it isn't tail). */
	i->next->prev = i->prev;
	if (i->prev != NULL)
		i->prev->next = i->next;
	else
		ll->lhead = i->next;

	/* Splice at the tail (ltail is non-NULL: i wasn't the tail). */
	i->next = NULL;
	i->prev = ll->ltail;
	ll->ltail->next = i;
	ll->ltail = i;
	return i->data;
}
