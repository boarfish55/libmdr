/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#ifndef MDR_REG_H
#define MDR_REG_H

/*
 * Internal interface between mdr.c and the mdr_reg.y parser.
 */
#pragma GCC visibility push(hidden)
int  mdr_reg_load_def(const char *, void(*)(const char *));
void mdr_reg_load_finish(void);

const struct mdr_spec *mdr_register_spec_internal(struct mdr_def_long *);
#pragma GCC visibility pop

#endif
