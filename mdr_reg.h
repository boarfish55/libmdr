/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */
#ifndef MDR_REG_H
#define MDR_REG_H

int  mdr_reg_load_def(const char *, void(*)(const char *));
void mdr_reg_load_finish(void);

#endif
