/*
 * Copyright (C) 2026 Pascal Lalonde <plalonde@overnet.ca>
 *
 * SPDX-License-Identifier: ISC
 */

#ifndef MDRD_CLIENT_H
#define MDRD_CLIENT_H

int  mdrd_client_init(void);
void mdrd_client_shutdown(void);
void client_close_cb(struct tlsev *, void *);
int  client_msg_in_cb(struct tlsev *, const char *, size_t n, void **);
void client_outbuf_drained_cb(struct tlsev *, void *);
int  client_dispatch_msg(void);
int  backend_msg_in_cb(struct tlsev_fd *, uint8_t, void *);

#endif
