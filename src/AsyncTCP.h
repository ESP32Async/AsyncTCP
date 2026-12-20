// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#ifndef ASYNCTCP_H_
#define ASYNCTCP_H_

#include "asynctcp/priv/Version.h"
#define ASYNCTCP_FORK_ESP32Async

#include "asynctcp/AsyncClient.h"
#include "asynctcp/AsyncServer.h"

// Built with CONFIG_ASYNC_TCP_MANUAL_SERVICE=1 only: runs the callbacks of up to
// CONFIG_ASYNC_TCP_SERVICE_BATCH queued events on the calling thread.  Call it often, e.g. from loop().
void AsyncTCP_service();

#endif /* ASYNCTCP_H_ */
