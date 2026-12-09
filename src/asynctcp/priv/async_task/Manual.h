// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/priv/Macros.h"

/*
  No async task at all: the application services the queue by calling AsyncTCP_service(), so
  the callbacks run in its own context.  The outlier among async tasks.
*/

ASYNCTCP_ALWAYS_INLINE void async_task_wake() {}

ASYNCTCP_ALWAYS_INLINE bool async_task_start() {
  return queue_guard_init();
}
