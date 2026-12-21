// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

/*
  Manual service: built with CONFIG_ASYNC_TCP_MANUAL_SERVICE=1, AsyncTCP has no async task, and
  the application runs the callbacks by calling AsyncTCP_service().
*/

#include "asynctcp/Config.h"

#if !CONFIG_ASYNC_TCP_MANUAL_SERVICE
#error "asynctcp/Manual.h needs CONFIG_ASYNC_TCP_MANUAL_SERVICE=1"
#endif

// Whether events are waiting.  Takes no lock, so the answer may be stale.
bool AsyncTCP_pending();

// Runs the callbacks of up to max_events waiting events on the calling thread; true if more are
// waiting.  Call it from one thread at a time, and never from a callback.
bool AsyncTCP_service(unsigned max_events = CONFIG_ASYNC_TCP_SERVICE_BATCH);

// Hooks for an application that services events from its own task.  AsyncTCP's defaults suit
// polling AsyncTCP_service(), e.g. from loop().  Define both beside the task, so they are linked.

// Called by every connect() and listen(): readies the task.  False makes them fail.
bool AsyncTCP_start();

// Called when events arrive, under AsyncTCP's lock and possibly in an interrupt: signals the
// task to call AsyncTCP_service().  It must do nothing more.
void AsyncTCP_wake();
