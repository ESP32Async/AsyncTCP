// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/Config.h"
#include "asynctcp/priv/Macros.h"

#include <Schedule.h>
#include <coredecls.h>

/*
  The async task on a cooperative scheduler (the ESP8266 Arduino core).

  The queue is serviced from a recurrent scheduled function, which the core runs at every
  yield(), every resume within delay(), and after loop().  Each run services up to
  CONFIG_ASYNC_TCP_SERVICE_BATCH events, so the network stack runs between batches.  Waking registers the function and resumes CONT
  early, cutting short any delay() in progress; it unregisters once the queue is empty.
*/

// The core runs a recurrent function at least this often, and divides every delay() into
// slices of the greatest common divisor of all such intervals.  The alarm does the real
// work, so this is long enough never to slice a delay() by itself, and a highly divisible
// number of milliseconds so it rarely makes another library's slices finer.
#define ASYNCTCP_SCHEDULER_INTERVAL_US 25200000

// Whether the recurrent function is registered, which it is only while events are waiting:
// the core polls every registered function at every yield().
inline bool &async_task_registered() {
  static bool registered = false;
  return registered;
}

inline bool async_task_service() {
  for (unsigned n = CONFIG_ASYNC_TCP_SERVICE_BATCH; n; --n) {
    if (!async_service_event()) {
      async_task_registered() = false;
      return false;  // Unregisters
    }
  }
  esp_schedule();  // Come back for the next batch once the system has had a turn
  return true;
}

ASYNCTCP_ALWAYS_INLINE void async_task_wake() {
  if (!async_task_registered()) {
    async_task_registered() = schedule_recurrent_function_us(async_task_service, ASYNCTCP_SCHEDULER_INTERVAL_US, [] {
      return true;
    });
  }
  esp_schedule();
}

ASYNCTCP_ALWAYS_INLINE bool async_task_start() {
  return queue_guard_init();
}
