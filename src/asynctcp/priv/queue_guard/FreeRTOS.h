// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/priv/Logging.h"
#include "asynctcp/priv/Macros.h"
#include "asynctcp/priv/Platform.h"  // FreeRTOS

/*
  The queue guard on FreeRTOS: a mutex, created by queue_guard_init().
*/

inline SemaphoreHandle_t &queue_guard_mutex() {
  static SemaphoreHandle_t mutex = nullptr;
  return mutex;
}

// Created by async_task_start(), which every path that can queue an event passes first.
// Unsynchronized, as async_task_start() always has been.
inline bool queue_guard_init() {
  if (!queue_guard_mutex()) {
    queue_guard_mutex() = xSemaphoreCreateMutex();
    if (!queue_guard_mutex()) {
      async_tcp_log_e("Failed to create the queue mutex");
    }
  }
  return queue_guard_mutex() != nullptr;
}

// Guard class for the global queue
class queue_guard {
  bool holds_mutex;

public:
  // For paths that can only run once async_task_start() has succeeded.
  ASYNCTCP_ALWAYS_INLINE queue_guard() : holds_mutex(xSemaphoreTake(queue_guard_mutex(), portMAX_DELAY)) {};
  // For paths that can run before it ever has: takes nothing if the mutex was never created,
  // in which case nothing can have been queued and no task is reading.
  enum if_created_t {
    if_created
  };
  ASYNCTCP_ALWAYS_INLINE explicit queue_guard(if_created_t) : holds_mutex(queue_guard_mutex() && xSemaphoreTake(queue_guard_mutex(), portMAX_DELAY)){};
  ASYNCTCP_ALWAYS_INLINE ~queue_guard() {
    if (holds_mutex) {
      xSemaphoreGive(queue_guard_mutex());
    }
  };
  inline explicit operator bool() const {
    return holds_mutex;
  };
};
