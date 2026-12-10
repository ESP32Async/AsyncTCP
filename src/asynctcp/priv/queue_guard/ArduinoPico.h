// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/priv/Macros.h"
#include "asynctcp/priv/Platform.h"  // LWIPMutex

/*
  The queue guard on the arduino-pico core without FreeRTOS.  LwIP runs in a low-priority
  interrupt that holds the core's LwIP lock, so the queue takes that lock too.
*/

class queue_guard {
  LWIPMutex lock;

public:
  ASYNCTCP_ALWAYS_INLINE queue_guard() {};
  enum if_created_t {
    if_created
  };
  ASYNCTCP_ALWAYS_INLINE explicit queue_guard(if_created_t){};
  inline explicit operator bool() const {
    return true;
  };
};

ASYNCTCP_ALWAYS_INLINE bool queue_guard_init() {
  return true;
}
