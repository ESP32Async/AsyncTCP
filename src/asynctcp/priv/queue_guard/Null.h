// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/priv/Macros.h"

/*
  The queue guard where LwIP callbacks and the async task never preempt each other, as on a
  cooperative scheduler: there is nothing to exclude.
*/

class queue_guard {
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
