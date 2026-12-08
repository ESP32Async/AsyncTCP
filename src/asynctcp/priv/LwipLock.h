// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include <type_traits>

extern "C" {
#include "lwip/tcpip.h"
#include "lwip/priv/tcpip_priv.h"
}

#include "asynctcp/priv/Platform.h"

/**
 * LwIP locking
 *
 * Utilities for managing LwIP TCP core mutexing.  Includes two features
 * - tcp_core_guard: a guard class usable when LWIP_TCPIP_CORE_LOCKING exposes the mutex for direct usage
 * - with_tcp_core_lock: a metafunction that runs a function inside the LwIP TCP core lock context, using the most efficient method available on the current build.
 *
 * https://github.com/espressif/arduino-esp32/issues/10526
 */
#if LWIP_TCPIP_CORE_LOCKING && !NO_SYS  // without a tcpip thread there is no core lock
struct tcp_core_guard {
  inline tcp_core_guard() {
    LOCK_TCPIP_CORE();
  }
  inline ~tcp_core_guard() {
    UNLOCK_TCPIP_CORE();
  }
  tcp_core_guard(const tcp_core_guard &) = delete;
  tcp_core_guard(tcp_core_guard &&) = delete;
  tcp_core_guard &operator=(const tcp_core_guard &) = delete;
  tcp_core_guard &operator=(tcp_core_guard &&) = delete;
} __attribute__((unused));
#else   // LWIP_TCPIP_CORE_LOCKING && !NO_SYS
struct tcp_core_guard {
} __attribute__((unused));
#endif  // LWIP_TCPIP_CORE_LOCKING && !NO_SYS

/*
  Locking metafunction for TCP core operations.

  Runs a function inside the LwIP context by whichever route is cheapest on this build.
  Where the core lock exists we take it and call straight through, which avoids marshaling
  the arguments through a message.  Where direct locking is not available, we wrap the function
  call with tcpip_api_call.
*/
template<typename T> err_t with_tcp_core_lock(T &&func) {
#if ASYNC_TCP_HAS_LWIP_WRAP && ASYNC_TCP_HAS_FREERTOS
  // The core runs LwIP on a task of its own; lwip_callback() runs func there and waits.
  err_t result;
  lwip_callback([&] {
    result = func();
  });
  return result;
#elif ASYNC_TCP_HAS_LWIP_WRAP
  // LwIP runs in an interrupt; the core's lock keeps it out.
  LWIPMutex guard;
  return func();
#elif LWIP_TCPIP_CORE_LOCKING || NO_SYS
  tcp_core_guard guard;
  return func();
#else
  // The functor is reached by pointer: a reference member would leave the struct without
  // a default constructor, and it only has to outlive the call.
  struct call_data {
    struct tcpip_api_call_data call;  // must be first member
    typename std::remove_reference<T>::type *f;
  } data;
  data.f = &func;
  return tcpip_api_call(
    // The lambda here constructs a C function which perfectly forwards the call to the functor.
    +[](struct tcpip_api_call_data *c) -> err_t {
      return (*reinterpret_cast<call_data *>(c)->f)();
    },
    &data.call
  );
#endif
}
