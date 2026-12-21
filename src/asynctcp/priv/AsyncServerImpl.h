// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/AsyncServer.h"
#include "asynctcp/priv/Macros.h"

#include <memory>

extern "C" {
#include "lwip/tcp.h"
}

/*
  Server implementation class

  This has the same basic pattern as AsyncClient: an underlying shared_ptr allows the
  event dispatcher to hold the implementation in scope if it is destroyed by the application
  while a connection is being constructed.

  _facade is the orphan indicator.  ~AsyncServer() clears it, and a queued connection that
  finds it null is dropped as though it never arrived.  A connection accepted before end()
  is dropped too, on the epoch rather than on _pcb - see below.  Both are checked when the
  connection is dequeued; one already dequeued is delivered, as a client's event is after
  close().

  One consequence of outliving the facade: the last reference can be dropped by a purge on
  the LwIP thread, so this object's destructor - and with it the application's onClient
  std::function - can run there.  That is the same exposure AsyncClientImpl's callbacks
  have, and the same caution applies: nothing captured by a handler may re-enter the
  library from its own destructor.
*/
class AsyncServerImpl : public std::enable_shared_from_this<AsyncServerImpl> {
public:
  AsyncServerImpl(AsyncServer *facade, ip_addr_t addr, uint16_t port)
    : _pcb(nullptr), _epoch(0), _facade(facade), _addr(addr), _port(port), _noDelay(false), _connect_cb(nullptr), _connect_cb_arg(nullptr) {}
  ~AsyncServerImpl() {
    // end() here would be wrong for the same reason ~AsyncClientImpl does not close: the
    // last reference can be dropped by a purge on the LwIP thread, and end() is a
    // transaction, which from there would wait for itself.  Every path that releases the
    // implementation has already stopped it listening.
    ASYNCTCP_ASSERT(!_pcb);
  }

  AsyncServerImpl(const AsyncServerImpl &) = delete;
  AsyncServerImpl &operator=(const AsyncServerImpl &) = delete;

  // Written only inside the LwIP context; null once we have stopped listening.
  tcp_pcb *_pcb;

  /*
    Which listening session we are on.  Bumped in LwIP context in end() to ensure any pending
    connections do not get mishandled if a client should call end() then begin() before LwIP
    can dispatch them.  Written under both the LwIP lock and the queue mutex, so tcp_accept()
    and the dequeue can each read it under the one they hold.
  */
  uint32_t _epoch;

  // Cleared by ~AsyncServer() under the queue mutex, and read under it at dequeue.
  AsyncServer *_facade;

  // Not synchronized: set up before begin() and read afterwards.
  ip_addr_t _addr;
  uint16_t _port;
  bool _noDelay;
  AcConnectHandler _connect_cb;
  void *_connect_cb_arg;

  ASYNCTCP_ALWAYS_INLINE void onClient(AcConnectHandler cb, void *arg);
  ASYNCTCP_ALWAYS_INLINE void begin();
  ASYNCTCP_ALWAYS_INLINE void end();
  ASYNCTCP_ALWAYS_INLINE void setNoDelay(bool nodelay);
  ASYNCTCP_ALWAYS_INLINE bool getNoDelay() const;
  ASYNCTCP_ALWAYS_INLINE uint8_t status() const;
  int8_t _accepted(AsyncClient *client);
};
