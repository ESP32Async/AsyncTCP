// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/AsyncClient.h"

class AsyncServerImpl;

class AsyncServer {
public:
  AsyncServer(ip_addr_t addr, uint16_t port);
#ifdef ARDUINO
  AsyncServer(IPAddress addr, uint16_t port);
#if __has_include(<IPv6Address.h>) && LWIP_IPV6  // ASYNC_TCP_HAS_IPV6ADDRESS
  AsyncServer(IPv6Address addr, uint16_t port);
#endif
#endif
  AsyncServer(uint16_t port);
  ~AsyncServer();

  // False if the server could not be allocated.  It then never listens.
  bool valid() const {
    return _impl != nullptr;
  }

  // Noncopyable: the implementation holds one back-pointer, so a second facade sharing it
  // would leave one of them unreachable from it.
  AsyncServer(const AsyncServer &) = delete;
  AsyncServer &operator=(const AsyncServer &) = delete;

  // Nonmovable
  AsyncServer(AsyncServer &&) = delete;
  AsyncServer &operator=(AsyncServer &&) = delete;

  void onClient(AcConnectHandler cb, void *arg);
  void begin();
  void end();
  void setNoDelay(bool nodelay);
  bool getNoDelay() const;
  uint8_t status() const;

protected:
  friend class AsyncTCP_detail;

  // As with AsyncClient, every scrap of state lives in the implementation object, which
  // outlives this facade: a connection accepted but not yet delivered holds a reference to
  // it.  Destroying an AsyncServer clears the implementation's back-pointer, which is how
  // a connection still in flight learns that there is no longer anywhere to deliver it.
  std::shared_ptr<AsyncServerImpl> _impl;
};
