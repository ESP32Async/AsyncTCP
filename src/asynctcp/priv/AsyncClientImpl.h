// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/AsyncClient.h"
#include "asynctcp/priv/Macros.h"
#include "asynctcp/priv/Platform.h"

#include <memory>

extern "C" {
#include "lwip/tcp.h"
}

/*
  A name lookup in flight.  LwIP owns it until it answers; until then the client points at
  it, and it back at the client.  Abandoning or superseding the lookup, in LwIP context,
  clears both, so the answer never reaches a client that may since have been destroyed.
*/
struct dns_lookup {
  AsyncClientImpl *client;
};

/*
  Client implementation, held by shared_ptr.

  The AsyncClient facade is created and destroyed by the application, but LwIP and the
  event queue both hold pointers that outlive it.  Putting the state here and sharing
  ownership of it means neither has to care: the facade and each queued event own the
  implementation, and it lives until the last of them lets go.

  Because the callbacks live here rather than on the facade, they stay in scope while
  being called, ensuring that any captures remain alive until the callback completes,
  even if the AsyncClient object is destroyed.

  The contexts passed to LwIP are deliberately not owners, and each is cleared before
  destruction.

  _facade is nulled when the application's object is destroyed.  Callback dispatch is
  always gated on it, so a detached implementation runs no user code and any leftover
  events simply drain.
*/
class AsyncClientImpl : public std::enable_shared_from_this<AsyncClientImpl> {
public:
  explicit AsyncClientImpl(AsyncClient *facade);
  ~AsyncClientImpl();

  AsyncClientImpl(const AsyncClientImpl &) = delete;
  AsyncClientImpl &operator=(const AsyncClientImpl &) = delete;

  /*
    Members held under LwIP context
  */
  tcp_pcb *_pcb;
  uint16_t _connect_port;
  dns_lookup *_dns_token;  // the lookup in flight, if any
  bool _dispose_owed;      // a terminal notification is owed to the application

  /*
    Not synchronized.  The handlers are installed by the application before it connects
    and read by the async task when it dispatches; the rest is connection state that the
    async task owns in practice, touched from the calling task only through calls the
    application is expected not to make from two tasks at once against one client.
  */
  AsyncClient *_facade;  // nulled once the application's object is destroyed

  AcConnectHandler _connect_cb;
  void *_connect_cb_arg;
  AcConnectHandler _discard_cb;
  void *_discard_cb_arg;
  AcAckHandler _sent_cb;
  void *_sent_cb_arg;
  AcErrorHandler _error_cb;
  void *_error_cb_arg;
  AcDataHandler _recv_cb;
  void *_recv_cb_arg;
  AcPacketHandler _pb_cb;
  void *_pb_cb_arg;
  AcTimeoutHandler _timeout_cb;
  void *_timeout_cb_arg;
  AcConnectHandler _poll_cb;
  void *_poll_cb_arg;

  bool _ack_pcb;
  uint32_t _tx_last_packet;
  uint32_t _rx_ack_len;
  uint32_t _rx_last_packet;
  uint32_t _rx_timeout;
  uint32_t _ack_since;  // ack timer; 0 = idle
  uint32_t _ack_timeout;
  uint32_t _in_callback_ack_len;  // bytes handed to onData but not yet acked

  ASYNCTCP_ALWAYS_INLINE bool connect(ip_addr_t addr, uint16_t port);
  ASYNCTCP_ALWAYS_INLINE bool connect(const char *host, uint16_t port);
#ifdef ARDUINO
  ASYNCTCP_ALWAYS_INLINE bool connect(const IPAddress &ip, uint16_t port);
#if LWIP_IPV6 && ESP_IDF_VERSION_MAJOR < 5
  ASYNCTCP_ALWAYS_INLINE bool connect(const IPv6Address &ip, uint16_t port);
#endif
#endif
  ASYNCTCP_ALWAYS_INLINE void close();
  ASYNCTCP_ALWAYS_INLINE int8_t abort();
  ASYNCTCP_ALWAYS_INLINE bool free();

  ASYNCTCP_ALWAYS_INLINE bool canSend() const;
  ASYNCTCP_ALWAYS_INLINE size_t space() const;
  ASYNCTCP_ALWAYS_INLINE size_t add(const char *data, size_t size, uint8_t apiflags);
  ASYNCTCP_ALWAYS_INLINE bool send();
  ASYNCTCP_ALWAYS_INLINE size_t write(const char *data, size_t size, uint8_t apiflags);

  ASYNCTCP_ALWAYS_INLINE uint8_t state() const;
  ASYNCTCP_ALWAYS_INLINE bool connecting() const;
  ASYNCTCP_ALWAYS_INLINE bool connected() const;
  ASYNCTCP_ALWAYS_INLINE bool disconnecting() const;
  ASYNCTCP_ALWAYS_INLINE bool disconnected() const;
  ASYNCTCP_ALWAYS_INLINE bool freeable() const;

  ASYNCTCP_ALWAYS_INLINE uint16_t getMss() const;
  ASYNCTCP_ALWAYS_INLINE uint32_t getRxTimeout() const;
  ASYNCTCP_ALWAYS_INLINE void setRxTimeout(uint32_t timeout);
  ASYNCTCP_ALWAYS_INLINE uint32_t getAckTimeout() const;
  ASYNCTCP_ALWAYS_INLINE void setAckTimeout(uint32_t timeout);
  ASYNCTCP_ALWAYS_INLINE void setNoDelay(bool nodelay) const;
  ASYNCTCP_ALWAYS_INLINE bool getNoDelay();
  ASYNCTCP_ALWAYS_INLINE void setKeepAlive(uint32_t ms, uint8_t cnt);

  ASYNCTCP_ALWAYS_INLINE uint32_t getRemoteAddress() const;
  ASYNCTCP_ALWAYS_INLINE uint16_t getRemotePort() const;
  ASYNCTCP_ALWAYS_INLINE uint32_t getLocalAddress() const;
  ASYNCTCP_ALWAYS_INLINE uint16_t getLocalPort() const;
  ASYNCTCP_ALWAYS_INLINE ip4_addr_t getRemoteAddress4() const;
  ASYNCTCP_ALWAYS_INLINE ip4_addr_t getLocalAddress4() const;
#if LWIP_IPV6
  ASYNCTCP_ALWAYS_INLINE ip6_addr_t getRemoteAddress6() const;
  ASYNCTCP_ALWAYS_INLINE ip6_addr_t getLocalAddress6() const;
#ifdef ARDUINO
#if ESP_IDF_VERSION_MAJOR < 5
  ASYNCTCP_ALWAYS_INLINE IPv6Address remoteIP6() const;
  ASYNCTCP_ALWAYS_INLINE IPv6Address localIP6() const;
#else
  ASYNCTCP_ALWAYS_INLINE IPAddress remoteIP6() const;
  ASYNCTCP_ALWAYS_INLINE IPAddress localIP6() const;
#endif
#endif
#endif
#ifdef ARDUINO
  ASYNCTCP_ALWAYS_INLINE IPAddress remoteIP() const;
  ASYNCTCP_ALWAYS_INLINE IPAddress localIP() const;
#endif

  ASYNCTCP_ALWAYS_INLINE void ackPacket(struct pbuf *pb);
  ASYNCTCP_ALWAYS_INLINE size_t ack(size_t len);
  ASYNCTCP_ALWAYS_INLINE void ackLater();
  ASYNCTCP_ALWAYS_INLINE const char *stateToString() const;

  void _adopt(tcp_pcb *pcb);
  int8_t _connected(tcp_pcb *pcb, int8_t err);
  void _error(int8_t err);
  void _report_error(int8_t err);
  int8_t _poll(tcp_pcb *pcb);
  int8_t _sent(tcp_pcb *pcb, uint16_t len, uint32_t time);
  int8_t _fin(tcp_pcb *pcb, int8_t err);
  int8_t _recv(tcp_pcb *pcb, pbuf *pb, int8_t err);

  // Add and send internal implementations; must be called in LwIP context
  // These are called out to share code with write(), but allow the whole
  // sequence to go in a single LwIP lock transaction.
  size_t _add_locked(const char *data, size_t size, uint8_t apiflags);
  err_t _send_locked();
};
