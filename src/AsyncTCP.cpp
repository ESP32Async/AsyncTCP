// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#include "AsyncTCP.h"
#include "AsyncTCPLogging.h"
#include "AsyncTCPSimpleIntrusiveList.h"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <memory>
#include <new>
#include <type_traits>

/**
 * Assertion macros
 * ESP-IDF leaves assertions on by default; we prefer the opposite as performance in this layer is critical.
 */
#ifdef CONFIG_ASYNC_TCP_ASSERTIONS
#define ASYNCTCP_ASSERT(x) assert(x)
#else
#define ASYNCTCP_ASSERT(x) ((void)0)
#endif

/**
 * Utility macro
 *
 * Most API functions are delegated to the impl class.  Ensure the wrapped functions are always inlined
 * to avoid the extra function call overhead.
*/
#define ASYNCTCP_ALWAYS_INLINE __attribute__((always_inline)) inline

/**
 * LibreTiny specific configurations
 */
#if defined(LIBRETINY)
#include <Arduino.h>
// LibreTiny does not support IDF - disable code that expects it to be available
#define ESP_IDF_VERSION_MAJOR (0)
// xTaskCreatePinnedToCore is not available, force single-core operation
#define CONFIG_FREERTOS_UNICORE 1
// ESP watchdog is not available
#undef CONFIG_ASYNC_TCP_USE_WDT
#define CONFIG_ASYNC_TCP_USE_WDT 0
#endif  // LIBRETINY

/**
 * Arduino specific configurations
 */
#if defined(ARDUINO) && !defined(LIBRETINY)
#include <Arduino.h>
#include <esp_idf_version.h>
#if (ESP_IDF_VERSION_MAJOR >= 5)
#include <NetworkInterface.h>
#endif  // ESP_IDF_VERSION_MAJOR
#endif  // ARDUINO

/**
 * ESP-IDF specific configurations
 */
#if !defined(LIBRETINY) && !defined(ARDUINO)
#include "esp_timer.h"
static unsigned long millis() {
  return (unsigned long)(esp_timer_get_time() / 1000ULL);
}
[[maybe_unused]]
static unsigned long micros() {
  return static_cast<unsigned long>(esp_timer_get_time());
}
#endif  // !LIBRETINY && !ARDUINO

extern "C" {
#include "lwip/dns.h"
#include "lwip/err.h"
#include "lwip/inet.h"
#include "lwip/opt.h"
#include "lwip/tcp.h"
#include "lwip/tcpip.h"
#include "lwip/priv/tcpip_priv.h"
}

#if CONFIG_ASYNC_TCP_USE_WDT
#include "esp_task_wdt.h"
#endif

// Required for:
// https://github.com/espressif/arduino-esp32/blob/3.0.3/libraries/Network/src/NetworkInterface.cpp#L37-L47

#if CONFIG_ASYNC_TCP_USE_WDT
#include "esp_task_wdt.h"
#define ASYNC_TCP_MAX_TASK_SLEEP (pdMS_TO_TICKS(1000 * CONFIG_ESP_TASK_WDT_TIMEOUT_S) / 4)
#else
#define ASYNC_TCP_MAX_TASK_SLEEP portMAX_DELAY
#endif

/**
 * async_tcp_log_elapsed
 * Log the time elapsed in a given statement (typically the user callbacks).  Useful for performance monitoring and debugging.
 * The complex gate is because micros() is opaque to the compiler and cannot be optimized away when unused, so we
 * only enable this feature if verbose logging is enabled.
 */
#if defined(CONFIG_ASYNC_TCP_DEBUG) || defined(CONFIG_ASYNC_TCP_LOG_CUSTOM) || (defined(CORE_DEBUG_LEVEL) && (CORE_DEBUG_LEVEL >= 5)) \
  || (defined(LOG_LOCAL_LEVEL) && (LOG_LOCAL_LEVEL >= 5))
#define async_tcp_log_elapsed(tag, statement)                                                 \
  {                                                                                           \
    const uint32_t s_time = micros();                                                         \
    statement;                                                                                \
    async_tcp_log_v("%s took %" PRIu32 " us", tag, static_cast<uint32_t>(micros()) - s_time); \
  }
#else
#define async_tcp_log_elapsed(tag, statement) \
  { statement; }
#endif

/**
 * LwIP locking
 *
 * Utilities for managing LwIP TCP core mutexing.  Includes two features
 * - tcp_core_guard: a guard class usable when LWIP_TCPIP_CORE_LOCKING exposes the mutex for direct usage
 * - with_tcp_core_lock: a metafunction that runs a function inside the LwIP TCP core lock context, using the most efficient method available on the current build.
 *
 * https://github.com/espressif/arduino-esp32/issues/10526
 */
namespace {
#if LWIP_TCPIP_CORE_LOCKING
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
#else   // LWIP_TCPIP_CORE_LOCKING
struct tcp_core_guard {
} __attribute__((unused));
#endif  // LWIP_TCPIP_CORE_LOCKING

/*
  Locking metafunction for TCP core operations.

  Runs a function inside the LwIP context by whichever route is cheapest on this build.
  Where the core lock exists we take it and call straight through, which avoids marshaling
  the arguments through a message.  Where direct locking is not available, we wrap the function
  call with tcpip_api_call.
*/
template<typename T> err_t with_tcp_core_lock(T &&func) {
#if LWIP_TCPIP_CORE_LOCKING || NO_SYS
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

}  // anonymous namespace

/*
  TCP poll interval is specified in terms of the TCP coarse timer interval, which is called twice a second
  https://github.com/espressif/esp-lwip/blob/2acf959a2bb559313cd2bf9306c24612ba3d0e19/src/core/tcp.c#L1895
*/
#define CONFIG_ASYNC_TCP_POLL_TIMER 1

// Depth of the pending-connection queue handed to tcp_listen_with_backlog()
#define ASYNCTCP_LISTEN_BACKLOG 5

/*
 * TCP/IP Event Task
 * */

typedef enum {
  LWIP_TCP_SENT,
  LWIP_TCP_RECV,
  LWIP_TCP_FIN,
  LWIP_TCP_ERROR,
  LWIP_TCP_POLL,
  LWIP_TCP_CONNECTED
} lwip_tcp_event_t;

struct lwip_tcp_event_packet_t {
  lwip_tcp_event_packet_t *next;
  lwip_tcp_event_t event;
  std::shared_ptr<AsyncClientImpl> impl;  // keeps it alive for the life of the event
  union {
    struct {
      tcp_pcb *pcb;
      int8_t err;
    } connected;
    struct {
      int8_t err;
    } error;
    struct {
      tcp_pcb *pcb;
      uint16_t len;
      uint32_t time;
    } sent;
    struct {
      tcp_pcb *pcb;
      pbuf *pb;
      int8_t err;
    } recv;
    struct {
      tcp_pcb *pcb;
      int8_t err;
    } fin;
    struct {
      tcp_pcb *pcb;
    } poll;
  };

  inline lwip_tcp_event_packet_t(lwip_tcp_event_t _event, std::shared_ptr<AsyncClientImpl> _impl) : next(nullptr), event(_event), impl(std::move(_impl)){};
};

// Detail class for interacting with AsyncClient internals, but without exposing the API
class AsyncTCP_detail {
public:
  // Helper functions
  static void __attribute__((visibility("internal"))) handle_async_event(lwip_tcp_event_packet_t *event);
  static bool __attribute__((visibility("internal"))) service_accept();

  // LwIP TCP event callbacks that (will) require privileged access
  static int8_t __attribute__((visibility("internal"))) tcp_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *pb, int8_t err);
  static int8_t __attribute__((visibility("internal"))) tcp_sent(void *arg, struct tcp_pcb *pcb, uint16_t len);
  static void __attribute__((visibility("internal"))) tcp_error(void *arg, int8_t err);
  static int8_t __attribute__((visibility("internal"))) tcp_poll(void *arg, struct tcp_pcb *pcb);
  static int8_t __attribute__((visibility("internal"))) tcp_accept(void *arg, tcp_pcb *pcb, int8_t err);
  static void __attribute__((visibility("internal"))) tcp_dns_found(const char *name, const ip_addr_t *ipaddr, void *arg);
};

namespace {
// Global queue mutex
static SemaphoreHandle_t _async_queue_mutex = nullptr;

// Created by _start_async_task(), which every path that can queue an event passes first.
// Unsynchronized, as _start_async_task() always has been.
static bool _init_queue_mutex() {
  if (!_async_queue_mutex) {
    _async_queue_mutex = xSemaphoreCreateMutex();
    if (!_async_queue_mutex) {
      async_tcp_log_e("Failed to create the queue mutex");
    }
  }
  return _async_queue_mutex != nullptr;
}

// Guard class for the global queue
class queue_mutex_guard {
  bool holds_mutex;

public:
  // For paths that can only run once _start_async_task() has succeeded.
  ASYNCTCP_ALWAYS_INLINE queue_mutex_guard() : holds_mutex(xSemaphoreTake(_async_queue_mutex, portMAX_DELAY)) {};
  // For paths that can run before it ever has: takes nothing if the mutex was never created,
  // in which case nothing can have been queued and no task is reading.
  enum if_created_t {
    if_created
  };
  ASYNCTCP_ALWAYS_INLINE explicit queue_mutex_guard(if_created_t) : holds_mutex(_async_queue_mutex && xSemaphoreTake(_async_queue_mutex, portMAX_DELAY)){};
  ASYNCTCP_ALWAYS_INLINE ~queue_mutex_guard() {
    if (holds_mutex) {
      xSemaphoreGive(_async_queue_mutex);
    }
  };
  inline explicit operator bool() const {
    return holds_mutex;
  };
};

/**
 * make_shared_nothrow - nonthrowing shared_ptr construction
 *
 * std::make_shared cannot report allocation failure without exceptions.  Instead, allocate
 * the storage up front and hand it to std::allocate_shared, so the library still builds its
 * own control block and object together, and failure is reported before anything is built.
 *
 * The storage is sized from libstdc++'s control block type, so it is exact; allocate()
 * checks that this is the type the library actually requests.  The allocator stored in the
 * block is empty, so the block is the same size as make_shared's.  The copy that allocates
 * is built from a reference to the caller's request, which is how it finds the storage.
 */
template<typename T> struct prealloc_tag;
template<typename U, typename T> struct prealloc_alloc;
template<typename U, typename T> using prealloc_rebind = typename std::conditional<std::is_same<U, T>::value, prealloc_tag<T>, prealloc_alloc<U, T>>::type;
#if defined(__GLIBCXX__)
template<typename T> using prealloc_block = std::_Sp_counted_ptr_inplace<T, prealloc_tag<T>, __gnu_cxx::__default_lock_policy>;
#else
#error "This C++ stdlib is not supported yet; please define prealloc_block as the in-place control block type"
#endif

// Deallocation tag - stored in control block, 0 bytes size
template<typename T> struct prealloc_tag {
  using value_type = T;
  // Rebinding to any other type promotes to a prealloc_alloc.
  // This allows us to store 0 bytes in the control block, but supply the actual storage to allocate_shared
  template<typename U> struct rebind {
    using other = prealloc_rebind<U, T>;
  };
  T *allocate(size_t);  // never called
  void deallocate(T *p, size_t) {
    delete[] reinterpret_cast<char *>(p);
  }
};

// Subclass of the above that stores the buffer.  Allows us to upcast to the 0-byte type.
template<typename T> struct prealloc_request : prealloc_tag<T> {
  char *buf;
};

// Actual allocation implementation, constructed via prealloc_rebind around a prealloc_tag
// Essentially promotes the prealloc_request to a full allocator for the control block; origin
// is assumed to be a reference to an underlying prealloc_request that was previously allocated
// by make_shared_nothrow.
// During deallocation, we can simply delete the buffer as we are directly passed the pointer.
template<typename U, typename T> struct prealloc_alloc {
  using value_type = U;
  template<typename V> struct rebind {
    using other = prealloc_rebind<V, T>;
  };
  const prealloc_tag<T> *origin;  // only a prealloc_request when allocating
  prealloc_alloc(const prealloc_tag<T> &tag) : origin(&tag) {}
  U *allocate(size_t) {
    static_assert(std::is_same<U, prealloc_block<T>>::value, "storage was sized for a different control block");
    return reinterpret_cast<U *>(static_cast<const prealloc_request<T> *>(origin)->buf);
  }
  void deallocate(U *p, size_t) {
    delete[] reinterpret_cast<char *>(p);
  }
};

// make_shared_nothrow
// Nonthrowing version of make_shared: returns an empty shared_ptr if the allocation fails.
// Like `make_shared`, uses a single, correctly-sized allocation for control block and object in one transaction.
template<typename T, typename... Args> std::shared_ptr<T> make_shared_nothrow(Args &&...args) {
  static_assert(alignof(prealloc_block<T>) <= alignof(std::max_align_t), "overaligned control block");
  prealloc_request<T> request;
  request.buf = new (std::nothrow) char[sizeof(prealloc_block<T>)];
  if (!request.buf) {
    return nullptr;
  }
  return std::allocate_shared<T>(static_cast<const prealloc_tag<T> &>(request), std::forward<Args>(args)...);
}

// A FIFO linked through T::_ready_next, which points back at its own object while that is
// on no list.  It does not own what it holds.  Moving empties the source.
template<typename T> struct ready_fifo {
  T *head = nullptr;
  T **tail = &head;

  ready_fifo() = default;

  ready_fifo &operator=(ready_fifo &&o) {
    ASYNCTCP_ASSERT(!head);
    head = o.head;
    tail = head ? o.tail : &head;
    o.head = nullptr;
    o.tail = &o.head;
    return *this;
  }

  static bool listed(const T *t) {
    return t->_ready_next != t;
  }

  void push_back(T *t) {
    t->_ready_next = nullptr;
    *tail = t;
    tail = &t->_ready_next;
  }

  T *pop_front() {
    T *t = head;
    if (t) {
      head = t->_ready_next;
      if (!head) {
        tail = &head;
      }
      t->_ready_next = t;
    }
    return t;
  }
};
}  // anonymous namespace

static SimpleIntrusiveList<lwip_tcp_event_packet_t> _async_queue;
static TaskHandle_t _async_service_task_handle = NULL;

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
    Held under the queue mutex.  An accepted connection waits on its server's list, holding
    itself, until the async task gives it a facade.
  */
  std::shared_ptr<AsyncClientImpl> _ready_self;
  AsyncClientImpl *_ready_next;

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

/*
  Server implementation class

  This has the same basic pattern as AsyncClient: the async task takes over the facade's
  reference if the application destroys it while the task still has the implementation
  listed, or is delivering a connection from it.

  Accepted connections wait in _accepts, and the server on the ready list, until the async
  task hands them to onClient.  end() closes any still waiting; one the task has already
  taken is delivered, as a client's callback is after close().
*/
class AsyncServerImpl {
public:
  AsyncServerImpl(ip_addr_t addr, uint16_t port)
    : _pcb(nullptr), _ready_next(this), _addr(addr), _port(port), _noDelay(false), _connect_cb(nullptr), _connect_cb_arg(nullptr) {}
  ~AsyncServerImpl() {
    // Every path that releases the implementation has already stopped it listening.
    ASYNCTCP_ASSERT(!_pcb);
    ASYNCTCP_ASSERT(!ready_fifo<AsyncServerImpl>::listed(this));
  }

  AsyncServerImpl(const AsyncServerImpl &) = delete;
  AsyncServerImpl &operator=(const AsyncServerImpl &) = delete;

  // Written only inside the LwIP context; null once we have stopped listening.
  tcp_pcb *_pcb;

  // Held under the queue mutex.  Each accepted client holds itself in _ready_self until delivered.
  ready_fifo<AsyncClientImpl> _accepts;
  // The facade owns us; this holds us instead once it is destroyed while the async task still
  // has us listed or in hand.
  std::shared_ptr<AsyncServerImpl> _ready_self;
  AsyncServerImpl *_ready_next;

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

static uint32_t _xor_shift_state = 31;  // any nonzero seed will do
static uint32_t _xor_shift_next() {
  uint32_t x = _xor_shift_state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return _xor_shift_state = x;
}

static void _free_event(lwip_tcp_event_packet_t *evpkt) {
  if ((evpkt->event == LWIP_TCP_RECV) && (evpkt->recv.pb != nullptr)) {
    pbuf_free(evpkt->recv.pb);
  }
  delete evpkt;  // releases the event's reference to the implementation
}

static inline void _send_async_event(lwip_tcp_event_packet_t *e) {
  ASYNCTCP_ASSERT(e != nullptr);
  ASYNCTCP_ASSERT(e->impl != nullptr);
  _async_queue.push_back(e);
  xTaskNotifyGive(_async_service_task_handle);
}

static inline lwip_tcp_event_packet_t *_get_async_event() {
  lwip_tcp_event_packet_t *result = nullptr;
  // Discarded events are disposed of once the mutex is released, to keep pbuf_free() and
  // close() out of the critical section.
  lwip_tcp_event_packet_t *discarded = nullptr;

  {
    queue_mutex_guard guard;
    while (1) {
      lwip_tcp_event_packet_t *e = _async_queue.pop_front();

      if ((!e) || (e->event != LWIP_TCP_POLL)) {
        result = e;
        break;
      }

      /*
      Let's try to coalesce two (or more) consecutive poll events into one
      this usually happens with poor implemented user-callbacks that are runs too long and makes poll events to stack in the queue
      if consecutive user callback for a same connection runs longer that poll time then it will fill the queue with events until it deadlocks.
      This is a workaround to mitigate such poor designs and won't let other events/connections to starve the task time.
      It won't be effective if user would run multiple simultaneous long running callbacks due to message interleaving.
      todo: implement some kind of fair dequeuing or (better) simply punish user for a bad designed callbacks by resetting hog connections
    */
      for (lwip_tcp_event_packet_t *next_pkt = _async_queue.begin(); next_pkt && (next_pkt->impl == e->impl) && (next_pkt->event == LWIP_TCP_POLL);
           next_pkt = _async_queue.begin()) {
        // if the next event that will come is a poll event for the same connection, we can discard it and continue
        auto dup = _async_queue.pop_front();
        dup->next = discarded;
        discarded = dup;
        async_tcp_log_d("coalescing polls, network congestion or async callbacks might be too slow!");
      }

      /*
      now we have to decide if to proceed with poll callback handler or discard it?
      poor designed apps using asynctcp without proper dataflow control could flood the queue with interleaved pool/ack events.
      I.e. on each poll app would try to generate more data to send, which in turn results in additional ack event triggering chain effect
      for long connections. Or poll callback could take long time starving other connections. Anyway our goal is to keep the queue length
      grows under control (if possible) and poll events are the safest to discard.
      Let's discard poll events processing using linear-increasing probability curve when queue size grows over 3/4
      Poll events are periodic and connection could get another chance next time
    */
      if (_async_queue.size() > (_xor_shift_next() % CONFIG_ASYNC_TCP_QUEUE_SIZE / 4 + CONFIG_ASYNC_TCP_QUEUE_SIZE * 3 / 4)) {
        e->next = discarded;
        discarded = e;
        async_tcp_log_d("discarding poll due to queue congestion");
        continue;
      }

      result = e;
      break;
    }
  }

  while (discarded) {
    auto t = discarded;
    discarded = t->next;
    _free_event(t);
  }
  return result;
}

static size_t _remove_events_for_client(AsyncClientImpl *client, lwip_tcp_event_packet_t *terminal_event = nullptr) {
  lwip_tcp_event_packet_t *removed_event_chain;
  {
    queue_mutex_guard guard(queue_mutex_guard::if_created);
    if (!guard) {
      // Never started, so nothing can have been queued.  A terminal event comes from an
      // LwIP callback, and a bound pcb implies a started task.
      ASYNCTCP_ASSERT(!terminal_event);
      return 0;
    }
    removed_event_chain = _async_queue.remove_if([=](lwip_tcp_event_packet_t &pkt) {
      return pkt.impl.get() == client;
    });
    if (terminal_event) {
      _send_async_event(terminal_event);
    }
  }

  size_t count = 0;
  while (removed_event_chain) {
    ++count;
    auto t = removed_event_chain;
    removed_event_chain = t->next;
    _free_event(t);
  }
  return count;
};

// Servers with accepted connections waiting, and the one whose onClient the async task is
// running, if any.  Guarded by the queue mutex.
static ready_fifo<AsyncServerImpl> _ready_servers;
static AsyncServerImpl *_servicing_server = nullptr;

// Release an implementation whose facade was destroyed while the async task had it.  Out
// of line: it is rare.
template<typename T> static void __attribute__((noinline)) _release(T *impl) {
  impl->_ready_self.reset();
}

// Must hold the queue mutex.  Finished with impl: return it if its facade went meanwhile, as
// it is then ours to release.
template<typename T> static ASYNCTCP_ALWAYS_INLINE T *_finish(T *&servicing) {
  T *impl = servicing;
  servicing = nullptr;
  return (impl && impl->_ready_self && !ready_fifo<T>::listed(impl)) ? impl : nullptr;
}

// Deliver one accepted connection, if a server has one waiting.  Returns false if none does.
bool AsyncTCP_detail::service_accept() {
  AsyncServerImpl *server;
  AsyncServerImpl *orphan;
  std::shared_ptr<AsyncClientImpl> client;  // released after the mutex
  bool failed = false;
  {
    queue_mutex_guard guard;
    orphan = _finish(_servicing_server);
    server = _ready_servers.pop_front();
    _servicing_server = server;
    if (server) {
      if (AsyncClientImpl *accepted = server->_accepts.pop_front()) {
        client = std::move(accepted->_ready_self);
        failed = !client->_pcb;
      }
      if (server->_accepts.head) {
        _ready_servers.push_back(server);
      }
    }
  }
  if (orphan) {
    _release(orphan);
  }
  if (!server) {
    return false;
  }
  // One that failed before it could be delivered is dropped as though it never arrived; its
  // error event drains, as it has no facade.
  if (client && !failed) {
    AsyncClient *c = new (std::nothrow) AsyncClient(client);
    if (c) {
      server->_accepted(c);
    } else {
      client->close();  // Failed to create a client facade
    }
  }
  return true;
}

void AsyncTCP_detail::handle_async_event(lwip_tcp_event_packet_t *e) {
  ASYNCTCP_ASSERT(e->impl);

  if ((e->impl->_facade == NULL)) {
    // A detached implementation has no facade to hand to the user's callbacks, so its
    // events simply drain.  The reference the event holds keeps it alive until then.
    // ets_printf("event arg == NULL: 0x%08x\n", e->recv.pcb);
  } else if (e->event == LWIP_TCP_RECV) {
    // ets_printf("-R: 0x%08x\n", e->recv.pcb);
    e->impl->_recv(e->recv.pcb, e->recv.pb, e->recv.err);
    e->recv.pb = nullptr;  // given to client
  } else if (e->event == LWIP_TCP_FIN) {
    // ets_printf("-F: 0x%08x\n", e->fin.pcb);
    e->impl->_fin(e->fin.pcb, e->fin.err);
  } else if (e->event == LWIP_TCP_SENT) {
    // ets_printf("-S: 0x%08x\n", e->sent.pcb);
    e->impl->_sent(e->sent.pcb, e->sent.len, e->sent.time);
  } else if (e->event == LWIP_TCP_POLL) {
    // ets_printf("-P: 0x%08x\n", e->poll.pcb);
    e->impl->_poll(e->poll.pcb);
  } else if (e->event == LWIP_TCP_ERROR) {
    // ets_printf("-E: 0x%08x %d\n", e->impl, e->error.err);
    e->impl->_error(e->error.err);
  } else if (e->event == LWIP_TCP_CONNECTED) {
    // ets_printf("C: 0x%08x 0x%08x %d\n", e->impl, e->connected.pcb, e->connected.err);
    e->impl->_connected(e->connected.pcb, e->connected.err);
  }
  _free_event(e);
}

static void _async_service_task(void *pvParameters) {
  async_tcp_log_d("Task 'async_tcp' started on core %d", static_cast<int>(xPortGetCoreID()));
#if CONFIG_ASYNC_TCP_USE_WDT
  if (esp_task_wdt_add(NULL) != ESP_OK) {
    async_tcp_log_w("Failed to add async task to WDT");
  }
#endif
  for (;;) {
    // Accepts first, so that a connection reaches the application before anything it is owed.
    for (;;) {
      if (!AsyncTCP_detail::service_accept()) {
        auto packet = _get_async_event();
        if (!packet) {
          break;
        }
        async_tcp_log_elapsed("handle_async_event", AsyncTCP_detail::handle_async_event(packet));
      }
#if CONFIG_ASYNC_TCP_USE_WDT
      esp_task_wdt_reset();
#endif
    }
    // queue is empty
    // DEBUG_PRINTF("Async task waiting 0x%08",(intptr_t)_async_queue_head);
    ulTaskNotifyTake(pdTRUE, ASYNC_TCP_MAX_TASK_SLEEP);
    // DEBUG_PRINTF("Async task woke = %d 0x%08x",q, (intptr_t)_async_queue_head);
#if CONFIG_ASYNC_TCP_USE_WDT
    esp_task_wdt_reset();
#endif
  }
#if CONFIG_ASYNC_TCP_USE_WDT
  esp_task_wdt_delete(NULL);
#endif
  vTaskDelete(NULL);
  _async_service_task_handle = NULL;
}

/*
static void _stop_async_task(){
    if(_async_service_task_handle){
        vTaskDelete(_async_service_task_handle);
        _async_service_task_handle = NULL;
    }
}
*/

static bool customTaskCreateUniversal(
  TaskFunction_t pxTaskCode, const char *const pcName, const uint32_t usStackDepth, void *const pvParameters, UBaseType_t uxPriority,
  TaskHandle_t *const pxCreatedTask, const BaseType_t xCoreID
) {
#ifndef CONFIG_FREERTOS_UNICORE
  if (xCoreID >= 0 && xCoreID < 2) {
    return xTaskCreatePinnedToCore(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, pxCreatedTask, xCoreID);
  } else {
#endif
    return xTaskCreate(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, pxCreatedTask);
#ifndef CONFIG_FREERTOS_UNICORE
  }
#endif
}

static bool _start_async_task() {
  if (!_init_queue_mutex()) {
    return false;
  }

  if (!_async_service_task_handle) {
    customTaskCreateUniversal(
      _async_service_task, "async_tcp", CONFIG_ASYNC_TCP_STACK_SIZE, NULL, CONFIG_ASYNC_TCP_PRIORITY, &_async_service_task_handle, CONFIG_ASYNC_TCP_RUNNING_CORE
    );
    if (!_async_service_task_handle) {
      return false;
    }
  }
  return true;
}

/*
 * LwIP Callbacks
 * */

// Defined below; tcp_dns_found() dials through it directly, being in LwIP context already.
static err_t _tcp_connect_in_context(AsyncClientImpl *client, const ip_addr_t *addr, uint16_t port);

// Attach an AsyncClient to a TCP PCB by setting the appropriate LwIP callbacks and argument.
static void _bind_tcp_callbacks(tcp_pcb *pcb, AsyncClientImpl *client) {
  tcp_arg(pcb, client);
  tcp_recv(pcb, &AsyncTCP_detail::tcp_recv);
  tcp_sent(pcb, &AsyncTCP_detail::tcp_sent);
  tcp_err(pcb, &AsyncTCP_detail::tcp_error);
  tcp_poll(pcb, &AsyncTCP_detail::tcp_poll, CONFIG_ASYNC_TCP_POLL_TIMER);
}

static void _reset_tcp_callbacks(tcp_pcb *pcb, AsyncClientImpl *client) {
  tcp_arg(pcb, NULL);
  tcp_sent(pcb, NULL);
  tcp_recv(pcb, NULL);
  tcp_err(pcb, NULL);
  tcp_poll(pcb, NULL, 0);
  if (client) {
    _remove_events_for_client(client);
  }
}

//  Stand down any outstanding name lookup.  Run in LwIP context to ensure atomicity with the tcp_dns_found() callback.
static void _abandon_resolve(AsyncClientImpl *client) {
  if (client && client->_dns_token) {
    client->_dns_token->client = nullptr;
    client->_dns_token = nullptr;
  }
}

// Callback when a connection is established.  pcb is already bound to the client.
static int8_t _tcp_connected(void *arg, tcp_pcb *pcb, int8_t err) {
  // ets_printf("+C: 0x%08x\n", pcb);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  lwip_tcp_event_packet_t *e = new (std::nothrow) lwip_tcp_event_packet_t{LWIP_TCP_CONNECTED, client->shared_from_this()};
  if (!e) {
    async_tcp_log_e("Failed to allocate event packet");
    return ERR_MEM;
  }
  e->connected.pcb = pcb;
  e->connected.err = err;
  client->_rx_last_packet = millis();
  queue_mutex_guard guard;
  _send_async_event(e);
  return ERR_OK;
}

int8_t AsyncTCP_detail::tcp_poll(void *arg, struct tcp_pcb *pcb) {
  if (pcb->state < ESTABLISHED) {
    // Still connecting; LwIP handles the SYN timeout itself
    return ERR_OK;
  }

  // throttle polling events queueing when event queue is getting filled up, let it handle _onack's
  {
    queue_mutex_guard guard;
    // async_tcp_log_d("qs:%u", _async_queue.size());
    if (_async_queue.size() > (_xor_shift_next() % CONFIG_ASYNC_TCP_QUEUE_SIZE / 2 + CONFIG_ASYNC_TCP_QUEUE_SIZE / 4)) {
      async_tcp_log_d("throttling");
      return ERR_OK;
    }
  }

  // ets_printf("+P: 0x%08x\n", pcb);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  lwip_tcp_event_packet_t *e = new (std::nothrow) lwip_tcp_event_packet_t{LWIP_TCP_POLL, client->shared_from_this()};
  if (!e) {
    async_tcp_log_e("Failed to allocate event packet");
    return ERR_MEM;
  }
  e->poll.pcb = pcb;

  queue_mutex_guard guard;
  _send_async_event(e);
  return ERR_OK;
}

int8_t AsyncTCP_detail::tcp_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *pb, int8_t err) {
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  lwip_tcp_event_packet_t *e = new (std::nothrow) lwip_tcp_event_packet_t{LWIP_TCP_RECV, client->shared_from_this()};
  if (!e) {
    async_tcp_log_e("Failed to allocate event packet");
    return ERR_MEM;
  }
  client->_rx_last_packet = millis();
  if (pb) {
    // ets_printf("+R: 0x%08x\n", pcb);
    e->recv.pcb = pcb;
    e->recv.pb = pb;
    e->recv.err = err;
  } else {
    // ets_printf("+F: 0x%08x\n", pcb);
    e->event = LWIP_TCP_FIN;
    e->fin.pcb = pcb;
    e->fin.err = err;
  }

  queue_mutex_guard guard;
  _send_async_event(e);
  return ERR_OK;
}

int8_t AsyncTCP_detail::tcp_sent(void *arg, struct tcp_pcb *pcb, uint16_t len) {
  // ets_printf("+S: 0x%08x\n", pcb);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  lwip_tcp_event_packet_t *e = new (std::nothrow) lwip_tcp_event_packet_t{LWIP_TCP_SENT, client->shared_from_this()};
  if (!e) {
    async_tcp_log_e("Failed to allocate event packet");
    return ERR_MEM;
  }
  e->sent.pcb = pcb;
  e->sent.len = len;
  uint32_t now = millis();
  e->sent.time = now - client->_tx_last_packet;
  // Update timeout tracking
  if (client->_ack_since) {
    // Re-arm the timer if we've still got outstanding data; otherwise cancel it
    client->_ack_since = (tcp_sndqueuelen(pcb) ? (now - (now == 0)) : 0);
  }
  client->_rx_last_packet = now;

  queue_mutex_guard guard;
  _send_async_event(e);
  return ERR_OK;
}

void AsyncTCP_detail::tcp_error(void *arg, int8_t err) {
  // ets_printf("+E: 0x%08x\n", arg);
  AsyncClientImpl *client = reinterpret_cast<AsyncClientImpl *>(arg);
  if ((client == nullptr) || (client->_pcb == nullptr)) {
    // Not the client that owns this pcb: there is nothing to report, and LwIP's
    // reference was already released when we forgot the pcb.
    async_tcp_log_e("error callback for a client with no pcb");
    return;
  }

  // LwIP has already freed the pcb; do not attempt to clear the callbacks.  Clear the
  // saved value in the client object to avoid future use.
  client->_pcb = nullptr;

  // Construct event packet first.  This will hold the client in scope in case we have yet to
  // process its ACCEPT event (ie. it has no facade yet, and so the ACCEPT event is the only reference).
  lwip_tcp_event_packet_t *e = new (std::nothrow) lwip_tcp_event_packet_t{LWIP_TCP_ERROR, client->shared_from_this()};
  if (e) {
    e->error.err = err;
  } else {
    async_tcp_log_e("Failed to allocate event packet");
  }

  // Remove all pending events for this client, and send the terminal error event if we could allocate it.
  _remove_events_for_client(client, e);
}

void AsyncTCP_detail::tcp_dns_found(const char *name, const ip_addr_t *ipaddr, void *arg) {
  // ets_printf("+DNS: name=%s ipaddr=0x%08x arg=%x\n", name, ipaddr, arg);
  // 'name' points into LwIP's DNS table, which the next lookup recycles; don't keep it.
  (void)name;
  // Adopt ownership of the lookup from the argument passed by LwIP.
  std::unique_ptr<dns_lookup> lookup(reinterpret_cast<dns_lookup *>(arg));
  AsyncClientImpl *client = lookup->client;
  if (!client) {
    return;  // close(), abort() or a newer lookup superseded this query
  }
  const uint16_t port = client->_connect_port;
  client->_dns_token = nullptr;  // lookup complete

  // Check that client isn't already open?
  if (client->_pcb) {
    return;  // connected by some other route while we were resolving
  }

  // Treat any-address or blocklist responses as failed lookups.
  const bool resolved = (ipaddr != nullptr) && !ip_addr_isany_val(*ipaddr);

  // Start the connection right away; we're already in LwIP context
  if (resolved && _tcp_connect_in_context(client, ipaddr, port) == ERR_OK) {
    return;
  }

  // The original DNS-based connect() reported "success" to the caller, so we must notify
  // them of the failure.  Queue an error event packet.
  lwip_tcp_event_packet_t *e = new (std::nothrow) lwip_tcp_event_packet_t{LWIP_TCP_ERROR, client->shared_from_this()};
  if (!e) {
    async_tcp_log_e("Failed to allocate event packet");
    return;
  }
  e->error.err = resolved ? ERR_CONN : -55;
  queue_mutex_guard guard;
  _send_async_event(e);
}

/*
 * TCP/IP API Calls
 * */

static esp_err_t _tcp_recved(AsyncClientImpl *client, size_t len) {
  if (!client->_pcb) {
    return ERR_CONN;
  }
  return with_tcp_core_lock([&]() -> err_t {
    if (!client->_pcb) {
      return ERR_CONN;
    }
    tcp_recved(client->_pcb, len);
    return ERR_OK;
  });
}

static err_t _tcp_connect_in_context(AsyncClientImpl *client, const ip_addr_t *addr, uint16_t port) {
#if LWIP_IPV4 && LWIP_IPV6
  tcp_pcb *pcb = tcp_new_ip_type(addr->type);
#else
  tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
#endif
  if (!pcb) {
    async_tcp_log_e("pcb == NULL");
    return ERR_MEM;
  }

  // Take ownership of the pcb
  client->_adopt(pcb);

  err_t err = tcp_connect(pcb, addr, port, (tcp_connected_fn)&_tcp_connected);
  if (err != ERR_OK) {
    // Failure - clean up
    _reset_tcp_callbacks(pcb, nullptr);
    // Work around LwIP bug
    // tcp_connect() may have taken a local port without adding the pcb to
    // tcp_bound_pcbs.  Clear it, or tcp_close() will try to remove the pcb from a list
    // it was never on.
    pcb->local_port = 0;
    if (tcp_close(pcb) != ERR_OK) {
      tcp_abort(pcb);
    }
    client->_pcb = nullptr;
    // Note that _adopt() armed _dispose_owed; the caller will need to clear it if it is no longer needed.
  }

  return err;
}

/*
  Async TCP Client
 */

AsyncClientImpl::AsyncClientImpl(AsyncClient *facade)
  : _pcb(nullptr), _connect_port(0), _dns_token(nullptr), _dispose_owed(false), _ready_next(this), _facade(facade), _connect_cb(0), _connect_cb_arg(0),
    _discard_cb(0), _discard_cb_arg(0), _sent_cb(0), _sent_cb_arg(0), _error_cb(0), _error_cb_arg(0), _recv_cb(0), _recv_cb_arg(0), _pb_cb(0), _pb_cb_arg(0),
    _timeout_cb(0), _timeout_cb_arg(0), _poll_cb(0), _poll_cb_arg(0), _ack_pcb(true), _tx_last_packet(0), _rx_ack_len(0), _rx_last_packet(0), _rx_timeout(0),
    _ack_since(0), _ack_timeout(CONFIG_ASYNC_TCP_MAX_ACK_TIME), _in_callback_ack_len(0) {}

AsyncClientImpl::~AsyncClientImpl() {
  // Every path that drops the last reference must ensure the binding was cleared first.
  // This can be called from the LwIP thread, so any cleanup must have been performed already.
  ASYNCTCP_ASSERT(!_pcb);
  ASYNCTCP_ASSERT(!ready_fifo<AsyncClientImpl>::listed(this));
}

AsyncClient::AsyncClient(tcp_pcb *pcb) : _impl(make_shared_nothrow<AsyncClientImpl>(this)) {
  if (pcb) {
    // The pcb's callbacks queue events, so the task must be there to take them.
    if (!_impl) {
      async_tcp_log_e("failed to allocate client");
    } else if (!_start_async_task()) {
      async_tcp_log_e("failed to start task");
    } else {
      _impl->_adopt(pcb);
      return;
    }
    // The pcb is ours, and nothing could deliver its events.  Close rather than abort:
    // in an accept callback, only the callback's return value can report ERR_ABRT.
    if (tcp_close(pcb) != ERR_OK) {
      async_tcp_log_e("failed to close pcb");
    }
  }
}

AsyncClient::AsyncClient(std::shared_ptr<AsyncClientImpl> impl) : _impl(std::move(impl)) {
  _impl->_facade = this;
}

AsyncClient::~AsyncClient() {
  // Given up first, so the onDisconnect the close below runs cannot connect again: nothing
  // could report that connection.
  std::shared_ptr<AsyncClientImpl> impl = std::move(_impl);
  if (!impl) {
    return;
  }
  // Unconditional, because whether there is anything to close is not knowable from here -
  // _pcb and the lookup token are both written by the LwIP thread, and a name lookup can
  // still turn into a bound pcb after we have looked.
  impl->close();
  // Detach: queued events and LwIP callbacks may still reach the implementation, but
  // must not run user code against a facade that no longer exists.
  impl->_facade = nullptr;
}

/*
 * Operators
 * */

bool AsyncClient::operator==(const AsyncClient &other) const {
  return _impl->_pcb == other._impl->_pcb;
}

/*
 * Callback Setters
 * */

/*
 * Main Public Methods
 * */

bool AsyncClientImpl::connect(ip_addr_t addr, uint16_t port) {
  if (_pcb) {
    async_tcp_log_d("already connected, state %d", _pcb->state);
    return false;
  }
  if (_dns_token) {
    async_tcp_log_d("name resolution in progress");
    return false;
  }
  if (_dispose_owed) {
    // A previous failed connection has not reported yet - the error event
    // is still queued (otherwise we'd have _pcb).  Treat this as "not ready
    // for a new connection".
    async_tcp_log_d("previous connection not yet reported");
    return false;
  }
  if (!_start_async_task()) {
    async_tcp_log_e("failed to start task");
    return false;
  }

  // One pass through the LwIP context for the whole sequence; see
  // _tcp_connect_in_context().  On failure it has already disposed of the pcb and cleared
  // _pcb, and no callbacks were raised.
  const err_t err = with_tcp_core_lock([&]() -> err_t {
    const err_t err = _tcp_connect_in_context(this, &addr, port);
    if (err != ERR_OK) {
      _dispose_owed = false;  // nothing was promised; released while we still hold the lock
    }
    return err;
  });
  if (err == ERR_OK) {
    return true;
  }
  async_tcp_log_d("connect failed");
  return false;
}
#ifdef ARDUINO
bool AsyncClientImpl::connect(const IPAddress &ip, uint16_t port) {
  ip_addr_t addr;
#if ESP_IDF_VERSION_MAJOR < 5
#if LWIP_IPV4 && LWIP_IPV6
  // if both IPv4 and IPv6 are enabled, ip_addr_t has a union field and the address type
  addr.u_addr.ip4.addr = ip;
  addr.type = IPADDR_TYPE_V4;
#else
  addr.addr = ip;
#endif
#else
  ip.to_ip_addr_t(&addr);
#endif

  return connect(addr, port);
}
#endif

#if LWIP_IPV6 && ESP_IDF_VERSION_MAJOR < 5
bool AsyncClientImpl::connect(const IPv6Address &ip, uint16_t port) {
  auto ipaddr = static_cast<const uint32_t *>(ip);
  ip_addr_t addr = IPADDR6_INIT(ipaddr[0], ipaddr[1], ipaddr[2], ipaddr[3]);

  return connect(addr, port);
}
#endif

bool AsyncClientImpl::connect(const char *host, uint16_t port) {
  ip_addr_t addr;

  if (_pcb) {
    async_tcp_log_d("already connected, state %d", _pcb->state);
    return false;
  }
  // For compatibility, calling `connect()` with a lookup outstanding supersedes
  // the previous lookup.
  if (_dispose_owed && !_dns_token) {
    // The previous connection has errored out but its async event hasn't run.
    // We can't cancel it -- it may already be pending on the async task.
    // So we treat this as "not ready for a new connection".
    async_tcp_log_d("previous connection not yet reported");
    return false;
  }

  if (!_start_async_task()) {
    async_tcp_log_e("failed to start task");
    return false;
  }

  // A lookup already in flight is superseded rather than refused.  Ignoring the new
  // call would silently dial the *previous* host and port and report success for it;
  // refusing would be the better API, but previous versions would (brokenly) accept
  // this (and then leak).  The classic case is a client retrying a "wedged" lookup --
  // it's not really wedged, LwIP guarantees a return, but the timeouts might be longer
  // than a client might expect.
  // To avoid this leak, we allocate a unique "lookup context" for each request, and
  // disown it if the request is superseded.  Ownership of the context lives in the
  // LwIP DNS callback once triggered.
  std::unique_ptr<dns_lookup> callback_state(new (std::nothrow) dns_lookup{this});
  if (!callback_state) {
    async_tcp_log_e("Failed to allocate the lookup context");
    return false;
  }

  // Start the lookup and publish its token as one transaction.  LwIP answers on its own
  // thread, so a token published after dns_gethostbyname() returns could point at a lookup
  // the answer has already freed.
  dns_lookup *token = callback_state.get();
  const err_t err = with_tcp_core_lock([&]() -> err_t {
    // Supersedes any lookup already outstanding; that one will find itself disowned.
    if (_dns_token) {
      _dns_token->client = nullptr;
      // The displaced lookup will never report, so its obligation dies with it rather than
      // passing to this attempt - which may answer from cache and never arm one of its own,
      // and would then refuse itself on a notice nobody can ever deliver.
      _dispose_owed = false;
    }
    _connect_port = port;
    _dns_token = token;

    const err_t err = dns_gethostbyname(host, &addr, (dns_found_callback)&AsyncTCP_detail::tcp_dns_found, token);
    if (err == ERR_INPROGRESS) {
      // Reporting success promises onConnect or onError, and a dispose with it, even though no
      // pcb exists yet (and may never).  Armed here rather than on return: the answer can land
      // the instant this transaction ends, and an error reported before the caller had armed it
      // would consume a notification that was not yet owed - and then rearm it forever.
      _dispose_owed = true;
    } else {
      _dns_token = nullptr;  // no callback is coming
    }
    return err;
  });

  if (err == ERR_INPROGRESS) {
    // DNS lookup in progress; _dispose_owed was armed inside the transaction
    callback_state.release();  // now tcp_dns_found's to destroy
    return true;
  }

  if (err == ERR_OK) {
    // Answered from the cache, or the name was a literal address
    // Validate the resolved address (same rules as tcp_dns_found)
    if (ip_addr_isany_val(addr)) {
      async_tcp_log_d("lookup returned the any-address");
      return false;
    }
    // We can delegate to the direct connection function here.
#if ESP_IDF_VERSION_MAJOR < 5
#if LWIP_IPV6
    if (addr.type == IPADDR_TYPE_V6) {
      return connect(IPv6Address(addr.u_addr.ip6.addr), port);
    }
    return connect(IPAddress(addr.u_addr.ip4.addr), port);
#else
    return connect(IPAddress(addr.addr), port);
#endif
#else
    return connect(addr, port);
#endif
  }
  async_tcp_log_d("error: %d", err);
  return false;
}

void AsyncClientImpl::close() {
  if (!_dispose_owed) {
    return;  // no pcb, lookup or event to clear: skip LwIP, which may not be started yet
  }
  // Ack anything withheld by ackLater(), plus the packet onData is holding right now if
  // we are being called from inside it.  Without this the peer gets an RST rather than a
  // FIN for data the application did in fact process.
  const size_t pending = _rx_ack_len + _in_callback_ack_len;
  _rx_ack_len = 0;
  _in_callback_ack_len = 0;
  bool owed;
  // Unconditional: an outstanding lookup is also held by LwIP, and a queued error event
  // must be purged.  The notification is claimed here too, as _error() does, so an event
  // the async task has already taken off the queue cannot report this connection again.
  with_tcp_core_lock([&]() -> err_t {
    _abandon_resolve(this);
    if (_pcb) {
      // Ack in this same pass.  Were the LwIP thread to run in between, the peer would get an
      // RST rather than a FIN for data that was in fact processed.
      if (pending) {
        tcp_recved(_pcb, pending);
      }
      _reset_tcp_callbacks(_pcb, this);
      if (tcp_close(_pcb) != ERR_OK) {
        tcp_abort(_pcb);  // we do not permit failure here
      }
      _pcb = nullptr;  // now the property of LwIP
    } else {
      _remove_events_for_client(this);
    }
    owed = _dispose_owed;
    _dispose_owed = false;
    return ERR_OK;
  });
  if (owed && _facade && _discard_cb) {
    auto self = shared_from_this();  // ensure our object stays in scope during the callback
    async_tcp_log_elapsed("onDisconnect", _discard_cb(_discard_cb_arg, _facade));
  }
}

int8_t AsyncClientImpl::abort() {
  if (!_dispose_owed) {
    return ERR_CONN;  // as in close()
  }
  bool owed;
  // ERR_ABRT: the pcb was aborted.  ERR_OK: a queued error event was purged.
  // ERR_CONN: nothing to abort.
  const int8_t err = with_tcp_core_lock([&]() -> err_t {
    _abandon_resolve(this);
    owed = _dispose_owed;
    _dispose_owed = false;
    if (_pcb) {
      _reset_tcp_callbacks(_pcb, this);
      tcp_abort(_pcb);
      _pcb = nullptr;  // now the property of LwIP
      return ERR_ABRT;
    }
    return _remove_events_for_client(this) ? ERR_OK : ERR_CONN;
  });
  // LwIP invokes the error callback when abort is issued; preserve this semantic.  Any error
  // already queued was purged, so the report is always ERR_ABRT.
  if (owed) {
    _report_error(ERR_ABRT);
  }
  return err;
}

size_t AsyncClientImpl::space() const {
  auto st = state();
  if (st == ESTABLISHED || st == CLOSE_WAIT) {
    return tcp_sndbuf(_pcb);
  }
  return 0;
}

// Callers must hold the TCP core lock
size_t AsyncClientImpl::_add_locked(const char *data, size_t size, uint8_t apiflags) {
  size = std::min(size, space());
  if (size == 0 || tcp_write(_pcb, data, size, apiflags) != ERR_OK) {
    return 0;
  }
  return size;
}

err_t AsyncClientImpl::_send_locked() {
  uint32_t now = millis();
  _tx_last_packet = now;  // Save timestamp for `sent` callback
  // Re-arm the timer only if it's not already active and there's something to send
  if (!_ack_since && tcp_sndqueuelen(_pcb)) {
    _ack_since = now - (now == 0);  // ensure is nonzero
  }
  return tcp_output(_pcb);
}

size_t AsyncClientImpl::add(const char *data, size_t size, uint8_t apiflags) {
  if (size == 0 || data == NULL) {
    return 0;
  }
  with_tcp_core_lock([&]() -> err_t {
    if (!_pcb) {
      size = 0;
      return ERR_CONN;
    };
    size = _add_locked(data, size, apiflags);
    return ERR_OK;
  });
  return size;
}

bool AsyncClientImpl::send() {
  auto err = with_tcp_core_lock([&]() -> err_t {
    if (!_pcb) {
      return ERR_CONN;
    };
    return _send_locked();
  });
  return (err == ERR_OK);
}

size_t AsyncClientImpl::write(const char *data, size_t size, uint8_t apiflags) {
  if (size == 0 || data == NULL) {
    return 0;
  }
  size_t added = 0;
  with_tcp_core_lock([&]() -> err_t {
    if (_pcb) {
      added = _add_locked(data, size, apiflags);
      if (added) {
        _send_locked();  // on failure lwIP keeps the data queued and retries
      }
    }
    return ERR_OK;
  });
  return added;
}

size_t AsyncClientImpl::ack(size_t len) {
  if (len > _rx_ack_len) {
    len = _rx_ack_len;
  }
  if (len) {
    _tcp_recved(this, len);
  }
  _rx_ack_len -= len;
  return len;
}

void AsyncClientImpl::ackPacket(struct pbuf *pb) {
  if (!pb) {
    return;
  }
  _tcp_recved(this, pb->len);
  pbuf_free(pb);
}

void AsyncClientImpl::ackLater() {
  _ack_pcb = false;
}

/*
 * Main Private Methods
 * */

/*
 * Private Callbacks
 * */

// Adopt a pcb and reset all per-connection state.  Callers must already be
// serialized against the LwIP core - called from inside a transaction, or from a callback.
void AsyncClientImpl::_adopt(tcp_pcb *pcb) {
  _dispose_owed = true;  // a bound pcb owes the application a terminal notification
  _pcb = pcb;
  _rx_ack_len = 0;
  _tx_last_packet = 0;
  _ack_since = 0;
  _rx_last_packet = millis();
  _bind_tcp_callbacks(pcb, this);
}

int8_t AsyncClientImpl::_connected(tcp_pcb *pcb, int8_t err) {
  if (pcb != _pcb) {
    // Stale event for a pcb we no longer own
    async_tcp_log_d("%p != %p", (const void *)pcb, (const void *)_pcb);
    return ERR_OK;
  }
  if (_connect_cb) {
    async_tcp_log_elapsed("onConnect", _connect_cb(_connect_cb_arg, _facade));
  }
  return ERR_OK;
}

void AsyncClientImpl::_error(int8_t err) {
  // Claim the notification before running anything: onError may destroy the AsyncClient,
  // and ~AsyncClient() closes, which would otherwise report this same connection again.
  // Under the lock, as close() and abort() claim it; if they won, they have reported it.
  // A pcb or a lookup means the client has started a new attempt, which connect() allows only
  // once this connection has been reported: the event is stale, and what is owed is the new
  // attempt's.
  bool owed;
  with_tcp_core_lock([&]() -> err_t {
    owed = _dispose_owed && !_pcb && !_dns_token;
    if (owed) {
      _dispose_owed = false;
    }
    return ERR_OK;
  });
  if (owed) {
    _report_error(err);
  }
}

// The notification must already be claimed.
void AsyncClientImpl::_report_error(int8_t err) {
  // Hold a reference to self to ensure this remains valid throughout the user callbacks.
  auto self = shared_from_this();
  if (_error_cb) {
    async_tcp_log_elapsed("onError", _error_cb(_error_cb_arg, _facade, err));
  }
  // Things could have been changed under that callback:
  // - User might have deleted the AsyncClient (_facade is now nullptr)
  // - User might have reconnected the object (re-armed _dispose_owed)
  // In either case, we skip the dispose.
  if (_facade && !_dispose_owed && _discard_cb) {
    async_tcp_log_elapsed("onDisconnect", _discard_cb(_discard_cb_arg, _facade));
  }
}

int8_t AsyncClientImpl::_fin(tcp_pcb *pcb, int8_t err) {
  if (_pcb != pcb) {
    return ERR_CONN;
  }
  close();
  return ERR_OK;
}

int8_t AsyncClientImpl::_sent(tcp_pcb *pcb, uint16_t len, uint32_t time) {
  if (_pcb != pcb) {
    return ERR_CONN;
  }
  if (_sent_cb) {
    async_tcp_log_elapsed("onAck", _sent_cb(_sent_cb_arg, _facade, len, time));
  }
  return ERR_OK;
}

int8_t AsyncClientImpl::_recv(tcp_pcb *pcb, pbuf *pb, int8_t err) {
  while (pb != NULL) {
    // Ensure the object is still valid and the pcb we're processing for is still the one held.
    // The callback (or other user code) could close the connection, destroy the client, or
    // replace the connection outright while we're in the loop.
    if (_pcb != pcb || !_facade) {
      break;
    }

    // we should not ack before we assimilate the data
    _ack_pcb = true;
    // Inline pbuf pop, similar to pbuf_dechain
    pbuf *b = pb;
    pb = b->next;
    b->next = NULL;
    b->tot_len = b->len;
    if (_pb_cb) {
      // The callback owns b now, and must ackPacket() or free it
      async_tcp_log_elapsed("onPacket", _pb_cb(_pb_cb_arg, _facade, b));
    } else {
      // Visible to close(), so closing from inside onData still acks this packet
      _in_callback_ack_len = b->len;
      if (_recv_cb) {
        async_tcp_log_elapsed("onData", _recv_cb(_recv_cb_arg, _facade, b->payload, b->len));
      }
      pbuf_free(b);
      if (_pcb != pcb) {
        // Bizarre as it might sound, it's actually possible for the user callback to reconnect.
        _in_callback_ack_len = 0;
        break;
      }
      if (_in_callback_ack_len) {
        if (!_ack_pcb) {
          _rx_ack_len += _in_callback_ack_len;
        } else {
          _tcp_recved(this, _in_callback_ack_len);
        }
        _in_callback_ack_len = 0;
      }
    }
  }
  if (pb) {
    pbuf_free(pb);  // release whatever we did not get to
  }
  return ERR_OK;
}

int8_t AsyncClientImpl::_poll(tcp_pcb *pcb) {
  if (!_pcb) {
    // async_tcp_log_d("pcb is NULL");
    return ERR_OK;
  }

  if (pcb != _pcb) {
    async_tcp_log_d("0x%08" PRIx32 " != 0x%08" PRIx32, (uint32_t)(uintptr_t)pcb, (uint32_t)(uintptr_t)_pcb);
    return ERR_OK;
  }

  uint32_t now = millis();

  // RX Timeout
  if (_rx_timeout && (now - _rx_last_packet) >= (_rx_timeout * 1000)) {
    async_tcp_log_d("rx timeout %d", state());
    close();
    return ERR_OK;  // connection is now closed; don't call poll callback
  }

  // ACK Timeout
  if (_ack_timeout) {
    uint32_t since = _ack_since;  // Not quite interlocked with LwIP - safe enough
    // If timeout is armed and timeout has expired
    if (since && (now - since) >= _ack_timeout) {
      async_tcp_log_d("ack timeout %d", state());
      if (_timeout_cb) {
        async_tcp_log_elapsed("onTimeout", _timeout_cb(_timeout_cb_arg, _facade, (now - since)));
        return ERR_OK;  // do not call poll callback
      }
      // Otherwise fall through to poll
    }
  }

  // Everything is fine
  if (_poll_cb) {
    async_tcp_log_elapsed("onPoll", _poll_cb(_poll_cb_arg, _facade));
  }
  return ERR_OK;
}

/*
 * Public Helper Methods
 * */

bool AsyncClientImpl::free() {
  return this->freeable();  // these are synonymous
}

void AsyncClientImpl::setRxTimeout(uint32_t timeout) {
  _rx_timeout = timeout;
}

uint32_t AsyncClientImpl::getRxTimeout() const {
  return _rx_timeout;
}

uint32_t AsyncClientImpl::getAckTimeout() const {
  return _ack_timeout;
}

void AsyncClientImpl::setAckTimeout(uint32_t timeout) {
  _ack_timeout = timeout;
}

void AsyncClientImpl::setNoDelay(bool nodelay) const {
  if (!_pcb) {
    return;  // without a pcb, skip the lock: LwIP may not be started yet
  }
  with_tcp_core_lock([&]() {
    if (!_pcb) {
      return ERR_CONN;
    }
    if (nodelay) {
      tcp_nagle_disable(_pcb);
    } else {
      tcp_nagle_enable(_pcb);
    }
    return ERR_OK;
  });
}

bool AsyncClientImpl::getNoDelay() {
  if (!_pcb) {
    return false;
  }
  return tcp_nagle_disabled(_pcb);
}

void AsyncClientImpl::setKeepAlive(uint32_t ms, uint8_t cnt) {
  if (!_pcb) {
    return;  // without a pcb, skip the lock: LwIP may not be started yet
  }
  with_tcp_core_lock([&]() {
    if (!_pcb) {
      return ERR_CONN;
    }
    if (ms != 0) {
      _pcb->so_options |= SOF_KEEPALIVE;  // Turn on TCP Keepalive for the given pcb
      // Set the time between keepalive messages in milli-seconds
      _pcb->keep_idle = ms;
      _pcb->keep_intvl = ms;
      _pcb->keep_cnt = cnt;  // The number of unanswered probes required to force closure of the socket
    } else {
      _pcb->so_options &= ~SOF_KEEPALIVE;  // Turn off TCP Keepalive for the given pcb
    }
    return ERR_OK;
  });
}

uint16_t AsyncClientImpl::getMss() const {
  if (!_pcb) {
    return 0;
  }
  return tcp_mss(_pcb);
}

uint32_t AsyncClientImpl::getRemoteAddress() const {
  return getRemoteAddress4().addr;
}

#if LWIP_IPV6
ip6_addr_t AsyncClientImpl::getRemoteAddress6() const {
  if (_pcb && _pcb->remote_ip.type == IPADDR_TYPE_V6) {
    return _pcb->remote_ip.u_addr.ip6;
  } else {
    ip6_addr_t nulladdr;
    ip6_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}

ip6_addr_t AsyncClientImpl::getLocalAddress6() const {
  if (_pcb && _pcb->local_ip.type == IPADDR_TYPE_V6) {
    return _pcb->local_ip.u_addr.ip6;
  } else {
    ip6_addr_t nulladdr;
    ip6_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}
#ifdef ARDUINO
#if ESP_IDF_VERSION_MAJOR < 5
IPv6Address AsyncClientImpl::remoteIP6() const {
  return IPv6Address(getRemoteAddress6().addr);
}

IPv6Address AsyncClientImpl::localIP6() const {
  return IPv6Address(getLocalAddress6().addr);
}
#else
IPAddress AsyncClientImpl::remoteIP6() const {
  if (!_pcb) {
    return IPAddress(IPType::IPv6);
  }
  IPAddress ip;
  ip.from_ip_addr_t(&(_pcb->remote_ip));
  return ip;
}

IPAddress AsyncClientImpl::localIP6() const {
  if (!_pcb) {
    return IPAddress(IPType::IPv6);
  }
  IPAddress ip;
  ip.from_ip_addr_t(&(_pcb->local_ip));
  return ip;
}
#endif
#endif
#endif

uint16_t AsyncClientImpl::getRemotePort() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->remote_port;
}

uint32_t AsyncClientImpl::getLocalAddress() const {
  return getLocalAddress4().addr;
}

uint16_t AsyncClientImpl::getLocalPort() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->local_port;
}

ip4_addr_t AsyncClientImpl::getRemoteAddress4() const {
#if LWIP_IPV4 && LWIP_IPV6
  if (_pcb && _pcb->remote_ip.type == IPADDR_TYPE_V4) {
    return _pcb->remote_ip.u_addr.ip4;
  }
#else
  if (_pcb) {
    return _pcb->remote_ip;
  }
#endif
  else {
    ip4_addr_t nulladdr;
    ip4_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}

ip4_addr_t AsyncClientImpl::getLocalAddress4() const {
#if LWIP_IPV4 && LWIP_IPV6
  if (_pcb && _pcb->local_ip.type == IPADDR_TYPE_V4) {
    return _pcb->local_ip.u_addr.ip4;
  }
#else
  if (_pcb) {
    return _pcb->local_ip;
  }
#endif
  else {
    ip4_addr_t nulladdr;
    ip4_addr_set_zero(&nulladdr);
    return nulladdr;
  }
}

#ifdef ARDUINO
IPAddress AsyncClientImpl::remoteIP() const {
#if ESP_IDF_VERSION_MAJOR < 5
  return IPAddress(getRemoteAddress());
#else
  if (!_pcb) {
    return IPAddress();
  }
  IPAddress ip;
  ip.from_ip_addr_t(&(_pcb->remote_ip));
  return ip;
#endif
}

IPAddress AsyncClientImpl::localIP() const {
#if ESP_IDF_VERSION_MAJOR < 5
  return IPAddress(getLocalAddress());
#else
  if (!_pcb) {
    return IPAddress();
  }
  IPAddress ip;
  ip.from_ip_addr_t(&(_pcb->local_ip));
  return ip;
#endif
}
#endif

uint8_t AsyncClientImpl::state() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->state;
}

bool AsyncClientImpl::connected() const {
  if (!_pcb) {
    return false;
  }
  return _pcb->state == ESTABLISHED;
}

bool AsyncClientImpl::connecting() const {
  if (_dns_token) {
    return true;  // resolving the hostname
  }
  if (!_pcb) {
    return false;
  }
  return _pcb->state > CLOSED && _pcb->state < ESTABLISHED;
}

bool AsyncClientImpl::disconnecting() const {
  if (!_pcb) {
    return false;
  }
  return _pcb->state > ESTABLISHED && _pcb->state < TIME_WAIT;
}

bool AsyncClientImpl::disconnected() const {
  if (_dns_token) {
    return false;  // resolving the hostname
  }
  if (!_pcb) {
    return true;
  }
  return _pcb->state == CLOSED || _pcb->state == TIME_WAIT;
}

bool AsyncClientImpl::freeable() const {
  return !connecting() && !connected();
}

bool AsyncClientImpl::canSend() const {
  return space() > 0;
}

const char *AsyncClient::errorToString(int8_t error) {
  switch (error) {
    case ERR_OK:         return "OK";
    case ERR_MEM:        return "Out of memory error";
    case ERR_BUF:        return "Buffer error";
    case ERR_TIMEOUT:    return "Timeout";
    case ERR_RTE:        return "Routing problem";
    case ERR_INPROGRESS: return "Operation in progress";
    case ERR_VAL:        return "Illegal value";
    case ERR_WOULDBLOCK: return "Operation would block";
    case ERR_USE:        return "Address in use";
    case ERR_ALREADY:    return "Already connecting";
    case ERR_ISCONN:     return "Already connected";
    case ERR_CONN:       return "Not connected";
    case ERR_IF:         return "Low-level netif error";
    case ERR_ABRT:       return "Connection aborted";
    case ERR_RST:        return "Connection reset";
    case ERR_CLSD:       return "Connection closed";
    case ERR_ARG:        return "Illegal argument";
    case -55:            return "DNS failed";
    default:             return "UNKNOWN";
  }
}

const char *AsyncClientImpl::stateToString() const {
  switch (state()) {
    case 0:  return "Closed";
    case 1:  return "Listen";
    case 2:  return "SYN Sent";
    case 3:  return "SYN Received";
    case 4:  return "Established";
    case 5:  return "FIN Wait 1";
    case 6:  return "FIN Wait 2";
    case 7:  return "Close Wait";
    case 8:  return "Closing";
    case 9:  return "Last ACK";
    case 10: return "Time Wait";
    default: return "UNKNOWN";
  }
}

/*
 * AsyncClient - the application-facing facade.
 *
 * Every method below forwards to the reference-counted implementation.  _impl is null only
 * if it could not be allocated.  Such a client can never connect, so only the methods used
 * before connecting, and to clean up, check for it.
 */

bool AsyncClient::connect(ip_addr_t addr, uint16_t port) {
  return _impl && _impl->connect(addr, port);
}

bool AsyncClient::connect(const char *host, uint16_t port) {
  return _impl && _impl->connect(host, port);
}

#ifdef ARDUINO
bool AsyncClient::connect(const IPAddress &ip, uint16_t port) {
  return _impl && _impl->connect(ip, port);
}
#if LWIP_IPV6 && ESP_IDF_VERSION_MAJOR < 5
bool AsyncClient::connect(const IPv6Address &ip, uint16_t port) {
  return _impl && _impl->connect(ip, port);
}
#endif
#endif

void AsyncClient::close() {
  if (_impl) {
    _impl->close();
  }
}

int8_t AsyncClient::abort() {
  if (!_impl) {
    return ERR_CONN;
  }
  return _impl->abort();
}

bool AsyncClient::free() {
  return _impl->free();
}

bool AsyncClient::canSend() const {
  return _impl->canSend();
}

size_t AsyncClient::space() const {
  return _impl->space();
}

size_t AsyncClient::add(const char *data, size_t size, uint8_t apiflags) {
  return _impl->add(data, size, apiflags);
}

bool AsyncClient::send() {
  return _impl->send();
}

size_t AsyncClient::write(const char *data, size_t size, uint8_t apiflags) {
  return _impl->write(data, size, apiflags);
}

uint8_t AsyncClient::state() const {
  return _impl->state();
}

bool AsyncClient::connecting() const {
  return _impl->connecting();
}

bool AsyncClient::connected() const {
  return _impl->connected();
}

bool AsyncClient::disconnecting() const {
  return _impl->disconnecting();
}

bool AsyncClient::disconnected() const {
  return _impl->disconnected();
}

bool AsyncClient::freeable() const {
  return _impl->freeable();
}

uint16_t AsyncClient::getMss() const {
  return _impl->getMss();
}

uint32_t AsyncClient::getRxTimeout() const {
  return _impl->getRxTimeout();
}

void AsyncClient::setRxTimeout(uint32_t timeout) {
  _impl->setRxTimeout(timeout);
}

uint32_t AsyncClient::getAckTimeout() const {
  return _impl->getAckTimeout();
}

void AsyncClient::setAckTimeout(uint32_t timeout) {
  _impl->setAckTimeout(timeout);
}

void AsyncClient::setNoDelay(bool nodelay) const {
  _impl->setNoDelay(nodelay);
}

bool AsyncClient::getNoDelay() {
  return _impl->getNoDelay();
}

void AsyncClient::setKeepAlive(uint32_t ms, uint8_t cnt) {
  _impl->setKeepAlive(ms, cnt);
}

uint32_t AsyncClient::getRemoteAddress() const {
  return _impl->getRemoteAddress();
}

uint16_t AsyncClient::getRemotePort() const {
  return _impl->getRemotePort();
}

uint32_t AsyncClient::getLocalAddress() const {
  return _impl->getLocalAddress();
}

uint16_t AsyncClient::getLocalPort() const {
  return _impl->getLocalPort();
}

ip4_addr_t AsyncClient::getRemoteAddress4() const {
  return _impl->getRemoteAddress4();
}

ip4_addr_t AsyncClient::getLocalAddress4() const {
  return _impl->getLocalAddress4();
}

#if LWIP_IPV6
ip6_addr_t AsyncClient::getRemoteAddress6() const {
  return _impl->getRemoteAddress6();
}

ip6_addr_t AsyncClient::getLocalAddress6() const {
  return _impl->getLocalAddress6();
}
#ifdef ARDUINO
#if ESP_IDF_VERSION_MAJOR < 5
IPv6Address AsyncClient::remoteIP6() const {
  return _impl->remoteIP6();
}

IPv6Address AsyncClient::localIP6() const {
  return _impl->localIP6();
}
#else
IPAddress AsyncClient::remoteIP6() const {
  return _impl->remoteIP6();
}

IPAddress AsyncClient::localIP6() const {
  return _impl->localIP6();
}
#endif
#endif
#endif

#ifdef ARDUINO
IPAddress AsyncClient::remoteIP() const {
  return _impl->remoteIP();
}

IPAddress AsyncClient::localIP() const {
  return _impl->localIP();
}
#endif

void AsyncClient::ackPacket(struct pbuf *pb) {
  _impl->ackPacket(pb);
}

size_t AsyncClient::ack(size_t len) {
  return _impl->ack(len);
}

void AsyncClient::ackLater() {
  _impl->ackLater();
}

const char *AsyncClient::stateToString() const {
  return _impl->stateToString();
}

int8_t AsyncClient::_recv(tcp_pcb *pcb, pbuf *pb, int8_t err) {
  return _impl->_recv(pcb, pb, err);
}

tcp_pcb *AsyncClient::pcb() {
  return _impl->_pcb;
}

void AsyncClient::onConnect(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->_connect_cb = cb;
    _impl->_connect_cb_arg = arg;
  }
}

void AsyncClient::onDisconnect(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->_discard_cb = cb;
    _impl->_discard_cb_arg = arg;
  }
}

void AsyncClient::onAck(AcAckHandler cb, void *arg) {
  if (_impl) {
    _impl->_sent_cb = cb;
    _impl->_sent_cb_arg = arg;
  }
}

void AsyncClient::onError(AcErrorHandler cb, void *arg) {
  if (_impl) {
    _impl->_error_cb = cb;
    _impl->_error_cb_arg = arg;
  }
}

void AsyncClient::onData(AcDataHandler cb, void *arg) {
  if (_impl) {
    _impl->_recv_cb = cb;
    _impl->_recv_cb_arg = arg;
  }
}

void AsyncClient::onPacket(AcPacketHandler cb, void *arg) {
  if (_impl) {
    _impl->_pb_cb = cb;
    _impl->_pb_cb_arg = arg;
  }
}

void AsyncClient::onTimeout(AcTimeoutHandler cb, void *arg) {
  if (_impl) {
    _impl->_timeout_cb = cb;
    _impl->_timeout_cb_arg = arg;
  }
}

void AsyncClient::onPoll(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->_poll_cb = cb;
    _impl->_poll_cb_arg = arg;
  }
}

/*
  Async TCP Server
 */

AsyncServer::AsyncServer(ip_addr_t addr, uint16_t port) : _impl(make_shared_nothrow<AsyncServerImpl>(addr, port)) {}

#ifdef ARDUINO
AsyncServer::AsyncServer(IPAddress addr, uint16_t port) {
  ip_addr_t a;
#if ESP_IDF_VERSION_MAJOR < 5
#if LWIP_IPV4 && LWIP_IPV6
  a.type = IPADDR_TYPE_V4;
  a.u_addr.ip4.addr = addr;
#else
  a.addr = addr;
#endif
#else
  addr.to_ip_addr_t(&a);
#endif
  _impl = make_shared_nothrow<AsyncServerImpl>(a, port);
}
#if ESP_IDF_VERSION_MAJOR < 5 && __has_include(<IPv6Address.h>) && LWIP_IPV6
AsyncServer::AsyncServer(IPv6Address addr, uint16_t port) {
  auto ipaddr = static_cast<const uint32_t *>(addr);
  ip_addr_t a = IPADDR6_INIT(ipaddr[0], ipaddr[1], ipaddr[2], ipaddr[3]);
#if LWIP_IPV4 && LWIP_IPV6
  a.type = IPADDR_TYPE_V6;
#endif
  _impl = make_shared_nothrow<AsyncServerImpl>(a, port);
}
#endif
#endif

AsyncServer::AsyncServer(uint16_t port) {
  ip_addr_t a;
#if LWIP_IPV4 && LWIP_IPV6
  a.type = IPADDR_TYPE_ANY;
  a.u_addr.ip4.addr = INADDR_ANY;
#else
  a.addr = INADDR_ANY;
#endif
  _impl = make_shared_nothrow<AsyncServerImpl>(a, port);
}

AsyncServer::~AsyncServer() {
  if (!_impl) {
    return;
  }
  _impl->end();
  // If the async task has the implementation listed or in hand, it takes over our reference
  // and releases it once done.
  queue_mutex_guard guard(queue_mutex_guard::if_created);
  if (guard && (ready_fifo<AsyncServerImpl>::listed(_impl.get()) || _servicing_server == _impl.get())) {
    _impl->_ready_self = std::move(_impl);
  }
}

void AsyncServer::onClient(AcConnectHandler cb, void *arg) {
  if (_impl) {
    _impl->onClient(cb, arg);
  }
}
void AsyncServer::begin() {
  if (_impl) {
    _impl->begin();
  }
}
void AsyncServer::end() {
  if (_impl) {
    _impl->end();
  }
}
void AsyncServer::setNoDelay(bool nodelay) {
  if (_impl) {
    _impl->setNoDelay(nodelay);
  }
}
bool AsyncServer::getNoDelay() const {
  return _impl && _impl->getNoDelay();
}
uint8_t AsyncServer::status() const {
  return _impl ? _impl->status() : 0;
}

void AsyncServerImpl::begin() {
  if (_pcb) {
    return;
  }

  if (!_start_async_task()) {
    async_tcp_log_e("failed to start task");
    return;
  }

  /*
    Allocate, bind, listen and hook up the accept callback as one transaction.  This used
    to be five separate entries into the LwIP context, three of them taking only the core
    lock - which does not exist without CONFIG_LWIP_TCPIP_CORE_LOCKING - so the LwIP thread
    could see a pcb bound but not listening, or listening with no accept callback and no
    argument, and _pcb itself was published in stages.
  */
  auto err = with_tcp_core_lock([&]() -> err_t {
#if LWIP_IPV4 && LWIP_IPV6
    tcp_pcb *pcb = tcp_new_ip_type(_addr.type);
#else
    tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
#endif
    if (!pcb) {
      return ERR_MEM;
    }

    auto err = tcp_bind(pcb, &_addr, _port);
    if (err != ERR_OK) {
      // Never registered, so nothing can reach it; dispose of it here.
      if (tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
      }
      return err;
    }

    tcp_pcb *listen_pcb = tcp_listen_with_backlog(pcb, ASYNCTCP_LISTEN_BACKLOG);
    if (!listen_pcb) {
      // LwIP frees the original only on success; ours is still bound, and holds the
      // port reserved until we release it.
      if (tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
      }
      return ERR_MEM;
    }

    // Published last, and with its callbacks already attached: an accept cannot arrive
    // against a server that is not ready for it.
    tcp_arg(listen_pcb, this);
    tcp_accept(listen_pcb, &AsyncTCP_detail::tcp_accept);
    _pcb = listen_pcb;
    return ERR_OK;
  });  // end LwIP scope

  if (err != ERR_OK) {
    async_tcp_log_e("begin failed: %d", (int)err);
  }
}

void AsyncServerImpl::end() {
  // The mirror of begin(): stop listening, and close anything accepted but not yet delivered.
  // Those are released once we are out of the LwIP context.
  ready_fifo<AsyncClientImpl> orphans;
  with_tcp_core_lock([&]() -> err_t {
    if (_pcb) {
      tcp_arg(_pcb, NULL);
      tcp_accept(_pcb, NULL);
      if (tcp_close(_pcb) != ERR_OK) {
        tcp_abort(_pcb);
      }
      _pcb = NULL;  // PCB is now the property of LwIP
    }
    // Inside the transaction, so nothing more can be accepted behind it.
    {
      queue_mutex_guard guard(queue_mutex_guard::if_created);
      if (guard) {
        orphans = std::move(_accepts);
      }
    }
    for (AsyncClientImpl *c = orphans.head; c; c = c->_ready_next) {
      if (c->_pcb) {
        _reset_tcp_callbacks(c->_pcb, c);
        if (tcp_close(c->_pcb) != ERR_OK) {
          tcp_abort(c->_pcb);
        }
        c->_pcb = nullptr;
      }
    }
    return ERR_OK;
  });
  while (AsyncClientImpl *c = orphans.pop_front()) {
    c->_ready_self.reset();
  }
}

// runs on LwIP thread
int8_t AsyncTCP_detail::tcp_accept(void *arg, tcp_pcb *pcb, int8_t err) {
  // Note LwIP return value semantics:
  //  - ERR_OK: delivery successful
  //  - ERR_ABRT: the connection was aborted, discard your reference
  //  - Anything else: abort the connection

  if (!pcb) {
    async_tcp_log_e("_accept failed: pcb is NULL");
    return ERR_ABRT;
  }

  auto server = reinterpret_cast<AsyncServerImpl *>(arg);
  if (!server->_connect_cb) {
    async_tcp_log_e("_accept failed: no onConnect callback");
    tcp_abort(pcb);
    return ERR_ABRT;
  }

  // Apply our nodelay setting
  if (server->_noDelay) {
    tcp_nagle_disable(pcb);
  } else {
    tcp_nagle_enable(pcb);
  }

  // Allocate and initialize the AsyncClient implementation for this accepted connection.
  // The facade will be constructed by the async task when it delivers it -- if the connection
  // errors out before then, it is dropped as there's no API to inform the server of the error.
  auto client = make_shared_nothrow<AsyncClientImpl>(nullptr);
  if (!client) {
    async_tcp_log_e("_accept failed: couldn't allocate client");
    tcp_abort(pcb);
    return ERR_ABRT;
  }
  client->_adopt(pcb);

  queue_mutex_guard guard;
  AsyncClientImpl *c = client.get();
  c->_ready_self = std::move(client);
  server->_accepts.push_back(c);
  if (!ready_fifo<AsyncServerImpl>::listed(server)) {
    _ready_servers.push_back(server);
    xTaskNotifyGive(_async_service_task_handle);
  }
  return ERR_OK;
}

int8_t AsyncServerImpl::_accepted(AsyncClient *client) {
  if (_connect_cb) {
    async_tcp_log_elapsed("onClient", _connect_cb(_connect_cb_arg, client));
  } else {
    delete client;  // nowhere to go
  }
  return ERR_OK;
}

void AsyncServerImpl::onClient(AcConnectHandler cb, void *arg) {
  _connect_cb = cb;
  _connect_cb_arg = arg;
}

void AsyncServerImpl::setNoDelay(bool nodelay) {
  _noDelay = nodelay;
}

bool AsyncServerImpl::getNoDelay() const {
  return _noDelay;
}

uint8_t AsyncServerImpl::status() const {
  if (!_pcb) {
    return 0;
  }
  return _pcb->state;
}
