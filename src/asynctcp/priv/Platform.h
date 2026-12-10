// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/Config.h"

/*
  Every platform check lives here: the framework headers and shims, the features each platform
  has (ASYNC_TCP_HAS_*), and the queue guard and async task the library uses.  Other code tests
  these, never the platform, with one exception: Logging.h, whose backends speak to the platform
  directly.  A platform missing from a table is not supported yet.  This header includes only
  Config.h and framework headers, so any of our headers can include it.
*/

/**
 * Framework
 */
#if defined(ESP_PLATFORM)  // ESP-IDF, with or without arduino-esp32
#include <esp_idf_version.h>
#if defined(ARDUINO)
#include <Arduino.h>
#if ESP_IDF_VERSION_MAJOR >= 5
// Required for:
// https://github.com/espressif/arduino-esp32/blob/3.0.3/libraries/Network/src/NetworkInterface.cpp#L37-L47
#include <NetworkInterface.h>
#endif
#else
#include "esp_timer.h"
inline unsigned long millis() {
  return (unsigned long)(esp_timer_get_time() / 1000ULL);
}
inline unsigned long micros() {
  return static_cast<unsigned long>(esp_timer_get_time());
}
#endif
#elif defined(LIBRETINY) || defined(ESP8266)
#include <Arduino.h>
#elif defined(ARDUINO_ARCH_RP2040)
#include <Arduino.h>
#include <lwip_wrap.h>
#else
#error "AsyncTCP: this platform is not supported yet"
#endif

#include "lwip/ip_addr.h"

/**
 * ASYNC_TCP_DEFAULT_MAX_SERVER_CONNECTIONS: CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS's default.
 * LwIP on the ESP8266 core takes every pcb from the heap and caps none, so a burst of
 * connections can take the whole heap.  Its low-flash builds have no listen backlog to cap with.
 */
#if defined(ESP8266) && TCP_LISTEN_BACKLOG
#define ASYNC_TCP_DEFAULT_MAX_SERVER_CONNECTIONS 8
#else
#define ASYNC_TCP_DEFAULT_MAX_SERVER_CONNECTIONS 0
#endif
#if CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS && !TCP_LISTEN_BACKLOG
#error "AsyncTCP: CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS needs LwIP's TCP_LISTEN_BACKLOG"
#endif
#if CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS < 0 || CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS > 255
#error "AsyncTCP: CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS must be 0 to 255"
#endif

/**
 * Features
 *
 * ASYNC_TCP_HAS_LWIP_WRAP:    the core wraps every LwIP call (arduino-pico's lwip_wrap.h).
 * ASYNC_TCP_HAS_IPV6ADDRESS:  IPv6 addresses travel as IPv6Address, IPAddress being IPv4 only.
 */
#if defined(ARDUINO_ARCH_RP2040)
#define ASYNC_TCP_HAS_LWIP_WRAP 1
#else
#define ASYNC_TCP_HAS_LWIP_WRAP 0
#endif

// The public headers spell this out, as they cannot include this header.
#if __has_include(<IPv6Address.h>) && LWIP_IPV6
#define ASYNC_TCP_HAS_IPV6ADDRESS 1
#include <IPv6Address.h>
#else
#define ASYNC_TCP_HAS_IPV6ADDRESS 0
#endif

/**
 * FreeRTOS
 *
 * ASYNC_TCP_HAS_FREERTOS:          the async task can be a FreeRTOS task; if so, its headers are
 *                                  included, and:
 * ASYNC_TCP_FREERTOS_STACK_UNIT:   bytes per unit of the stack depth task creation takes.
 * ASYNC_TCP_HAS_TASK_WDT:          ESP-IDF's task watchdog.
 * ASYNC_TCP_PIN_TASKS_WITH:        how a task is kept to one core, if at all.
 * ASYNC_TCP_CORE_ID():             the core the caller runs on.
 * ASYNC_TCP_DEFAULT_PRIORITY:      CONFIG_ASYNC_TCP_PRIORITY's default.
 */
#define ASYNC_TCP_PIN_TASKS_WITH_NOTHING        0
#define ASYNC_TCP_PIN_TASKS_WITH_PINNED_TO_CORE 1  // xTaskCreatePinnedToCore()
#define ASYNC_TCP_PIN_TASKS_WITH_AFFINITY_SET   2  // xTaskCreateAffinitySet()
#if defined(ESP_PLATFORM)
#define ASYNC_TCP_HAS_FREERTOS 1
extern "C" {
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
}
#define ASYNC_TCP_FREERTOS_STACK_UNIT 1
#define ASYNC_TCP_HAS_TASK_WDT        1
#ifdef CONFIG_FREERTOS_UNICORE
#define ASYNC_TCP_PIN_TASKS_WITH ASYNC_TCP_PIN_TASKS_WITH_NOTHING
#else
#define ASYNC_TCP_PIN_TASKS_WITH ASYNC_TCP_PIN_TASKS_WITH_PINNED_TO_CORE
#endif
#define ASYNC_TCP_CORE_ID()        xPortGetCoreID()
#define ASYNC_TCP_DEFAULT_PRIORITY 10
#elif defined(LIBRETINY)
#define ASYNC_TCP_HAS_FREERTOS 1
extern "C" {
#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>
}
#define ASYNC_TCP_FREERTOS_STACK_UNIT sizeof(StackType_t)
#define ASYNC_TCP_HAS_TASK_WDT        0
#define ASYNC_TCP_PIN_TASKS_WITH      ASYNC_TCP_PIN_TASKS_WITH_NOTHING
#define ASYNC_TCP_CORE_ID()           xPortGetCoreID()
#define ASYNC_TCP_DEFAULT_PRIORITY    10
#elif defined(ARDUINO_ARCH_RP2040) && defined(__FREERTOS)
#define ASYNC_TCP_HAS_FREERTOS 1
extern "C" {
#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>
}
#define ASYNC_TCP_FREERTOS_STACK_UNIT sizeof(StackType_t)
#define ASYNC_TCP_HAS_TASK_WDT        0
#if configUSE_CORE_AFFINITY && configNUMBER_OF_CORES > 1
#define ASYNC_TCP_PIN_TASKS_WITH ASYNC_TCP_PIN_TASKS_WITH_AFFINITY_SET
#else
#define ASYNC_TCP_PIN_TASKS_WITH ASYNC_TCP_PIN_TASKS_WITH_NOTHING
#endif
#define ASYNC_TCP_CORE_ID()        portGET_CORE_ID()
// Just above the core's loop() tasks, and below its LwIP task
#define ASYNC_TCP_DEFAULT_PRIORITY (configMAX_PRIORITIES / 2 + 1)
#else
#define ASYNC_TCP_HAS_FREERTOS 0
#endif

/**
 * IPAddress, where the framework has it: to_ip_addr() and to_IPAddress() convert it.
 */
#if defined(ARDUINO)
#if (defined(ESP_PLATFORM) && ESP_IDF_VERSION_MAJOR < 5) || defined(LIBRETINY)
// IPv4 only, as a uint32_t
inline ip_addr_t to_ip_addr(const IPAddress &ip) {
  ip_addr_t addr;
  ip_addr_set_ip4_u32_val(addr, ip);
  return addr;
}
inline IPAddress to_IPAddress(const ip_addr_t &addr) {
  return IPAddress(IP_IS_V4_VAL(addr) ? ip4_addr_get_u32(ip_2_ip4(&addr)) : 0);
}
#elif defined(ESP_PLATFORM)
// arduino-esp32 3 onwards: both families, converted by methods
inline ip_addr_t to_ip_addr(const IPAddress &ip) {
  ip_addr_t addr;
  ip.to_ip_addr_t(&addr);
  return addr;
}
inline IPAddress to_IPAddress(const ip_addr_t &addr) {
  IPAddress ip;
  ip.from_ip_addr_t(&addr);
  return ip;
}
#elif defined(ESP8266) || defined(ARDUINO_ARCH_RP2040)
// A wrapper around ip_addr_t
inline ip_addr_t to_ip_addr(const IPAddress &ip) {
  return ip;
}
inline IPAddress to_IPAddress(const ip_addr_t &addr) {
  return IPAddress(addr);
}
#else
#error "AsyncTCP: no IPAddress conversion for this platform yet"
#endif

#if ASYNC_TCP_HAS_IPV6ADDRESS
inline ip_addr_t to_ip_addr(const IPv6Address &ip) {
  auto words = static_cast<const uint32_t *>(ip);
  ip_addr_t addr = IPADDR6_INIT(words[0], words[1], words[2], words[3]);
  return addr;
}
#endif
#endif  // ARDUINO

/**
 * Queue guard: what keeps the LwIP callbacks and the async task apart
 */
#if ASYNC_TCP_HAS_FREERTOS
#define ASYNC_TCP_QUEUE_GUARD "asynctcp/priv/queue_guard/FreeRTOS.h"
#elif defined(ESP8266)  // cooperative: nothing to exclude
#define ASYNC_TCP_QUEUE_GUARD "asynctcp/priv/queue_guard/Null.h"
#elif defined(ARDUINO_ARCH_RP2040)  // LwIP runs in an interrupt, under the core's lock
#define ASYNC_TCP_QUEUE_GUARD "asynctcp/priv/queue_guard/ArduinoPico.h"
#else
#error "AsyncTCP: no queue guard for this platform yet"
#endif

/**
 * Async task: what runs the callbacks
 */
#if CONFIG_ASYNC_TCP_MANUAL_SERVICE
#define ASYNC_TCP_ASYNC_TASK "asynctcp/priv/async_task/Manual.h"
#elif ASYNC_TCP_HAS_FREERTOS
#define ASYNC_TCP_ASYNC_TASK "asynctcp/priv/async_task/FreeRTOS.h"
#elif defined(ESP8266)
#define ASYNC_TCP_ASYNC_TASK "asynctcp/priv/async_task/Scheduler.h"
#else
#error "AsyncTCP: no async task for this platform; build with CONFIG_ASYNC_TCP_MANUAL_SERVICE=1 and call AsyncTCP_service()"
#endif
