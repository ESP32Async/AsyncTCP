// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/priv/Platform.h"

#include <cinttypes>

#ifdef CONFIG_ASYNC_TCP_LOG_CUSTOM
// The user must provide the following macros in AsyncTCPLoggingCustom.h:
//   async_tcp_log_e, async_tcp_log_w, async_tcp_log_i, async_tcp_log_d, async_tcp_log_v
#include <AsyncTCPLoggingCustom.h>

#elif defined(CONFIG_ASYNC_TCP_DEBUG)
// Local Debug logging
#include <HardwareSerial.h>
#define async_tcp_log_e(format, ...) Serial.printf("E async_tcp %s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__);
#define async_tcp_log_w(format, ...) Serial.printf("W async_tcp %s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__);
#define async_tcp_log_i(format, ...) Serial.printf("I async_tcp %s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__);
#define async_tcp_log_d(format, ...) Serial.printf("D async_tcp %s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__);
#define async_tcp_log_v(format, ...) Serial.printf("V async_tcp %s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__);

#else
// Platform logging.  Its backends speak to the platform directly, so the choice stays here
// rather than in asynctcp/priv/Platform.h.

/**
 * The framework's log_e() .. log_v(): arduino-esp32 (unless USE_ESP_IDF_LOG) and LibreTiny
 */
#if (defined(ESP_PLATFORM) && defined(ARDUINO) && !defined(USE_ESP_IDF_LOG)) || defined(LIBRETINY)
#if defined(ESP_PLATFORM)
#include <esp32-hal-log.h>
#endif
#define async_tcp_log_e(format, ...) log_e(format, ##__VA_ARGS__)
#define async_tcp_log_w(format, ...) log_w(format, ##__VA_ARGS__)
#define async_tcp_log_i(format, ...) log_i(format, ##__VA_ARGS__)
#define async_tcp_log_d(format, ...) log_d(format, ##__VA_ARGS__)
#define async_tcp_log_v(format, ...) log_v(format, ##__VA_ARGS__)

/**
 * ets_printf, for ESP8266: no dependency on the global Serial object.
 * Format strings are stored in PROGMEM and copied to a stack buffer.
 */
#elif defined(ESP8266)
#include <ets_sys.h>
#include <pgmspace.h>
// define log levels
#define ASYNC_TCP_LOG_NONE    0 /*!< No log output */
#define ASYNC_TCP_LOG_ERROR   1 /*!< Critical errors, software module can not recover on its own */
#define ASYNC_TCP_LOG_WARN    2 /*!< Error conditions from which recovery measures have been taken */
#define ASYNC_TCP_LOG_INFO    3 /*!< Information messages which describe normal flow of events */
#define ASYNC_TCP_LOG_DEBUG   4 /*!< Extra information which is not necessary for normal use (values, pointers, sizes, etc). */
#define ASYNC_TCP_LOG_VERBOSE 5 /*!< Verbose information for debugging purposes */
// set default log level
#ifndef ASYNCTCP_LOG_LEVEL
#define ASYNCTCP_LOG_LEVEL ASYNC_TCP_LOG_NONE
#endif
// helper macro to copy PROGMEM format string to stack and call ets_printf
// level is a char literal ('E', 'W', etc.) to avoid RAM usage from string literals
#define async_tcp_log_pgm(level, format, ...)                                        \
  do {                                                                               \
    static const char async_tcp_log_fmt[] PROGMEM = "%c async_tcp %d: " format "\n"; \
    char async_tcp_log_buf[sizeof(async_tcp_log_fmt)];                               \
    strcpy_P(async_tcp_log_buf, async_tcp_log_fmt);                                  \
    ets_printf(async_tcp_log_buf, level, __LINE__, ##__VA_ARGS__);                   \
  } while (0)
#if ASYNCTCP_LOG_LEVEL >= ASYNC_TCP_LOG_ERROR
#define async_tcp_log_e(format, ...) async_tcp_log_pgm('E', format, ##__VA_ARGS__)
#else
#define async_tcp_log_e(format, ...)
#endif
#if ASYNCTCP_LOG_LEVEL >= ASYNC_TCP_LOG_WARN
#define async_tcp_log_w(format, ...) async_tcp_log_pgm('W', format, ##__VA_ARGS__)
#else
#define async_tcp_log_w(format, ...)
#endif
#if ASYNCTCP_LOG_LEVEL >= ASYNC_TCP_LOG_INFO
#define async_tcp_log_i(format, ...) async_tcp_log_pgm('I', format, ##__VA_ARGS__)
#else
#define async_tcp_log_i(format, ...)
#endif
#if ASYNCTCP_LOG_LEVEL >= ASYNC_TCP_LOG_DEBUG
#define async_tcp_log_d(format, ...) async_tcp_log_pgm('D', format, ##__VA_ARGS__)
#else
#define async_tcp_log_d(format, ...)
#endif
#if ASYNCTCP_LOG_LEVEL >= ASYNC_TCP_LOG_VERBOSE
#define async_tcp_log_v(format, ...) async_tcp_log_pgm('V', format, ##__VA_ARGS__)
#else
#define async_tcp_log_v(format, ...)
#endif

/**
 * Nothing: silent unless CONFIG_ASYNC_TCP_DEBUG prints to Serial
 */
#elif defined(ARDUINO_ARCH_RP2040)
#define async_tcp_log_e(format, ...)
#define async_tcp_log_w(format, ...)
#define async_tcp_log_i(format, ...)
#define async_tcp_log_d(format, ...)
#define async_tcp_log_v(format, ...)

/**
 * ESP-IDF's ESP_LOGE() .. ESP_LOGV()
 */
#elif defined(ESP_PLATFORM)
#include <esp_log.h>
#define async_tcp_log_e(format, ...) ESP_LOGE("async_tcp", "%s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__)
#define async_tcp_log_w(format, ...) ESP_LOGW("async_tcp", "%s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__)
#define async_tcp_log_i(format, ...) ESP_LOGI("async_tcp", "%s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__)
#define async_tcp_log_d(format, ...) ESP_LOGD("async_tcp", "%s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__)
#define async_tcp_log_v(format, ...) ESP_LOGV("async_tcp", "%s() %d: " format, __FUNCTION__, __LINE__, ##__VA_ARGS__)
#else
#error "AsyncTCP: no logging for this platform yet"
#endif

#endif  // CONFIG_ASYNC_TCP_LOG_CUSTOM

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
