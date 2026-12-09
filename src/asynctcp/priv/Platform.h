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
#elif defined(LIBRETINY)
#include <Arduino.h>
// Not built on IDF: take the IDF 4 code paths
#define ESP_IDF_VERSION_MAJOR (0)
#else
#error "AsyncTCP: this platform is not supported yet"
#endif

/**
 * FreeRTOS
 *
 * ASYNC_TCP_HAS_FREERTOS:          the async task can be a FreeRTOS task; if so, its headers are
 *                                  included, and:
 * ASYNC_TCP_HAS_TASK_WDT:          ESP-IDF's task watchdog.
 * ASYNC_TCP_PIN_TASKS_WITH:        how a task is kept to one core, if at all.
 * ASYNC_TCP_CORE_ID():             the core the caller runs on.
 * ASYNC_TCP_DEFAULT_PRIORITY:      CONFIG_ASYNC_TCP_PRIORITY's default.
 */
#define ASYNC_TCP_PIN_TASKS_WITH_NOTHING        0
#define ASYNC_TCP_PIN_TASKS_WITH_PINNED_TO_CORE 1  // xTaskCreatePinnedToCore()
#if defined(ESP_PLATFORM)
#define ASYNC_TCP_HAS_FREERTOS 1
extern "C" {
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
}
#define ASYNC_TCP_HAS_TASK_WDT 1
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
#define ASYNC_TCP_HAS_TASK_WDT     0
#define ASYNC_TCP_PIN_TASKS_WITH   ASYNC_TCP_PIN_TASKS_WITH_NOTHING
#define ASYNC_TCP_CORE_ID()        xPortGetCoreID()
#define ASYNC_TCP_DEFAULT_PRIORITY 10
#else
#define ASYNC_TCP_HAS_FREERTOS 0
#endif

/**
 * Queue guard: what keeps the LwIP callbacks and the async task apart
 */
#if ASYNC_TCP_HAS_FREERTOS
#define ASYNC_TCP_QUEUE_GUARD "asynctcp/priv/queue_guard/FreeRTOS.h"
#else
#error "AsyncTCP: no queue guard for this platform yet"
#endif

/**
 * Async task: what runs the callbacks
 */
#if ASYNC_TCP_HAS_FREERTOS
#define ASYNC_TCP_ASYNC_TASK "asynctcp/priv/async_task/FreeRTOS.h"
#else
#error "AsyncTCP: no async task for this platform yet"
#endif
