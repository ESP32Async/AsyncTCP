// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include "asynctcp/Config.h"

/*
  Every platform check lives here: the framework headers and shims, and what each platform's
  FreeRTOS offers.  Other code tests these, never the platform, with one exception: Logging.h,
  whose backends speak to the platform directly.  A platform missing from a table is not
  supported yet.  This header includes only Config.h and framework headers, so any of our
  headers can include it.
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
 * FreeRTOS: its headers are included, and:
 *
 * ASYNC_TCP_HAS_TASK_WDT:          ESP-IDF's task watchdog.
 * ASYNC_TCP_PIN_TASKS_WITH:        how a task is kept to one core, if at all.
 * ASYNC_TCP_CORE_ID():             the core the caller runs on.
 * ASYNC_TCP_DEFAULT_PRIORITY:      CONFIG_ASYNC_TCP_PRIORITY's default.
 */
#define ASYNC_TCP_PIN_TASKS_WITH_NOTHING        0
#define ASYNC_TCP_PIN_TASKS_WITH_PINNED_TO_CORE 1  // xTaskCreatePinnedToCore()
#if defined(ESP_PLATFORM)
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
extern "C" {
#include <FreeRTOS.h>
#include <semphr.h>
#include <task.h>
}
#define ASYNC_TCP_HAS_TASK_WDT     0
#define ASYNC_TCP_PIN_TASKS_WITH   ASYNC_TCP_PIN_TASKS_WITH_NOTHING
#define ASYNC_TCP_CORE_ID()        xPortGetCoreID()
#define ASYNC_TCP_DEFAULT_PRIORITY 10
#endif
