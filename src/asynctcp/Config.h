// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Build settings: set them with -D or Kconfig.  A #define before an include does not reach the library.

#if __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif

// If core is not defined, then we are running in Arduino or PIO
#ifndef CONFIG_ASYNC_TCP_RUNNING_CORE
#define CONFIG_ASYNC_TCP_RUNNING_CORE -1  // any available core
#endif

// guard AsyncTCP task with watchdog
#ifndef CONFIG_ASYNC_TCP_USE_WDT
#define CONFIG_ASYNC_TCP_USE_WDT 1
#endif

// The async task's stack, in bytes on every platform
#ifndef CONFIG_ASYNC_TCP_STACK_SIZE
#define CONFIG_ASYNC_TCP_STACK_SIZE 8192 * 2
#endif

// The default depends on the platform's FreeRTOS: see asynctcp/priv/Platform.h
#ifndef CONFIG_ASYNC_TCP_PRIORITY
#define CONFIG_ASYNC_TCP_PRIORITY ASYNC_TCP_DEFAULT_PRIORITY
#endif

#ifndef CONFIG_ASYNC_TCP_QUEUE_SIZE
#define CONFIG_ASYNC_TCP_QUEUE_SIZE 64
#endif

// 1: no async task; the application runs the callbacks by calling AsyncTCP_service().
#ifndef CONFIG_ASYNC_TCP_MANUAL_SERVICE
#define CONFIG_ASYNC_TCP_MANUAL_SERVICE 0
#endif

// Most events AsyncTCP_service() handles by default, or one run of the ESP8266 scheduler's task
// handles, before returning; the rest wait for the next.  The FreeRTOS task drains the queue.
#ifndef CONFIG_ASYNC_TCP_SERVICE_BATCH
#define CONFIG_ASYNC_TCP_SERVICE_BATCH 8
#endif

// Most connections each server holds open at once; 0 for no cap.  At the cap, LwIP ignores new
// connection requests and their peers retry.  Needs LwIP's TCP_LISTEN_BACKLOG.  The default
// depends on the platform: see asynctcp/priv/Platform.h
#ifndef CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS
#define CONFIG_ASYNC_TCP_MAX_SERVER_CONNECTIONS ASYNC_TCP_DEFAULT_MAX_SERVER_CONNECTIONS
#endif

#ifndef CONFIG_ASYNC_TCP_MAX_ACK_TIME
#define CONFIG_ASYNC_TCP_MAX_ACK_TIME 5000
#endif
