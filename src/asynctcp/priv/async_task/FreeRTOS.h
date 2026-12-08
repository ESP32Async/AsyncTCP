// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/Config.h"
#include "asynctcp/priv/Logging.h"
#include "asynctcp/priv/Macros.h"
#include "asynctcp/priv/Platform.h"

// CONFIG_ASYNC_TCP_STACK_SIZE is in bytes.
#define ASYNC_TCP_STACK_DEPTH (CONFIG_ASYNC_TCP_STACK_SIZE / ASYNC_TCP_FREERTOS_STACK_UNIT)

#define ASYNC_TCP_TASK_WDT (CONFIG_ASYNC_TCP_USE_WDT && ASYNC_TCP_HAS_TASK_WDT)

#if ASYNC_TCP_TASK_WDT
#include "esp_task_wdt.h"
#define ASYNC_TCP_MAX_TASK_SLEEP (pdMS_TO_TICKS(1000 * CONFIG_ESP_TASK_WDT_TIMEOUT_S) / 4)
#else
#define ASYNC_TCP_MAX_TASK_SLEEP portMAX_DELAY
#endif

/*
  The async task on FreeRTOS: a service task drains the event queue.  It sleeps on a
  direct-to-task notification, which is faster than a semaphore.
*/

inline TaskHandle_t &async_task_handle() {
  static TaskHandle_t handle = NULL;
  return handle;
}

// Wakes the service task to drain the queue.
ASYNCTCP_ALWAYS_INLINE void async_task_wake() {
  xTaskNotifyGive(async_task_handle());
}

inline void async_task_main(void *pvParameters) {
  async_tcp_log_d("Task 'async_tcp' started on core %d", static_cast<int>(ASYNC_TCP_CORE_ID()));
#if ASYNC_TCP_TASK_WDT
  if (esp_task_wdt_add(NULL) != ESP_OK) {
    async_tcp_log_w("Failed to add async task to WDT");
  }
#endif
  for (;;) {
    while (async_service_event()) {
#if ASYNC_TCP_TASK_WDT
      esp_task_wdt_reset();
#endif
    }
    // queue is empty
    // DEBUG_PRINTF("Async task waiting 0x%08",(intptr_t)_async_queue_head);
    ulTaskNotifyTake(pdTRUE, ASYNC_TCP_MAX_TASK_SLEEP);
    // DEBUG_PRINTF("Async task woke = %d 0x%08x",q, (intptr_t)_async_queue_head);
#if ASYNC_TCP_TASK_WDT
    esp_task_wdt_reset();
#endif
  }
#if ASYNC_TCP_TASK_WDT
  esp_task_wdt_delete(NULL);
#endif
  vTaskDelete(NULL);
  async_task_handle() = NULL;
}

/*
inline void async_task_stop(){
    if(async_task_handle()){
        vTaskDelete(async_task_handle());
        async_task_handle() = NULL;
    }
}
*/

inline bool customTaskCreateUniversal(
  TaskFunction_t pxTaskCode, const char *const pcName, const uint32_t usStackDepth, void *const pvParameters, UBaseType_t uxPriority,
  TaskHandle_t *const pxCreatedTask, const BaseType_t xCoreID
) {
#if ASYNC_TCP_PIN_TASKS_WITH == ASYNC_TCP_PIN_TASKS_WITH_AFFINITY_SET
  if (xCoreID >= 0 && xCoreID < configNUMBER_OF_CORES) {
    return xTaskCreateAffinitySet(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, 1 << xCoreID, pxCreatedTask);
  }
#elif ASYNC_TCP_PIN_TASKS_WITH == ASYNC_TCP_PIN_TASKS_WITH_PINNED_TO_CORE
  if (xCoreID >= 0 && xCoreID < 2) {
    return xTaskCreatePinnedToCore(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, pxCreatedTask, xCoreID);
  }
#endif
  return xTaskCreate(pxTaskCode, pcName, usStackDepth, pvParameters, uxPriority, pxCreatedTask);
}

ASYNCTCP_NOINLINE bool async_task_start() {
  if (!queue_guard_init()) {
    return false;
  }

  if (!async_task_handle()) {
    customTaskCreateUniversal(
      async_task_main, "async_tcp", ASYNC_TCP_STACK_DEPTH, NULL, CONFIG_ASYNC_TCP_PRIORITY, &async_task_handle(), CONFIG_ASYNC_TCP_RUNNING_CORE
    );
    if (!async_task_handle()) {
      return false;
    }
  }
  return true;
}
