// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

/*
  This example runs AsyncTCP's callbacks in a task of the application's own, which has other
  work to do as well.  It is an echo server: run on the remote computer

    $ nc <IPAddressforESP32> 7

  and what you type comes back.  Every 5 seconds the task reports how many clients are connected.

  Build it with -D CONFIG_ASYNC_TCP_MANUAL_SERVICE=1, so AsyncTCP starts no task of its own.
  The callbacks and the task's other work then run on the same task, so they share the client
  count without a lock.
*/

#include <Arduino.h>
#include <AsyncTCP.h>
#include <asynctcp/Manual.h>
#include <WiFi.h>

#include <algorithm>

#define WIFI_SSID     "YourSSID"
#define WIFI_PASSWORD "YourPassword"

#define ECHO_PORT 7

static const TickType_t REPORT_INTERVAL = pdMS_TO_TICKS(5000);

static AsyncServer server(ECHO_PORT);
static unsigned clients = 0;

static TaskHandle_t networkTaskHandle = nullptr;

static void networkTask(void *) {
  TickType_t lastReport = xTaskGetTickCount();
  for (;;) {
    // One batch of events at a time, so a flood of them never holds up the report for long.
    const bool more = AsyncTCP_service();

    TickType_t elapsed = xTaskGetTickCount() - lastReport;
    if (elapsed >= REPORT_INTERVAL) {
      Serial.printf("%u clients connected\n", clients);
      lastReport += elapsed;
      elapsed = 0;
    }

    if (!more) {
      // Sleep until AsyncTCP_wake(), or until the next report is due.
      ulTaskNotifyTake(pdTRUE, REPORT_INTERVAL - elapsed);
    }
  }
}

// AsyncTCP calls this from every connect() and listen(), before any event can arrive.
bool AsyncTCP_start() {
  if (!networkTaskHandle) {
    // On ESP32, the stack size is in bytes.
    xTaskCreate(networkTask, "network", 8192, nullptr, 3, &networkTaskHandle);
  }
  return networkTaskHandle != nullptr;
}

// AsyncTCP calls this, from LwIP's task, when events arrive.
void AsyncTCP_wake() {
  xTaskNotifyGive(networkTaskHandle);
}

void setup() {
  Serial.begin(115200);
  while (!Serial) {
    continue;
  }

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();

  server.onClient(
    [](void *, AsyncClient *client) {
      ++clients;
      client->onData(
        [](void *, AsyncClient *client, void *data, size_t len) {
          // Echoes what fits; a real server would hold on to the rest.
          client->write(static_cast<const char *>(data), std::min(len, client->space()));
        },
        nullptr
      );
      client->onDisconnect(
        [](void *, AsyncClient *client) {
          --clients;
          delete client;
        },
        nullptr
      );
    },
    nullptr
  );
  server.begin();  // calls AsyncTCP_start()
  Serial.printf("Echo server (%s) started on port %d\n", WiFi.localIP().toString().c_str(), ECHO_PORT);
}

void loop() {
  // Everything runs in the network task.
  vTaskDelete(nullptr);
}
