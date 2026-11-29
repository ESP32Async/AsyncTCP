// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#include <atomic>
#include <cinttypes>
#include <new>

#include "AsyncTCP.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

// Run a server at the root of the project with:
// > python3 -m http.server 3333
// Now you can open a browser and test it works by visiting http://192.168.125.122:3333/ or http://192.168.125.122:3333/README.md
#define HOST "192.168.125.122"
#define PORT 3333

static const char *TAG = "client";

static std::atomic<bool> client_running{false};

static void makeRequest() {
  client_running = true;
  AsyncClient *client = new (std::nothrow) AsyncClient;
  if (client == nullptr) {
    ESP_LOGE(TAG, "could not allocate client");
    client_running = false;
    return;
  }

  client->onError([](void *arg, AsyncClient *client, int8_t error) {
    ESP_LOGE(TAG, "error occurred %s", client->errorToString(error));
    client->close();
    delete client;
    client_running = false;
  });

  client->onConnect([](void *arg, AsyncClient *client) {
    ESP_LOGI(TAG, "client has been connected: %" PRIu16, client->localPort());

    client->onDisconnect([](void *arg, AsyncClient *client) {
      ESP_LOGI(TAG, "client has been disconnected: %" PRIu16, client->localPort());
      client->close();
      delete client;
      client_running = false;
    });

    client->onData([](void *arg, AsyncClient *client, void *data, size_t len) {
      ESP_LOGI(TAG, "data received by client: %" PRIu16 ": len=%u", client->localPort(), len);
    });

    client->write("GET /README.md HTTP/1.1\r\nHost: " HOST "\r\nUser-Agent: ESP\r\nConnection: close\r\n\r\n");
  });

  if (!client->connect(HOST, PORT)) {
    ESP_LOGE(TAG, "connection failed");
    delete client;
    client_running = false;
  }
}

extern "C" void app_main() {
  ESP_ERROR_CHECK(nvs_flash_init());
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());

  // Configure the network with `idf.py menuconfig`, under "Example Connection Configuration"
  ESP_ERROR_CHECK(example_connect());

  while (true) {
    if (!client_running) {
      makeRequest();
    }
    vTaskDelay(pdMS_TO_TICKS(1000));
    ESP_LOGI(TAG, "free heap: %" PRIu32, esp_get_free_heap_size());
  }
}
