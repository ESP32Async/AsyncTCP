// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles
// Copyright 2025-2027 Jorge Novo

/*
  This example demonstrates how to create a TCP Chargen server with the
  AsyncTCP library. Run on the remote computer:

    $ nc <IPAddressforESP32> 19

  it shows a continuous stream of characters like this:

  #$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghij
  $%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijk
  %&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijkl
  &'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklm
  '()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmn
  ()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmno
  )*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnop
  *+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopq
  +,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopqr

  If the stream slows down or pauses, your ESP32 is probably too busy to serve
  the data or the network is congested.

*/

#include <Arduino.h>
#include <AsyncTCP.h>
#ifdef ESP8266
#include <ESP8266WiFi.h>
#else
#include <WiFi.h>
#endif

// The default TCP Chargen port number is 19, see RFC 864 (Character Generator Protocol)
#define CHARGEN_PORT 19
const size_t LINE_LENGTH = 72;
const size_t LINE_SIZE = LINE_LENGTH + 2;  // 72 printable characters + \r\n

// Full pattern of printable ASCII characters (95 characters)
const char CHARGEN_PATTERN_FULL[] = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";
const size_t PATTERN_LENGTH_FULL = sizeof(CHARGEN_PATTERN_FULL) - 1;

#define WIFI_SSID     "YourSSID"
#define WIFI_PASSWORD "YourPassword"

// This is the main asynchronous server object
AsyncServer AsyncServerChargen(CHARGEN_PORT);
// This is the pointer to the single connected client
AsyncClient *AsyncClientChargen = nullptr;
// Tracks the current position in the pattern rotation for the Chargen protocol.
size_t startIndex = 0;

void makeAndSendLines(AsyncClient *client);  // Forward declaration

// --- Callback Functions ---

// Called when the client acknowledges receiving data. We use this to send more.
void handleClientAck(void *arg, AsyncClient *client, size_t len, uint32_t time) {
  makeAndSendLines(client);
}

// Called periodically while the client is connected.
void handleClientPoll(void *arg, AsyncClient *client) {
  // Acts as a fallback to resume transmission if a previous add() could not queue data.
  makeAndSendLines(client);
}

// Called when sent data is not acknowledged within the ACK timeout (default 5000 ms).
void handleClientTimeout(void *arg, AsyncClient *client, uint32_t time) {
  Serial.printf("Client ACK timeout after %" PRIu32 " ms. Closing connection.\n", time);
  client->close();
}

// Called when a communication error occurs (error codes are LwIP err_t values from lwip/err.h).
void handleClientError(void *arg, AsyncClient *client, int8_t error) {
  Serial.printf("Client error! Code: %d, Message: %s\n", error, client->errorToString(error));
  // AsyncTCP always invokes onDisconnect after onError, so cleanup and delete happen there.
}

// Called when the client disconnects.
void handleClientDisconnect(void *arg, AsyncClient *client) {
  Serial.println("Client disconnected.");
  // Set the global client pointer to null to allow a new client to connect.
  if (AsyncClientChargen == client) {
    AsyncClientChargen = nullptr;
  }
  delete client;
}

// Called when a new client tries to connect.
void handleClient(void *arg, AsyncClient *client) {
  // If there is already a client connected, reject the new one.
  if (AsyncClientChargen) {
    Serial.printf("New connection from %s rejected. Server is busy.\n", client->remoteIP().toString().c_str());
    client->close();
    delete client;
    return;
  }

  // Accept the new client.
  Serial.printf("New client connected from %s\n", client->remoteIP().toString().c_str());
  AsyncClientChargen = client;
  startIndex = 0;  // Reset pattern for the new client.

  // Called when previously sent data is acknowledged by the client.
  // This is the core engine for continuous data transmission (Chargen).
  AsyncClientChargen->onAck(handleClientAck, nullptr);

  // Called periodically by the AsyncTCP task.
  // Serves as a backup to resume transmission if the buffer was full and no ACK triggered a send.
  AsyncClientChargen->onPoll(handleClientPoll, nullptr);

  // Called when sent data is not acknowledged in time (e.g., client vanished silently).
  // Closing the connection frees the single-client slot promptly.
  AsyncClientChargen->onTimeout(handleClientTimeout, nullptr);

  // Called when a communication error (e.g., connection reset or abort) occurs.
  AsyncClientChargen->onError(handleClientError, nullptr);

  // Called when the client closes the connection or after a fatal error.
  // Responsible for resetting the global client pointer and freeing memory.
  AsyncClientChargen->onDisconnect(handleClientDisconnect, nullptr);

  // Start sending data immediately.
  makeAndSendLines(AsyncClientChargen);
}

void makeAndSendLines(AsyncClient *client) {
  if (!client || !client->connected()) {
    return;
  }

  // Buffer for one line (72 characters + \r\n)
  char lineBuffer[LINE_SIZE];
  bool queued = false;

  // Fill the available TCP send buffer with complete Chargen lines.
  while (client->space() >= LINE_SIZE) {
    // 1. Construct the 72-character line using the rotating pattern.
    for (size_t i = 0; i < LINE_LENGTH; i++) {
      lineBuffer[i] = CHARGEN_PATTERN_FULL[(startIndex + i) % PATTERN_LENGTH_FULL];
    }

    // 2. Add the standard CHARGEN line terminator (\r\n).
    lineBuffer[LINE_LENGTH] = '\r';
    lineBuffer[LINE_LENGTH + 1] = '\n';

    // 3. Queue the line into the TCP send buffer without flushing yet.
    if (client->add(lineBuffer, LINE_SIZE) != LINE_SIZE) {
      break;
    }

    // 4. Advance the starting index for the next line (rotation).
    startIndex = (startIndex + 1) % PATTERN_LENGTH_FULL;
    queued = true;
  }

  // 5. Flush all queued lines in a single send().
  if (queued) {
    client->send();
  }
}

// ---------------------- SETUP & LOOP ----------------------

void setup() {
  Serial.begin(115200);
  while (!Serial) {
    continue;
  }
  // Connecting to WiFi...
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();

  // Set up the callback for new client connections and start the Async TCP Server.
  AsyncServerChargen.onClient(&handleClient, nullptr);
  AsyncServerChargen.begin();
  Serial.printf("Chargen Server (%s) started on port %d\n", WiFi.localIP().toString().c_str(), CHARGEN_PORT);
}

void loop() {
  // The async library handles everything in the background.
  // Sleep here so loopTask does not busy-wait on the CPU.
  delay(1000);
}
