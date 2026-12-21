// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

// Chosen by asynctcp/priv/Platform.h, and included by AsyncTCP.cpp alone.

#include "asynctcp/Manual.h"

/*
  No async task at all: the application services the queue by calling AsyncTCP_service(), so
  the callbacks run in its own context.  These defaults suit an application that polls; one with
  its own task defines the hooks to start and wake it.
*/

__attribute__((weak)) bool AsyncTCP_start() {
  return true;
}

__attribute__((weak)) void AsyncTCP_wake() {}
