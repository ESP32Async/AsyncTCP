// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright 2016-2026 Hristo Gochkov, Mathieu Carbou, Emil Muratov, Will Miles

#pragma once

#include <cassert>

/**
 * Assertion macros
 * ESP-IDF leaves assertions on by default; we prefer the opposite as performance in this layer is critical.
 */
#ifdef CONFIG_ASYNC_TCP_ASSERTIONS
#define ASYNCTCP_ASSERT(x) assert(x)
#else
#define ASYNCTCP_ASSERT(x) ((void)0)
#endif

/**
 * Utility macro
 *
 * Most API functions are delegated to the impl class.  Ensure the wrapped functions are always inlined
 * to avoid the extra function call overhead.
*/
#define ASYNCTCP_ALWAYS_INLINE __attribute__((always_inline)) inline

// For header functions on cold paths, which `inline` would otherwise invite into every caller.
#define ASYNCTCP_NOINLINE __attribute__((noinline)) inline

// Lambda capture default for member functions: everything by value, and `this`.
// Before C++20, [=, this] is not valid and [=] alone captures `this`.
#if __cplusplus <= 201703L
#define ASYNCTCP_BY_VALUE =
#else
#define ASYNCTCP_BY_VALUE =, this
#endif
