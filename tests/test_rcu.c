/*
 * Copyright (c) 2026 horoni (https://github.com/horoni)
 * SPDX-License-Identifier: BSD-2-Clause
 */

#define _GNU_SOURCE
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <threads.h>

#include "sighook.h"

#include "assert_.h"

#define THREAD_COUNT 4
#define CYCLES 50

static atomic_bool g_stop = false;
static atomic_int g_hook_hits = 0;
static atomic_int g_frees = 0;

static int (*volatile call_target)(int);
static int (*g_origin)(int);

static void *test_alloc(size_t size) {
    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    return MAP_FAILED == ptr ? NULL : ptr;
}

static void test_free(void *ptr, size_t size) {
    atomic_fetch_add_explicit(&g_frees, 1, memory_order_relaxed);
    munmap(ptr, size);
}

static const sg_allocator_t g_test_allocator = {
    .alloc = test_alloc,
    .free = test_free,
};

__attribute__((noinline, noclone))
static int target(int x) {
    return x + 1;
}

__attribute__((noinline, noclone))
static int replacement(int x) {
    return g_origin(x) + 10;
}

static void hook_cb(ucontext_t *uc) {
    (void)uc;
    atomic_fetch_add_explicit(&g_hook_hits, 1, memory_order_relaxed);
}

static int worker(void *arg) {
    (void)arg;

    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        volatile int result = call_target(1);
        (void)result;
    }

    return 0;
}

static void test_stress(void) {
    thrd_t threads[THREAD_COUNT];

    for (int i = 0; i < THREAD_COUNT; i++)
        ASSERT(thrd_create(&threads[i], worker, NULL) == thrd_success);

    for (int i = 0; i < CYCLES; i++) {
        ASSERT(sg_inline((void *)target, hook_cb) == true);
        ASSERT(call_target(1) == 2);
        ASSERT(sg_unhook((void *)target) == true);
    }

    atomic_store_explicit(&g_stop, true, memory_order_release);

    for (int i = 0; i < THREAD_COUNT; i++)
        ASSERT(thrd_join(threads[i], NULL) == thrd_success);

    ASSERT(atomic_load_explicit(&g_hook_hits, memory_order_relaxed) > 0);
}

static void test_detour(void) {
    int frees_before = atomic_load_explicit(&g_frees, memory_order_relaxed);

    ASSERT(sg_detour((void *)target, (void *)replacement,
                     (void **)&g_origin) == true);
    ASSERT(call_target(5) == 16);
    ASSERT(sg_unhook((void *)target) == true);
    ASSERT(call_target(5) == 6);

    ASSERT(atomic_load_explicit(&g_frees, memory_order_relaxed) ==
           frees_before + 1);
}

static void test_duplicate_and_rehook(void) {
    ASSERT(sg_init(&sg_alloc_mmap) == true);
    ASSERT(sg_inline((void *)target, hook_cb) == true);
    ASSERT(sg_inline((void *)target, hook_cb) == false);
    ASSERT(sg_unhook((void *)target) == true);
    ASSERT(sg_unhook((void *)target) == false);

    ASSERT(sg_inline(NULL, hook_cb) == false);
    ASSERT(sg_inline((void *)target, (hook_cb_t)NULL) == false);
    ASSERT(sg_inline((void *)((uintptr_t)target + 1), hook_cb) == false);
    ASSERT(sg_unhook(NULL) == false);
}

int main(void) {
    call_target = target;

    ASSERT(sg_init(&g_test_allocator) == true);

    test_duplicate_and_rehook();
    printf("[OK] Duplicate hooks, rehook\n");

    test_stress();
    printf("[OK] RCU stress\n");

    test_detour();
    printf("[OK] Detour\n");

    return 0;
}
