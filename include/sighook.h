/*
 * Copyright (c) 2026 horoni (https://github.com/horoni)
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef HORONI_SIGHOOK_H
#define HORONI_SIGHOOK_H

#include <sys/ucontext.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    void *(*alloc)(size_t size);
    void  (*free) (void *ptr, size_t size);
} sg_allocator_t;

extern const sg_allocator_t sg_alloc_mmap;
extern const sg_allocator_t sg_alloc_codecave;

typedef void (*hook_cb_t)(ucontext_t *ctx);

bool sg_init(const sg_allocator_t *alloc);

/* hook called in signal context, you must use signal-safe functions */
bool sg_inline(void *address, hook_cb_t hook);

/*
 * origin_call is valid only while the detour hook is installed.  Using it
 * after sg_unhook() detaches the hook is undefined behavior, including from
 * a replacement that is still in flight.
 */
bool sg_detour(void *address, void *replace_call, void **origin_call);

/*
 * Returns false when the hook is not installed, or when the grace period
 * times out.  On timeout the hook is already detached from address, but its
 * entry stays RETIRING; call sg_unhook() again to finish reclamation.
 */
bool sg_unhook(void *address);

#ifdef __cplusplus
}
#endif

#endif /* HORONI_SIGHOOK_H */
