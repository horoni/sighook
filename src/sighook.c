/*
 * Copyright (c) 2026 horoni (https://github.com/horoni)
 * SPDX-License-Identifier: BSD-2-Clause
 */

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <threads.h>
#include <signal.h>
#include <ucontext.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/membarrier.h>

#include "sighook.h"
#include "emit.h"
#include "rcu.h"

#define BRK_HOOK_INSN 0xd4201dc0 /* brk #0xee */
#define MAX_HOOKS 128
#define SG_RCU_TIMEOUT_MS 1000

typedef enum {
    SG_HOOK_CTX,
    SG_HOOK_DETOUR,
} sg_type;

struct hook_entry {
    void        *target;
    void        *hook;
    void        *trampoline;
    uint32_t     insn;
    int          tramp_len;
    sg_type      type;
    atomic_bool  in_use;   /* slot acquired */
    atomic_bool  active;   /* brk insn writed */
    atomic_bool  retiring; /* detached, wait for rcu */
};

static struct hook_entry g_hooks[MAX_HOOKS];

static struct sigaction g_old_trap;
static sg_allocator_t   g_alloc;
static mtx_t            g_hook_lock;
static mtx_t            g_unhook_lock;
static atomic_bool      g_inited = false;

static _Thread_local atomic_bool g_tls_in_hook = false;

static bool g_sync_core = false;

static struct hook_entry *find_hook(uintptr_t pc, bool retiring_only) {
    for (int i = 0; i < MAX_HOOKS; i++) {
        bool active = atomic_load_explicit(&g_hooks[i].active,
                                         memory_order_acquire);
        bool retiring = atomic_load_explicit(&g_hooks[i].retiring,
                                         memory_order_acquire);

        if (!active && !retiring)
            continue;
        if ((uintptr_t)g_hooks[i].target != pc)
            continue;
        if (retiring_only && !retiring)
            continue;

        return &g_hooks[i];
    }

    return NULL;
}

inline static void dispatch_hook(struct hook_entry *entry, ucontext_t *uc) {
    if (SG_HOOK_CTX == entry->type) {
        uc->uc_mcontext.pc = (uint64_t)entry->trampoline;
        ((hook_cb_t)entry->hook)(uc);
    } else if (SG_HOOK_DETOUR == entry->type) {
        uc->uc_mcontext.pc = (uint64_t)entry->hook;
    }
}

inline static void forward_trap(int sig, siginfo_t *info, void *context) {
    if (g_old_trap.sa_flags & SA_SIGINFO) {
        g_old_trap.sa_sigaction(sig, info, context);
    } else if (SIG_DFL == g_old_trap.sa_handler) {
        signal(sig, SIG_DFL);
        raise(sig);
    } else if (SIG_IGN != g_old_trap.sa_handler) {
        g_old_trap.sa_handler(sig);
    }
}

static void unified_trap_handler(int sig, siginfo_t *info, void *context) {
    int saved_errno = errno;

    sg_rcu_trap_enter();
    atomic_store_explicit(&g_tls_in_hook, true, memory_order_relaxed);
    atomic_signal_fence(memory_order_seq_cst);

    ucontext_t *uc = (ucontext_t *)context;
    uint64_t pc = uc->uc_mcontext.pc;
    struct hook_entry *entry = NULL;

    if (TRAP_BRKPT == info->si_code && pc && !(pc & 0x3)) {
        uint32_t insn = atomic_load_explicit((_Atomic uint32_t *)(uintptr_t)pc,
                                             memory_order_acquire);
        if (BRK_HOOK_INSN == insn) {
            entry = find_hook(pc, false);
        } else if (TRAP_BRKPT == info->si_code) {
            entry = find_hook(pc, true);
        }
    }

    if (entry) {
        dispatch_hook(entry, uc);
    } else {
        forward_trap(sig, info, context);
    }

    atomic_signal_fence(memory_order_seq_cst);
    atomic_store_explicit(&g_tls_in_hook, false, memory_order_relaxed);
    sg_rcu_trap_leave();
    errno = saved_errno;
}

inline static void init_sync_core(void) {
    long supported = syscall(__NR_membarrier, MEMBARRIER_CMD_QUERY, 0, 0);
    if (supported <= 0)
        return;

    if (!(supported & MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE))
        return;
    if (syscall(__NR_membarrier,
                MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
                0, 0) == 0)
        g_sync_core = true;
}

bool sg_init(const sg_allocator_t *alloc) {
    bool expected = false;

    if (!atomic_compare_exchange_strong_explicit(&g_inited, &expected, true,
                                                 memory_order_acq_rel,
                                                 memory_order_acquire))
        return true;

    if (alloc && alloc->alloc && alloc->free)
        g_alloc = *alloc;
    else
        g_alloc = sg_alloc_mmap;

    if (thrd_success != mtx_init(&g_hook_lock, mtx_plain))
        goto fail;

    if (thrd_success != mtx_init(&g_unhook_lock, mtx_plain)) {
        mtx_destroy(&g_hook_lock);
        goto fail;
    }

    init_sync_core();

    if (!sg_rcu_init()) {
        mtx_destroy(&g_unhook_lock);
        mtx_destroy(&g_hook_lock);
        goto fail;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = unified_trap_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigfillset(&sa.sa_mask);

    if (sigaction(SIGTRAP, &sa, &g_old_trap) != 0) {
        sg_rcu_deinit();
        mtx_destroy(&g_unhook_lock);
        mtx_destroy(&g_hook_lock);
        goto fail;
    }

    return true;

fail:
    atomic_store(&g_inited, false);
    return false;
}

inline static void sync_core(void) {
    if (g_sync_core)
        syscall(__NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
                0, 0);
}

static bool sg_install(void *address, void *hook, void **origin, sg_type type) {
    if (!address || !hook || !atomic_load_explicit(&g_inited,
                                                   memory_order_acquire))
        return false;
	/* arm64 specific check: */
    if ((uintptr_t)address & 0x3)
        return false;

    mtx_lock(&g_hook_lock);

    for (int i = 0; i < MAX_HOOKS; i++) {
        int in_use = atomic_load_explicit(&g_hooks[i].in_use,
                                         memory_order_acquire);
        if (in_use && g_hooks[i].target == address) {
            mtx_unlock(&g_hook_lock);
            return false;
        }
    }

    struct hook_entry *entry = NULL;
    for (int i = 0; i < MAX_HOOKS; i++) {
        bool expected = false;

        if (atomic_compare_exchange_strong_explicit(
                &g_hooks[i].in_use, &expected, true,
                memory_order_acq_rel, memory_order_relaxed)) {
            entry = &g_hooks[i];
            atomic_store_explicit(&entry->active, false, memory_order_relaxed);
            atomic_store_explicit(&entry->retiring, false, memory_order_relaxed);
            break;
        }
    }

    if (!entry) {
        mtx_unlock(&g_hook_lock);
        return false;
    }

    char *tramp = g_alloc.alloc(64);
    if (!tramp) {
        atomic_store_explicit(&entry->in_use, false, memory_order_release);
        mtx_unlock(&g_hook_lock);
        return false;
    }

    int bytes = emit_trampoline(address, tramp);
    if (bytes < 0) {
        g_alloc.free(tramp, 64);
        atomic_store_explicit(&entry->in_use, false, memory_order_release);
        mtx_unlock(&g_hook_lock);
        return false;
    }
    flush_cache(tramp, &tramp[bytes]);

    entry->target = address;
    entry->hook = hook;
    entry->trampoline = tramp;
    memcpy(&entry->insn, address, sizeof(entry->insn));
    entry->tramp_len = bytes;
    entry->type = type;

    uintptr_t page_size = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)address & ~(page_size - 1);

    if (mprotect((void *)page, page_size,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        g_alloc.free(tramp, 64);
        entry->target = NULL;
        entry->hook = NULL;
        entry->trampoline = NULL;
        entry->tramp_len = 0;
        atomic_store_explicit(&entry->in_use, false, memory_order_release);
        mtx_unlock(&g_hook_lock);
        return false;
    }

    if (origin)
        *origin = tramp;

    atomic_store_explicit(&entry->active, true, memory_order_release);
    atomic_store_explicit((_Atomic uint32_t *)address, BRK_HOOK_INSN,
                          memory_order_release);

    flush_cache(address, (char *)address + 4);
    mprotect((void *)page, page_size, PROT_READ | PROT_EXEC);
    sync_core();

    mtx_unlock(&g_hook_lock);
    return true;
}

bool sg_inline(void *address, hook_cb_t hook) {
    return sg_install(address, (void *)hook, NULL, SG_HOOK_CTX);
}

bool sg_detour(void *address, void *replace_call, void **origin_call) {
    return sg_install(address, replace_call, origin_call, SG_HOOK_DETOUR);
}

/* thread in trampoline is about call origin, dont free */
static bool hook_is_unsafe(uintptr_t pc, void *context) {
    struct hook_entry *entry = (struct hook_entry *)context;
    uintptr_t tramp = (uintptr_t)entry->trampoline;

    if (pc >= tramp && pc < tramp + (uintptr_t)entry->tramp_len)
        return true;

    return pc == (uintptr_t)entry->target;
}

bool sg_unhook(void *address) {
    if (!address || !atomic_load_explicit(&g_inited, memory_order_acquire))
        return false;
    if (atomic_load_explicit(&g_tls_in_hook, memory_order_relaxed))
        return false;

    mtx_lock(&g_unhook_lock);
    mtx_lock(&g_hook_lock);

    struct hook_entry *entry = NULL;
    for (int i = 0; i < MAX_HOOKS; i++) {
        bool active = atomic_load_explicit(&g_hooks[i].active,
                                         memory_order_acquire);
        bool retiring = atomic_load_explicit(&g_hooks[i].retiring,
                                         memory_order_acquire);

        if ((active || retiring) &&
            g_hooks[i].target == address) {
            entry = &g_hooks[i];
            break;
        }
    }

    if (!entry) {
        mtx_unlock(&g_hook_lock);
        mtx_unlock(&g_unhook_lock);
        return false;
    }

    if (atomic_load_explicit(&entry->active, memory_order_acquire)) {
        atomic_store_explicit(&entry->retiring, true, memory_order_release);

        uintptr_t page_size = sysconf(_SC_PAGESIZE);
        uintptr_t page = (uintptr_t)address & ~(page_size - 1);

        if (mprotect((void *)page, page_size,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            atomic_store_explicit(&entry->retiring, false, memory_order_release);
            mtx_unlock(&g_hook_lock);
            mtx_unlock(&g_unhook_lock);
            return false;
        }

        atomic_store_explicit((_Atomic uint32_t *)address, entry->insn,
                              memory_order_release);

        flush_cache(address, (char *)address + 4);
        mprotect((void *)page, page_size, PROT_READ | PROT_EXEC);
        sync_core();

        atomic_store_explicit(&entry->active, false, memory_order_release);
    }

    mtx_unlock(&g_hook_lock);

    bool safe = sg_rcu_synchronize(hook_is_unsafe, entry, SG_RCU_TIMEOUT_MS);

    mtx_lock(&g_hook_lock);
    if (safe) {
        /*
         * origin_call is valid only until the hook is detached; a detour
         * replacement must not call it after that point.
         */
        g_alloc.free(entry->trampoline, 64);

        entry->target = NULL;
        entry->hook = NULL;
        entry->trampoline = NULL;
        entry->insn = 0;
        entry->tramp_len = 0;
        atomic_store_explicit(&entry->active, false, memory_order_release);
        atomic_store_explicit(&entry->retiring, false, memory_order_release);
        atomic_store_explicit(&entry->in_use, false, memory_order_release);
    }
    mtx_unlock(&g_hook_lock);

    mtx_unlock(&g_unhook_lock);
    return safe;
}
