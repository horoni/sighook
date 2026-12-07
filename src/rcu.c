/*
 * Copyright (c) 2026 horoni (https://github.com/horoni)
 * SPDX-License-Identifier: BSD-2-Clause
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <threads.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/types.h>

#include "rcu.h"

#define RCU_MAX_THREADS   2048
#define RCU_SIGNAL_BASE   3
#define RCU_SIGNAL_TRIES  8
#define RCU_SLEEP_NS      100000
#define RCU_UNSAFE_PC     UINTPTR_MAX

typedef struct {
    _Atomic pid_t     tid;
    _Atomic uint64_t  seq;
    _Atomic uintptr_t pc;
} rcu_slot;

typedef enum {
    RCU_WAIT_ACKED,
    RCU_WAIT_GONE,
    RCU_WAIT_TIMEOUT,
} rcu_wait_result;

static rcu_slot          g_slots[RCU_MAX_THREADS];

static atomic_bool       g_rcu_inited = false;
static _Atomic uint64_t  g_rcu_seq = 0;
static mtx_t             g_rcu_lock;

static int               g_probe_sig = -1;
static struct sigaction  g_old_probe;

static _Thread_local atomic_bool g_tls_in_trap = false;

inline static pid_t rcu_self_tid(void) {
    return (pid_t)syscall(__NR_gettid);
}

inline static bool rcu_tid_gone(pid_t tid) {
    return syscall(__NR_tgkill, getpid(), tid, 0) < 0 && ESRCH == errno;
}

inline static uint64_t rcu_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

inline static void rcu_sleep(void) {
    /* maybe yield here */
    struct timespec ts = { .tv_sec = 0, .tv_nsec = RCU_SLEEP_NS };
    nanosleep(&ts, NULL);
}

/* Returns amount of threads or -1 on error. */
static int rcu_list_tids(pid_t *tids, int cap) {
    DIR *dir = opendir("/proc/self/task");
    if (!dir) return -1;

    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
            continue;

        char *end = NULL;
        long tid = strtol(entry->d_name, &end, 10);
        if (!end || *end != '\0' || tid <= 0)
            continue;

        if (count == cap) {
            closedir(dir);
            return -1;
        }
        tids[count++] = (pid_t)tid;
    }

    closedir(dir);
    return count;
}

static rcu_slot *rcu_slot_find(pid_t tid) {
    for (int i = 0; i < RCU_MAX_THREADS; i++) {
        if (tid == atomic_load_explicit(&g_slots[i].tid, memory_order_acquire))
            return &g_slots[i];
    }
    return NULL;
}

/* Called with g_rcu_lock held. */
static rcu_slot *rcu_slot_get(pid_t tid) {
    rcu_slot *slot = rcu_slot_find(tid);
    if (slot) return slot;

    for (int i = 0; i < RCU_MAX_THREADS; i++) {
        if (0 != atomic_load_explicit(&g_slots[i].tid, memory_order_acquire))
            continue;

        atomic_store_explicit(&g_slots[i].seq, 0, memory_order_relaxed);
        atomic_store_explicit(&g_slots[i].pc, 0, memory_order_relaxed);
        atomic_store_explicit(&g_slots[i].tid, tid, memory_order_release);
        return &g_slots[i];
    }

    return NULL;
}

/* Called with g_rcu_lock held. */
static void rcu_reap_slots(const pid_t *tids, int count) {
    for (int i = 0; i < RCU_MAX_THREADS; i++) {
        pid_t tid = atomic_load_explicit(&g_slots[i].tid, memory_order_acquire);
        if (0 == tid) continue;

        bool live = false;
        for (int j = 0; j < count; j++) {
            if (tids[j] == tid) {
                live = true;
                break;
            }
        }

        if (!live && rcu_tid_gone(tid))
            atomic_store_explicit(&g_slots[i].tid, 0, memory_order_release);
    }
}

static void rcu_probe_handler(int sig, siginfo_t *info, void *context) {
    (void)sig;

    int saved_errno = errno;
    ucontext_t *uc = (ucontext_t *)context;

    if (SI_QUEUE == info->si_code && getpid() == info->si_pid &&
        getuid() == info->si_uid /* uid is unnecessary i think */) {
        uint64_t seq = (uint64_t)(uintptr_t)info->si_value.sival_ptr;
        rcu_slot *slot = rcu_slot_find(rcu_self_tid());

        if (slot) {
            uint64_t old = atomic_load_explicit(&slot->seq,
                                                memory_order_relaxed);
            if (seq > old) {
                bool in_trap = atomic_load_explicit(&g_tls_in_trap,
                                                    memory_order_relaxed);
                uintptr_t pc = in_trap ? RCU_UNSAFE_PC
                    : (uintptr_t)uc->uc_mcontext.pc;

                atomic_store_explicit(&slot->pc, pc, memory_order_relaxed);
                atomic_store_explicit(&slot->seq, seq, memory_order_release);
            }
        }
    }

    errno = saved_errno;
}

/* 0 - sent, 1 - thread is gone, -1 - error. */
static int rcu_send_probe(pid_t tid, uint64_t seq) {
    siginfo_t info;

    memset(&info, 0, sizeof(info));
    info.si_signo = g_probe_sig;
    info.si_code = SI_QUEUE;
    info.si_pid = getpid();
    info.si_uid = getuid();
    info.si_value.sival_ptr = (void *)(uintptr_t)seq;

    if (syscall(__NR_rt_tgsigqueueinfo, getpid(), tid, g_probe_sig, &info) < 0) {
        if (ESRCH == errno) return 1;
        return -1;
    }

    return 0;
}

static rcu_wait_result rcu_wait_slot(rcu_slot *slot, uint64_t seq, pid_t tid,
                                     uint64_t deadline) {
    for (;;) {
        if (seq == atomic_load_explicit(&slot->seq, memory_order_acquire))
            return RCU_WAIT_ACKED;
        if (rcu_tid_gone(tid))
            return RCU_WAIT_GONE;
        if (rcu_now_ns() >= deadline)
            return RCU_WAIT_TIMEOUT;
        rcu_sleep();
    }
}

bool sg_rcu_init(void) {
    bool expected = false;

    if (!atomic_compare_exchange_strong_explicit(&g_rcu_inited, &expected, true,
                                                 memory_order_acq_rel,
                                                 memory_order_acquire))
        return true;

    if (thrd_success != mtx_init(&g_rcu_lock, mtx_plain)) {
        atomic_store(&g_rcu_inited, false);
        return false;
    }

    int base = SIGRTMIN;
    int last = SIGRTMAX;
    for (int i = 0; i < RCU_SIGNAL_TRIES; i++) {
        int sig = base + RCU_SIGNAL_BASE + i;
        if (sig > last) break;

        struct sigaction old;
        if (sigaction(sig, NULL, &old) != 0)
            continue;
        if (SIG_DFL != old.sa_handler && SIG_IGN != old.sa_handler)
            continue;

        struct sigaction action;
        memset(&action, 0, sizeof(action));
        action.sa_sigaction = rcu_probe_handler;
        action.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
        sigfillset(&action.sa_mask);

        if (sigaction(sig, &action, &g_old_probe) != 0)
            continue;

        g_probe_sig = sig;
        return true;
    }

    mtx_destroy(&g_rcu_lock);
    atomic_store(&g_rcu_inited, false);
    return false;
}

void sg_rcu_deinit(void) {
    if (!atomic_load_explicit(&g_rcu_inited, memory_order_acquire))
        return;

    mtx_lock(&g_rcu_lock);

    if (g_probe_sig >= 0) {
        sigaction(g_probe_sig, &g_old_probe, NULL);
        g_probe_sig = -1;
    }

    for (int i = 0; i < RCU_MAX_THREADS; i++)
        atomic_store_explicit(&g_slots[i].tid, 0, memory_order_release);

    mtx_unlock(&g_rcu_lock);
    mtx_destroy(&g_rcu_lock);
    atomic_store(&g_rcu_inited, false);
}

void sg_rcu_trap_enter(void) {
    atomic_store_explicit(&g_tls_in_trap, true, memory_order_relaxed);
    atomic_signal_fence(memory_order_seq_cst);
}

void sg_rcu_trap_leave(void) {
    atomic_signal_fence(memory_order_seq_cst);
    atomic_store_explicit(&g_tls_in_trap, false, memory_order_relaxed);
}

bool sg_rcu_synchronize(sg_rcu_unsafe_fn unsafe, void *context,
                        unsigned timeout_ms) {
    if (!atomic_load_explicit(&g_rcu_inited, memory_order_acquire) ||
        g_probe_sig < 0)
        return false;

    pid_t tids[RCU_MAX_THREADS];
    pid_t self = rcu_self_tid();
    bool ok = false;
    bool reaped = false;

    uint64_t deadline = rcu_now_ns() + (uint64_t)timeout_ms * 1000000ULL;
    mtx_lock(&g_rcu_lock);

    for (;;) {
        int count = rcu_list_tids(tids, RCU_MAX_THREADS);
        if (count <= 0)
            break;

        if (!reaped) {
            rcu_reap_slots(tids, count);
            reaped = true;
        }

        uint64_t seq = atomic_fetch_add_explicit(&g_rcu_seq, 1,
                                                 memory_order_relaxed) + 1;
        bool safe = true;

        /* probe all */
        for (int i = 0; i < count && safe; i++) {
            if (tids[i] == self)
                continue;

            if (!rcu_slot_get(tids[i]) || rcu_send_probe(tids[i], seq) < 0)
                safe = false;
        }

        /* wait all */
        for (int i = 0; i < count && safe; i++) {
            if (tids[i] == self)
                continue;

            rcu_slot *slot = rcu_slot_find(tids[i]);
            if (!slot) {
                safe = false;
                break;
            }

            rcu_wait_result r = rcu_wait_slot(slot, seq, tids[i], deadline);
            if (RCU_WAIT_TIMEOUT == r) {
                safe = false;
                break;
            }
            if (RCU_WAIT_GONE == r)
                continue;

            uintptr_t pc = atomic_load_explicit(&slot->pc, memory_order_acquire);
            if (RCU_UNSAFE_PC == pc || (unsafe && unsafe(pc, context)))
                safe = false;
            /* ... break; here if extending loop } */
        }

        if (safe) {
            ok = true;
            break;
        }

        if (rcu_now_ns() >= deadline)
            break;

        rcu_sleep();
    }

    mtx_unlock(&g_rcu_lock);
    return ok;
}
