/*
 * Copyright (c) 2026 horoni (https://github.com/horoni)
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef HORONI_SIGHOOK_RCU_H
#define HORONI_SIGHOOK_RCU_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Returns true if a thread at pc may still use an object that the caller
 * wants to reclaim.  The callback is executed from a normal context.
 */
typedef bool (*sg_rcu_unsafe_fn)(uintptr_t pc, void *context);

bool sg_rcu_init(void);
void sg_rcu_deinit(void);

/*
 * Called by a signal handler while it owns an execution context.  Probes
 * that arrive in this window are reported as unsafe.
 */
void sg_rcu_trap_enter(void);
void sg_rcu_trap_leave(void);

/*
 * Waits until every thread has acknowledged a probe after the call started.
 * Returns false on timeout or if threads cannot be enumerated.
 */
bool sg_rcu_synchronize(sg_rcu_unsafe_fn unsafe, void *context,
                        unsigned timeout_ms);

#endif /* HORONI_SIGHOOK_RCU_H */
