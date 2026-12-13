#ifndef IV_G_OPERATION_CYCLES_H
#define IV_G_OPERATION_CYCLES_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "sdkconfig.h"
#include "esp_cpu.h"
#include "esp_timer.h"

/*
 * IV-G(c): Hardware processor-cycle observation.
 *
 * Counter differences include interrupt execution,
 * scheduling interference and instrumentation overhead.
 *
 * They are not exclusive task execution-cycle counts.
 */

#define IV_G_CYCLE_UNAVAILABLE (-1LL)

/*
 * Conservative maximum observation duration.
 *
 * At 160 MHz, a 32-bit cycle counter wraps after
 * approximately 26.84 seconds.
 *
 * A one-second observation limit prevents ambiguous
 * multiple-wrap differences under the configured
 * ESP32 processor frequencies.
 */
#define IV_G_CYCLE_MAX_WINDOW_US 1000000LL

typedef enum {
    IV_G_CYCLE_NOT_EXECUTED = 0,
    IV_G_CYCLE_VALID = 1,
    IV_G_CYCLE_INVALID_ARGUMENT = 2,
    IV_G_CYCLE_CORE_MISMATCH = 3,
    IV_G_CYCLE_INVALID_TIME = 4,
    IV_G_CYCLE_WINDOW_TOO_LONG = 5
} iv_g_cycle_status_t;


typedef struct {
    int64_t started_at_us;
    uint32_t started_cycles;
    int started_core;
    bool active;
} iv_g_cycle_stamp_t;


typedef struct {
    int64_t cycles;
    int start_core;
    int end_core;
    iv_g_cycle_status_t status;
} iv_g_cycle_result_t;


/*
 * Initialize a measurement result for an operation
 * that has not yet executed.
 */
static inline iv_g_cycle_result_t
iv_g_cycle_result_unexecuted(void)
{
    return (iv_g_cycle_result_t) {
        .cycles = IV_G_CYCLE_UNAVAILABLE,
        .start_core = -1,
        .end_core = -1,
        .status = IV_G_CYCLE_NOT_EXECUTED
    };
}


/*
 * Capture the current processor counter.
 *
 * No counter reset, interrupt masking or scheduler
 * suspension is performed.
 */
static inline void iv_g_cycle_begin(
    iv_g_cycle_stamp_t *stamp)
{
    if (stamp == NULL) {
        return;
    }

    *stamp = (iv_g_cycle_stamp_t) {
        .started_at_us = 0,
        .started_cycles = 0U,
        .started_core = -1,
        .active = false
    };

    stamp->started_at_us = esp_timer_get_time();

    const int core_before = esp_cpu_get_core_id();

    const uint32_t counter =
        (uint32_t)esp_cpu_get_cycle_count();

    const int core_after = esp_cpu_get_core_id();

    stamp->started_core = core_before;
    stamp->started_cycles = counter;

    stamp->active =
        stamp->started_at_us >= 0 &&
        core_before >= 0 &&
        core_before == core_after;
}


/*
 * Complete a processor-counter observation.
 *
 * Unsigned subtraction handles a single counter
 * wraparound using modulo-2^32 arithmetic.
 */
static inline iv_g_cycle_result_t iv_g_cycle_end(
    iv_g_cycle_stamp_t *stamp)
{
    iv_g_cycle_result_t result =
        iv_g_cycle_result_unexecuted();

    if (stamp == NULL) {
        result.status =
            IV_G_CYCLE_INVALID_ARGUMENT;

        return result;
    }

    const int core_before = esp_cpu_get_core_id();

    const uint32_t ended_cycles =
        (uint32_t)esp_cpu_get_cycle_count();

    const int core_after = esp_cpu_get_core_id();

    const int64_t ended_at_us =
        esp_timer_get_time();

    result.start_core = stamp->started_core;
    result.end_core = core_after;

    const bool was_active = stamp->active;

    stamp->active = false;

    if (!was_active) {
        result.status =
            IV_G_CYCLE_INVALID_ARGUMENT;

        return result;
    }

    if (
        core_before != core_after ||
        core_after != stamp->started_core
    ) {
        result.status =
            IV_G_CYCLE_CORE_MISMATCH;

        return result;
    }

    if (ended_at_us < stamp->started_at_us) {
        result.status =
            IV_G_CYCLE_INVALID_TIME;

        return result;
    }

    const int64_t elapsed_us =
        ended_at_us - stamp->started_at_us;

    if (elapsed_us > IV_G_CYCLE_MAX_WINDOW_US) {
        result.status =
            IV_G_CYCLE_WINDOW_TOO_LONG;

        return result;
    }

    const uint32_t delta =
        ended_cycles - stamp->started_cycles;

    result.cycles = (int64_t)delta;

    result.status = IV_G_CYCLE_VALID;

    return result;
}


/*
 * A valid result denotes a bounded same-core
 * counter difference, not isolated CPU execution.
 */
static inline bool iv_g_cycle_result_valid(
    const iv_g_cycle_result_t *result)
{
    return result != NULL &&
           result->status == IV_G_CYCLE_VALID &&
           result->cycles >= 0;
}

#endif
