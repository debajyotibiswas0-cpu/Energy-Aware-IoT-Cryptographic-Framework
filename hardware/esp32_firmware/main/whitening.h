#ifndef IV_A_WHITENING_H
#define IV_A_WHITENING_H

#include <stdbool.h>
#include <stdint.h>

#include "operation_cycles.h"

/*
 * IV-G(c): Optional non-secret whitening timing metadata.
 *
 * Negative durations indicate unexecuted operations.
 * These are elapsed times, not isolated energy measurements.
 */
typedef struct {
    int64_t decision_us;
    int64_t aes_key_setup_us;
    int64_t aes_ctr_us;
    int64_t xor_us;

    /*
     * Raw bounded processor-counter observations.
     * These are not exclusive cryptographic CPU cycles.
     */
    iv_g_cycle_result_t decision_cycles;
    iv_g_cycle_result_t aes_key_setup_cycles;
    iv_g_cycle_result_t aes_ctr_cycles;
    iv_g_cycle_result_t xor_cycles;

    int aes_selected;
    int aes_success;
} iv_g_whitening_measurement_t;

int iv_a_whitening_apply_measured(
    const uint8_t k_white[32],
    const uint8_t x_t[32],
    const uint8_t ctr_t[16],
    const char *device_id,
    uint64_t epoch,
    float probability,
    uint8_t w_t[32],
    bool *whitening_applied,
    iv_g_whitening_measurement_t *measurement
);

int iv_a_whitening_apply(
    const uint8_t k_white[32],
    const uint8_t x_t[32],
    const uint8_t ctr_t[16],
    const char *device_id,
    uint64_t epoch,
    float probability,
    uint8_t w_t[32],
    bool *whitening_applied
);

#endif
