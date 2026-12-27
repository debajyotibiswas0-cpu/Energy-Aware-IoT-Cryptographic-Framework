#ifndef IV_A_OPERATIONAL_STATE_H
#define IV_A_OPERATIONAL_STATE_H

#include <stdbool.h>
#include <stdint.h>

#include "state_generator.h"
#include "auxiliary_generator.h"
#include "state_derivation.h"
#include "key_manager.h"
#include "whitening.h"
#include "operation_cycles.h"

typedef struct {
    iv_a_operational_secrets_t secrets;
    iv_a_drbg_t drbg;
    iv_a_auxiliary_t auxiliary;
    iv_a_key_manager_t key_manager;
    iv_a_epoch_keys_t epoch_keys;
    uint8_t state_digest[32];
    uint64_t epoch;
    bool whitening_applied;
    bool initialized;
} iv_a_operational_state_t;

int iv_a_operational_state_initialize_initial(
    iv_a_operational_state_t *state,
    const uint8_t seed_i[32],
    const uint8_t shared_secret_z[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    float whitening_probability
);

int iv_a_operational_state_initialize(
    iv_a_operational_state_t *state,
    const uint8_t seed_i[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    float whitening_probability
);


typedef struct {
    int64_t drbg_us;
    int64_t auxiliary_us;
    int64_t conditioning_us;
    int64_t whitening_total_us;
    int64_t temporary_kdf_us;
    int64_t session_kdf_us;
    int64_t operational_kdf_us;

    /*
     * IV-G(c): Raw processor-counter observations.
     *
     * These measurements may include interrupt execution,
     * preemption and instrumentation overhead.
     */
    iv_g_cycle_result_t drbg_cycles;
    iv_g_cycle_result_t auxiliary_cycles;
    iv_g_cycle_result_t conditioning_cycles;
    iv_g_cycle_result_t whitening_total_cycles;
    iv_g_cycle_result_t temporary_kdf_cycles;
    iv_g_cycle_result_t session_kdf_cycles;
    iv_g_cycle_result_t operational_kdf_cycles;

    int whitening_decision;

    iv_g_whitening_measurement_t whitening;
} iv_g_key_component_measurement_t;

int iv_a_operational_state_advance_measured(
    iv_a_operational_state_t *state,
    const uint8_t t_sess[32],
    const char *device_id,
    float whitening_probability,
    iv_g_key_component_measurement_t *measurement
);

int iv_a_operational_state_advance(
    iv_a_operational_state_t *state,
    const uint8_t t_sess[32],
    const char *device_id,
    float whitening_probability
);

void iv_a_operational_state_clear(iv_a_operational_state_t *state);

#endif
