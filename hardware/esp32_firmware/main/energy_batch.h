#ifndef IV_G_ENERGY_BATCH_H
#define IV_G_ENERGY_BATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "energy_batch_config.h"

/*
 * Experimental operation identifiers.
 *
 * Aggregate operations and their nested components
 * must not be added as independent energy costs.
 */

typedef enum {
    IV_G_BATCH_X25519_KEY_GENERATION = 0,
    IV_G_BATCH_X25519_SHARED_SECRET,
    IV_G_BATCH_BOOTSTRAP_KDF,
    IV_G_BATCH_SESSION_BINDING,

    IV_G_BATCH_DRBG_GENERATION,
    IV_G_BATCH_AUXILIARY_GENERATION,
    IV_G_BATCH_STATE_CONDITIONING,
    IV_G_BATCH_WHITENING,

    IV_G_BATCH_TEMPORARY_KDF,
    IV_G_BATCH_SESSION_KEY_EVOLUTION,
    IV_G_BATCH_OPERATIONAL_KDF,
    IV_G_BATCH_COMPLETE_KEY_UPDATE,

    IV_G_BATCH_DATA_ENCRYPTION,
    IV_G_BATCH_DATA_DECRYPTION,
    IV_G_BATCH_ACK_GENERATION,
    IV_G_BATCH_ACK_VERIFICATION,

    IV_G_BATCH_RECOVERY_REPLAY,
    IV_G_BATCH_PARTIAL_REKEY_COMPUTATION,

    /*
     * Additional IV-A experimental operations.
     * Existing operation identifiers remain unchanged.
     */

    IV_G_BATCH_MASTER_KEY_DERIVATION,
    IV_G_BATCH_SESSION_SUBKEY_DERIVATION,
    IV_G_BATCH_REGISTRATION_NONCE,
    IV_G_BATCH_REGISTRATION_AAD,
    IV_G_BATCH_REGISTRATION_ENCRYPTION,
    IV_G_BATCH_REGISTRATION_DECRYPTION,
    IV_G_BATCH_HANDSHAKE_TRANSCRIPT,
    IV_G_BATCH_INITIAL_OPERATIONAL_STATE,

    IV_G_BATCH_COMPLETE_SESSION_ESTABLISHMENT,
    IV_G_BATCH_COMBINED_KDF,
    IV_G_BATCH_OPERATION_COUNT

} iv_g_batch_operation_t;


/*
 * Batch measurement status.
 */

typedef enum {
    IV_G_BATCH_NOT_EXECUTED = 0,
    IV_G_BATCH_SUCCESS,
    IV_G_BATCH_INVALID_ARGUMENT,
    IV_G_BATCH_PREPARATION_FAILED,
    IV_G_BATCH_SNAPSHOT_FAILED,
    IV_G_BATCH_OPERATION_FAILED,
    IV_G_BATCH_INCOMPLETE_EXECUTIONS,
    IV_G_BATCH_INVALID_TIMING,
    IV_G_BATCH_INVALID_ENERGY,
    IV_G_BATCH_INSUFFICIENT_SAMPLES,
    IV_G_BATCH_BASELINE_MISMATCH,
    IV_G_BATCH_COUNTER_OVERFLOW

} iv_g_batch_status_t;


/*
 * Read-only physical energy snapshot.
 *
 * Obtained from the existing INA219 accounting task.
 * No independent sensor reader is introduced.
 */

typedef struct {
    uint64_t energy_run_id;
    int64_t sampled_at_us;
    uint64_t cumulative_energy_uj;
    uint64_t successful_sample_count;
    bool valid;

} iv_g_batch_snapshot_t;


/*
 * Configuration of one experimental batch pair.
 */

typedef struct {
    iv_g_batch_operation_t operation;

    uint32_t batch_index;
    uint32_t requested_executions;

    uint32_t payload_bytes;
    float whitening_probability;

    uint32_t recovery_depth;

    int64_t nominal_window_us;

} iv_g_batch_parameters_t;


/*
 * Measurement of either a baseline or active window.
 *
 * Exact operation timing and physical sampling
 * boundaries are deliberately retained separately.
 */

typedef struct {
    iv_g_batch_snapshot_t before;
    iv_g_batch_snapshot_t after;

    int64_t window_start_us;
    int64_t window_end_us;
    int64_t elapsed_window_us;

    int64_t sampled_duration_us;

    uint64_t measured_energy_uj;
    uint64_t sample_intervals;

    uint32_t attempted_executions;
    uint32_t completed_executions;
    uint32_t failed_executions;

    uint64_t operation_elapsed_us;

    bool timing_valid;
    bool energy_valid;
    bool sample_count_sufficient;
    bool execution_count_valid;
    bool nominal_window_met;

    iv_g_batch_status_t status;

} iv_g_batch_window_t;


/*
 * Paired baseline and active measurements.
 *
 * Negative baseline-subtracted observations are
 * retained rather than silently clamped to zero.
 */

typedef struct {
    iv_g_batch_parameters_t parameters;

    iv_g_batch_window_t baseline;
    iv_g_batch_window_t active;

    double baseline_average_power_w;

    double baseline_equivalent_energy_j;
    double active_energy_j;

    double baseline_subtracted_energy_j;
    double energy_per_completed_operation_j;

    double mean_operation_latency_us;

    bool baseline_comparable;
    bool normalization_valid;
    bool negative_net_energy;
    bool nominal_protocol_compliant;
    bool valid;

    iv_g_batch_status_t status;

} iv_g_batch_result_t;


/*
 * Experimental callbacks.
 *
 * Context must belong exclusively to the benchmark.
 * Live operational cryptographic state must not
 * be supplied to these callbacks.
 */

typedef struct {
    void *context;

    int (*prepare)(void *context);

    int (*execute)(
        void *context,
        uint32_t execution_index
    );

    int (*baseline)(
        void *context,
        uint32_t execution_index
    );

    void (*cleanup)(void *context);

} iv_g_batch_callbacks_t;


/*
 * Existing physical energy accounting interface.
 */

typedef int (*iv_g_batch_snapshot_reader_t)(
    iv_g_batch_snapshot_t *snapshot
);


/*
 * Batch measurement engine interfaces.
 */

int iv_g_batch_measure_baseline(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window
);

int iv_g_batch_measure_active(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window
);

int iv_g_batch_normalize(
    iv_g_batch_result_t *result
);

int iv_g_batch_execute_pair(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_result_t *result
);

const char *iv_g_batch_operation_name(
    iv_g_batch_operation_t operation
);

const char *iv_g_batch_status_name(
    iv_g_batch_status_t status
);

#endif
