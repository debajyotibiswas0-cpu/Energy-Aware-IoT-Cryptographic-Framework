#include "energy_batch.h"

#include <limits.h>
#include <math.h>
#include <string.h>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"


/*
 * Engineering limits for snapshot synchronization.
 *
 * These are not manuscript experimental parameters.
 */

#define IV_G_BATCH_SNAPSHOT_WAIT_US  200000LL

#define IV_G_BATCH_WINDOW_TOLERANCE_US \
    ((int64_t)IV_G_BATCH_NOMINAL_SAMPLE_MS * 1000LL)


static int batch_fail(
    iv_g_batch_window_t *window,
    iv_g_batch_status_t status
)
{
    if (window != NULL) {
        window->status = status;
    }

    return -1;
}


/*
 * Validate the configuration shared by baseline
 * and active measurement windows.
 */

static bool batch_parameters_valid(
    const iv_g_batch_parameters_t *parameters
)
{
    if (parameters == NULL) {
        return false;
    }

    if (
        parameters->operation < 0 ||
        parameters->operation >= IV_G_BATCH_OPERATION_COUNT ||
        parameters->batch_index >= IV_G_BATCH_REPETITIONS ||
        parameters->requested_executions !=
            IV_G_BATCH_EXECUTIONS ||
        parameters->nominal_window_us !=
            IV_G_BATCH_NOMINAL_WINDOW_US ||
        !isfinite(parameters->whitening_probability)
    ) {
        return false;
    }

    if (
        parameters->whitening_probability !=
            IV_G_BATCH_WHITENING_LOW &&
        parameters->whitening_probability !=
            IV_G_BATCH_WHITENING_MEDIUM &&
        parameters->whitening_probability !=
            IV_G_BATCH_WHITENING_HIGH
    ) {
        return false;
    }

    return true;
}


/*
 * Validate an observation obtained from the existing
 * physical energy accounting task.
 */

static bool batch_snapshot_valid(
    const iv_g_batch_snapshot_t *snapshot
)
{
    if (snapshot == NULL) {
        return false;
    }

    return (
        snapshot->valid &&
        snapshot->energy_run_id != 0ULL &&
        snapshot->sampled_at_us > 0 &&
        snapshot->successful_sample_count > 0ULL &&
        snapshot->sampled_at_us <= esp_timer_get_time()
    );
}


/*
 * Wait for a valid physical sample at or after
 * the requested measurement boundary.
 *
 * This function never accesses the INA219 directly.
 */

static int batch_wait_snapshot(
    iv_g_batch_snapshot_reader_t read_snapshot,
    int64_t minimum_timestamp_us,
    uint64_t required_run_id,
    iv_g_batch_snapshot_t *output
)
{
    if (
        read_snapshot == NULL ||
        output == NULL ||
        minimum_timestamp_us <= 0
    ) {
        return -1;
    }

    memset(output, 0, sizeof(*output));

    const int64_t started_us = esp_timer_get_time();

    for (;;) {

        const int64_t now_us = esp_timer_get_time();

        /*
         * Waiting for a future physical boundary is
         * intentional. Apply the acquisition timeout
         * after that boundary becomes due.
         */
        const int64_t timeout_origin_us =
            minimum_timestamp_us > started_us
            ? minimum_timestamp_us
            : started_us;

        if (
            now_us < started_us ||
            (now_us >= timeout_origin_us &&
             now_us - timeout_origin_us >=
                IV_G_BATCH_SNAPSHOT_WAIT_US)
        ) {
            return -1;
        }

        iv_g_batch_snapshot_t candidate = {0};

        if (
            read_snapshot(&candidate) != 0 ||
            !batch_snapshot_valid(&candidate)
        ) {
            return -1;
        }

        if (
            required_run_id != 0ULL &&
            candidate.energy_run_id != required_run_id
        ) {
            return -1;
        }

        if (
            candidate.sampled_at_us >=
                minimum_timestamp_us
        ) {
            *output = candidate;
            return 0;
        }

        vTaskDelay(1);
    }
}


/*
 * Establish the physical starting boundary before
 * executing any baseline or active callbacks.
 */

static int batch_begin_window(
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window
)
{
    const int64_t requested_start_us =
        esp_timer_get_time();

    if (
        batch_wait_snapshot(
            read_snapshot,
            requested_start_us,
            0ULL,
            &window->before
        ) != 0
    ) {
        return batch_fail(
            window,
            IV_G_BATCH_SNAPSHOT_FAILED
        );
    }

    window->window_start_us = esp_timer_get_time();

    if (
        window->window_start_us <
            window->before.sampled_at_us
    ) {
        return batch_fail(
            window,
            IV_G_BATCH_INVALID_TIMING
        );
    }

    return 0;
}


/*
 * Preserve the nominal observation duration.
 *
 * Longer operations are never interrupted or
 * artificially assigned a one-second duration.
 */

static int batch_resolve_target_window(
    int64_t target_duration_us,
    const iv_g_batch_window_t *window,
    int64_t *target_us
)
{
    if (window == NULL ||
        target_us == NULL ||
        target_duration_us <= 0 ||
        window->before.sampled_at_us <= 0 ||
        window->before.sampled_at_us >
            INT64_MAX - target_duration_us) {

        return -1;
    }

    *target_us =
        window->before.sampled_at_us +
        target_duration_us;

    return 0;
}


/*
 * Capture the ending physical boundary and validate
 * cumulative energy and sampling consistency.
 */

static int batch_finish_window(
    const iv_g_batch_parameters_t *parameters,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window,
    int64_t target_duration_us
)
{
    int64_t target_us = 0;

    if (batch_resolve_target_window(
            target_duration_us,
            window,
            &target_us
        ) != 0) {

        return batch_fail(
            window,
            IV_G_BATCH_INVALID_TIMING
        );
    }

    const int64_t workload_end_us =
        esp_timer_get_time();

    if (workload_end_us < window->window_start_us) {
        return batch_fail(
            window,
            IV_G_BATCH_INVALID_TIMING
        );
    }

    /*
     * The physical ending boundary must cover both
     * the requested duration and the completed workload.
     */
    window->window_end_us =
        workload_end_us > target_us
        ? workload_end_us
        : target_us;

    if (
        window->window_end_us <
            window->window_start_us
    ) {
        return batch_fail(
            window,
            IV_G_BATCH_INVALID_TIMING
        );
    }

    window->elapsed_window_us =
        window->window_end_us -
        window->window_start_us;

    window->timing_valid = true;

    if (
        batch_wait_snapshot(
            read_snapshot,
            window->window_end_us,
            window->before.energy_run_id,
            &window->after
        ) != 0
    ) {
        return batch_fail(
            window,
            IV_G_BATCH_SNAPSHOT_FAILED
        );
    }

    if (
        window->after.sampled_at_us <=
            window->before.sampled_at_us ||
        window->after.cumulative_energy_uj <
            window->before.cumulative_energy_uj ||
        window->after.successful_sample_count <=
            window->before.successful_sample_count
    ) {
        return batch_fail(
            window,
            IV_G_BATCH_INVALID_ENERGY
        );
    }

    window->sampled_duration_us =
        window->after.sampled_at_us -
        window->before.sampled_at_us;

    window->measured_energy_uj =
        window->after.cumulative_energy_uj -
        window->before.cumulative_energy_uj;

    window->sample_intervals =
        window->after.successful_sample_count -
        window->before.successful_sample_count;

    window->energy_valid = true;

    window->sample_count_sufficient = (
        window->sample_intervals >=
            IV_G_BATCH_MIN_SAMPLE_INTERVALS
    );

    window->execution_count_valid = (
        window->attempted_executions ==
            parameters->requested_executions &&
        window->completed_executions ==
            parameters->requested_executions &&
        window->failed_executions == 0U
    );

    window->nominal_window_met = (
        window->sampled_duration_us >=
            parameters->nominal_window_us &&
        window->sampled_duration_us -
            parameters->nominal_window_us <=
                IV_G_BATCH_WINDOW_TOLERANCE_US
    );

    if (!window->sample_count_sufficient) {
        return batch_fail(
            window,
            IV_G_BATCH_INSUFFICIENT_SAMPLES
        );
    }

    if (window->failed_executions != 0U) {
        return batch_fail(
            window,
            IV_G_BATCH_OPERATION_FAILED
        );
    }

    if (!window->execution_count_valid) {
        return batch_fail(
            window,
            IV_G_BATCH_INCOMPLETE_EXECUTIONS
        );
    }

    window->status = IV_G_BATCH_SUCCESS;

    return 0;
}


/*
 * Shared baseline and active measurement engine.
 *
 * Both workloads use identical physical sampling,
 * timing, counting and validation procedures.
 *
 * The caller owns preparation and cleanup of the
 * dedicated experimental context.
 */

static int batch_measure_window(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window,
    bool active,
    int64_t target_duration_us
)
{
    if (window == NULL) {
        return -1;
    }

    memset(window, 0, sizeof(*window));

    if (
        !batch_parameters_valid(parameters) ||
        callbacks == NULL ||
        read_snapshot == NULL ||
        target_duration_us <
            parameters->nominal_window_us ||
        (active && target_duration_us !=
            parameters->nominal_window_us) ||
        (active && callbacks->execute == NULL) ||
        (!active && callbacks->baseline == NULL)
    ) {
        return batch_fail(
            window,
            IV_G_BATCH_INVALID_ARGUMENT
        );
    }

    if (
        batch_begin_window(
            read_snapshot,
            window
        ) != 0
    ) {
        return -1;
    }

    for (
        uint32_t index = 0U;
        index < parameters->requested_executions;
        ++index
    ) {
        const int64_t started_us =
            esp_timer_get_time();

        window->attempted_executions++;

        const int result = active
            ? callbacks->execute(
                callbacks->context,
                index
              )
            : callbacks->baseline(
                callbacks->context,
                index
              );

        const int64_t ended_us =
            esp_timer_get_time();

        if (result == 0) {
            window->completed_executions++;
        } else {
            window->failed_executions++;
        }

        if (ended_us < started_us) {
            return batch_fail(
                window,
                IV_G_BATCH_INVALID_TIMING
            );
        }

        const uint64_t elapsed_us =
            (uint64_t)(ended_us - started_us);

        if (
            UINT64_MAX - window->operation_elapsed_us <
                elapsed_us
        ) {
            return batch_fail(
                window,
                IV_G_BATCH_COUNTER_OVERFLOW
            );
        }

        window->operation_elapsed_us += elapsed_us;

        if (result != 0) {
            break;
        }
    }

    return batch_finish_window(
        parameters,
        read_snapshot,
        window,
        target_duration_us
    );
}


/*
 * Baseline workload measurement.
 *
 * The baseline excludes the target cryptographic
 * computation and measures background platform
 * energy with the registered reference callback.
 *
 * Operation-specific lifecycle equivalence is not
 * implied by duration matching.
 */

int iv_g_batch_measure_baseline(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window
)
{
    return batch_measure_window(
        parameters,
        callbacks,
        read_snapshot,
        window,
        false,
        parameters != NULL
            ? parameters->nominal_window_us
            : 0LL
    );
}


/*
 * Duration-matched baseline measurement.
 *
 * The target is obtained from a successfully
 * completed active physical observation.
 *
 * The nominal experimental configuration remains
 * unchanged for protocol-compliance reporting.
 */

static int batch_measure_matched_baseline(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    const iv_g_batch_window_t *active,
    iv_g_batch_window_t *baseline)
{
    if (baseline == NULL) {
        return -1;
    }

    if (baseline == active) {
        return -1;
    }

    memset(baseline, 0, sizeof(*baseline));

    if (!batch_parameters_valid(parameters) ||
        callbacks == NULL ||
        read_snapshot == NULL ||
        active == NULL) {

        return batch_fail(
            baseline,
            IV_G_BATCH_INVALID_ARGUMENT
        );
    }

    if (active->status != IV_G_BATCH_SUCCESS ||
        !active->timing_valid ||
        !active->energy_valid ||
        !active->sample_count_sufficient ||
        !active->execution_count_valid ||
        !active->before.valid ||
        !active->after.valid ||
        active->before.energy_run_id == 0ULL ||
        active->before.energy_run_id !=
            active->after.energy_run_id ||
        active->before.sampled_at_us <= 0 ||
        active->after.sampled_at_us <=
            active->before.sampled_at_us ||
        active->sampled_duration_us !=
            active->after.sampled_at_us -
            active->before.sampled_at_us ||
        active->sampled_duration_us <
            parameters->nominal_window_us ||
        active->completed_executions !=
            parameters->requested_executions ||
        active->failed_executions != 0U) {

        return batch_fail(
            baseline,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    const int rc = batch_measure_window(
        parameters,
        callbacks,
        read_snapshot,
        baseline,
        false,
        active->sampled_duration_us
    );

    if (rc != 0) {
        return rc;
    }

    /*
     * Both physical windows must belong to the
     * same uninterrupted energy-accounting run.
     */

    if (baseline->before.energy_run_id !=
            active->after.energy_run_id ||
        baseline->after.energy_run_id !=
            active->after.energy_run_id ||
        baseline->before.sampled_at_us <
            active->after.sampled_at_us ||
        baseline->before.cumulative_energy_uj <
            active->after.cumulative_energy_uj ||
        baseline->before.successful_sample_count <
            active->after.successful_sample_count) {

        return batch_fail(
            baseline,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    /*
     * Final duration and sampling-cadence
     * comparability remain the responsibility
     * of iv_g_batch_normalize().
     */

    return 0;
}


/*
 * Active cryptographic workload measurement.
 *
 * Only benchmark-owned cryptographic state may
 * be accessed by the active callback.
 */

int iv_g_batch_measure_active(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_window_t *window
)
{
    return batch_measure_window(
        parameters,
        callbacks,
        read_snapshot,
        window,
        true,
        parameters != NULL
            ? parameters->nominal_window_us
            : 0LL
    );
}


const char *iv_g_batch_operation_name(
    iv_g_batch_operation_t value)
{
    switch (value) {
    case IV_G_BATCH_COMPLETE_SESSION_ESTABLISHMENT:
        return "COMPLETE_SESSION_ESTABLISHMENT";


        case IV_G_BATCH_X25519_KEY_GENERATION:
            return "x25519_key_generation";

        case IV_G_BATCH_X25519_SHARED_SECRET:
            return "x25519_shared_secret";

        case IV_G_BATCH_BOOTSTRAP_KDF:
            return "bootstrap_kdf";

        case IV_G_BATCH_SESSION_BINDING:
            return "session_binding";

        case IV_G_BATCH_DRBG_GENERATION:
            return "drbg_generation";

        case IV_G_BATCH_AUXILIARY_GENERATION:
            return "auxiliary_generation";

        case IV_G_BATCH_STATE_CONDITIONING:
            return "state_conditioning";

        case IV_G_BATCH_WHITENING:
            return "whitening";

        case IV_G_BATCH_TEMPORARY_KDF:
            return "temporary_kdf";

        case IV_G_BATCH_SESSION_KEY_EVOLUTION:
            return "session_key_evolution";

        case IV_G_BATCH_OPERATIONAL_KDF:
            return "operational_kdf";

        case IV_G_BATCH_COMPLETE_KEY_UPDATE:
            return "complete_key_update";

        case IV_G_BATCH_COMBINED_KDF:
            return "combined_kdf";

        case IV_G_BATCH_DATA_ENCRYPTION:
            return "data_encryption";

        case IV_G_BATCH_DATA_DECRYPTION:
            return "data_decryption";

        case IV_G_BATCH_ACK_GENERATION:
            return "ack_generation";

        case IV_G_BATCH_ACK_VERIFICATION:
            return "ack_verification";

        case IV_G_BATCH_RECOVERY_REPLAY:
            return "recovery_replay";

        case IV_G_BATCH_PARTIAL_REKEY_COMPUTATION:
            return "partial_rekey_computation";

        case IV_G_BATCH_MASTER_KEY_DERIVATION:
            return "master_key_derivation";

        case IV_G_BATCH_SESSION_SUBKEY_DERIVATION:
            return "session_subkey_derivation";

        case IV_G_BATCH_REGISTRATION_NONCE:
            return "registration_nonce";

        case IV_G_BATCH_REGISTRATION_AAD:
            return "registration_aad";

        case IV_G_BATCH_REGISTRATION_ENCRYPTION:
            return "registration_encryption";

        case IV_G_BATCH_REGISTRATION_DECRYPTION:
            return "registration_decryption";

        case IV_G_BATCH_HANDSHAKE_TRANSCRIPT:
            return "handshake_transcript";

        case IV_G_BATCH_INITIAL_OPERATIONAL_STATE:
            return "initial_operational_state";

        default:
            return "unknown";
    }
}


const char *iv_g_batch_status_name(
    iv_g_batch_status_t value)
{
    switch (value) {

        case IV_G_BATCH_NOT_EXECUTED:
            return "not_executed";

        case IV_G_BATCH_SUCCESS:
            return "success";

        case IV_G_BATCH_INVALID_ARGUMENT:
            return "invalid_argument";

        case IV_G_BATCH_PREPARATION_FAILED:
            return "preparation_failed";

        case IV_G_BATCH_SNAPSHOT_FAILED:
            return "snapshot_failed";

        case IV_G_BATCH_OPERATION_FAILED:
            return "operation_failed";

        case IV_G_BATCH_INCOMPLETE_EXECUTIONS:
            return "incomplete_executions";

        case IV_G_BATCH_INVALID_TIMING:
            return "invalid_timing";

        case IV_G_BATCH_INVALID_ENERGY:
            return "invalid_energy";

        case IV_G_BATCH_INSUFFICIENT_SAMPLES:
            return "insufficient_samples";

        case IV_G_BATCH_BASELINE_MISMATCH:
            return "baseline_mismatch";

        case IV_G_BATCH_COUNTER_OVERFLOW:
            return "counter_overflow";

        default:
            return "unknown";
    }
}


/*
 * Validate the completed physical measurement window.
 *
 * Do not rely exclusively on previously assigned
 * validity flags.
 */

static bool batch_completed_window_valid(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_window_t *window)
{
    if (parameters == NULL || window == NULL) {
        return false;
    }

    if (window->status != IV_G_BATCH_SUCCESS ||
        !window->timing_valid ||
        !window->energy_valid ||
        !window->sample_count_sufficient ||
        !window->execution_count_valid) {

        return false;
    }

    if (!window->before.valid ||
        !window->after.valid ||
        window->before.energy_run_id == 0ULL ||
        window->before.energy_run_id !=
            window->after.energy_run_id) {

        return false;
    }

    if (window->before.sampled_at_us <= 0 ||
        window->after.sampled_at_us <=
            window->before.sampled_at_us ||
        window->window_start_us <
            window->before.sampled_at_us ||
        window->window_end_us <
            window->window_start_us ||
        window->after.sampled_at_us <
            window->window_end_us) {

        return false;
    }

    if (window->sampled_duration_us !=
            window->after.sampled_at_us -
            window->before.sampled_at_us ||
        window->elapsed_window_us !=
            window->window_end_us -
            window->window_start_us ||
        window->sampled_duration_us <
            parameters->nominal_window_us) {

        return false;
    }

    if (window->after.cumulative_energy_uj <
            window->before.cumulative_energy_uj ||
        window->measured_energy_uj !=
            window->after.cumulative_energy_uj -
            window->before.cumulative_energy_uj) {

        return false;
    }

    if (window->after.successful_sample_count <=
            window->before.successful_sample_count ||
        window->sample_intervals !=
            window->after.successful_sample_count -
            window->before.successful_sample_count ||
        window->sample_intervals <
            IV_G_BATCH_MIN_SAMPLE_INTERVALS) {

        return false;
    }

    if (window->attempted_executions !=
            parameters->requested_executions ||
        window->completed_executions !=
            parameters->requested_executions ||
        window->failed_executions != 0U ||
        window->completed_executions == 0U ||
        window->operation_elapsed_us >
            (uint64_t)window->elapsed_window_us) {

        return false;
    }

    return true;
}


/*
 * Preserve raw physical observations while marking
 * the normalized result invalid.
 */

static int batch_normalization_fail(
    iv_g_batch_result_t *result,
    iv_g_batch_status_t status)
{
    if (result != NULL) {

        result->valid = false;
        result->normalization_valid = false;
        result->status = status;
    }

    return -1;
}


/*
 * Normalize physical energy using a duration-matched
 * idle-reference baseline.
 *
 * The baseline removes background platform energy.
 * It does not remove operation-specific lifecycle
 * overhead such as secure output erasure.
 */

int iv_g_batch_normalize(
    iv_g_batch_result_t *result)
{
    if (result == NULL) {
        return -1;
    }

    /*
     * Reset derived observations without destroying
     * the original baseline and active measurements.
     */

    result->baseline_average_power_w = NAN;
    result->baseline_equivalent_energy_j = NAN;
    result->active_energy_j = NAN;
    result->baseline_subtracted_energy_j = NAN;
    result->energy_per_completed_operation_j = NAN;
    result->mean_operation_latency_us = NAN;

    result->baseline_comparable = false;
    result->normalization_valid = false;
    result->negative_net_energy = false;
    result->nominal_protocol_compliant = false;
    result->valid = false;

    result->status = IV_G_BATCH_NOT_EXECUTED;

    const iv_g_batch_parameters_t *parameters =
        &result->parameters;

    const iv_g_batch_window_t *baseline =
        &result->baseline;

    const iv_g_batch_window_t *active =
        &result->active;

    if (!batch_parameters_valid(parameters)) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_INVALID_ARGUMENT
        );
    }

    if (baseline->status != IV_G_BATCH_SUCCESS) {

        return batch_normalization_fail(
            result,
            baseline->status
        );
    }

    if (active->status != IV_G_BATCH_SUCCESS) {

        return batch_normalization_fail(
            result,
            active->status
        );
    }

    if (!batch_completed_window_valid(
            parameters,
            baseline
        ) ||
        !batch_completed_window_valid(
            parameters,
            active
        )) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_INVALID_ENERGY
        );
    }

    /*
     * Retain independently valid active observations
     * even when baseline comparison subsequently fails.
     */

    result->active_energy_j =
        (double)active->measured_energy_uj / 1000000.0;

    result->mean_operation_latency_us =
        (double)active->operation_elapsed_us /
        (double)active->completed_executions;

    /*
     * Both windows must belong to the same valid
     * physical energy-accounting run.
     */

    if (baseline->before.energy_run_id !=
            active->before.energy_run_id) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    /*
     * Reject overlapping physical observation windows.
     * Either measurement order is permitted.
     */

    if (!(baseline->after.sampled_at_us <=
              active->before.sampled_at_us ||
          active->after.sampled_at_us <=
              baseline->before.sampled_at_us)) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    /*
     * Enforce cumulative-energy and sample-count
     * continuity between the two windows.
     */

    const iv_g_batch_window_t *first =
        baseline->before.sampled_at_us <
            active->before.sampled_at_us
        ? baseline : active;

    const iv_g_batch_window_t *second =
        first == baseline ? active : baseline;

    if (second->before.cumulative_energy_uj <
            first->after.cumulative_energy_uj ||
        second->before.successful_sample_count <
            first->after.successful_sample_count) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    /*
     * Require comparable physical durations.
     * Permit at most one nominal sampling interval
     * of difference between the paired windows.
     */

    const int64_t duration_difference_us =
        baseline->sampled_duration_us >=
            active->sampled_duration_us
        ? baseline->sampled_duration_us -
            active->sampled_duration_us
        : active->sampled_duration_us -
            baseline->sampled_duration_us;

    if (duration_difference_us >
            IV_G_BATCH_WINDOW_TOLERANCE_US) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    /*
     * Compare observed average sampling intervals.
     * Reject substantial sampling-cadence differences.
     */

    const double baseline_sample_interval_us =
        (double)baseline->sampled_duration_us /
        (double)baseline->sample_intervals;

    const double active_sample_interval_us =
        (double)active->sampled_duration_us /
        (double)active->sample_intervals;

    if (!isfinite(baseline_sample_interval_us) ||
        !isfinite(active_sample_interval_us) ||
        baseline_sample_interval_us <= 0.0 ||
        active_sample_interval_us <= 0.0) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_INVALID_ENERGY
        );
    }

    const double sampling_difference_us =
        fabs(
            baseline_sample_interval_us -
            active_sample_interval_us
        );

    /*
     * Engineering comparability threshold:
     * 10% of the configured nominal sampling interval.
     */

    const double sampling_tolerance_us =
        0.10 *
        (double)IV_G_BATCH_NOMINAL_SAMPLE_MS *
        1000.0;

    if (sampling_difference_us >
            sampling_tolerance_us) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_BASELINE_MISMATCH
        );
    }

    result->baseline_comparable = true;

    /*
     * Microjoules divided by microseconds gives watts.
     */

    result->baseline_average_power_w =
        (double)baseline->measured_energy_uj /
        (double)baseline->sampled_duration_us;

    result->baseline_equivalent_energy_j =
        result->baseline_average_power_w *
        ((double)active->sampled_duration_us /
            1000000.0);

    result->baseline_subtracted_energy_j =
        result->active_energy_j -
        result->baseline_equivalent_energy_j;

    result->energy_per_completed_operation_j =
        result->baseline_subtracted_energy_j /
        (double)active->completed_executions;

    if (!isfinite(result->baseline_average_power_w) ||
        !isfinite(result->baseline_equivalent_energy_j) ||
        !isfinite(result->active_energy_j) ||
        !isfinite(result->baseline_subtracted_energy_j) ||
        !isfinite(result->energy_per_completed_operation_j) ||
        !isfinite(result->mean_operation_latency_us)) {

        return batch_normalization_fail(
            result,
            IV_G_BATCH_INVALID_ENERGY
        );
    }

    /*
     * Preserve negative observations for subsequent
     * uncertainty and measurement-resolution analysis.
     */

    result->negative_net_energy =
        result->baseline_subtracted_energy_j < 0.0;

    /*
     * Nominal one-second compliance is separate
     * from physical normalization validity.
     */

    result->nominal_protocol_compliant =
        baseline->nominal_window_met &&
        active->nominal_window_met &&
        baseline->sampled_duration_us -
            parameters->nominal_window_us <=
                IV_G_BATCH_WINDOW_TOLERANCE_US &&
        active->sampled_duration_us -
            parameters->nominal_window_us <=
                IV_G_BATCH_WINDOW_TOLERANCE_US;

    result->normalization_valid = true;
    result->valid = true;
    result->status = IV_G_BATCH_SUCCESS;

    return 0;
}


/*
 * Execute one complete physical energy experiment.
 *
 * Lifecycle:
 *
 *   1. Validate experimental configuration.
 *   2. Prepare independent benchmark state.
 *   3. Measure the active workload.
 *   4. Securely release active benchmark state.
 *   5. Prepare independent baseline state.
 *   6. Measure the duration-matched baseline.
 *   7. Securely release baseline state.
 *   8. Normalize the physical energy observations.
 *
 * Preparation and cleanup are excluded from both
 * physical measurement windows.
 *
 * Cleanup performed internally by individual
 * execution callbacks remains part of their
 * explicitly defined operation boundaries.
 *
 * The caller must supply an exclusively owned,
 * initially zero-initialized benchmark context.
 */

int iv_g_batch_execute_pair(
    const iv_g_batch_parameters_t *parameters,
    const iv_g_batch_callbacks_t *callbacks,
    iv_g_batch_snapshot_reader_t read_snapshot,
    iv_g_batch_result_t *result)
{
    if (result == NULL) {
        return -1;
    }

    /*
     * Preserve input configuration before clearing
     * the output, including when parameters refers
     * to result->parameters.
     */

    iv_g_batch_parameters_t configuration = {0};

    if (parameters != NULL) {
        configuration = *parameters;
    }

    memset(result, 0, sizeof(*result));

    result->parameters = configuration;

    result->status = IV_G_BATCH_NOT_EXECUTED;

    result->active.status =
        IV_G_BATCH_NOT_EXECUTED;

    result->baseline.status =
        IV_G_BATCH_NOT_EXECUTED;

    /*
     * Unavailable derived observations must not
     * be represented as measured zero values.
     */

    result->baseline_average_power_w = NAN;
    result->baseline_equivalent_energy_j = NAN;
    result->active_energy_j = NAN;
    result->baseline_subtracted_energy_j = NAN;
    result->energy_per_completed_operation_j = NAN;
    result->mean_operation_latency_us = NAN;

    /*
     * Reject incomplete experimental interfaces
     * before invoking any callback.
     */

    if (parameters == NULL ||
        !batch_parameters_valid(
            &result->parameters
        ) ||
        callbacks == NULL ||
        callbacks->context == NULL ||
        callbacks->prepare == NULL ||
        callbacks->execute == NULL ||
        callbacks->baseline == NULL ||
        callbacks->cleanup == NULL ||
        read_snapshot == NULL) {

        result->status =
            IV_G_BATCH_INVALID_ARGUMENT;

        return -1;
    }

    /*
     * Active workload preparation.
     *
     * Preparation is outside the physical
     * measurement interval.
     */

    int rc = callbacks->prepare(
        callbacks->context
    );

    if (rc != 0) {

        callbacks->cleanup(
            callbacks->context
        );

        result->active.status =
            IV_G_BATCH_PREPARATION_FAILED;

        result->status =
            IV_G_BATCH_PREPARATION_FAILED;

        return -1;
    }

    /*
     * Execute exactly the configured number of
     * active cryptographic operations.
     *
     * Expensive workloads may exceed the nominal
     * observation window. Their actual physical
     * durations are retained.
     */

    rc = iv_g_batch_measure_active(
        &result->parameters,
        callbacks,
        read_snapshot,
        &result->active
    );

    /*
     * Release active experimental state after
     * the ending physical snapshot.
     */

    callbacks->cleanup(
        callbacks->context
    );

    if (rc != 0) {

        result->status =
            result->active.status;

        return -1;
    }

    /*
     * Revalidate the complete active observation
     * before using its duration as a baseline
     * measurement target.
     */

    if (!batch_completed_window_valid(
            &result->parameters,
            &result->active
        )) {

        result->active.status =
            IV_G_BATCH_INVALID_ENERGY;

        result->status =
            IV_G_BATCH_INVALID_ENERGY;

        return -1;
    }

    /*
     * Preserve valid active observations even
     * if subsequent baseline preparation or
     * measurement fails.
     */

    result->active_energy_j =
        (double)result->active.measured_energy_uj /
        1000000.0;

    result->mean_operation_latency_us =
        (double)result->active.operation_elapsed_us /
        (double)result->active.completed_executions;

    /*
     * Prepare an independent baseline context.
     *
     * The same preparation interface is used,
     * but no active cryptographic callback is
     * invoked within the baseline window.
     */

    rc = callbacks->prepare(
        callbacks->context
    );

    if (rc != 0) {

        callbacks->cleanup(
            callbacks->context
        );

        result->baseline.status =
            IV_G_BATCH_PREPARATION_FAILED;

        result->status =
            IV_G_BATCH_PREPARATION_FAILED;

        return -1;
    }

    /*
     * Acquire a baseline whose target duration
     * equals the actual active sampled duration.
     */

    rc = batch_measure_matched_baseline(
        &result->parameters,
        callbacks,
        read_snapshot,
        &result->active,
        &result->baseline
    );

    /*
     * Baseline cleanup is outside the measured
     * physical observation interval.
     */

    callbacks->cleanup(
        callbacks->context
    );

    if (rc != 0) {

        result->status =
            result->baseline.status;

        return -1;
    }

    /*
     * Perform final physical comparability checks,
     * baseline subtraction and per-operation
     * normalization.
     *
     * Negative observations are preserved.
     */

    rc = iv_g_batch_normalize(result);

    if (rc != 0) {

        result->valid = false;

        result->normalization_valid = false;

        return -1;
    }

    /*
     * A physically valid extended-duration batch
     * is not necessarily compliant with the
     * nominal one-second experimental protocol.
     *
     * Both properties are retained independently.
     */

    return 0;
}
