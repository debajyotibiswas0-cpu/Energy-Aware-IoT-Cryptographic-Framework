#include "energy_batch_telemetry.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <math.h>

#include "esp_log.h"

static const char *TAG = "IV_G_BATCH";


/*
 * Restrict identifiers to unambiguous telemetry tokens.
 */

static bool batch_device_id_valid(
    const char *device_id)
{
    if (device_id == NULL ||
        device_id[0] == '\0') {

        return false;
    }

    size_t length = 0U;

    for (const char *p = device_id;
         *p != '\0';
         ++p) {

        const char c = *p;

        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '_' ||
              c == '-' ||
              c == '.')) {

            return false;
        }

        ++length;

        if (length > 64U) {
            return false;
        }
    }

    return true;
}


/*
 * Emit one raw physical observation window.
 *
 * Zero-initialized unavailable observations are
 * distinguished using snapshot and window validity
 * flags. No unavailable value is treated as a
 * successful physical measurement.
 */

static void batch_emit_window(
    const char *device_id,
    uint64_t energy_run_id,
    uint64_t batch_attempt_id,
    const iv_g_batch_parameters_t *parameters,
    const char *window_type,
    const iv_g_batch_window_t *window)
{
    double average_sample_interval_us = NAN;

    double average_power_w = NAN;

    if (window->timing_valid &&
        window->sampled_duration_us > 0 &&
        window->sample_intervals > 0ULL) {

        average_sample_interval_us =
            (double)window->sampled_duration_us /
            (double)window->sample_intervals;
    }

    if (window->energy_valid &&
        window->timing_valid &&
        window->sampled_duration_us > 0) {

        average_power_w =
            (double)window->measured_energy_uj /
            (double)window->sampled_duration_us;
    }

    ESP_LOGI(
        TAG,
        "IV_G_BATCH_WINDOW: "
        "schema_version=1, "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "batch_attempt_id=%" PRIu64 ", "
        "operation=%s, "
        "operation_id=%u, "
        "batch_index=%" PRIu32 ", "
        "window_type=%s, "
        "status=%s, "
        "status_id=%u, "
        "requested_executions=%" PRIu32 ", "
        "attempted_executions=%" PRIu32 ", "
        "completed_executions=%" PRIu32 ", "
        "failed_executions=%" PRIu32 ", "
        "before_run_id=%" PRIu64 ", "
        "after_run_id=%" PRIu64 ", "
        "before_snapshot_valid=%u, "
        "after_snapshot_valid=%u, "
        "before_sample_us=%" PRId64 ", "
        "after_sample_us=%" PRId64 ", "
        "before_energy_uj=%" PRIu64 ", "
        "after_energy_uj=%" PRIu64 ", "
        "before_sample_count=%" PRIu64 ", "
        "after_sample_count=%" PRIu64 ", "
        "window_start_us=%" PRId64 ", "
        "window_end_us=%" PRId64 ", "
        "elapsed_window_us=%" PRId64 ", "
        "sampled_duration_us=%" PRId64 ", "
        "measured_energy_uj=%" PRIu64 ", "
        "sample_intervals=%" PRIu64 ", "
        "average_sample_interval_us=%.9g, "
        "average_power_w=%.12g, "
        "operation_elapsed_us=%" PRIu64 ", "
        "timing_valid=%u, "
        "energy_valid=%u, "
        "sample_count_sufficient=%u, "
        "execution_count_valid=%u, "
        "nominal_window_met=%u",
        device_id,
        energy_run_id,
        batch_attempt_id,
        iv_g_batch_operation_name(
            parameters->operation
        ),
        (unsigned int)parameters->operation,
        parameters->batch_index,
        window_type,
        iv_g_batch_status_name(window->status),
        (unsigned int)window->status,
        parameters->requested_executions,
        window->attempted_executions,
        window->completed_executions,
        window->failed_executions,
        window->before.energy_run_id,
        window->after.energy_run_id,
        (unsigned int)window->before.valid,
        (unsigned int)window->after.valid,
        window->before.sampled_at_us,
        window->after.sampled_at_us,
        window->before.cumulative_energy_uj,
        window->after.cumulative_energy_uj,
        window->before.successful_sample_count,
        window->after.successful_sample_count,
        window->window_start_us,
        window->window_end_us,
        window->elapsed_window_us,
        window->sampled_duration_us,
        window->measured_energy_uj,
        window->sample_intervals,
        average_sample_interval_us,
        average_power_w,
        window->operation_elapsed_us,
        (unsigned int)window->timing_valid,
        (unsigned int)window->energy_valid,
        (unsigned int)window->sample_count_sufficient,
        (unsigned int)window->execution_count_valid,
        (unsigned int)window->nominal_window_met
    );
}


/*
 * Emit the active window, baseline window and
 * normalized result using one shared attempt ID.
 *
 * Failed attempts are retained.
 *
 * The emitter does not execute cryptographic
 * operations, access NVS or read the INA219.
 */

int iv_g_batch_emit_result(
    const char *device_id,
    uint64_t energy_run_id,
    uint64_t batch_attempt_id,
    uint32_t configured_cpu_frequency_mhz,
    uint32_t configured_sample_period_ms,
    const iv_g_batch_result_t *result)
{
    if (!batch_device_id_valid(device_id) ||
        energy_run_id == 0ULL ||
        batch_attempt_id == 0ULL ||
        configured_cpu_frequency_mhz == 0U ||
        configured_sample_period_ms == 0U ||
        result == NULL) {

        return -1;
    }

    const iv_g_batch_parameters_t *parameters =
        &result->parameters;

    /*
     * Preserve inconsistent snapshot identifiers
     * in the raw records for offline diagnosis.
     */

    const bool run_consistent =
        (!result->active.before.valid ||
         result->active.before.energy_run_id ==
            energy_run_id) &&
        (!result->active.after.valid ||
         result->active.after.energy_run_id ==
            energy_run_id) &&
        (!result->baseline.before.valid ||
         result->baseline.before.energy_run_id ==
            energy_run_id) &&
        (!result->baseline.after.valid ||
         result->baseline.after.energy_run_id ==
            energy_run_id);

    const bool configuration_consistent =
        configured_cpu_frequency_mhz ==
            IV_G_BATCH_CPU_FREQUENCY_MHZ &&
        configured_sample_period_ms ==
            IV_G_BATCH_NOMINAL_SAMPLE_MS;

    batch_emit_window(
        device_id,
        energy_run_id,
        batch_attempt_id,
        parameters,
        "active",
        &result->active
    );

    batch_emit_window(
        device_id,
        energy_run_id,
        batch_attempt_id,
        parameters,
        "baseline",
        &result->baseline
    );

    /*
     * Keep source validity separate from telemetry
     * consistency. Offline analysis must enforce both.
     */

    const bool telemetry_valid =
        run_consistent &&
        configuration_consistent;

    const bool accepted_result =
        result->valid &&
        result->normalization_valid &&
        result->baseline_comparable &&
        result->status == IV_G_BATCH_SUCCESS &&
        telemetry_valid;

    /*
     * Report the actual baseline workload.
     *
     * AES and combined KDF calibration retain common
     * non-target operations in their baseline callbacks.
     *
     * Complete key updates and other currently enabled
     * experimental operations use idle baselines.
     */
    const char *baseline_type =
        "duration_matched_idle";

    switch (parameters->operation) {

        case IV_G_BATCH_WHITENING:

            baseline_type =
                "duration_matched_non_aes";

            break;

        case IV_G_BATCH_COMBINED_KDF:

            baseline_type =
                "duration_matched_non_kdf";

            break;

        default:

            break;
    }

    ESP_LOGI(
        TAG,
        "IV_G_BATCH_RESULT: "
        "schema_version=1, "
        "device_id=%s, "
        "energy_run_id=%" PRIu64 ", "
        "batch_attempt_id=%" PRIu64 ", "
        "operation=%s, "
        "operation_id=%u, "
        "batch_index=%" PRIu32 ", "
        "requested_executions=%" PRIu32 ", "
        "configured_repetitions=%u, "
        "payload_bytes=%" PRIu32 ", "
        "whitening_probability=%.9g, "
        "recovery_depth=%" PRIu32 ", "
        "nominal_window_us=%" PRId64 ", "
        "configured_cpu_frequency_mhz=%" PRIu32 ", "
        "configured_sample_period_ms=%" PRIu32 ", "
        "baseline_type=%s, "
        "measurement_order=active_first, "
        "active_completed_executions=%" PRIu32 ", "
        "baseline_completed_executions=%" PRIu32 ", "
        "baseline_average_power_w=%.12g, "
        "baseline_equivalent_energy_j=%.12g, "
        "active_energy_j=%.12g, "
        "baseline_subtracted_energy_j=%.12g, "
        "energy_per_completed_operation_j=%.12g, "
        "mean_operation_latency_us=%.12g, "
        "baseline_comparable=%u, "
        "normalization_valid=%u, "
        "negative_net_energy=%u, "
        "nominal_protocol_compliant=%u, "
        "source_result_valid=%u, "
        "run_consistent=%u, "
        "configuration_consistent=%u, "
        "telemetry_valid=%u, "
        "accepted_result=%u, "
        "status=%s, "
        "status_id=%u",
        device_id,
        energy_run_id,
        batch_attempt_id,
        iv_g_batch_operation_name(
            parameters->operation
        ),
        (unsigned int)parameters->operation,
        parameters->batch_index,
        parameters->requested_executions,
        (unsigned int)IV_G_BATCH_REPETITIONS,
        parameters->payload_bytes,
        (double)parameters->whitening_probability,
        parameters->recovery_depth,
        parameters->nominal_window_us,
        configured_cpu_frequency_mhz,
        configured_sample_period_ms,
        baseline_type,
        result->active.completed_executions,
        result->baseline.completed_executions,
        result->baseline_average_power_w,
        result->baseline_equivalent_energy_j,
        result->active_energy_j,
        result->baseline_subtracted_energy_j,
        result->energy_per_completed_operation_j,
        result->mean_operation_latency_us,
        (unsigned int)result->baseline_comparable,
        (unsigned int)result->normalization_valid,
        (unsigned int)result->negative_net_energy,
        (unsigned int)result->nominal_protocol_compliant,
        (unsigned int)result->valid,
        (unsigned int)run_consistent,
        (unsigned int)configuration_consistent,
        (unsigned int)telemetry_valid,
        (unsigned int)accepted_result,
        iv_g_batch_status_name(result->status),
        (unsigned int)result->status
    );

    return telemetry_valid ? 0 : -1;
}
