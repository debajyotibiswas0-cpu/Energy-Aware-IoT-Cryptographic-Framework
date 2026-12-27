#include "recovery_candidate.h"

#include <stddef.h>
#include <string.h>

#include "mbedtls/platform_util.h"
#include "esp_timer.h"

static int valid_probability(float probability)
{
    return probability == 0.0f ||
           probability == 0.5f ||
           probability == 1.0f;
}

int iv_a_recovery_candidate_build(
    const iv_a_operational_state_t *active_state,
    const uint8_t t_sess[32],
    const char *device_id,
    const iv_a_sync_response_t *response,
    iv_a_operational_state_t *candidate_state)
{
    iv_a_operational_state_t temporary;
    uint64_t missing_epochs;
    int result = -1;

    memset(&temporary, 0, sizeof(temporary));

    if (active_state == NULL ||
        !active_state->initialized ||
        t_sess == NULL ||
        device_id == NULL ||
        device_id[0] == '\0' ||
        response == NULL ||
        candidate_state == NULL ||
        candidate_state == active_state) {
        goto cleanup;
    }

    if (response->probability_count == 0U ||
        response->probability_count > IV_A_SYNC_MAX_DEPTH ||
        response->target_epoch <= active_state->epoch) {
        goto cleanup;
    }

    missing_epochs = response->target_epoch - active_state->epoch;

    if (missing_epochs != (uint64_t)response->probability_count) {
        goto cleanup;
    }

    for (uint8_t i = 0U; i < response->probability_count; ++i) {
        if (!valid_probability(response->whitening_probability[i])) {
            goto cleanup;
        }
    }

    /*
     * All replay transitions operate on this private copy.
     * The active operational state remains untouched.
     */
    temporary = *active_state;

    for (uint8_t i = 0U; i < response->probability_count; ++i) {
        if (temporary.epoch >= UINT64_MAX - 1U ||
            iv_a_operational_state_advance(
                &temporary,
                t_sess,
                device_id,
                response->whitening_probability[i]) != 0) {
            goto cleanup;
        }
    }

    if (!temporary.initialized ||
        temporary.epoch != response->target_epoch) {
        goto cleanup;
    }

    *candidate_state = temporary;
    result = 0;

cleanup:
    if (result != 0) {
        iv_a_operational_state_clear(&temporary);
    }

    mbedtls_platform_zeroize(&temporary, sizeof(temporary));
    return result;
}

int iv_a_recovery_candidate_begin(
    iv_a_recovery_candidate_context_t *context,
    const iv_a_operational_state_t *active_state,
    const uint8_t t_sess[32],
    const char *device_id,
    const iv_a_sync_response_t *response)
{
    if (context == NULL || active_state == NULL ||
        !active_state->initialized || t_sess == NULL ||
        device_id == NULL || device_id[0] == '\0' ||
        response == NULL) {
        return -1;
    }

    if (response->probability_count == 0U ||
        response->probability_count > IV_A_SYNC_MAX_DEPTH ||
        response->target_epoch <= active_state->epoch ||
        response->target_epoch - active_state->epoch !=
            (uint64_t)response->probability_count) {
        return -1;
    }

    for (uint8_t i = 0U; i < response->probability_count; ++i) {
        if (!valid_probability(response->whitening_probability[i])) {
            return -1;
        }
    }

    memset(context, 0, sizeof(*context));

    size_t device_id_length = strlen(device_id);
    if (device_id_length == 0U ||
        device_id_length > IV_A_SYNC_DEVICE_ID_MAX) {
        return -1;
    }

    context->candidate = *active_state;
    memcpy(context->t_sess, t_sess, sizeof(context->t_sess));
    memcpy(context->device_id, device_id, device_id_length);
    context->device_id[device_id_length] = '\0';
    context->starting_epoch = active_state->epoch;
    context->target_epoch = response->target_epoch;
    context->probability_count = response->probability_count;

    memcpy(context->whitening_probability,
           response->whitening_probability,
           response->probability_count *
               sizeof(context->whitening_probability[0]));

    context->initialized = true;
    return 0;
}

/*
 * IV-G(c): Initialize an independent replay observation.
 *
 * Negative durations and NOT_EXECUTED cycle statuses
 * distinguish unexecuted work from observed zero cost.
 */
/*
 * IV-G(c): Saturating diagnostic arithmetic.
 *
 * Measurement overflow must not interrupt the
 * cryptographic protocol.
 */
static void iv_g_recovery_component_add_u64(
    uint64_t *destination,
    uint64_t increment,
    bool *overflow)
{
    if (destination == NULL || overflow == NULL) {
        return;
    }

    if (increment > UINT64_MAX - *destination) {

        *destination = UINT64_MAX;

        *overflow = true;

        return;
    }

    *destination += increment;
}


/*
 * Initialize an empty aggregate.
 */
void iv_g_recovery_component_aggregate_initialize(
    iv_g_recovery_component_aggregate_t *aggregate)
{
    if (aggregate != NULL) {

        memset(
            aggregate,
            0,
            sizeof(*aggregate)
        );
    }
}


/*
 * Aggregate one component observation.
 *
 * A component is considered observed as executed
 * when either timing or processor-cycle metadata
 * indicates execution.
 */
static void iv_g_recovery_component_add_observation(
    iv_g_recovery_component_totals_t *totals,
    int64_t duration_us,
    const iv_g_cycle_result_t *cycles)
{
    if (totals == NULL) {
        return;
    }

    const bool cycle_execution_observed =
        cycles != NULL &&
        cycles->status != IV_G_CYCLE_NOT_EXECUTED;

    const bool component_executed =
        duration_us >= 0 ||
        cycle_execution_observed;

    if (!component_executed) {

        iv_g_recovery_component_add_u64(
            &totals->not_executed_count,
            1ULL,
            &totals->counter_overflow
        );

        return;
    }

    iv_g_recovery_component_add_u64(
        &totals->executed_count,
        1ULL,
        &totals->counter_overflow
    );

    /*
     * Duration and cycle validity are independent.
     */
    if (duration_us >= 0) {

        iv_g_recovery_component_add_u64(
            &totals->valid_duration_count,
            1ULL,
            &totals->counter_overflow
        );

        iv_g_recovery_component_add_u64(
            &totals->observed_duration_us,
            (uint64_t)duration_us,
            &totals->duration_overflow
        );

    } else {

        iv_g_recovery_component_add_u64(
            &totals->invalid_duration_count,
            1ULL,
            &totals->counter_overflow
        );
    }

    if (iv_g_cycle_result_valid(cycles)) {

        iv_g_recovery_component_add_u64(
            &totals->valid_cycle_count,
            1ULL,
            &totals->counter_overflow
        );

        iv_g_recovery_component_add_u64(
            &totals->observed_cycles,
            (uint64_t)cycles->cycles,
            &totals->cycle_overflow
        );

    } else {

        iv_g_recovery_component_add_u64(
            &totals->invalid_cycle_count,
            1ULL,
            &totals->counter_overflow
        );
    }
}


/*
 * Aggregate one completed deterministic replay.
 *
 * No condition on replay success is imposed before
 * retaining executed component observations.
 */
void iv_g_recovery_component_aggregate_add(
    iv_g_recovery_component_aggregate_t *aggregate,
    const iv_g_recovery_epoch_measurement_t *measurement)
{
    if (aggregate == NULL ||
        measurement == NULL ||
        !measurement->replay_entered) {

        return;
    }

    iv_g_recovery_component_add_u64(
        &aggregate->replay_observations,
        1ULL,
        &aggregate->counter_overflow
    );

    if (measurement->reconstruction_succeeded) {

        iv_g_recovery_component_add_u64(
            &aggregate->successful_replays,
            1ULL,
            &aggregate->counter_overflow
        );

    } else {

        iv_g_recovery_component_add_u64(
            &aggregate->failed_replays,
            1ULL,
            &aggregate->counter_overflow
        );
    }

    if (measurement->advancement_invoked) {

        iv_g_recovery_component_add_u64(
            &aggregate->advancement_invocations,
            1ULL,
            &aggregate->counter_overflow
        );

        if (measurement->advancement_result == 0) {

            iv_g_recovery_component_add_u64(
                &aggregate->successful_advancements,
                1ULL,
                &aggregate->counter_overflow
            );

        } else {

            iv_g_recovery_component_add_u64(
                &aggregate->failed_advancements,
                1ULL,
                &aggregate->counter_overflow
            );
        }
    }

    const iv_g_key_component_measurement_t *key =
        &measurement->components;

    /*
     * Historical whitening selection is independent
     * of AES execution success and candidate commitment.
     */
    if (key->whitening.aes_selected == 1) {

        iv_g_recovery_component_add_u64(
            &aggregate->whitening_selected_count,
            1ULL,
            &aggregate->counter_overflow
        );

        if (key->whitening.aes_success == 1) {

            iv_g_recovery_component_add_u64(
                &aggregate->aes_success_count,
                1ULL,
                &aggregate->counter_overflow
            );

        } else if (key->whitening.aes_success == 0) {

            iv_g_recovery_component_add_u64(
                &aggregate->aes_failure_count,
                1ULL,
                &aggregate->counter_overflow
            );

        } else {

            iv_g_recovery_component_add_u64(
                &aggregate->aes_outcome_unavailable_count,
                1ULL,
                &aggregate->counter_overflow
            );
        }

    } else if (key->whitening.aes_selected == 0) {

        iv_g_recovery_component_add_u64(
            &aggregate->whitening_not_selected_count,
            1ULL,
            &aggregate->counter_overflow
        );

    } else {

        iv_g_recovery_component_add_u64(
            &aggregate->whitening_decision_unavailable_count,
            1ULL,
            &aggregate->counter_overflow
        );
    }

    /*
     * Applied whitening refers to the measured
     * candidate advancement metadata, not to
     * authenticated commitment of reconstructed state.
     */
    if (key->whitening_decision == 1) {

        iv_g_recovery_component_add_u64(
            &aggregate->whitening_applied_count,
            1ULL,
            &aggregate->counter_overflow
        );

    } else if (key->whitening_decision == 0) {

        iv_g_recovery_component_add_u64(
            &aggregate->whitening_not_applied_count,
            1ULL,
            &aggregate->counter_overflow
        );

    } else {

        iv_g_recovery_component_add_u64(
            &aggregate->whitening_application_unavailable_count,
            1ULL,
            &aggregate->counter_overflow
        );
    }

    /*
     * Retain every component independently.
     */
    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_DRBG],
        key->drbg_us,
        &key->drbg_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_AUXILIARY],
        key->auxiliary_us,
        &key->auxiliary_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_CONDITIONING],
        key->conditioning_us,
        &key->conditioning_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_WHITENING_TOTAL],
        key->whitening_total_us,
        &key->whitening_total_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_WHITENING_DECISION],
        key->whitening.decision_us,
        &key->whitening.decision_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_AES_KEY_SETUP],
        key->whitening.aes_key_setup_us,
        &key->whitening.aes_key_setup_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_AES_CTR],
        key->whitening.aes_ctr_us,
        &key->whitening.aes_ctr_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_WHITENING_XOR],
        key->whitening.xor_us,
        &key->whitening.xor_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_TEMPORARY_KDF],
        key->temporary_kdf_us,
        &key->temporary_kdf_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_SESSION_KDF],
        key->session_kdf_us,
        &key->session_kdf_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_OPERATIONAL_KDF],
        key->operational_kdf_us,
        &key->operational_kdf_cycles
    );

    iv_g_recovery_component_add_observation(
        &aggregate->components[
            IV_G_REC_COMPONENT_REPLAY_TOTAL],
        measurement->replay_duration_us,
        &measurement->replay_cycles
    );
}


/*
 * Merge one component aggregate.
 */
static void iv_g_recovery_component_merge_totals(
    iv_g_recovery_component_totals_t *destination,
    const iv_g_recovery_component_totals_t *source)
{
    if (destination == NULL ||
        source == NULL ||
        destination == source) {

        return;
    }

    destination->counter_overflow =
        destination->counter_overflow ||
        source->counter_overflow;

    destination->duration_overflow =
        destination->duration_overflow ||
        source->duration_overflow;

    destination->cycle_overflow =
        destination->cycle_overflow ||
        source->cycle_overflow;


    iv_g_recovery_component_add_u64(
        &destination->executed_count,
        source->executed_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->not_executed_count,
        source->not_executed_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->valid_duration_count,
        source->valid_duration_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->invalid_duration_count,
        source->invalid_duration_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->valid_cycle_count,
        source->valid_cycle_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->invalid_cycle_count,
        source->invalid_cycle_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->observed_duration_us,
        source->observed_duration_us,
        &destination->duration_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->observed_cycles,
        source->observed_cycles,
        &destination->cycle_overflow
    );
}


/*
 * Merge a completed invocation aggregate into
 * a separate cumulative aggregate.
 */
void iv_g_recovery_component_aggregate_merge(
    iv_g_recovery_component_aggregate_t *destination,
    const iv_g_recovery_component_aggregate_t *source)
{
    if (destination == NULL ||
        source == NULL ||
        destination == source) {

        return;
    }

    destination->counter_overflow =
        destination->counter_overflow ||
        source->counter_overflow;


    iv_g_recovery_component_add_u64(
        &destination->replay_observations,
        source->replay_observations,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->successful_replays,
        source->successful_replays,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->failed_replays,
        source->failed_replays,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->advancement_invocations,
        source->advancement_invocations,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->successful_advancements,
        source->successful_advancements,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->failed_advancements,
        source->failed_advancements,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->whitening_selected_count,
        source->whitening_selected_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->whitening_not_selected_count,
        source->whitening_not_selected_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->whitening_decision_unavailable_count,
        source->whitening_decision_unavailable_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->aes_success_count,
        source->aes_success_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->aes_failure_count,
        source->aes_failure_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->aes_outcome_unavailable_count,
        source->aes_outcome_unavailable_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->whitening_applied_count,
        source->whitening_applied_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->whitening_not_applied_count,
        source->whitening_not_applied_count,
        &destination->counter_overflow
    );

    iv_g_recovery_component_add_u64(
        &destination->whitening_application_unavailable_count,
        source->whitening_application_unavailable_count,
        &destination->counter_overflow
    );

    for (unsigned int index = 0U;
         index < (unsigned int)IV_G_REC_COMPONENT_COUNT;
         ++index) {

        iv_g_recovery_component_merge_totals(
            &destination->components[index],
            &source->components[index]
        );
    }
}


/*
 * Stable component labels for deferred telemetry.
 */
const char *iv_g_recovery_component_name(
    iv_g_recovery_component_id_t component)
{
    switch (component) {

        case IV_G_REC_COMPONENT_DRBG:
            return "DRBG";

        case IV_G_REC_COMPONENT_AUXILIARY:
            return "AUXILIARY";

        case IV_G_REC_COMPONENT_CONDITIONING:
            return "CONDITIONING";

        case IV_G_REC_COMPONENT_WHITENING_TOTAL:
            return "WHITENING_TOTAL";

        case IV_G_REC_COMPONENT_WHITENING_DECISION:
            return "WHITENING_DECISION";

        case IV_G_REC_COMPONENT_AES_KEY_SETUP:
            return "AES_KEY_SETUP";

        case IV_G_REC_COMPONENT_AES_CTR:
            return "AES_CTR";

        case IV_G_REC_COMPONENT_WHITENING_XOR:
            return "WHITENING_XOR";

        case IV_G_REC_COMPONENT_TEMPORARY_KDF:
            return "TEMPORARY_KDF";

        case IV_G_REC_COMPONENT_SESSION_KDF:
            return "SESSION_KDF";

        case IV_G_REC_COMPONENT_OPERATIONAL_KDF:
            return "OPERATIONAL_KDF";

        case IV_G_REC_COMPONENT_REPLAY_TOTAL:
            return "REPLAY_TOTAL";

        default:
            return "UNKNOWN";
    }
}


/*
 * Completeness refers only to observed executed work.
 *
 * A complete zero sum with executed_count == 0
 * indicates no observed component execution.
 */
bool iv_g_recovery_component_duration_complete(
    const iv_g_recovery_component_totals_t *component)
{
    return component != NULL &&
           !component->counter_overflow &&
           !component->duration_overflow &&
           component->invalid_duration_count == 0ULL &&
           component->valid_duration_count ==
               component->executed_count;
}


bool iv_g_recovery_component_cycles_complete(
    const iv_g_recovery_component_totals_t *component)
{
    return component != NULL &&
           !component->counter_overflow &&
           !component->cycle_overflow &&
           component->invalid_cycle_count == 0ULL &&
           component->valid_cycle_count ==
               component->executed_count;
}


/*
 * Initialize one independent replay observation.
 */
static void iv_g_recovery_epoch_measurement_initialize(
    iv_g_recovery_epoch_measurement_t *measurement,
    uint64_t epoch)
{
    if (measurement == NULL) {
        return;
    }

    memset(measurement, 0, sizeof(*measurement));

    measurement->replay_entered = true;

    measurement->requested_epoch = epoch;

    measurement->candidate_epoch_before = UINT64_MAX;

    measurement->candidate_epoch_after = UINT64_MAX;

    measurement->whitening_probability = -1.0f;

    measurement->advancement_result = -1;

    measurement->replay_result = -1;

    measurement->replay_duration_us = -1;

    measurement->replay_cycles =
        iv_g_cycle_result_unexecuted();

    iv_g_key_component_measurement_t *components =
        &measurement->components;

    components->drbg_us = -1;
    components->auxiliary_us = -1;
    components->conditioning_us = -1;
    components->whitening_total_us = -1;
    components->temporary_kdf_us = -1;
    components->session_kdf_us = -1;
    components->operational_kdf_us = -1;

    components->drbg_cycles =
        iv_g_cycle_result_unexecuted();

    components->auxiliary_cycles =
        iv_g_cycle_result_unexecuted();

    components->conditioning_cycles =
        iv_g_cycle_result_unexecuted();

    components->whitening_total_cycles =
        iv_g_cycle_result_unexecuted();

    components->temporary_kdf_cycles =
        iv_g_cycle_result_unexecuted();

    components->session_kdf_cycles =
        iv_g_cycle_result_unexecuted();

    components->operational_kdf_cycles =
        iv_g_cycle_result_unexecuted();

    components->whitening_decision = -1;

    components->whitening.decision_us = -1;

    components->whitening.aes_key_setup_us = -1;

    components->whitening.aes_ctr_us = -1;

    components->whitening.xor_us = -1;

    components->whitening.decision_cycles =
        iv_g_cycle_result_unexecuted();

    components->whitening.aes_key_setup_cycles =
        iv_g_cycle_result_unexecuted();

    components->whitening.aes_ctr_cycles =
        iv_g_cycle_result_unexecuted();

    components->whitening.xor_cycles =
        iv_g_cycle_result_unexecuted();

    components->whitening.aes_selected = -1;

    components->whitening.aes_success = -1;
}


/*
 * Measured deterministic reconstruction.
 *
 * All cryptographic advancement remains confined to
 * the isolated candidate state.
 *
 * The authenticated whitening probability is obtained
 * from the existing replay history.
 */
int iv_a_recovery_candidate_replay_epoch_measured(
    void *opaque_context,
    uint64_t epoch,
    iv_g_recovery_epoch_measurement_t *measurement)
{
    iv_a_recovery_candidate_context_t *context =
        (iv_a_recovery_candidate_context_t *)opaque_context;

    uint64_t expected_epoch;

    float probability;

    int result = -1;

    int64_t started_at_us = -1;

    iv_g_cycle_stamp_t replay_cycle_stamp = {0};

    if (measurement != NULL) {

        iv_g_recovery_epoch_measurement_initialize(
            measurement,
            epoch
        );

        started_at_us = esp_timer_get_time();

        iv_g_cycle_begin(&replay_cycle_stamp);

        if (context != NULL &&
            context->initialized &&
            context->candidate.initialized) {

            measurement->candidate_epoch_valid = true;

            measurement->candidate_epoch_before =
                context->candidate.epoch;
        }
    }

    /*
     * Preserve all existing candidate-state guards.
     */
    if (context == NULL || !context->initialized ||
        !context->candidate.initialized ||
        context->next_probability_index >= context->probability_count ||
        context->candidate.epoch >= UINT64_MAX - 1U) {

        goto cleanup;
    }

    expected_epoch = context->candidate.epoch + 1U;

    if (epoch != expected_epoch ||
        epoch > context->target_epoch) {

        goto cleanup;
    }

    /*
     * Preserve authenticated historical whitening
     * probability rather than using the current mode.
     */
    probability =
        context->whitening_probability[
            context->next_probability_index];

    if (measurement != NULL) {

        measurement->whitening_probability_valid =
            true;

        measurement->whitening_probability =
            probability;

        measurement->advancement_invoked = true;
    }

    /*
     * Reuse the existing measured advancement.
     *
     * Failed advancement retains observations of
     * components that were actually executed.
     */
    const int advancement_result =
        iv_a_operational_state_advance_measured(
            &context->candidate,
            context->t_sess,
            context->device_id,
            probability,
            measurement != NULL
                ? &measurement->components
                : NULL
        );

    if (measurement != NULL) {

        measurement->advancement_result =
            advancement_result;
    }

    if (advancement_result == 0) {

        context->next_probability_index++;

        result = 0;
    }

cleanup:

    if (measurement != NULL) {

        measurement->replay_cycles =
            iv_g_cycle_end(&replay_cycle_stamp);

        const int64_t ended_at_us =
            esp_timer_get_time();

        if (started_at_us > 0 &&
            ended_at_us >= started_at_us) {

            measurement->replay_duration_us =
                ended_at_us - started_at_us;
        }

        if (context != NULL &&
            context->initialized &&
            context->candidate.initialized) {

            measurement->candidate_epoch_after =
                context->candidate.epoch;
        }

        measurement->replay_result = result;

        measurement->reconstruction_succeeded =
            result == 0;
    }

    return result;
}


/*
 * Preserve the original callback-compatible API.
 *
 * No component measurement is requested by callers
 * using this compatibility interface.
 */
int iv_a_recovery_candidate_replay_epoch(
    void *opaque_context,
    uint64_t epoch)
{
    return iv_a_recovery_candidate_replay_epoch_measured(
        opaque_context,
        epoch,
        NULL
    );
}

int iv_a_recovery_candidate_commit(
    iv_a_recovery_candidate_context_t *context,
    iv_a_operational_state_t *active_state,
    uint64_t target_epoch)
{
    if (context == NULL || active_state == NULL ||
        !context->initialized ||
        !context->candidate.initialized ||
        context->candidate.epoch != target_epoch ||
        context->target_epoch != target_epoch ||
        context->next_probability_index != context->probability_count ||
        active_state == &context->candidate) {
        return -1;
    }

    /* Publish only the fully reconstructed candidate. */
    iv_a_operational_state_clear(active_state);
    *active_state = context->candidate;

    mbedtls_platform_zeroize(context, sizeof(*context));
    return 0;
}

void iv_a_recovery_candidate_rollback(void *opaque_context)
{
    iv_a_recovery_candidate_context_t *context =
        (iv_a_recovery_candidate_context_t *)opaque_context;

    if (context == NULL) {
        return;
    }

    if (context->candidate.initialized) {
        iv_a_operational_state_clear(&context->candidate);
    }

    mbedtls_platform_zeroize(context, sizeof(*context));
}

