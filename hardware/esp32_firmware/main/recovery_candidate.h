#ifndef IV_A_RECOVERY_CANDIDATE_H
#define IV_A_RECOVERY_CANDIDATE_H

#include "operational_state.h"
#include "sync_protocol.h"

/*
 * Reconstructs missing epochs in an isolated candidate state.
 *
 * The output must be an unused candidate-state object.
 * The active state is never modified by this operation.
 *
 * Returns 0 on success and -1 on failure.
 * The caller owns the successful candidate and must eventually clear it.
 */
int iv_a_recovery_candidate_build(
    const iv_a_operational_state_t *active_state,
    const uint8_t t_sess[32],
    const char *device_id,
    const iv_a_sync_response_t *response,
    iv_a_operational_state_t *candidate_state
);


#include <stdbool.h>

typedef struct {
    iv_a_operational_state_t candidate;
    uint8_t t_sess[32];
    char device_id[IV_A_SYNC_DEVICE_ID_MAX + 1U];
    uint64_t starting_epoch;
    uint64_t target_epoch;
    uint8_t probability_count;
    uint8_t next_probability_index;
    float whitening_probability[IV_A_SYNC_MAX_DEPTH];
    bool initialized;
} iv_a_recovery_candidate_context_t;


/*
 * IV-G(c): Measurement of one deterministic replay
 * callback invocation.
 *
 * This record contains non-secret execution metadata.
 *
 * It must remain outside the candidate context because
 * candidate commitment and rollback securely erase
 * that context.
 */
typedef struct {

    bool replay_entered;

    uint64_t requested_epoch;

    bool candidate_epoch_valid;

    uint64_t candidate_epoch_before;

    uint64_t candidate_epoch_after;

    bool whitening_probability_valid;

    float whitening_probability;

    bool advancement_invoked;

    int advancement_result;

    bool reconstruction_succeeded;

    int replay_result;

    int64_t replay_duration_us;

    iv_g_cycle_result_t replay_cycles;

    iv_g_key_component_measurement_t components;

} iv_g_recovery_epoch_measurement_t;


/*
 * IV-G(c): Individual deterministic reconstruction
 * components.
 *
 * Aggregate and nested component measurements overlap.
 * They must not be added together as independent costs.
 */
typedef enum {

    IV_G_REC_COMPONENT_DRBG = 0,

    IV_G_REC_COMPONENT_AUXILIARY,

    IV_G_REC_COMPONENT_CONDITIONING,

    IV_G_REC_COMPONENT_WHITENING_TOTAL,

    IV_G_REC_COMPONENT_WHITENING_DECISION,

    IV_G_REC_COMPONENT_AES_KEY_SETUP,

    IV_G_REC_COMPONENT_AES_CTR,

    IV_G_REC_COMPONENT_WHITENING_XOR,

    IV_G_REC_COMPONENT_TEMPORARY_KDF,

    IV_G_REC_COMPONENT_SESSION_KDF,

    IV_G_REC_COMPONENT_OPERATIONAL_KDF,

    IV_G_REC_COMPONENT_REPLAY_TOTAL,

    IV_G_REC_COMPONENT_COUNT

} iv_g_recovery_component_id_t;


/*
 * Independent duration and processor-cycle aggregation.
 *
 * Valid partial sums are retained even when some
 * observations are invalid.
 *
 * A partial sum must not be interpreted as a complete
 * component cost when invalid observations exist.
 */
typedef struct {

    uint64_t executed_count;

    uint64_t not_executed_count;

    uint64_t valid_duration_count;

    uint64_t invalid_duration_count;

    uint64_t valid_cycle_count;

    uint64_t invalid_cycle_count;

    uint64_t observed_duration_us;

    uint64_t observed_cycles;

    bool counter_overflow;

    bool duration_overflow;

    bool cycle_overflow;

} iv_g_recovery_component_totals_t;


/*
 * Fixed-size aggregate for one bounded recovery
 * invocation or cumulative boot-local accounting.
 *
 * No cryptographic state or key material is retained.
 */
typedef struct {

    uint64_t replay_observations;

    uint64_t successful_replays;

    uint64_t failed_replays;

    uint64_t advancement_invocations;

    uint64_t successful_advancements;

    uint64_t failed_advancements;

    uint64_t whitening_selected_count;

    uint64_t whitening_not_selected_count;

    uint64_t whitening_decision_unavailable_count;

    uint64_t aes_success_count;

    uint64_t aes_failure_count;

    uint64_t aes_outcome_unavailable_count;

    uint64_t whitening_applied_count;

    uint64_t whitening_not_applied_count;

    uint64_t whitening_application_unavailable_count;

    bool counter_overflow;

    iv_g_recovery_component_totals_t
        components[IV_G_REC_COMPONENT_COUNT];

} iv_g_recovery_component_aggregate_t;



/* Start an isolated candidate replay transaction. */
int iv_a_recovery_candidate_begin(
    iv_a_recovery_candidate_context_t *context,
    const iv_a_operational_state_t *active_state,
    const uint8_t t_sess[32],
    const char *device_id,
    const iv_a_sync_response_t *response
);

/* Callback-compatible: replay exactly one expected epoch. */
int iv_a_recovery_candidate_replay_epoch(
    void *context,
    uint64_t epoch
);


/*
 * Replay one expected epoch with optional measurement.
 *
 * Passing NULL preserves ordinary replay behavior.
 *
 * The measurement record must not alias candidate
 * state or any other cryptographic state.
 */
int iv_a_recovery_candidate_replay_epoch_measured(
    void *context,
    uint64_t epoch,
    iv_g_recovery_epoch_measurement_t *measurement
);


/*
 * Initialize an empty component aggregate.
 */
void iv_g_recovery_component_aggregate_initialize(
    iv_g_recovery_component_aggregate_t *aggregate
);


/*
 * Add exactly one completed replay observation.
 *
 * Failed replay and advancement observations are
 * retained rather than discarded.
 */
void iv_g_recovery_component_aggregate_add(
    iv_g_recovery_component_aggregate_t *aggregate,
    const iv_g_recovery_epoch_measurement_t *measurement
);


/*
 * Merge a completed invocation aggregate into a
 * separate cumulative aggregate.
 *
 * Source and destination must not alias.
 */
void iv_g_recovery_component_aggregate_merge(
    iv_g_recovery_component_aggregate_t *destination,
    const iv_g_recovery_component_aggregate_t *source
);


/*
 * Stable non-secret component label for telemetry.
 */
const char *iv_g_recovery_component_name(
    iv_g_recovery_component_id_t component
);


/*
 * Completeness checks for observed component sums.
 */
bool iv_g_recovery_component_duration_complete(
    const iv_g_recovery_component_totals_t *component
);

bool iv_g_recovery_component_cycles_complete(
    const iv_g_recovery_component_totals_t *component
);



/* Commit only after external candidate-key verification succeeds. */
int iv_a_recovery_candidate_commit(
    iv_a_recovery_candidate_context_t *context,
    iv_a_operational_state_t *active_state,
    uint64_t target_epoch
);

/* Securely discard an uncommitted candidate. */
void iv_a_recovery_candidate_rollback(void *context);

#endif
