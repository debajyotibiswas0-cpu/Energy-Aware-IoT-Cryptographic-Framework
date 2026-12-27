#ifndef IV_A_RECOVERY_H
#define IV_A_RECOVERY_H

#include <stdint.h>
#include <stdbool.h>

#define IV_A_RECOVERY_MAX_ATTEMPTS_PER_INTERVAL 5
#define IV_A_RECOVERY_MAX_PARTIAL_REKEYS_PER_INTERVAL 1U

typedef enum {
    IV_A_RECOVERY_SUCCESS = 0,
    IV_A_RECOVERY_NOT_NEEDED,
    IV_A_RECOVERY_INVALID_ARGUMENT,
    IV_A_RECOVERY_DEPTH_EXCEEDED,
    IV_A_RECOVERY_INTERVAL_BUDGET_EXCEEDED,
    IV_A_RECOVERY_TOTAL_BUDGET_EXCEEDED,
    IV_A_RECOVERY_REPLAY_FAILED,
    IV_A_RECOVERY_AUTHENTICATION_FAILED,
    IV_A_RECOVERY_COMMIT_FAILED,
    IV_A_RECOVERY_PARTIAL_REKEY_REQUIRED
} iv_a_recovery_result_t;

typedef struct {
    uint64_t current_epoch;
    uint64_t target_epoch;

    uint32_t maximum_recovery_depth;

    /* Independent authenticated controller interval. */
    uint64_t control_interval_id;

    /* Local recovery accounting. */
    uint32_t attempts_this_interval;
    uint64_t total_attempts;

    /* Local partial-rekey attempts, including failed attempts. */
    uint32_t partial_rekeys_this_interval;
    uint64_t total_partial_rekey_attempts;

    /* Controller-authoritative remaining allowances. */
    uint32_t recovery_attempts_remaining;
    uint32_t partial_rekeys_remaining;

    /* One-use authorization for an already reserved attempt. */
    bool replay_authorized;

    /*
     * One-use authorization established only after an
     * authenticated PARTIAL_REKEY_REQUIRED decision.
     */
    bool partial_rekey_authorized;

    bool recovery_in_progress;
} iv_a_recovery_state_t;

/*
 * replay_epoch:
 *   Reconstructs the candidate state for one missing epoch.
 *
 * verify_candidate:
 *   Authenticates the next protected packet using the reconstructed
 *   candidate state. It must not commit the candidate state.
 *
 * commit_candidate:
 *   Makes the reconstructed state active only after verification.
 *
 * rollback_candidate:
 *   Discards temporary candidate state after a failure.
 */
typedef struct {
    int (*replay_epoch)(void *context, uint64_t epoch);
    int (*verify_candidate)(void *context, uint64_t target_epoch);
    int (*commit_candidate)(void *context, uint64_t target_epoch);
    void (*rollback_candidate)(void *context);
    void *context;
} iv_a_recovery_callbacks_t;


/*
 * IV-G(c): Actual deterministic recovery work.
 *
 * Measurement metadata only.
 *
 * These fields neither authorize reconstruction
 * nor modify authenticated recovery allowances.
 */
typedef struct {

    bool execution_entered;

    bool requested_epochs_valid;

    uint64_t requested_missing_epochs;

    uint32_t supplied_maximum_depth;

    bool replay_authorization_consumed;

    uint64_t replay_callbacks_invoked;

    uint64_t replay_callbacks_succeeded;

    uint64_t replay_callbacks_failed;

    uint64_t reconstructed_epochs;

    uint64_t committed_epochs;

    uint64_t discarded_reconstructed_epochs;

    bool candidate_verification_invoked;

    bool candidate_verification_succeeded;

    bool candidate_commit_invoked;

    bool candidate_commit_succeeded;

    uint32_t rollback_callbacks_invoked;

} iv_g_recovery_work_measurement_t;

void iv_a_recovery_init(
    iv_a_recovery_state_t *state
);

/*
 * Apply a previously authenticated IVSS budget snapshot.
 *
 * replay_reserved is true only for an authenticated
 * REPLAY_REQUIRED response whose attempt has already
 * been reserved by the controller.
 */
int iv_a_recovery_apply_authenticated_budget(
    iv_a_recovery_state_t *state,
    uint64_t control_interval_id,
    uint32_t recovery_attempts_remaining,
    uint32_t partial_rekeys_remaining,
    bool replay_reserved
);

/*
 * Establish one-use authorization following an authenticated
 * partial-rekey decision for the currently accepted interval.
 *
 * An existing journal may be restored without another charge.
 * A new transaction must separately consume its allowance.
 */
int iv_a_recovery_authorize_partial_rekey(
    iv_a_recovery_state_t *state,
    uint64_t control_interval_id
);

/*
 * Consume authorization and charge one new partial-rekey
 * attempt before creating the persistent transaction.
 */
int iv_a_recovery_consume_partial_rekey(
    iv_a_recovery_state_t *state
);

void iv_a_recovery_cancel_authorization(
    iv_a_recovery_state_t *state
);

iv_a_recovery_result_t iv_a_recovery_execute(
    iv_a_recovery_state_t *state,
    uint64_t target_epoch,
    uint32_t maximum_recovery_depth,
    const iv_a_recovery_callbacks_t *callbacks
);


/*
 * Optional measurement interface.
 *
 * Passing NULL preserves ordinary recovery execution
 * without retaining measurement observations.
 */
iv_a_recovery_result_t iv_a_recovery_execute_measured(
    iv_a_recovery_state_t *state,
    uint64_t target_epoch,
    uint32_t maximum_recovery_depth,
    const iv_a_recovery_callbacks_t *callbacks,
    iv_g_recovery_work_measurement_t *measurement
);

#endif
