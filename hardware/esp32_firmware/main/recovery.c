#include "recovery.h"
#include "sync_protocol.h"

#include <stddef.h>
#include <string.h>

void iv_a_recovery_init(
    iv_a_recovery_state_t *state)
{
    if (state == NULL) {
        return;
    }

    memset(state, 0, sizeof(*state));
}


int iv_a_recovery_apply_authenticated_budget(
    iv_a_recovery_state_t *state,
    uint64_t control_interval_id,
    uint32_t recovery_attempts_remaining,
    uint32_t partial_rekeys_remaining,
    bool replay_reserved)
{
    if (state == NULL ||
        control_interval_id == 0U ||
        recovery_attempts_remaining >
            IV_A_RECOVERY_MAX_ATTEMPTS_PER_INTERVAL ||
        partial_rekeys_remaining >
            IV_A_RECOVERY_MAX_PARTIAL_REKEYS_PER_INTERVAL) {
        return -1;
    }

    /*
     * A fallback snapshot may arrive while candidate
     * verification is in progress. It must not authorize
     * another replay attempt.
     */
    if (state->recovery_in_progress && replay_reserved) {
        return -1;
    }

    if (state->replay_authorized ||
        state->partial_rekey_authorized) {
        return -1;
    }

    if (control_interval_id < state->control_interval_id) {
        return -1;
    }

    bool new_interval =
        control_interval_id > state->control_interval_id;

    if (!new_interval) {

        /*
         * Remaining allowances cannot increase within
         * the same authenticated controller interval.
         */
        if (recovery_attempts_remaining >
                state->recovery_attempts_remaining ||
            partial_rekeys_remaining >
                state->partial_rekeys_remaining) {
            return -1;
        }

        /*
         * Every new replay authorization must correspond
         * to a newly consumed controller reservation.
         */
        if (replay_reserved &&
            recovery_attempts_remaining >=
                state->recovery_attempts_remaining) {
            return -1;
        }
    }

    /*
     * A reserved replay necessarily consumes at least
     * one of the five controller recovery allowances.
     */
    if (replay_reserved &&
        recovery_attempts_remaining >=
            IV_A_RECOVERY_MAX_ATTEMPTS_PER_INTERVAL) {
        return -1;
    }

    uint32_t local_attempts =
        new_interval ? 0U : state->attempts_this_interval;

    uint32_t controller_consumed =
        IV_A_RECOVERY_MAX_ATTEMPTS_PER_INTERVAL -
        recovery_attempts_remaining;

    if (local_attempts > controller_consumed) {
        return -1;
    }

    if (replay_reserved) {

        if (local_attempts >= controller_consumed ||
            local_attempts >=
                IV_A_RECOVERY_MAX_ATTEMPTS_PER_INTERVAL ||
            state->total_attempts == UINT64_MAX) {
            return -1;
        }
    }

    /*
     * Commit the authenticated snapshot only after
     * all interval and allowance checks succeed.
     */
    if (new_interval) {
        state->control_interval_id = control_interval_id;
        state->attempts_this_interval = 0U;
        state->partial_rekeys_this_interval = 0U;
        state->partial_rekey_authorized = false;
    }

    state->recovery_attempts_remaining =
        recovery_attempts_remaining;

    state->partial_rekeys_remaining =
        partial_rekeys_remaining;

    /*
     * Charge before candidate initialization.
     * A failed initialization or replay is not refunded.
     */
    if (replay_reserved) {
        state->attempts_this_interval++;
        state->total_attempts++;
        state->replay_authorized = true;
    }

    return 0;
}


/*
 * Called only after the caller authenticates the exact IVSS
 * response and applies its controller budget snapshot.
 */
int iv_a_recovery_authorize_partial_rekey(
    iv_a_recovery_state_t *state,
    uint64_t control_interval_id)
{
    if (state == NULL ||
        control_interval_id == 0U ||
        control_interval_id != state->control_interval_id ||
        state->replay_authorized ||
        state->partial_rekey_authorized ||
        state->partial_rekeys_remaining >
            IV_A_RECOVERY_MAX_PARTIAL_REKEYS_PER_INTERVAL) {
        return -1;
    }

    /*
     * Authorization permits examination of an existing journal.
     * It does not by itself permit creation of a new transaction.
     */
    state->partial_rekey_authorized = true;

    return 0;
}


/*
 * Charge a new attempt before persistent transaction creation.
 *
 * Local accounting is separate from the controller snapshot:
 * a locally failed request must not regain its allowance merely
 * because the controller has not received that request.
 */
int iv_a_recovery_consume_partial_rekey(
    iv_a_recovery_state_t *state)
{
    if (state == NULL ||
        state->control_interval_id == 0U ||
        !state->partial_rekey_authorized ||
        state->recovery_in_progress) {
        return -1;
    }

    /*
     * Retire the one-use authorization even when admission
     * fails. Another authenticated decision is then required.
     */
    state->partial_rekey_authorized = false;

    if (state->partial_rekeys_remaining == 0U ||
        state->partial_rekeys_this_interval >=
            IV_A_RECOVERY_MAX_PARTIAL_REKEYS_PER_INTERVAL ||
        state->total_partial_rekey_attempts == UINT64_MAX) {
        return -1;
    }

    state->partial_rekeys_this_interval++;
    state->total_partial_rekey_attempts++;

    return 0;
}


void iv_a_recovery_cancel_authorization(
    iv_a_recovery_state_t *state)
{
    if (state != NULL) {
        /*
         * Discard unused execution authorization without
         * refunding the previously consumed attempt.
         */
        state->replay_authorized = false;
        state->partial_rekey_authorized = false;
    }
}


/*
 * Recovery procedure:
 *
 * 1. Calculate k = target_epoch - current_epoch.
 * 2. Enforce 0 < k <= k_max.
 * 3. Consume one authenticated, previously charged authorization.
 * 4. Replay each missing epoch into temporary candidate state.
 * 5. Authenticate the next protected packet using that candidate.
 * 6. Commit only after successful authentication.
 *
 * The callback implementation is responsible for reproducing the
 * DRBG, auxiliary generator, conditioning, whitening, temporary-key,
 * and forward-key-evolution operations in the correct order.
 */
iv_a_recovery_result_t iv_a_recovery_execute_measured(
    iv_a_recovery_state_t *state,
    uint64_t target_epoch,
    uint32_t maximum_recovery_depth,
    const iv_a_recovery_callbacks_t *callbacks,
    iv_g_recovery_work_measurement_t *measurement)
{
    if (measurement != NULL) {

        *measurement =
            (iv_g_recovery_work_measurement_t){0};

        measurement->execution_entered = true;

        measurement->supplied_maximum_depth =
            maximum_recovery_depth;

        /*
         * Requested forward distance is observable
         * independently of execution authorization.
         */
        if (state != NULL &&
            state->current_epoch != UINT64_MAX &&
            target_epoch != UINT64_MAX &&
            target_epoch >= state->current_epoch) {

            measurement->requested_epochs_valid = true;

            measurement->requested_missing_epochs =
                target_epoch - state->current_epoch;
        }
    }

    if (state == NULL || callbacks == NULL ||
        callbacks->replay_epoch == NULL ||
        callbacks->verify_candidate == NULL ||
        callbacks->commit_candidate == NULL ||
        callbacks->rollback_candidate == NULL ||
        maximum_recovery_depth == 0U ||
        maximum_recovery_depth > IV_A_SYNC_MAX_DEPTH ||
        state->current_epoch == UINT64_MAX ||
        target_epoch == UINT64_MAX) {
        return IV_A_RECOVERY_INVALID_ARGUMENT;
    }

    if (state->recovery_in_progress) {
        return IV_A_RECOVERY_INVALID_ARGUMENT;
    }

    if (target_epoch == state->current_epoch) {
        return IV_A_RECOVERY_NOT_NEEDED;
    }

    if (target_epoch < state->current_epoch) {
        return IV_A_RECOVERY_PARTIAL_REKEY_REQUIRED;
    }

    uint64_t missing_epochs = target_epoch - state->current_epoch;

    if (missing_epochs > maximum_recovery_depth) {
        return IV_A_RECOVERY_PARTIAL_REKEY_REQUIRED;
    }

    /*
     * The authenticated IVSS snapshot already reserved
     * and charged this attempt.
     *
     * In particular, remaining == 0 is valid for the
     * fifth authorized recovery attempt.
     */
    if (state->control_interval_id == 0U ||
        !state->replay_authorized ||
        state->attempts_this_interval == 0U ||
        state->attempts_this_interval >
            IV_A_RECOVERY_MAX_ATTEMPTS_PER_INTERVAL) {
        return IV_A_RECOVERY_INTERVAL_BUDGET_EXCEEDED;
    }

    /*
     * Consume the execution authorization exactly once.
     * Never charge the same reservation a second time.
     */
    state->replay_authorized = false;
    state->target_epoch = target_epoch;
    state->maximum_recovery_depth = maximum_recovery_depth;
    state->recovery_in_progress = true;

    if (measurement != NULL) {

        measurement->replay_authorization_consumed =
            true;
    }

    /*
     * Reconstruct every missing epoch in temporary state.
     * The active epoch is unchanged throughout this loop.
     */
    /*
     * Advance only after checking the current value. This avoids
     * wrapping uint64_t when target_epoch is UINT64_MAX.
     */
    uint64_t replay_epoch = state->current_epoch;

    for (uint64_t offset = 0U;
         offset < missing_epochs;
         ++offset) {

        if (replay_epoch == UINT64_MAX) {

            callbacks->rollback_candidate(callbacks->context);

            if (measurement != NULL) {

                ++measurement->rollback_callbacks_invoked;

                measurement->discarded_reconstructed_epochs =
                    measurement->reconstructed_epochs;
            }

            state->recovery_in_progress = false;
            return IV_A_RECOVERY_REPLAY_FAILED;
        }

        replay_epoch++;

        /*
         * Count actual callback invocations rather
         * than the requested reconstruction distance.
         */
        if (measurement != NULL) {

            ++measurement->replay_callbacks_invoked;
        }

        const int replay_result =
            callbacks->replay_epoch(
                callbacks->context,
                replay_epoch
            );

        if (replay_result != 0) {

            if (measurement != NULL) {

                ++measurement->replay_callbacks_failed;
            }

            callbacks->rollback_candidate(callbacks->context);

            if (measurement != NULL) {

                ++measurement->rollback_callbacks_invoked;

                measurement->discarded_reconstructed_epochs =
                    measurement->reconstructed_epochs;
            }

            state->recovery_in_progress = false;
            return IV_A_RECOVERY_REPLAY_FAILED;
        }

        if (measurement != NULL) {

            ++measurement->replay_callbacks_succeeded;

            ++measurement->reconstructed_epochs;
        }
    }

    /*
     * The candidate key/state must authenticate the next protected
     * packet before the reconstructed state can become active.
     */
    if (measurement != NULL) {

        measurement->candidate_verification_invoked =
            true;
    }

    const int verification_result =
        callbacks->verify_candidate(
            callbacks->context,
            target_epoch
        );

    if (measurement != NULL) {

        measurement->candidate_verification_succeeded =
            verification_result == 0;
    }

    if (verification_result != 0) {

        callbacks->rollback_candidate(callbacks->context);

        if (measurement != NULL) {

            ++measurement->rollback_callbacks_invoked;

            measurement->discarded_reconstructed_epochs =
                measurement->reconstructed_epochs;
        }

        state->recovery_in_progress = false;
        return IV_A_RECOVERY_PARTIAL_REKEY_REQUIRED;
    }

    if (measurement != NULL) {

        measurement->candidate_commit_invoked =
            true;
    }

    const int commit_result =
        callbacks->commit_candidate(
            callbacks->context,
            target_epoch
        );

    if (measurement != NULL) {

        measurement->candidate_commit_succeeded =
            commit_result == 0;
    }

    if (commit_result != 0) {

        callbacks->rollback_candidate(callbacks->context);

        if (measurement != NULL) {

            ++measurement->rollback_callbacks_invoked;

            measurement->discarded_reconstructed_epochs =
                measurement->reconstructed_epochs;
        }

        state->recovery_in_progress = false;
        return IV_A_RECOVERY_COMMIT_FAILED;
    }

    state->current_epoch = target_epoch;
    state->target_epoch = target_epoch;
    state->recovery_in_progress = false;

    if (measurement != NULL) {

        measurement->committed_epochs =
            measurement->reconstructed_epochs;
    }

    return IV_A_RECOVERY_SUCCESS;
}


/*
 * Preserve the original recovery execution interface.
 */
iv_a_recovery_result_t iv_a_recovery_execute(
    iv_a_recovery_state_t *state,
    uint64_t target_epoch,
    uint32_t maximum_recovery_depth,
    const iv_a_recovery_callbacks_t *callbacks)
{
    return iv_a_recovery_execute_measured(
        state,
        target_epoch,
        maximum_recovery_depth,
        callbacks,
        NULL
    );
}
