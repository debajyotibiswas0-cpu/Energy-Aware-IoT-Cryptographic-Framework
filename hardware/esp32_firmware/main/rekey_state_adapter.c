#include "rekey_state_adapter.h"

#include <string.h>

#include "mbedtls/platform_util.h"

static int prepare_candidate(
    void *context,
    const uint8_t new_seed[IV_A_REKEY_TRANSACTION_SEED_SIZE])
{
    iv_a_rekey_state_adapter_t *adapter =
        (iv_a_rekey_state_adapter_t *)context;

    if (adapter == NULL || new_seed == NULL ||
        adapter->active_state == NULL ||
        adapter->candidate_prepared) {
        return -1;
    }

    /*
     * IV-E replacement candidates bootstrap at epoch zero without
     * whitening, matching the Python implementation. The active
     * runtime policy is applied on the subsequent epoch transition.
     */
    if (iv_a_operational_state_initialize(
            &adapter->candidate_state,
            new_seed,
            adapter->t_sess,
            adapter->device_id,
            adapter->center_id,
            0.0f) != 0) {
        return -1;
    }

    adapter->candidate_prepared =
        adapter->candidate_state.initialized;

    return adapter->candidate_prepared ? 0 : -1;
}

static int commit_candidate(void *context)
{
    iv_a_rekey_state_adapter_t *adapter =
        (iv_a_rekey_state_adapter_t *)context;

    if (adapter == NULL || adapter->active_state == NULL ||
        !adapter->candidate_prepared ||
        !adapter->candidate_state.initialized) {
        return -1;
    }

    /* Candidate is complete; replace active state after durable acceptance. */
    iv_a_operational_state_clear(adapter->active_state);
    *adapter->active_state = adapter->candidate_state;

    mbedtls_platform_zeroize(
        &adapter->candidate_state,
        sizeof(adapter->candidate_state));

    adapter->candidate_prepared = false;
    return 0;
}

static void rollback_candidate(void *context)
{
    iv_a_rekey_state_adapter_t *adapter =
        (iv_a_rekey_state_adapter_t *)context;

    if (adapter == NULL) {
        return;
    }

    iv_a_operational_state_clear(&adapter->candidate_state);
    adapter->candidate_prepared = false;
}

int iv_a_rekey_state_adapter_init(
    iv_a_rekey_state_adapter_t *adapter,
    iv_a_operational_state_t *active_state,
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    float whitening_probability)
{
    size_t device_len;
    size_t center_len;

    if (adapter == NULL || active_state == NULL ||
        !active_state->initialized || t_sess == NULL ||
        device_id == NULL || center_id == NULL ||
        (whitening_probability != 0.0f &&
         whitening_probability != 0.5f &&
         whitening_probability != 1.0f)) {
        return -1;
    }

    device_len = strlen(device_id);
    center_len = strlen(center_id);

    if (device_len == 0U || device_len > 64U ||
        center_len == 0U || center_len > 64U) {
        return -1;
    }

    memset(adapter, 0, sizeof(*adapter));

    adapter->active_state = active_state;
    memcpy(adapter->t_sess, t_sess, 32U);
    memcpy(adapter->device_id, device_id, device_len);
    adapter->device_id[device_len] = '\0';
    memcpy(adapter->center_id, center_id, center_len);
    adapter->center_id[center_len] = '\0';
    adapter->whitening_probability = whitening_probability;

    return 0;
}

void iv_a_rekey_state_adapter_get_callbacks(
    iv_a_rekey_state_adapter_t *adapter,
    iv_a_rekey_transaction_callbacks_t *callbacks)
{
    if (adapter == NULL || callbacks == NULL) {
        return;
    }

    callbacks->context = adapter;
    callbacks->prepare_candidate = prepare_candidate;
    callbacks->commit_candidate = commit_candidate;
    callbacks->rollback_candidate = rollback_candidate;
}

void iv_a_rekey_state_adapter_clear(
    iv_a_rekey_state_adapter_t *adapter)
{
    if (adapter == NULL) {
        return;
    }

    iv_a_operational_state_clear(&adapter->candidate_state);
    mbedtls_platform_zeroize(adapter, sizeof(*adapter));
}
