#include "rekey_transaction.h"

#include <string.h>

#include "initialization.h"
#include "esp_err.h"
#include "nvs.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define IV_A_REKEY_ERR_FAIL_CLOSED (-3)
#define IV_A_REKEY_ERR_PENDING_EXISTS (-4)

static bool iv_a_rekey_whitening_probability_valid(float probability)
{
    return probability == 0.0f ||
           probability == 0.5f ||
           probability == 1.0f;
}

static int calculate_session_binding_hash(
    const uint8_t t_sess[32],
    uint8_t output[32])
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (t_sess == NULL || output == NULL || md == NULL) {
        return -1;
    }

    return mbedtls_md(md, t_sess, 32U, output) == 0 ? 0 : -1;
}

static void clear_transaction(iv_a_rekey_transaction_t *transaction)
{
    if (transaction == NULL) {
        return;
    }

    iv_a_rekey_clear_protocol_keys(&transaction->protocol_keys);
    mbedtls_platform_zeroize(transaction, sizeof(*transaction));
}

void iv_a_rekey_transaction_abort(
    iv_a_rekey_transaction_t *transaction)
{
    clear_transaction(transaction);
}

int iv_a_rekey_transaction_begin(
    iv_a_rekey_transaction_t *transaction,
    const uint8_t k_rekey[32],
    const uint8_t t_sess[32],
    const char *device_id,
    float whitening_probability,
    uint8_t *request,
    size_t request_capacity,
    size_t *request_length)
{
    uint64_t device_counter = 0U;
    uint64_t coordinator_counter = 0U;
    size_t id_length;
    int result;
    iv_a_pending_rekey_t existing_pending;
    iv_a_pending_rekey_t pending;
    uint8_t session_hash[32] = {0};

    memset(&existing_pending, 0, sizeof(existing_pending));
    memset(&pending, 0, sizeof(pending));

    if (transaction == NULL || k_rekey == NULL || t_sess == NULL ||
        device_id == NULL || request == NULL || request_length == NULL ||
        !iv_a_rekey_whitening_probability_valid(whitening_probability)) {
        return -1;
    }

    id_length = strlen(device_id);
    if (id_length == 0U || id_length > 64U) {
        return -1;
    }

    *request_length = 0U;
    clear_transaction(transaction);

    /*
     * An existing pending request must be restored, not replaced.
     * In particular, do not reserve another device counter here.
     */
    esp_err_t pending_err = iv_a_load_pending_rekey(&existing_pending);

    if (pending_err == ESP_OK) {
        mbedtls_platform_zeroize(&existing_pending,
                                 sizeof(existing_pending));
        return IV_A_REKEY_ERR_PENDING_EXISTS;
    }

    if (pending_err != ESP_ERR_NVS_NOT_FOUND) {
        mbedtls_platform_zeroize(&existing_pending,
                                 sizeof(existing_pending));
        return (int)pending_err;
    }

    mbedtls_platform_zeroize(&existing_pending,
                             sizeof(existing_pending));

    result = iv_a_rekey_load_persistent_counters(
        &device_counter, &coordinator_counter);
    if (result != 0) {
        return result;
    }

    /* Reserve before constructing the request; never reuse this counter. */
    result = iv_a_rekey_reserve_device_counter(&device_counter);
    if (result != 0) {
        return result;
    }

    memcpy(transaction->t_sess, t_sess, sizeof(transaction->t_sess));
    memcpy(transaction->device_id, device_id, id_length + 1U);
    transaction->device_counter = device_counter;
    transaction->minimum_coordinator_counter = coordinator_counter;
    transaction->whitening_probability = whitening_probability;

    result = iv_a_rekey_derive_protocol_keys(
        k_rekey, t_sess, &transaction->protocol_keys);
    if (result != 0) {
        clear_transaction(transaction);
        return result;
    }

    result = iv_a_rekey_derive_nonce(
        transaction->protocol_keys.mac_key,
        t_sess,
        transaction->device_id,
        device_counter,
        IV_A_REKEY_MESSAGE_REQUEST,
        transaction->nonce_device);
    if (result != 0) {
        clear_transaction(transaction);
        return result;
    }

    result = iv_a_rekey_build_request(
        &transaction->protocol_keys,
        t_sess,
        transaction->device_id,
        device_counter,
        transaction->nonce_device,
        request,
        request_capacity,
        request_length);
    if (result != 0) {
        clear_transaction(transaction);
        return result;
    }

    if (*request_length == 0U ||
        *request_length > IV_A_PENDING_REKEY_REQUEST_MAX) {
        clear_transaction(transaction);
        return -1;
    }

    pending.version = IV_A_PENDING_REKEY_VERSION;
    pending.phase = IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING;
    pending.device_counter = device_counter;
    pending.minimum_coordinator_counter = coordinator_counter;
    pending.whitening_probability = whitening_probability;
    memcpy(pending.nonce_device, transaction->nonce_device,
           sizeof(pending.nonce_device));

    if (calculate_session_binding_hash(t_sess, session_hash) != 0) {
        clear_transaction(transaction);
        mbedtls_platform_zeroize(&pending, sizeof(pending));
        return -1;
    }

    memcpy(pending.session_binding_hash, session_hash,
           sizeof(pending.session_binding_hash));
    memcpy(pending.device_id, device_id, id_length + 1U);
    pending.request_length = (uint16_t)*request_length;
    memcpy(pending.request, request, *request_length);

    esp_err_t save_err = iv_a_save_pending_rekey(&pending);
    if (save_err != ESP_OK) {
        clear_transaction(transaction);
        mbedtls_platform_zeroize(&pending, sizeof(pending));
        mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
        return (int)save_err;
    }

    transaction->request_length = (uint16_t)*request_length;
    memcpy(transaction->request, request, *request_length);
    transaction->journal_phase =
        IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING;
    transaction->accepted_coordinator_counter = 0U;
    transaction->response_length = 0U;
    transaction->active = true;

    mbedtls_platform_zeroize(&pending, sizeof(pending));
    mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
    return 0;
}

/*
 * Restore an existing transaction without reserving another counter.
 * The saved request is independently reconstructed and compared byte-for-byte.
 */
int iv_a_rekey_transaction_restore(
    iv_a_rekey_transaction_t *transaction,
    const uint8_t k_rekey[32],
    const uint8_t t_sess[32],
    const char *device_id)
{
    iv_a_pending_rekey_t pending;
    uint8_t session_hash[32] = {0};
    uint8_t reconstructed[IV_A_PENDING_REKEY_REQUEST_MAX] = {0};
    size_t reconstructed_length = 0U;
    size_t id_length;
    uint64_t stored_device_counter = 0U;
    uint64_t stored_coordinator_counter = 0U;
    uint64_t authenticated_coordinator_counter = 0U;
    uint8_t nonce_coordinator[IV_A_REKEY_NONCE_SIZE] = {0};
    int result = -1;

    memset(&pending, 0, sizeof(pending));

    if (transaction == NULL || k_rekey == NULL ||
        t_sess == NULL || device_id == NULL) {
        return -1;
    }

    id_length = strlen(device_id);
    if (id_length == 0U ||
        id_length > IV_A_PENDING_REKEY_DEVICE_ID_MAX) {
        return -1;
    }

    clear_transaction(transaction);

    esp_err_t load_err = iv_a_load_pending_rekey(&pending);
    if (load_err != ESP_OK) {
        return (int)load_err;
    }

    if (pending.version != IV_A_PENDING_REKEY_VERSION ||
        strcmp(pending.device_id, device_id) != 0 ||
        pending.request_length == 0U ||
        pending.request_length > IV_A_PENDING_REKEY_REQUEST_MAX) {
        goto cleanup;
    }

    if (calculate_session_binding_hash(t_sess, session_hash) != 0 ||
        memcmp(session_hash, pending.session_binding_hash,
               sizeof(session_hash)) != 0) {
        goto cleanup;
    }

    /*
     * The device counter must identify this exact pending request.
     * The coordinator counter may be at its original value, or may
     * already have advanced for this exact authenticated response.
     */
    if (iv_a_rekey_load_persistent_counters(
            &stored_device_counter,
            &stored_coordinator_counter) != 0 ||
        stored_device_counter != pending.device_counter) {
        goto cleanup;
    }

    if (pending.phase == IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {
        if (pending.response_length != 0U ||
            pending.accepted_coordinator_counter != 0U ||
            stored_coordinator_counter !=
                pending.minimum_coordinator_counter) {
            goto cleanup;
        }
    } else if (pending.phase ==
               IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
        if (pending.response_length == 0U ||
            pending.response_length >
                IV_A_PENDING_REKEY_RESPONSE_MAX ||
            pending.accepted_coordinator_counter <=
                pending.minimum_coordinator_counter ||
            (stored_coordinator_counter !=
                 pending.minimum_coordinator_counter &&
             stored_coordinator_counter !=
                 pending.accepted_coordinator_counter)) {
            goto cleanup;
        }
    } else {
        goto cleanup;
    }

    if (iv_a_rekey_derive_protocol_keys(
            k_rekey, t_sess, &transaction->protocol_keys) != 0) {
        goto cleanup;
    }

    /*
     * Reconstruct the expected authenticated request. This verifies that
     * the stored nonce, counter, device identity and request bytes agree
     * with the current K_m_i and T_sess.
     */
    if (iv_a_rekey_build_request(
            &transaction->protocol_keys,
            t_sess,
            device_id,
            pending.device_counter,
            pending.nonce_device,
            reconstructed,
            sizeof(reconstructed),
            &reconstructed_length) != 0 ||
        reconstructed_length != pending.request_length ||
        memcmp(reconstructed, pending.request,
               pending.request_length) != 0) {
        goto cleanup;
    }

    /*
     * A response already journaled as authenticated must be authenticated
     * again before it is trusted during restoration.
     */
    if (pending.phase ==
        IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
        if (iv_a_rekey_accept_response(
                &transaction->protocol_keys,
                t_sess,
                device_id,
                pending.device_counter,
                pending.minimum_coordinator_counter,
                pending.nonce_device,
                pending.response,
                pending.response_length,
                &authenticated_coordinator_counter,
                nonce_coordinator) != 0 ||
            authenticated_coordinator_counter !=
                pending.accepted_coordinator_counter) {
            goto cleanup;
        }
    }

    memcpy(transaction->t_sess, t_sess, sizeof(transaction->t_sess));
    memcpy(transaction->nonce_device, pending.nonce_device,
           sizeof(transaction->nonce_device));
    memcpy(transaction->device_id, device_id, id_length + 1U);
    if (!iv_a_rekey_whitening_probability_valid(
            pending.whitening_probability)) {
        goto cleanup;
    }
    transaction->whitening_probability = pending.whitening_probability;
    transaction->device_counter = pending.device_counter;
    transaction->minimum_coordinator_counter =
        pending.minimum_coordinator_counter;
    transaction->request_length = pending.request_length;
    memcpy(transaction->request, pending.request,
           pending.request_length);
    transaction->journal_phase = pending.phase;
    transaction->accepted_coordinator_counter =
        pending.accepted_coordinator_counter;
    transaction->response_length = pending.response_length;
    if (pending.response_length != 0U) {
        memcpy(transaction->response, pending.response,
               pending.response_length);
    }
    transaction->active = true;

    result = 0;

cleanup:
    if (result != 0) {
        clear_transaction(transaction);
    }

    mbedtls_platform_zeroize(&pending, sizeof(pending));
    mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
    mbedtls_platform_zeroize(reconstructed, sizeof(reconstructed));
    mbedtls_platform_zeroize(nonce_coordinator, sizeof(nonce_coordinator));
    authenticated_coordinator_counter = 0U;
    return result;
}

int iv_a_rekey_transaction_finish(
    iv_a_rekey_transaction_t *transaction,
    const uint8_t k_rekey[32],
    const uint8_t checkpoint_master_key[32],
    const char *center_id,
    const uint8_t *response,
    size_t response_length,
    const iv_a_rekey_transaction_callbacks_t *callbacks)
{
    uint8_t nonce_coordinator[IV_A_REKEY_NONCE_SIZE] = {0};
    uint8_t new_seed[IV_A_REKEY_TRANSACTION_SEED_SIZE] = {0};
    uint8_t session_hash[32] = {0};
    uint64_t accepted_coordinator_counter = 0U;
    uint64_t stored_device_counter = 0U;
    uint64_t stored_coordinator_counter = 0U;
    const uint8_t *effective_response = NULL;
    size_t effective_response_length = 0U;
    iv_a_pending_rekey_t pending = {0};
    iv_a_partial_rekey_checkpoint_t checkpoint = {0};
    int result = -1;
    bool candidate_prepared = false;
    bool coordinator_counter_persistence_attempted = false;

    if (transaction == NULL || !transaction->active ||
        k_rekey == NULL || checkpoint_master_key == NULL ||
        center_id == NULL || center_id[0] == '\0' ||
        strlen(center_id) > IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX ||
        callbacks == NULL ||
        callbacks->prepare_candidate == NULL ||
        callbacks->commit_candidate == NULL ||
        callbacks->rollback_candidate == NULL) {
        return -1;
    }

    /*
     * A restored authenticated transaction uses only its journaled response.
     * A caller-supplied retry response, when present, must be byte-identical.
     */
    if (transaction->journal_phase ==
        IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
        if (transaction->response_length == 0U ||
            transaction->response_length >
                IV_A_PENDING_REKEY_RESPONSE_MAX ||
            (response != NULL &&
             (response_length != transaction->response_length ||
              memcmp(response, transaction->response,
                     transaction->response_length) != 0))) {
            result = IV_A_REKEY_ERR_FAIL_CLOSED;
            goto cleanup;
        }
        effective_response = transaction->response;
        effective_response_length = transaction->response_length;
    } else if (transaction->journal_phase ==
                   IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {
        if (response == NULL || response_length == 0U ||
            response_length > IV_A_PENDING_REKEY_RESPONSE_MAX) {
            result = -1;
            goto cleanup;
        }
        effective_response = response;
        effective_response_length = response_length;
    } else {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    result = iv_a_rekey_accept_response(
        &transaction->protocol_keys,
        transaction->t_sess,
        transaction->device_id,
        transaction->device_counter,
        transaction->minimum_coordinator_counter,
        transaction->nonce_device,
        effective_response,
        effective_response_length,
        &accepted_coordinator_counter,
        nonce_coordinator);
    if (result != 0) {
        goto cleanup;
    }

    result = iv_a_rekey_derive_seed(
        k_rekey,
        transaction->nonce_device,
        nonce_coordinator,
        transaction->device_counter,
        accepted_coordinator_counter,
        transaction->t_sess,
        new_seed);
    if (result != 0) {
        goto cleanup;
    }

    /*
     * Recover the exact request journal and bind the authenticated response
     * to its immutable request, session, identity and counters.
     */
    esp_err_t journal_err = iv_a_load_pending_rekey(&pending);
    if (journal_err != ESP_OK ||
        pending.device_counter != transaction->device_counter ||
        pending.minimum_coordinator_counter !=
            transaction->minimum_coordinator_counter ||
        pending.whitening_probability !=
            transaction->whitening_probability ||
        strcmp(pending.device_id, transaction->device_id) != 0 ||
        pending.request_length != transaction->request_length ||
        pending.request_length == 0U ||
        memcmp(pending.request, transaction->request,
               transaction->request_length) != 0 ||
        memcmp(pending.nonce_device, transaction->nonce_device,
               sizeof(transaction->nonce_device)) != 0 ||
        calculate_session_binding_hash(
            transaction->t_sess, session_hash) != 0 ||
        memcmp(session_hash, pending.session_binding_hash,
               sizeof(session_hash)) != 0) {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    if (pending.phase ==
        IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED) {
        if (pending.accepted_coordinator_counter !=
                accepted_coordinator_counter ||
            pending.response_length != effective_response_length ||
            memcmp(pending.response, effective_response,
                   effective_response_length) != 0) {
            result = IV_A_REKEY_ERR_FAIL_CLOSED;
            goto cleanup;
        }
    } else if (pending.phase ==
               IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING) {
        if (pending.response_length != 0U ||
            pending.accepted_coordinator_counter != 0U) {
            result = IV_A_REKEY_ERR_FAIL_CLOSED;
            goto cleanup;
        }

        pending.phase =
            IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED;
        pending.accepted_coordinator_counter =
            accepted_coordinator_counter;
        pending.response_length = (uint16_t)effective_response_length;
        memcpy(pending.response, effective_response,
               effective_response_length);

        journal_err = iv_a_update_pending_rekey_response(&pending);
        if (journal_err != ESP_OK) {
            result = IV_A_REKEY_ERR_FAIL_CLOSED;
            goto cleanup;
        }
    } else {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    transaction->journal_phase =
        IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED;
    transaction->accepted_coordinator_counter =
        accepted_coordinator_counter;
    transaction->response_length = (uint16_t)effective_response_length;
    memcpy(transaction->response, effective_response,
           effective_response_length);

    /*
     * Candidate preparation is staging only. The old active state remains
     * untouched until the durable replacement checkpoint and counter exist.
     */
    result = callbacks->prepare_candidate(callbacks->context, new_seed);
    if (result != 0) {
        goto cleanup;
    }
    candidate_prepared = true;

    /*
     * Persist the replacement seed before advancing the coordinator
     * high-water mark. An existing checkpoint is accepted only if it
     * authenticates and contains this exact transaction's replacement.
     */
    uint8_t matched_checkpoint_slot = 0U;
    esp_err_t checkpoint_err = iv_a_save_partial_rekey_checkpoint(
        &pending, new_seed, transaction->t_sess,
        checkpoint_master_key, center_id);

    if (checkpoint_err != ESP_OK) {
        checkpoint_err = iv_a_load_partial_rekey_checkpoint(
            &pending, &checkpoint, checkpoint_master_key, center_id,
            &matched_checkpoint_slot);

        if (checkpoint_err != ESP_OK ||
            memcmp(checkpoint.replacement_seed, new_seed, 32U) != 0 ||
            memcmp(checkpoint.session_binding_token,
                   transaction->t_sess, 32U) != 0 ||
            checkpoint.device_counter != transaction->device_counter ||
            checkpoint.accepted_coordinator_counter !=
                accepted_coordinator_counter ||
            strcmp(checkpoint.device_id, transaction->device_id) != 0 ||
            strcmp(checkpoint.center_id, center_id) != 0) {
            result = IV_A_REKEY_ERR_FAIL_CLOSED;
            goto cleanup;
        }
    }

    /*
     * Re-read persistent high-water marks. This makes an identical retry
     * safe if the counter was committed before a previous interruption.
     */
    result = iv_a_rekey_load_persistent_counters(
        &stored_device_counter, &stored_coordinator_counter);
    if (result != 0 ||
        stored_device_counter != transaction->device_counter) {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    if (stored_coordinator_counter ==
        transaction->minimum_coordinator_counter) {
        coordinator_counter_persistence_attempted = true;
        result = iv_a_rekey_accept_coordinator_counter(
            accepted_coordinator_counter);
        if (result != 0) {
            result = IV_A_REKEY_ERR_FAIL_CLOSED;
            goto cleanup;
        }
    } else if (stored_coordinator_counter ==
               accepted_coordinator_counter) {
        /* The same authenticated response was already durably accepted. */
    } else {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    /*
     * Activate the authenticated replacement checkpoint only after the
     * coordinator high-water mark is durable. This makes the selected
     * persistent operational state agree with the accepted transaction.
     */
    if (iv_a_activate_partial_rekey_checkpoint(
            &pending, checkpoint_master_key, center_id) != ESP_OK) {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    result = callbacks->commit_candidate(callbacks->context);
    if (result != 0) {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }
    candidate_prepared = false;

    /*
     * Keep the encrypted replacement checkpoint as durable recovery
     * material for the current authenticated session. The committed
     * replacement seed becomes the active operational seed, while the
     * session-binding token remains unchanged during partial rekeying.
     *
     * If DRBG state cannot be reproduced after reboot, the affected
     * session is invalidated and fresh authenticated IV-A session
     * establishment is required. That new session uses a fresh
     * session-binding token and bootstrap seed; its bootstrap commit
     * removes the previous session's checkpoint.
     *
     * Only the completed IV-E transaction journal is removed here.
     */
    if (iv_a_clear_pending_rekey() != ESP_OK) {
        result = IV_A_REKEY_ERR_FAIL_CLOSED;
        goto cleanup;
    }

    result = 0;

cleanup:
    if (candidate_prepared) {
        callbacks->rollback_candidate(callbacks->context);
    }

    mbedtls_platform_zeroize(nonce_coordinator, sizeof(nonce_coordinator));
    mbedtls_platform_zeroize(new_seed, sizeof(new_seed));
    mbedtls_platform_zeroize(session_hash, sizeof(session_hash));
    mbedtls_platform_zeroize(&pending, sizeof(pending));
    mbedtls_platform_zeroize(&checkpoint, sizeof(checkpoint));
    clear_transaction(transaction);

    if (coordinator_counter_persistence_attempted && result != 0) {
        return IV_A_REKEY_ERR_FAIL_CLOSED;
    }

    return result;
}
