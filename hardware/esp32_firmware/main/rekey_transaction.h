#ifndef IV_A_REKEY_TRANSACTION_H
#define IV_A_REKEY_TRANSACTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rekey.h"
#include "rekey_protocol.h"
#include "initialization.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IV_A_REKEY_TRANSACTION_SEED_SIZE 32U

typedef struct {
    iv_a_rekey_keys_t protocol_keys;
    uint8_t t_sess[32];
    uint8_t nonce_device[IV_A_REKEY_NONCE_SIZE];
    char device_id[65];
    uint64_t device_counter;
    uint64_t minimum_coordinator_counter;
    float whitening_probability;
    uint16_t request_length;
    uint8_t request[IV_A_PENDING_REKEY_REQUEST_MAX];
    uint8_t journal_phase;
    uint64_t accepted_coordinator_counter;
    uint16_t response_length;
    uint8_t response[IV_A_PENDING_REKEY_RESPONSE_MAX];
    bool active;
} iv_a_rekey_transaction_t;

/*
 * prepare_candidate():
 *   Construct the new operational state in separate staging memory.
 *   Do not replace the active operational state here.
 *
 * commit_candidate():
 *   Activate the prepared state and retire the old operational state.
 *
 * rollback_candidate():
 *   Discard staged state after a preparation or commit failure.
 */
typedef struct {
    void *context;
    int (*prepare_candidate)(
        void *context,
        const uint8_t new_seed[IV_A_REKEY_TRANSACTION_SEED_SIZE]);
    int (*commit_candidate)(void *context);
    void (*rollback_candidate)(void *context);
} iv_a_rekey_transaction_callbacks_t;

/*
 * Begin a transaction:
 *   - reserve a persistent device counter;
 *   - load the current coordinator counter;
 *   - derive the device nonce;
 *   - construct the authenticated request.
 *
 * The reserved device counter is never reused, even if the exchange fails.
 */
int iv_a_rekey_transaction_begin(
    iv_a_rekey_transaction_t *transaction,
    const uint8_t k_rekey[32],
    const uint8_t t_sess[32],
    const char *device_id,
    float whitening_probability,
    uint8_t *request,
    size_t request_capacity,
    size_t *request_length);

/*
 * Finish a transaction:
 *   - authenticate and decode the coordinator response;
 *   - derive the replacement seed;
 *   - prepare the candidate operational state;
 *   - persist the authenticated coordinator counter;
 *   - commit the prepared state.
 *
 * A failure after coordinator-counter persistence is fail-closed:
 * the caller must not continue using the old operational state as
 * though the rekey had succeeded.
 */
/*
 * Restore the exact pending request from NVS.
 * This function never reserves a new device counter.
 * k_rekey is the independently derived IV-A K_m_i value.
 */
int iv_a_rekey_transaction_restore(
    iv_a_rekey_transaction_t *transaction,
    const uint8_t k_rekey[32],
    const uint8_t t_sess[32],
    const char *device_id);

/*
 * Finish an authenticated transaction and commit its candidate state.
 */
int iv_a_rekey_transaction_finish(
    iv_a_rekey_transaction_t *transaction,
    const uint8_t k_rekey[32],
    const uint8_t checkpoint_master_key[32],
    const char *center_id,
    const uint8_t *response,
    size_t response_length,
    const iv_a_rekey_transaction_callbacks_t *callbacks);

void iv_a_rekey_transaction_abort(
    iv_a_rekey_transaction_t *transaction);

#ifdef __cplusplus
}
#endif

#endif
