#ifndef IV_A_INITIALIZATION_H
#define IV_A_INITIALIZATION_H

#include <stdint.h>
#include "esp_err.h"

esp_err_t iv_a_initialize(uint64_t *boot_counter);
esp_err_t iv_a_advance_counter(const char *name, uint64_t *value);

esp_err_t iv_a_reserve_tx_sequence_block(
    uint64_t *first_sequence,
    uint64_t *exclusive_limit
);


/* Persistent retry state for an unacknowledged M_reg. */
#define IV_A_PENDING_REG_VERSION 1U
#define IV_A_PENDING_REG_NONCE_SIZE 12U
#define IV_A_PENDING_REG_CIPHERTEXT_MAX 272U

typedef struct {
    uint32_t version;
    uint64_t device_counter;
    uint8_t nonce[IV_A_PENDING_REG_NONCE_SIZE];
    uint16_t ciphertext_length;
    uint8_t ciphertext[IV_A_PENDING_REG_CIPHERTEXT_MAX];
} iv_a_pending_registration_t;

esp_err_t iv_a_save_pending_registration(
    const iv_a_pending_registration_t *pending
);

esp_err_t iv_a_load_pending_registration(
    iv_a_pending_registration_t *pending
);

esp_err_t iv_a_clear_pending_registration(void);
esp_err_t iv_a_complete_pending_registration(uint64_t *session_counter);
esp_err_t iv_a_load_session_due(uint64_t *session_counter);
esp_err_t iv_a_clear_session_due(void);


/*
 * IV-A Subsection A: persistent exact M_req retry state.
 *
 * The private X25519 key is stored only as AEAD ciphertext.
 * The storage nonce is independent of the protocol device nonce.
 */
#define IV_A_PENDING_SESSION_VERSION 1U
#define IV_A_PENDING_SESSION_NONCE_SIZE 12U
#define IV_A_PENDING_SESSION_KEY_SIZE 32U
#define IV_A_PENDING_SESSION_CIPHERTEXT_MAX 128U
#define IV_A_PENDING_SESSION_REQUEST_MAX 160U

typedef struct {
    uint32_t version;
    uint64_t device_session_counter;
    uint8_t device_nonce[IV_A_PENDING_SESSION_NONCE_SIZE];
    uint8_t device_public_key[IV_A_PENDING_SESSION_KEY_SIZE];

    uint8_t storage_nonce[IV_A_PENDING_SESSION_NONCE_SIZE];
    uint16_t private_key_ciphertext_length;
    uint8_t private_key_ciphertext[IV_A_PENDING_SESSION_CIPHERTEXT_MAX];

    uint16_t request_ciphertext_length;
    uint8_t request_ciphertext[IV_A_PENDING_SESSION_REQUEST_MAX];
} iv_a_pending_session_t;

/*
 * Atomically persist pending_sess, set session_due and sess_ctr,
 * and erase pending_reg. The caller invokes this only after M_ack
 * has been authenticated and M_req has been constructed.
 */
esp_err_t iv_a_commit_pending_session(
    const iv_a_pending_session_t *pending
);

esp_err_t iv_a_load_pending_session(
    iv_a_pending_session_t *pending
);

/*
 * Atomically persist authenticated bootstrap outputs and erase
 * pending_sess/session_due. The stored outputs are available after reboot.
 */
#define IV_A_BOOTSTRAP_VERSION 1U
#define IV_A_BOOTSTRAP_ENVELOPE_VERSION 2U
#define IV_A_BOOTSTRAP_NONCE_SIZE 12U
#define IV_A_BOOTSTRAP_TAG_SIZE 16U
#define IV_A_BOOTSTRAP_CIPHERTEXT_SIZE \
    (sizeof(iv_a_bootstrap_record_t) + IV_A_BOOTSTRAP_TAG_SIZE)

typedef struct {
    uint32_t version;
    uint64_t device_session_counter;
    uint64_t center_session_counter;
    uint8_t bootstrap_seed[32];
    uint8_t session_binding_token[32];
    uint8_t transcript_hash[32];
} iv_a_bootstrap_record_t;

typedef struct {
    uint32_t version;
    uint64_t device_session_counter;
    uint8_t nonce[IV_A_BOOTSTRAP_NONCE_SIZE];
    uint16_t ciphertext_length;
    uint8_t ciphertext[IV_A_BOOTSTRAP_CIPHERTEXT_SIZE];
} iv_a_bootstrap_envelope_t;

esp_err_t iv_a_commit_bootstrap(
    const iv_a_bootstrap_record_t *record,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id
);

esp_err_t iv_a_load_bootstrap(
    iv_a_bootstrap_record_t *record,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id
);

/*
 * Resume interrupted authenticated bootstrap cleanup.
 *
 * ESP_OK: cleanup completed.
 * ESP_ERR_NVS_NOT_FOUND: no replacement bootstrap is ready.
 * Other errors: recovery must fail closed.
 *
 * Does not activate operational session state.
 */
esp_err_t iv_a_resume_bootstrap_cleanup(
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id);





/* IV-A: persistent device initialization and session counters. */
esp_err_t iv_a_advance_init_counter(uint64_t *counter);
esp_err_t iv_a_advance_session_counter(uint64_t *counter);


/* IV-E: durable partial-rekey transaction journal. */
#define IV_A_PENDING_REKEY_VERSION 3U
#define IV_A_PENDING_REKEY_REQUEST_MAX 224U
#define IV_A_PENDING_REKEY_RESPONSE_MAX 224U
#define IV_A_PENDING_REKEY_DEVICE_ID_MAX 64U

#define IV_A_PENDING_REKEY_PHASE_REQUEST_PENDING 1U
#define IV_A_PENDING_REKEY_PHASE_RESPONSE_AUTHENTICATED 2U

typedef struct {
    uint32_t version;
    uint64_t device_counter;
    uint64_t minimum_coordinator_counter;
    uint8_t nonce_device[12];
    uint8_t session_binding_hash[32];
    char device_id[IV_A_PENDING_REKEY_DEVICE_ID_MAX + 1U];

    /* Whitening configuration bound to this rekey transaction. */
    float whitening_probability;

    uint16_t request_length;
    uint8_t request[IV_A_PENDING_REKEY_REQUEST_MAX];

    uint8_t phase;
    uint64_t accepted_coordinator_counter;
    uint16_t response_length;
    uint8_t response[IV_A_PENDING_REKEY_RESPONSE_MAX];
} iv_a_pending_rekey_t;

esp_err_t iv_a_save_pending_rekey(
    const iv_a_pending_rekey_t *pending);

esp_err_t iv_a_load_pending_rekey(
    iv_a_pending_rekey_t *pending);

/*
 * Update only the response and phase of an existing pending transaction.
 * The original request identity and bytes must remain unchanged.
 */
esp_err_t iv_a_update_pending_rekey_response(
    const iv_a_pending_rekey_t *pending);

esp_err_t iv_a_clear_pending_rekey(void);


/* IV-E encrypted partial-rekey operational checkpoint. */
#define IV_A_PARTIAL_REKEY_CHECKPOINT_VERSION 2U
#define IV_A_PARTIAL_REKEY_CHECKPOINT_NONCE_SIZE 12U
#define IV_A_PARTIAL_REKEY_CHECKPOINT_TAG_SIZE 16U
#define IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX 64U

typedef struct {
    uint32_t version;
    uint64_t device_counter;
    uint64_t accepted_coordinator_counter;
    uint8_t replacement_seed[32];
    uint8_t session_binding_token[32];
    char device_id[IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U];
    char center_id[IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U];
    uint8_t transaction_fingerprint[32];

    /* Whitening configuration associated with the replacement state. */
    float whitening_probability;
} iv_a_partial_rekey_checkpoint_t;

#define IV_A_PARTIAL_REKEY_CHECKPOINT_CIPHERTEXT_MAX \
    (sizeof(iv_a_partial_rekey_checkpoint_t) + \
     IV_A_PARTIAL_REKEY_CHECKPOINT_TAG_SIZE)

#define IV_A_PARTIAL_REKEY_CHECKPOINT_ENVELOPE_VERSION 3U

typedef struct {
    uint32_t version;
    uint64_t device_counter;
    uint64_t accepted_coordinator_counter;
    char device_id[IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U];
    char center_id[IV_A_PARTIAL_REKEY_CHECKPOINT_ID_MAX + 1U];
    uint8_t transaction_fingerprint[32];
    uint8_t nonce[IV_A_PARTIAL_REKEY_CHECKPOINT_NONCE_SIZE];
    uint16_t ciphertext_length;
    uint8_t ciphertext[IV_A_PARTIAL_REKEY_CHECKPOINT_CIPHERTEXT_MAX];
} iv_a_partial_rekey_checkpoint_envelope_t;

esp_err_t iv_a_save_partial_rekey_checkpoint(
    const iv_a_pending_rekey_t *pending,
    const uint8_t replacement_seed[32],
    const uint8_t t_sess[32],
    const uint8_t master_key[32],
    const char *center_id);

esp_err_t iv_a_load_partial_rekey_checkpoint(
    const iv_a_pending_rekey_t *pending,
    iv_a_partial_rekey_checkpoint_t *checkpoint,
    const uint8_t master_key[32],
    const char *center_id,
    uint8_t *matched_slot);

esp_err_t iv_a_activate_partial_rekey_checkpoint(
    const iv_a_pending_rekey_t *pending,
    const uint8_t master_key[32],
    const char *center_id);

/* Load only the durably activated checkpoint after reboot. */
esp_err_t iv_a_load_active_partial_rekey_checkpoint(
    iv_a_partial_rekey_checkpoint_t *checkpoint,
    const uint8_t master_key[32],
    const char *device_id,
    const char *center_id,
    uint8_t *matched_slot);

esp_err_t iv_a_clear_partial_rekey_checkpoint(void);


#endif
