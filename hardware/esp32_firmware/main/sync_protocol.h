#ifndef IV_A_SYNC_PROTOCOL_H
#define IV_A_SYNC_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_SYNC_NONCE_SIZE 16U
#define IV_A_SYNC_TAG_SIZE 32U
#define IV_A_SYNC_MAX_DEPTH 10U
#define IV_A_SYNC_DEVICE_ID_MAX 64U
#define IV_A_SYNC_REQUEST_MAX_SIZE 163U
#define IV_A_SYNC_RESPONSE_MAX_SIZE 98U

#define IV_A_SYNC_MAX_RECOVERY_ATTEMPTS 5U
#define IV_A_SYNC_MAX_PARTIAL_REKEYS 1U

typedef struct {
    uint8_t device_id[IV_A_SYNC_DEVICE_ID_MAX];
    uint8_t device_id_len;
    uint8_t t_sess[32];
    uint8_t nonce[IV_A_SYNC_NONCE_SIZE];
    uint64_t current_epoch;
    uint32_t maximum_depth;
} iv_a_sync_request_context_t;

typedef enum {
    IV_A_SYNC_REPLAY_REQUIRED = 0,
    IV_A_SYNC_PARTIAL_REKEY_REQUIRED = 1,
    IV_A_SYNC_ALREADY_SYNCHRONIZED = 2
} iv_a_sync_decision_t;

typedef struct {
    iv_a_sync_decision_t decision;
    uint64_t target_epoch;

    /*
     * Authenticated controller interval and remaining budgets.
     * Independent of the cryptographic epoch.
     */
    uint64_t control_interval_id;
    uint32_t recovery_attempts_remaining;
    uint32_t partial_rekeys_remaining;

    uint8_t probability_count;
    float whitening_probability[IV_A_SYNC_MAX_DEPTH];
} iv_a_sync_response_t;

int iv_a_sync_request_encode(
    const uint8_t k_sync[32],
    const iv_a_sync_request_context_t *context,
    uint8_t *output,
    size_t output_capacity,
    size_t *output_length);

int iv_a_sync_response_verify(
    const uint8_t k_sync[32],
    const iv_a_sync_request_context_t *context,
    const uint8_t *wire,
    size_t wire_length,
    iv_a_sync_response_t *response);

#endif
