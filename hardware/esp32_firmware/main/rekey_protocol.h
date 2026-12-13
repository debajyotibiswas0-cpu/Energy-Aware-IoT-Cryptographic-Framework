#ifndef IV_A_REKEY_PROTOCOL_H
#define IV_A_REKEY_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_REKEY_PROTOCOL_HEADER_SIZE 8
#define IV_A_REKEY_PROTOCOL_NONCE_SIZE  12
#define IV_A_REKEY_PROTOCOL_TAG_SIZE    16
#define IV_A_REKEY_PROTOCOL_MAX_SIZE    224

#define IV_A_REKEY_MESSAGE_REQUEST  0x01
#define IV_A_REKEY_MESSAGE_RESPONSE 0x02

typedef struct {
    uint8_t mac_key[32];
    uint8_t aead_key[32];
    uint8_t initialized;
} iv_a_rekey_keys_t;

int iv_a_rekey_derive_protocol_keys(
    const uint8_t k_m_i[32],
    const uint8_t t_sess[32],
    iv_a_rekey_keys_t *keys
);

int iv_a_rekey_build_request(
    const iv_a_rekey_keys_t *keys,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t device_counter,
    const uint8_t nonce_device[IV_A_REKEY_PROTOCOL_NONCE_SIZE],
    uint8_t *message,
    size_t message_capacity,
    size_t *message_len
);

int iv_a_rekey_accept_response(
    const iv_a_rekey_keys_t *keys,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t expected_device_counter,
    uint64_t minimum_coordinator_counter,
    const uint8_t expected_nonce_device[IV_A_REKEY_PROTOCOL_NONCE_SIZE],
    const uint8_t *message,
    size_t message_len,
    uint64_t *authenticated_coordinator_counter,
    uint8_t nonce_coordinator[IV_A_REKEY_PROTOCOL_NONCE_SIZE]
);

void iv_a_rekey_clear_protocol_keys(
    iv_a_rekey_keys_t *keys
);

#endif
