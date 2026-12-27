#ifndef IV_A_SECURE_TRANSPORT_H
#define IV_A_SECURE_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_AEAD_KEY_SIZE       32
#define IV_A_AEAD_NONCE_SIZE     12
#define IV_A_AEAD_TAG_SIZE       16
#define IV_A_PACKET_HEADER_SIZE  117
#define IV_A_PACKET_MAX_PAYLOAD  1024

typedef struct {
    uint8_t device_id[64];
    uint8_t device_id_len;
    uint8_t t_sess[32];
    uint8_t state_digest[32];
    uint64_t epoch;
    uint64_t sequence;
    uint8_t direction;
} iv_a_packet_context_t;

static inline const iv_a_packet_context_t *
iv_a_packet_context_bind_digest(
    iv_a_packet_context_t *context,
    const uint8_t digest[32])
{
    for (size_t i = 0; i < 32U; ++i) {
        context->state_digest[i] = digest[i];
    }

    return context;
}

int iv_a_secure_packet_encrypt(
    const uint8_t k_aead[32],
    const uint8_t k_enc_nonce[32],
    const iv_a_packet_context_t *context,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *packet,
    size_t packet_capacity,
    size_t *packet_len
);

int iv_a_secure_packet_decrypt(
    const uint8_t k_aead[32],
    const uint8_t k_enc_nonce[32],
    const iv_a_packet_context_t *expected_context,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_len
);

#endif
