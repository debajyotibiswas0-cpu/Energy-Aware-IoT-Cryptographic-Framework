#ifndef IV_A_REGISTRATION_H
#define IV_A_REGISTRATION_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_REG_KEY_SIZE       32
#define IV_A_REG_NONCE_SIZE     12
#define IV_A_REG_TAG_SIZE       16
#define IV_A_REG_MAX_ID_SIZE    64
#define IV_A_REG_MAX_DATA_SIZE  256
#define IV_A_REG_MAX_AAD_SIZE   184

int iv_a_registration_nonce(
    const uint8_t k_mac[32],
    const char *domain,
    uint64_t counter,
    uint8_t nonce[IV_A_REG_NONCE_SIZE]
);

int iv_a_registration_aad(
    const char *device_id,
    const char *center_id,
    const char *message_type,
    uint64_t counter,
    uint8_t direction,
    uint8_t *aad,
    size_t aad_capacity,
    size_t *aad_length
);

int iv_a_registration_encrypt(
    const uint8_t k_aead[32],
    const uint8_t nonce[IV_A_REG_NONCE_SIZE],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    size_t plaintext_length,
    uint8_t *ciphertext,
    size_t ciphertext_capacity,
    size_t *ciphertext_length
);

int iv_a_registration_decrypt(
    const uint8_t k_aead[32],
    const uint8_t nonce[IV_A_REG_NONCE_SIZE],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_length
);

#endif
