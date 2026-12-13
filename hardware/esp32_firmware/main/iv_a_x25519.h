#ifndef IV_A_X25519_H
#define IV_A_X25519_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "mbedtls/ecdh.h"

#define IV_A_X25519_KEY_SIZE 32

typedef struct {
    mbedtls_ecdh_context context;
    bool initialized;
} iv_a_x25519_context_t;

int iv_a_x25519_init(
    iv_a_x25519_context_t *ctx,
    uint8_t public_key[IV_A_X25519_KEY_SIZE]
);

int iv_a_x25519_compute(
    iv_a_x25519_context_t *ctx,
    const uint8_t peer_public_key[IV_A_X25519_KEY_SIZE],
    uint8_t shared_secret[IV_A_X25519_KEY_SIZE]
);

/* Export the existing X25519 private scalar for encrypted persistence. */
int iv_a_x25519_export_private(
    iv_a_x25519_context_t *ctx,
    uint8_t private_key[IV_A_X25519_KEY_SIZE]
);

/* Restore a persisted scalar and verify its derived public key. */
int iv_a_x25519_restore(
    iv_a_x25519_context_t *ctx,
    const uint8_t private_key[IV_A_X25519_KEY_SIZE],
    const uint8_t expected_public_key[IV_A_X25519_KEY_SIZE],
    uint8_t public_key[IV_A_X25519_KEY_SIZE]
);

void iv_a_x25519_free(iv_a_x25519_context_t *ctx);

#endif
