#ifndef IV_A_STATE_GENERATOR_H
#define IV_A_STATE_GENERATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IV_A_DRBG_SEED_SIZE       32
#define IV_A_DRBG_NONCE_SIZE      16
#define IV_A_DRBG_PERSONAL_SIZE   64
#define IV_A_DRBG_MAX_REQUEST     1024

typedef struct {
    uint8_t K[32];
    uint8_t V[32];
    uint64_t reseed_counter;
    bool initialized;
} iv_a_drbg_t;

int iv_a_drbg_instantiate(
    iv_a_drbg_t *ctx,
    const uint8_t seed[IV_A_DRBG_SEED_SIZE],
    const uint8_t nonce[IV_A_DRBG_NONCE_SIZE],
    const uint8_t *personalization,
    size_t personalization_len
);

int iv_a_drbg_generate(
    iv_a_drbg_t *ctx,
    uint8_t *output,
    size_t output_len,
    const uint8_t *additional_input,
    size_t additional_input_len
);

void iv_a_drbg_clear(iv_a_drbg_t *ctx);

#endif
