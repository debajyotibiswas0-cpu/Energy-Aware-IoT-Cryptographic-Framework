#ifndef IV_A_AUXILIARY_GENERATOR_H
#define IV_A_AUXILIARY_GENERATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t status[4];
    uint32_t xorshift_state;
    uint64_t epoch;
    bool initialized;
} iv_a_auxiliary_t;

int iv_a_auxiliary_init(
    iv_a_auxiliary_t *ctx,
    const uint8_t seed[32]
);

int iv_a_auxiliary_generate(
    iv_a_auxiliary_t *ctx,
    uint8_t *output,
    size_t output_len
);

void iv_a_auxiliary_clear(iv_a_auxiliary_t *ctx);

#endif
