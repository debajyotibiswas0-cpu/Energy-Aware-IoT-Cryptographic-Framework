#ifndef IV_A_STATE_DERIVATION_H
#define IV_A_STATE_DERIVATION_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t k_cond[32];
    uint8_t k_white[32];
    uint8_t k_sync[32];
    uint8_t s_aux[32];
    uint8_t n_drbg[16];
    uint8_t pers_i[32];
} iv_a_operational_secrets_t;

int iv_a_derive_operational_secrets(
    const uint8_t seed_i[32],
    const uint8_t t_sess[32],
    const char *device_id,
    iv_a_operational_secrets_t *secrets
);

void iv_a_operational_secrets_clear(
    iv_a_operational_secrets_t *secrets
);

#endif
