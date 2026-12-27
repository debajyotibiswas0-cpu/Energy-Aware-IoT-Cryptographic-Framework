#ifndef IV_A_CONDITIONING_H
#define IV_A_CONDITIONING_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_CONDITIONED_SIZE 32

int iv_a_condition_state(
    const uint8_t k_cond[32],
    const uint8_t *u_t,
    size_t u_t_len,
    const uint8_t *a_t,
    size_t a_t_len,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t epoch,
    uint8_t x_t[IV_A_CONDITIONED_SIZE]
);

#endif
