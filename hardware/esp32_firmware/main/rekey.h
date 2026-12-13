#ifndef IV_A_REKEY_H
#define IV_A_REKEY_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define IV_A_REKEY_KEY_SIZE 32
#define IV_A_REKEY_NONCE_SIZE 12
#define IV_A_REKEY_COUNTER_SIZE 8

typedef struct {
    uint64_t device_counter;
    uint64_t coordinator_counter;
    bool initialized;
} iv_a_rekey_state_t;

void iv_a_rekey_init(
    iv_a_rekey_state_t *state,
    uint64_t device_counter,
    uint64_t coordinator_counter
);

int iv_a_rekey_derive_nonce(
    const uint8_t k_mac[32],
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t transaction_counter,
    uint8_t direction,
    uint8_t nonce[IV_A_REKEY_NONCE_SIZE]
);

int iv_a_rekey_derive_seed(
    const uint8_t k_m_i[32],
    const uint8_t nonce_device[IV_A_REKEY_NONCE_SIZE],
    const uint8_t nonce_coordinator[IV_A_REKEY_NONCE_SIZE],
    uint64_t device_counter,
    uint64_t coordinator_counter,
    const uint8_t t_sess[32],
    uint8_t new_seed_i[32]
);

int iv_a_rekey_advance_counters(
    iv_a_rekey_state_t *state
);

/* Persistent counter operations in the existing NVS namespace. */
int iv_a_rekey_reserve_device_counter(uint64_t *reserved_counter);

int iv_a_rekey_accept_coordinator_counter(
    uint64_t authenticated_counter
);

int iv_a_rekey_load_persistent_counters(
    uint64_t *device_counter,
    uint64_t *coordinator_counter
);

#endif
