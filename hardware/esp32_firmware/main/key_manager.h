#ifndef IV_A_KEY_MANAGER_H
#define IV_A_KEY_MANAGER_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint8_t k_session[32];
    uint64_t epoch;
    bool initialized;
} iv_a_key_manager_t;

typedef struct {
    uint8_t k_aead[32];
    uint8_t k_enc_nonce[32];
    uint8_t k_ack_aead[32];
    uint8_t k_ack_nonce[32];
} iv_a_epoch_keys_t;

int iv_a_derive_temporary_key(
    const uint8_t w_t[32],
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t epoch,
    uint8_t k_temp[32]
);

int iv_a_key_manager_initialize(
    iv_a_key_manager_t *manager,
    const uint8_t shared_secret[32],
    const uint8_t k_temp_0[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    uint64_t initial_epoch
);


/* Initialize a new operational session key after authenticated partial rekey.
 * This is distinct from the initial X25519-based session initialization.
 */
int iv_a_key_manager_reinitialize_partial(
    iv_a_key_manager_t *manager,
    const uint8_t new_seed_i[32],
    const uint8_t k_temp_0[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id);

int iv_a_key_manager_advance(
    iv_a_key_manager_t *manager,
    const uint8_t k_temp_next[32],
    const uint8_t t_sess[32],
    uint64_t next_epoch
);

int iv_a_key_manager_get_epoch_keys(
    const iv_a_key_manager_t *manager,
    const uint8_t t_sess[32],
    const char *device_id,
    iv_a_epoch_keys_t *keys
);

void iv_a_key_manager_clear(iv_a_key_manager_t *manager);
void iv_a_epoch_keys_clear(iv_a_epoch_keys_t *keys);

#endif
