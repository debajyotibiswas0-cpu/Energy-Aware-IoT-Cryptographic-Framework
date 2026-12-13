#ifndef IV_A_KDF_H
#define IV_A_KDF_H

#include <stdint.h>

#define IV_A_KDF_KEY_SIZE 32

typedef struct {
    uint8_t k_mac[IV_A_KDF_KEY_SIZE];
    uint8_t k_aead[IV_A_KDF_KEY_SIZE];
    uint8_t k_rekey[IV_A_KDF_KEY_SIZE];
} iv_a_master_keys_t;

typedef struct {
    uint8_t k_mac[IV_A_KDF_KEY_SIZE];
    uint8_t k_aead[IV_A_KDF_KEY_SIZE];
    uint8_t k_sync[IV_A_KDF_KEY_SIZE];
    uint8_t k_nonce[IV_A_KDF_KEY_SIZE];
    uint8_t k_rekey[IV_A_KDF_KEY_SIZE];
} iv_a_session_keys_t;

/* Manuscript IV-A: derive independent master-key subkeys. */
int iv_a_derive_master_keys(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    iv_a_master_keys_t *keys
);

/* Existing session-key API retained for compatibility. */
int iv_a_derive_session_keys(
    const uint8_t shared_secret[IV_A_KDF_KEY_SIZE],
    const uint8_t transcript_hash[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    iv_a_session_keys_t *keys
);


/* Manuscript IV-A: derive the bootstrap seed from the authenticated
 * X25519 shared secret and the completed session transcript. */
int iv_a_derive_bootstrap_seed(
    const uint8_t shared_secret[IV_A_KDF_KEY_SIZE],
    const uint8_t transcript_hash[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    const char *center_id,
    uint8_t seed[IV_A_KDF_KEY_SIZE]
);

/* Manuscript IV-A: T_sess = SHA256(T_hs || "SESSION-BIND"). */
int iv_a_derive_session_binding(
    const uint8_t transcript_hash[IV_A_KDF_KEY_SIZE],
    uint8_t token[IV_A_KDF_KEY_SIZE]
);

void iv_a_clear_master_keys(iv_a_master_keys_t *keys);
void iv_a_clear_session_keys(iv_a_session_keys_t *keys);


int iv_a_derive_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE]
);

int iv_a_derive_partial_rekey_checkpoint_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE]
);

int iv_a_derive_bootstrap_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE]
);


/* IV-D crash-recovery storage keys: separate cryptographic domains. */
int iv_a_derive_iv_d_checkpoint_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE]);

int iv_a_derive_iv_d_journal_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE]);


#endif
