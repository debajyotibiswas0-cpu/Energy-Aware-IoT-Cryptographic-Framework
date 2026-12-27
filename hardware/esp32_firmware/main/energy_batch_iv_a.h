#ifndef IV_G_ENERGY_BATCH_IV_A_H
#define IV_G_ENERGY_BATCH_IV_A_H

#include <stdbool.h>
#include <stdint.h>

#include "energy_batch.h"
#include "iv_a_x25519.h"
#include "iv_a_kdf.h"
#include "iv_a_registration.h"
#include "iv_a_session_transcript.h"
#include "operational_state.h"

typedef struct {
    iv_a_x25519_context_t local;
    iv_a_x25519_context_t peer;

    uint8_t local_public[32];
    uint8_t peer_public[32];
    uint8_t shared_secret[32];

    bool local_ready;
    bool peer_ready;

    /*
     * Benchmark-only derivation inputs and outputs.
     * Never populated from live protocol secrets.
     */

    uint8_t benchmark_master_key[32];
    uint8_t transcript_hash[32];
    uint8_t bootstrap_seed[32];
    uint8_t session_binding[32];

    iv_a_master_keys_t master_keys;
    iv_a_session_keys_t session_keys;

    bool derivation_ready;

    /*
     * Isolated registration benchmark state.
     */

    uint64_t registration_counter;

    uint8_t registration_nonce[IV_A_REG_NONCE_SIZE];

    uint8_t registration_aad[IV_A_REG_MAX_AAD_SIZE];
    size_t registration_aad_length;

    uint8_t registration_plaintext[IV_A_REG_MAX_DATA_SIZE];
    size_t registration_plaintext_length;

    uint8_t registration_ciphertext[
        IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE
    ];
    size_t registration_ciphertext_length;

    uint8_t registration_decrypted[IV_A_REG_MAX_DATA_SIZE];

    bool registration_ready;

    /*
     * Independent authenticated handshake fixture.
     */

    uint64_t device_session_counter;
    uint64_t center_session_counter;

    uint8_t device_session_nonce[
        IV_A_SESSION_NONCE_SIZE
    ];

    uint8_t center_session_nonce[
        IV_A_SESSION_NONCE_SIZE
    ];

    uint8_t request_ciphertext[
        IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE
    ];

    uint8_t response_ciphertext[
        IV_A_REG_MAX_DATA_SIZE + IV_A_REG_TAG_SIZE
    ];

    size_t request_ciphertext_length;
    size_t response_ciphertext_length;

    bool transcript_ready;

    /*
     * Independent initial-state benchmark readiness.
     * No production operational state is referenced.
     */

    bool initial_state_ready;

} iv_g_batch_iv_a_context_t;

int iv_g_batch_iv_a_keygen_prepare(void *context);

int iv_g_batch_iv_a_keygen_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_shared_prepare(void *context);

int iv_g_batch_iv_a_shared_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_baseline(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_derivation_prepare(
    void *context
);

int iv_g_batch_iv_a_master_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_bootstrap_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_binding_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_session_keys_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_registration_prepare(
    void *context
);

int iv_g_batch_iv_a_nonce_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_aad_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_registration_encrypt_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_registration_decrypt_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_transcript_prepare(
    void *context
);

int iv_g_batch_iv_a_transcript_execute(
    void *context,
    uint32_t execution_index
);

int iv_g_batch_iv_a_initial_state_prepare(
    void *context
);

int iv_g_batch_iv_a_initial_state_execute(
    void *context,
    uint32_t execution_index
);

/*
 * Bind one supported IV-A operation to the common
 * batch measurement callback interface.
 *
 * The caller owns the zero-initialized context.
 */

int iv_g_batch_iv_a_bind(
    const iv_g_batch_parameters_t *parameters,
    iv_g_batch_iv_a_context_t *context,
    iv_g_batch_callbacks_t *callbacks
);

void iv_g_batch_iv_a_cleanup(void *context);

#endif
