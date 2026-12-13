#include "energy_batch_iv_a.h"

#include <stddef.h>
#include <string.h>

#include "mbedtls/platform_util.h"
#include "esp_random.h"

/*
 * Experimental identities only.
 * No registration or network transmission is performed.
 */

static const char *BATCH_DEVICE_ID = "DEVICE_01";
static const char *BATCH_CENTER_ID = "CENTER_01";

void iv_g_batch_iv_a_cleanup(void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return;
    }

    if (ctx->local_ready) {
        iv_a_x25519_free(&ctx->local);
    }

    if (ctx->peer_ready) {
        iv_a_x25519_free(&ctx->peer);
    }

    mbedtls_platform_zeroize(ctx, sizeof(*ctx));
}


/*
 * IV-A: isolated ephemeral X25519 key generation.
 *
 * Context must be zero-initialized before its first use.
 */
int iv_g_batch_iv_a_keygen_prepare(void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return -1;
    }

    iv_g_batch_iv_a_cleanup(ctx);

    return 0;
}


int iv_g_batch_iv_a_keygen_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL || ctx->local_ready) {
        return -1;
    }

    int rc = iv_a_x25519_init(
        &ctx->local,
        ctx->local_public
    );

    if (rc != 0) {
        mbedtls_platform_zeroize(
            ctx->local_public,
            sizeof(ctx->local_public)
        );

        return rc;
    }

    ctx->local_ready = true;

    /*
     * Release each generated key pair before the next
     * independent execution.
     */
    iv_a_x25519_free(&ctx->local);

    ctx->local_ready = false;

    mbedtls_platform_zeroize(
        ctx->local_public,
        sizeof(ctx->local_public)
    );

    return 0;
}


/*
 * IV-A: prepare valid independent X25519 key pairs.
 *
 * Key generation occurs outside the measured
 * shared-secret execution window.
 */
int iv_g_batch_iv_a_shared_prepare(void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return -1;
    }

    iv_g_batch_iv_a_cleanup(ctx);

    int rc = iv_a_x25519_init(
        &ctx->local,
        ctx->local_public
    );

    if (rc != 0) {
        goto failure;
    }

    ctx->local_ready = true;

    rc = iv_a_x25519_init(
        &ctx->peer,
        ctx->peer_public
    );

    if (rc != 0) {
        goto failure;
    }

    ctx->peer_ready = true;

    return 0;

failure:
    iv_g_batch_iv_a_cleanup(ctx);

    return rc;
}


int iv_g_batch_iv_a_shared_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL ||
        !ctx->local_ready ||
        !ctx->peer_ready) {
        return -1;
    }

    int rc = iv_a_x25519_compute(
        &ctx->local,
        ctx->peer_public,
        ctx->shared_secret
    );

    mbedtls_platform_zeroize(
        ctx->shared_secret,
        sizeof(ctx->shared_secret)
    );

    return rc;
}


/*
 * Baseline callback excludes cryptographic computation.
 * Timing and energy-window matching are handled by
 * the existing batch measurement engine.
 */
int iv_g_batch_iv_a_baseline(
    void *context,
    uint32_t execution_index)
{
    (void)execution_index;

    if (context == NULL) {
        return -1;
    }

    return 0;
}


/*
 * Prepare independent benchmark-only inputs.
 *
 * The transcript hash is a synthetic component-level
 * fixture. It is not an authenticated handshake record.
 *
 * Preparation is excluded from the measured window.
 */

int iv_g_batch_iv_a_derivation_prepare(
    void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return -1;
    }

    int rc = iv_g_batch_iv_a_shared_prepare(ctx);

    if (rc != 0) {
        return rc;
    }

    rc = iv_a_x25519_compute(
        &ctx->local,
        ctx->peer_public,
        ctx->shared_secret
    );

    if (rc != 0) {
        iv_g_batch_iv_a_cleanup(ctx);
        return rc;
    }

    esp_fill_random(
        ctx->benchmark_master_key,
        sizeof(ctx->benchmark_master_key)
    );

    esp_fill_random(
        ctx->transcript_hash,
        sizeof(ctx->transcript_hash)
    );

    /*
     * X25519 contexts are no longer required.
     * Retain only the benchmark shared secret.
     */

    iv_a_x25519_free(&ctx->local);
    ctx->local_ready = false;

    iv_a_x25519_free(&ctx->peer);
    ctx->peer_ready = false;

    mbedtls_platform_zeroize(
        ctx->local_public,
        sizeof(ctx->local_public)
    );

    mbedtls_platform_zeroize(
        ctx->peer_public,
        sizeof(ctx->peer_public)
    );

    ctx->derivation_ready = true;

    return 0;
}


/*
 * IV-A: independent master-key subkey derivation.
 */

int iv_g_batch_iv_a_master_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL || !ctx->derivation_ready) {
        return -1;
    }

    int rc = iv_a_derive_master_keys(
        ctx->benchmark_master_key,
        BATCH_DEVICE_ID,
        &ctx->master_keys
    );

    iv_a_clear_master_keys(&ctx->master_keys);

    return rc;
}


/*
 * IV-A: bootstrap seed derivation using the
 * existing HKDF-SHA256 implementation.
 */

int iv_g_batch_iv_a_bootstrap_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL || !ctx->derivation_ready) {
        return -1;
    }

    int rc = iv_a_derive_bootstrap_seed(
        ctx->shared_secret,
        ctx->transcript_hash,
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        ctx->bootstrap_seed
    );

    mbedtls_platform_zeroize(
        ctx->bootstrap_seed,
        sizeof(ctx->bootstrap_seed)
    );

    return rc;
}


/*
 * IV-A: session-binding token derivation.
 */

int iv_g_batch_iv_a_binding_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL || !ctx->derivation_ready) {
        return -1;
    }

    int rc = iv_a_derive_session_binding(
        ctx->transcript_hash,
        ctx->session_binding
    );

    mbedtls_platform_zeroize(
        ctx->session_binding,
        sizeof(ctx->session_binding)
    );

    return rc;
}


/*
 * IV-A: session subkey derivation.
 *
 * This measures the complete existing derivation
 * function, including all five derived subkeys.
 * It is not an isolated K_sync measurement.
 */

int iv_g_batch_iv_a_session_keys_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL || !ctx->derivation_ready) {
        return -1;
    }

    int rc = iv_a_derive_session_keys(
        ctx->shared_secret,
        ctx->transcript_hash,
        BATCH_DEVICE_ID,
        &ctx->session_keys
    );

    iv_a_clear_session_keys(&ctx->session_keys);

    return rc;
}


/*
 * IV-A registration benchmark.
 *
 * All counters and keys are experimental.
 * No NVS or network operations are performed.
 */

static void batch_iv_a_store_u64(
    uint8_t output[8],
    uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        output[i] = (uint8_t)value;
        value >>= 8;
    }
}


static int batch_iv_a_prepare_registration_message(
    iv_g_batch_iv_a_context_t *ctx,
    uint64_t counter)
{
    if (ctx == NULL || counter == 0ULL) {
        return -1;
    }

    size_t id_length = strlen(BATCH_DEVICE_ID);

    if (id_length == 0 ||
        id_length > IV_A_REG_MAX_ID_SIZE ||
        1U + id_length + 8U + IV_A_REG_NONCE_SIZE >
            sizeof(ctx->registration_plaintext)) {
        return -1;
    }

    ctx->registration_counter = counter;

    int rc = iv_a_registration_nonce(
        ctx->master_keys.k_mac,
        "INIT",
        counter,
        ctx->registration_nonce
    );

    if (rc != 0) {
        return rc;
    }

    rc = iv_a_registration_aad(
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        "M_reg",
        counter,
        0,
        ctx->registration_aad,
        sizeof(ctx->registration_aad),
        &ctx->registration_aad_length
    );

    if (rc != 0) {
        return rc;
    }

    /*
     * Production M_reg plaintext encoding:
     * identity length || identity || counter || nonce.
     */

    ctx->registration_plaintext[0] =
        (uint8_t)id_length;

    memcpy(
        ctx->registration_plaintext + 1,
        BATCH_DEVICE_ID,
        id_length
    );

    batch_iv_a_store_u64(
        ctx->registration_plaintext + 1 + id_length,
        counter
    );

    memcpy(
        ctx->registration_plaintext + 1 + id_length + 8,
        ctx->registration_nonce,
        IV_A_REG_NONCE_SIZE
    );

    ctx->registration_plaintext_length =
        1U + id_length + 8U + IV_A_REG_NONCE_SIZE;

    return 0;
}


/*
 * Prepare an authenticated M_reg fixture.
 * Preparation is outside the measured window.
 */

int iv_g_batch_iv_a_registration_prepare(
    void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return -1;
    }

    iv_g_batch_iv_a_cleanup(ctx);

    esp_fill_random(
        ctx->benchmark_master_key,
        sizeof(ctx->benchmark_master_key)
    );

    int rc = iv_a_derive_master_keys(
        ctx->benchmark_master_key,
        BATCH_DEVICE_ID,
        &ctx->master_keys
    );

    if (rc != 0) {
        goto failure;
    }

    rc = batch_iv_a_prepare_registration_message(
        ctx,
        1ULL
    );

    if (rc != 0) {
        goto failure;
    }

    rc = iv_a_registration_encrypt(
        ctx->master_keys.k_aead,
        ctx->registration_nonce,
        ctx->registration_aad,
        ctx->registration_aad_length,
        ctx->registration_plaintext,
        ctx->registration_plaintext_length,
        ctx->registration_ciphertext,
        sizeof(ctx->registration_ciphertext),
        &ctx->registration_ciphertext_length
    );

    if (rc != 0) {
        goto failure;
    }

    ctx->registration_ready = true;

    return 0;

failure:
    iv_g_batch_iv_a_cleanup(ctx);

    return rc;
}


/*
 * Independent registration nonce derivation.
 */

int iv_g_batch_iv_a_nonce_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL || !ctx->registration_ready) {
        return -1;
    }

    uint8_t nonce[IV_A_REG_NONCE_SIZE] = {0};

    int rc = iv_a_registration_nonce(
        ctx->master_keys.k_mac,
        "INIT",
        (uint64_t)execution_index + 2ULL,
        nonce
    );

    mbedtls_platform_zeroize(
        nonce,
        sizeof(nonce)
    );

    return rc;
}


/*
 * Independent authenticated associated data construction.
 */

int iv_g_batch_iv_a_aad_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL || !ctx->registration_ready) {
        return -1;
    }

    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};
    size_t aad_length = 0;

    int rc = iv_a_registration_aad(
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        "M_reg",
        (uint64_t)execution_index + 2ULL,
        0,
        aad,
        sizeof(aad),
        &aad_length
    );

    mbedtls_platform_zeroize(aad, sizeof(aad));

    return rc;
}


/*
 * Complete local M_reg cryptographic construction.
 *
 * Includes nonce derivation, AAD construction,
 * plaintext encoding, AEAD encryption and cleanup.
 *
 * Each encryption uses a new benchmark counter.
 */

int iv_g_batch_iv_a_registration_encrypt_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL ||
        !ctx->registration_ready ||
        ctx->registration_counter == UINT64_MAX) {
        return -1;
    }

    uint64_t counter =
        ctx->registration_counter + 1ULL;

    int rc = batch_iv_a_prepare_registration_message(
        ctx,
        counter
    );

    if (rc == 0) {
        rc = iv_a_registration_encrypt(
            ctx->master_keys.k_aead,
            ctx->registration_nonce,
            ctx->registration_aad,
            ctx->registration_aad_length,
            ctx->registration_plaintext,
            ctx->registration_plaintext_length,
            ctx->registration_ciphertext,
            sizeof(ctx->registration_ciphertext),
            &ctx->registration_ciphertext_length
        );
    }

    if (rc == 0 &&
        ctx->registration_ciphertext_length !=
            ctx->registration_plaintext_length +
            IV_A_REG_TAG_SIZE) {
        rc = -1;
    }

    mbedtls_platform_zeroize(
        ctx->registration_ciphertext,
        sizeof(ctx->registration_ciphertext)
    );

    ctx->registration_ciphertext_length = 0;

    return rc;
}


/*
 * Authenticated decryption of a prepared M_reg.
 *
 * Encryption and fixture preparation are excluded
 * from this measured callback.
 */

int iv_g_batch_iv_a_registration_decrypt_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL ||
        !ctx->registration_ready ||
        ctx->registration_ciphertext_length <=
            IV_A_REG_TAG_SIZE) {
        return -1;
    }

    size_t decrypted_length = 0;

    int rc = iv_a_registration_decrypt(
        ctx->master_keys.k_aead,
        ctx->registration_nonce,
        ctx->registration_aad,
        ctx->registration_aad_length,
        ctx->registration_ciphertext,
        ctx->registration_ciphertext_length,
        ctx->registration_decrypted,
        sizeof(ctx->registration_decrypted),
        &decrypted_length
    );

    if (rc == 0 &&
        (decrypted_length !=
            ctx->registration_plaintext_length ||
         memcmp(
             ctx->registration_decrypted,
             ctx->registration_plaintext,
             decrypted_length
         ) != 0)) {
        rc = -1;
    }

    mbedtls_platform_zeroize(
        ctx->registration_decrypted,
        sizeof(ctx->registration_decrypted)
    );

    return rc;
}


/*
 * Prepare locally generated authenticated M_req
 * and M_res fixtures using production primitives.
 *
 * No network transmission, persistent counters
 * or live session state is involved.
 */

int iv_g_batch_iv_a_transcript_prepare(
    void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return -1;
    }

    uint8_t plaintext[IV_A_REG_MAX_DATA_SIZE] = {0};
    uint8_t aad[IV_A_REG_MAX_AAD_SIZE] = {0};

    size_t plaintext_length = 0;
    size_t aad_length = 0;

    int rc = iv_g_batch_iv_a_shared_prepare(ctx);

    if (rc != 0) {
        goto cleanup;
    }

    esp_fill_random(
        ctx->benchmark_master_key,
        sizeof(ctx->benchmark_master_key)
    );

    rc = iv_a_derive_master_keys(
        ctx->benchmark_master_key,
        BATCH_DEVICE_ID,
        &ctx->master_keys
    );

    if (rc != 0) {
        goto cleanup;
    }

    /*
     * Local experimental counters.
     */

    ctx->device_session_counter = 1ULL;
    ctx->center_session_counter = 1ULL;

    rc = iv_a_registration_nonce(
        ctx->master_keys.k_mac,
        "SESSION",
        ctx->device_session_counter,
        ctx->device_session_nonce
    );

    if (rc != 0) {
        goto cleanup;
    }

    rc = iv_a_registration_nonce(
        ctx->master_keys.k_mac,
        "SESSION-RESP",
        ctx->center_session_counter,
        ctx->center_session_nonce
    );

    if (rc != 0) {
        goto cleanup;
    }

    /*
     * M_req:
     * identity length || identity || counter ||
     * device nonce || device public key.
     */

    size_t id_length = strlen(BATCH_DEVICE_ID);

    if (id_length == 0 ||
        id_length > IV_A_REG_MAX_ID_SIZE ||
        1U + id_length + 8U +
        IV_A_SESSION_NONCE_SIZE +
        IV_A_SESSION_PUBLIC_KEY_SIZE >
            sizeof(plaintext)) {

        rc = -1;
        goto cleanup;
    }

    plaintext[0] = (uint8_t)id_length;

    memcpy(
        plaintext + 1,
        BATCH_DEVICE_ID,
        id_length
    );

    batch_iv_a_store_u64(
        plaintext + 1 + id_length,
        ctx->device_session_counter
    );

    memcpy(
        plaintext + 1 + id_length + 8,
        ctx->device_session_nonce,
        IV_A_SESSION_NONCE_SIZE
    );

    memcpy(
        plaintext + 1 + id_length + 8 +
            IV_A_SESSION_NONCE_SIZE,
        ctx->local_public,
        IV_A_SESSION_PUBLIC_KEY_SIZE
    );

    plaintext_length =
        1U + id_length + 8U +
        IV_A_SESSION_NONCE_SIZE +
        IV_A_SESSION_PUBLIC_KEY_SIZE;

    rc = iv_a_registration_aad(
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        "M_req",
        ctx->device_session_counter,
        0,
        aad,
        sizeof(aad),
        &aad_length
    );

    if (rc != 0) {
        goto cleanup;
    }

    rc = iv_a_registration_encrypt(
        ctx->master_keys.k_aead,
        ctx->device_session_nonce,
        aad,
        aad_length,
        plaintext,
        plaintext_length,
        ctx->request_ciphertext,
        sizeof(ctx->request_ciphertext),
        &ctx->request_ciphertext_length
    );

    if (rc != 0) {
        goto cleanup;
    }

    if (ctx->request_ciphertext_length !=
        plaintext_length + IV_A_REG_TAG_SIZE) {

        rc = -1;
        goto cleanup;
    }

    mbedtls_platform_zeroize(
        plaintext,
        sizeof(plaintext)
    );

    mbedtls_platform_zeroize(
        aad,
        sizeof(aad)
    );

    /*
     * M_res:
     * device nonce || center counter ||
     * center nonce || center public key.
     *
     * Production plaintext length: 64 bytes.
     */

    memcpy(
        plaintext,
        ctx->device_session_nonce,
        IV_A_SESSION_NONCE_SIZE
    );

    batch_iv_a_store_u64(
        plaintext + 12,
        ctx->center_session_counter
    );

    memcpy(
        plaintext + 20,
        ctx->center_session_nonce,
        IV_A_SESSION_NONCE_SIZE
    );

    memcpy(
        plaintext + 32,
        ctx->peer_public,
        IV_A_SESSION_PUBLIC_KEY_SIZE
    );

    plaintext_length = 64U;

    rc = iv_a_registration_aad(
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        "M_res",
        ctx->center_session_counter,
        1,
        aad,
        sizeof(aad),
        &aad_length
    );

    if (rc != 0) {
        goto cleanup;
    }

    rc = iv_a_registration_encrypt(
        ctx->master_keys.k_aead,
        ctx->center_session_nonce,
        aad,
        aad_length,
        plaintext,
        plaintext_length,
        ctx->response_ciphertext,
        sizeof(ctx->response_ciphertext),
        &ctx->response_ciphertext_length
    );

    if (rc != 0) {
        goto cleanup;
    }

    if (ctx->response_ciphertext_length !=
        plaintext_length + IV_A_REG_TAG_SIZE) {

        rc = -1;
        goto cleanup;
    }

    /*
     * Prepare the shared secret for subsequent
     * bootstrap and initial-state benchmarks.
     */

    rc = iv_a_x25519_compute(
        &ctx->local,
        ctx->peer_public,
        ctx->shared_secret
    );

    if (rc != 0) {
        goto cleanup;
    }

    /*
     * Private X25519 contexts are no longer needed.
     * Retain public keys for transcript hashing.
     */

    iv_a_x25519_free(&ctx->local);
    ctx->local_ready = false;

    iv_a_x25519_free(&ctx->peer);
    ctx->peer_ready = false;

    ctx->transcript_ready = true;

cleanup:

    mbedtls_platform_zeroize(
        plaintext,
        sizeof(plaintext)
    );

    mbedtls_platform_zeroize(
        aad,
        sizeof(aad)
    );

    if (rc != 0) {
        iv_g_batch_iv_a_cleanup(ctx);
    }

    return rc;
}


/*
 * IV-A: isolated handshake transcript hashing.
 *
 * The AEAD tags are excluded exactly as in
 * the production session-establishment procedure.
 */

int iv_g_batch_iv_a_transcript_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL ||
        !ctx->transcript_ready ||
        ctx->request_ciphertext_length <=
            IV_A_REG_TAG_SIZE ||
        ctx->response_ciphertext_length <=
            IV_A_REG_TAG_SIZE ||
        ctx->request_ciphertext_length >
            sizeof(ctx->request_ciphertext) ||
        ctx->response_ciphertext_length >
            sizeof(ctx->response_ciphertext)) {

        return -1;
    }

    int rc = iv_a_session_transcript_hash(
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        ctx->device_session_counter,
        ctx->center_session_counter,
        ctx->device_session_nonce,
        ctx->center_session_nonce,
        ctx->local_public,
        ctx->peer_public,
        ctx->request_ciphertext,
        ctx->request_ciphertext_length -
            IV_A_REG_TAG_SIZE,
        ctx->response_ciphertext,
        ctx->response_ciphertext_length -
            IV_A_REG_TAG_SIZE,
        ctx->transcript_hash
    );

    mbedtls_platform_zeroize(
        ctx->transcript_hash,
        sizeof(ctx->transcript_hash)
    );

    return rc;
}


/*
 * Prepare consistent IV-A bootstrap inputs outside
 * the initial operational-state measurement window.
 *
 * The transcript originates from the independent
 * locally constructed handshake fixture.
 */

int iv_g_batch_iv_a_initial_state_prepare(
    void *context)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    if (ctx == NULL) {
        return -1;
    }

    ctx->initial_state_ready = false;

    int rc = iv_g_batch_iv_a_transcript_prepare(ctx);

    if (rc != 0) {
        goto failure;
    }

    if (!ctx->transcript_ready ||
        ctx->request_ciphertext_length <=
            IV_A_REG_TAG_SIZE ||
        ctx->response_ciphertext_length <=
            IV_A_REG_TAG_SIZE ||
        ctx->request_ciphertext_length >
            sizeof(ctx->request_ciphertext) ||
        ctx->response_ciphertext_length >
            sizeof(ctx->response_ciphertext)) {

        rc = -1;
        goto failure;
    }

    /*
     * Retain T_hs instead of invoking the transcript
     * measurement callback, which erases its output.
     */

    rc = iv_a_session_transcript_hash(
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        ctx->device_session_counter,
        ctx->center_session_counter,
        ctx->device_session_nonce,
        ctx->center_session_nonce,
        ctx->local_public,
        ctx->peer_public,
        ctx->request_ciphertext,
        ctx->request_ciphertext_length -
            IV_A_REG_TAG_SIZE,
        ctx->response_ciphertext,
        ctx->response_ciphertext_length -
            IV_A_REG_TAG_SIZE,
        ctx->transcript_hash
    );

    if (rc != 0) {
        goto failure;
    }

    /*
     * IV-A: derive the bootstrap seed from Z and T_hs.
     */

    rc = iv_a_derive_bootstrap_seed(
        ctx->shared_secret,
        ctx->transcript_hash,
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        ctx->bootstrap_seed
    );

    if (rc != 0) {
        goto failure;
    }

    /*
     * IV-A: derive the session-binding token.
     */

    rc = iv_a_derive_session_binding(
        ctx->transcript_hash,
        ctx->session_binding
    );

    if (rc != 0) {
        goto failure;
    }

    /*
     * Match production session-subkey derivation.
     * This preparation is outside the measured
     * initial-state construction boundary.
     */

    rc = iv_a_derive_session_keys(
        ctx->shared_secret,
        ctx->transcript_hash,
        BATCH_DEVICE_ID,
        &ctx->session_keys
    );

    if (rc != 0) {
        goto failure;
    }

    ctx->initial_state_ready = true;

    return 0;

failure:

    iv_g_batch_iv_a_cleanup(ctx);

    return rc;
}


/*
 * Aggregate initial operational-state construction.
 *
 * Includes:
 *   IV-A operational-secret derivation;
 *   IV-B DRBG initialization and generation;
 *   IV-C auxiliary generation and conditioning;
 *   IV-D initial session and operational keys.
 *
 * Initial whitening is disabled, matching the
 * production initial-session configuration.
 *
 * Each execution constructs and securely destroys
 * an independent local operational-state object.
 */

int iv_g_batch_iv_a_initial_state_execute(
    void *context,
    uint32_t execution_index)
{
    iv_g_batch_iv_a_context_t *ctx = context;

    (void)execution_index;

    if (ctx == NULL ||
        !ctx->initial_state_ready ||
        !ctx->transcript_ready) {

        return -1;
    }

    iv_a_operational_state_t state = {0};

    int rc = iv_a_operational_state_initialize_initial(
        &state,
        ctx->bootstrap_seed,
        ctx->shared_secret,
        ctx->session_binding,
        BATCH_DEVICE_ID,
        BATCH_CENTER_ID,
        0.0f
    );

    /*
     * Count only successful epoch-zero construction.
     */

    if (rc == 0 &&
        (!state.initialized ||
         state.epoch != 0ULL ||
         state.whitening_applied)) {

        rc = -1;
    }

    /*
     * Erasure is explicitly included in the
     * measured callback lifecycle.
     */

    iv_a_operational_state_clear(&state);

    return rc;
}


/*
 * Select the corresponding production-backed
 * experimental adapter for each IV-A operation.
 *
 * No measurement or cryptographic execution is
 * performed by this binding function.
 */

int iv_g_batch_iv_a_bind(
    const iv_g_batch_parameters_t *parameters,
    iv_g_batch_iv_a_context_t *context,
    iv_g_batch_callbacks_t *callbacks)
{
    if (callbacks == NULL) {
        return -1;
    }

    memset(callbacks, 0, sizeof(*callbacks));

    if (parameters == NULL || context == NULL) {
        return -1;
    }

    /*
     * IV-A operations do not use application payload
     * size or bounded recovery depth as parameters.
     *
     * Initial operational-state whitening is zero.
     */

    if (parameters->payload_bytes != 0U ||
        parameters->recovery_depth != 0U ||
        parameters->whitening_probability != 0.0f) {

        return -1;
    }

    iv_g_batch_callbacks_t selected = {
        .context = context,
        .prepare = NULL,
        .execute = NULL,
        .baseline = iv_g_batch_iv_a_baseline,
        .cleanup = iv_g_batch_iv_a_cleanup
    };

    switch (parameters->operation) {

        case IV_G_BATCH_X25519_KEY_GENERATION:

            selected.prepare =
                iv_g_batch_iv_a_keygen_prepare;

            selected.execute =
                iv_g_batch_iv_a_keygen_execute;

            break;


        case IV_G_BATCH_X25519_SHARED_SECRET:

            selected.prepare =
                iv_g_batch_iv_a_shared_prepare;

            selected.execute =
                iv_g_batch_iv_a_shared_execute;

            break;


        case IV_G_BATCH_MASTER_KEY_DERIVATION:

            selected.prepare =
                iv_g_batch_iv_a_derivation_prepare;

            selected.execute =
                iv_g_batch_iv_a_master_execute;

            break;


        case IV_G_BATCH_BOOTSTRAP_KDF:

            selected.prepare =
                iv_g_batch_iv_a_derivation_prepare;

            selected.execute =
                iv_g_batch_iv_a_bootstrap_execute;

            break;


        case IV_G_BATCH_SESSION_BINDING:

            selected.prepare =
                iv_g_batch_iv_a_derivation_prepare;

            selected.execute =
                iv_g_batch_iv_a_binding_execute;

            break;


        case IV_G_BATCH_SESSION_SUBKEY_DERIVATION:

            selected.prepare =
                iv_g_batch_iv_a_derivation_prepare;

            selected.execute =
                iv_g_batch_iv_a_session_keys_execute;

            break;


        case IV_G_BATCH_REGISTRATION_NONCE:

            selected.prepare =
                iv_g_batch_iv_a_registration_prepare;

            selected.execute =
                iv_g_batch_iv_a_nonce_execute;

            break;


        case IV_G_BATCH_REGISTRATION_AAD:

            selected.prepare =
                iv_g_batch_iv_a_registration_prepare;

            selected.execute =
                iv_g_batch_iv_a_aad_execute;

            break;


        case IV_G_BATCH_REGISTRATION_ENCRYPTION:

            selected.prepare =
                iv_g_batch_iv_a_registration_prepare;

            selected.execute =
                iv_g_batch_iv_a_registration_encrypt_execute;

            break;


        case IV_G_BATCH_REGISTRATION_DECRYPTION:

            selected.prepare =
                iv_g_batch_iv_a_registration_prepare;

            selected.execute =
                iv_g_batch_iv_a_registration_decrypt_execute;

            break;


        case IV_G_BATCH_HANDSHAKE_TRANSCRIPT:

            selected.prepare =
                iv_g_batch_iv_a_transcript_prepare;

            selected.execute =
                iv_g_batch_iv_a_transcript_execute;

            break;


        case IV_G_BATCH_INITIAL_OPERATIONAL_STATE:

            selected.prepare =
                iv_g_batch_iv_a_initial_state_prepare;

            selected.execute =
                iv_g_batch_iv_a_initial_state_execute;

            break;


        default:

            /*
             * Unsupported operation.
             * Other methodological subsections
             * require their own adapters.
             */

            return -1;
    }

    if (selected.prepare == NULL ||
        selected.execute == NULL ||
        selected.baseline == NULL ||
        selected.cleanup == NULL) {

        return -1;
    }

    *callbacks = selected;

    return 0;
}
