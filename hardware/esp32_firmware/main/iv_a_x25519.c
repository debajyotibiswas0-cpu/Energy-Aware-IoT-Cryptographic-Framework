#include "iv_a_x25519.h"

#include <string.h>
#include "esp_random.h"
#include "esp_log.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"

static const char *TAG = "IV_A_X25519";

#define IV_A_X25519_TLS_PREFIX 32
#define IV_A_X25519_TLS_SIZE (IV_A_X25519_KEY_SIZE + 1)

static int iv_a_rng(void *ctx, unsigned char *output, size_t length)
{
    (void)ctx;

    if (output == NULL || length == 0) {
        return -1;
    }

    esp_fill_random(output, length);
    return 0;
}

int iv_a_x25519_init(
    iv_a_x25519_context_t *ctx,
    uint8_t public_key[IV_A_X25519_KEY_SIZE])
{
    if (ctx == NULL || public_key == NULL) {
        return -1;
    }

    memset(ctx, 0, sizeof(*ctx));
    memset(public_key, 0, IV_A_X25519_KEY_SIZE);
    mbedtls_ecdh_init(&ctx->context);

    int rc = mbedtls_ecdh_setup(
        &ctx->context,
        MBEDTLS_ECP_DP_CURVE25519
    );

    if (rc != 0) {
        ESP_LOGE(TAG, "ECDH setup failed: -0x%04X", (unsigned int)-rc);
        iv_a_x25519_free(ctx);
        return rc;
    }

    uint8_t encoded_public_key[IV_A_X25519_TLS_SIZE] = {0};
    size_t encoded_length = 0;

    rc = mbedtls_ecdh_make_public(
        &ctx->context,
        &encoded_length,
        encoded_public_key,
        sizeof(encoded_public_key),
        iv_a_rng,
        NULL
    );

    if (rc != 0 ||
        encoded_length != IV_A_X25519_TLS_SIZE ||
        encoded_public_key[0] != IV_A_X25519_TLS_PREFIX) {
        ESP_LOGE(TAG, "X25519 public-key generation/encoding failed: -0x%04X",
                 (unsigned int)-rc);
        mbedtls_platform_zeroize(encoded_public_key,
                                 sizeof(encoded_public_key));
        iv_a_x25519_free(ctx);
        return rc != 0 ? rc : -1;
    }

    /* Export raw 32-byte X25519 public key for the Python protocol. */
    memcpy(public_key, encoded_public_key + 1, IV_A_X25519_KEY_SIZE);

    mbedtls_platform_zeroize(encoded_public_key,
                             sizeof(encoded_public_key));

    ctx->initialized = true;
    return 0;
}

int iv_a_x25519_compute(
    iv_a_x25519_context_t *ctx,
    const uint8_t peer_public_key[IV_A_X25519_KEY_SIZE],
    uint8_t shared_secret[IV_A_X25519_KEY_SIZE])
{
    if (ctx == NULL || !ctx->initialized ||
        peer_public_key == NULL || shared_secret == NULL) {
        return -1;
    }

    uint8_t encoded_peer_key[IV_A_X25519_TLS_SIZE];

    /* Import the Python protocol's raw 32-byte key into ESP-IDF format. */
    encoded_peer_key[0] = IV_A_X25519_TLS_PREFIX;
    memcpy(encoded_peer_key + 1, peer_public_key, IV_A_X25519_KEY_SIZE);

    int rc = mbedtls_ecdh_read_public(
        &ctx->context,
        encoded_peer_key,
        sizeof(encoded_peer_key)
    );

    mbedtls_platform_zeroize(encoded_peer_key, sizeof(encoded_peer_key));

    if (rc != 0) {
        ESP_LOGE(TAG, "Peer public-key parsing failed: -0x%04X",
                 (unsigned int)-rc);
        mbedtls_platform_zeroize(shared_secret, IV_A_X25519_KEY_SIZE);
        return rc;
    }

    size_t secret_length = 0;

    rc = mbedtls_ecdh_calc_secret(
        &ctx->context,
        &secret_length,
        shared_secret,
        IV_A_X25519_KEY_SIZE,
        iv_a_rng,
        NULL
    );

    if (rc != 0 || secret_length != IV_A_X25519_KEY_SIZE) {
        mbedtls_platform_zeroize(shared_secret, IV_A_X25519_KEY_SIZE);
        ESP_LOGE(TAG, "Shared-secret calculation failed: -0x%04X",
                 (unsigned int)-rc);
        return rc != 0 ? rc : -1;
    }

    uint8_t aggregate = 0;

    for (size_t i = 0; i < IV_A_X25519_KEY_SIZE; i++) {
        aggregate |= shared_secret[i];
    }

    if (aggregate == 0) {
        mbedtls_platform_zeroize(shared_secret, IV_A_X25519_KEY_SIZE);
        ESP_LOGE(TAG, "Rejected all-zero X25519 shared secret");
        return -1;
    }

    return 0;
}

int iv_a_x25519_export_private(
    iv_a_x25519_context_t *ctx,
    uint8_t private_key[IV_A_X25519_KEY_SIZE])
{
    if (ctx == NULL || !ctx->initialized || private_key == NULL) {
        return -1;
    }

#if defined(MBEDTLS_ECDH_LEGACY_CONTEXT)
    return -1;
#else
    if (ctx->context.MBEDTLS_PRIVATE(var) !=
        MBEDTLS_ECDH_VARIANT_MBEDTLS_2_0) {
        return -1;
    }

    const mbedtls_mpi *private_scalar =
        &ctx->context.MBEDTLS_PRIVATE(ctx)
             .MBEDTLS_PRIVATE(mbed_ecdh)
             .MBEDTLS_PRIVATE(d);

    int rc = mbedtls_mpi_write_binary_le(
        private_scalar, private_key, IV_A_X25519_KEY_SIZE);

    if (rc != 0) {
        mbedtls_platform_zeroize(private_key, IV_A_X25519_KEY_SIZE);
        ESP_LOGE(TAG, "Private scalar export failed: -0x%04X",
                 (unsigned int)-rc);
        return rc;
    }

    return 0;
#endif
}


int iv_a_x25519_restore(
    iv_a_x25519_context_t *ctx,
    const uint8_t private_key[IV_A_X25519_KEY_SIZE],
    const uint8_t expected_public_key[IV_A_X25519_KEY_SIZE],
    uint8_t public_key[IV_A_X25519_KEY_SIZE])
{
    if (ctx == NULL || private_key == NULL ||
        expected_public_key == NULL || public_key == NULL) {
        return -1;
    }

    memset(ctx, 0, sizeof(*ctx));
    memset(public_key, 0, IV_A_X25519_KEY_SIZE);

#if defined(MBEDTLS_ECDH_LEGACY_CONTEXT)
    return -1;
#else
    mbedtls_ecdh_init(&ctx->context);

    int rc = mbedtls_ecdh_setup(
        &ctx->context, MBEDTLS_ECP_DP_CURVE25519);

    if (rc != 0) {
        ESP_LOGE(TAG, "ECDH restore setup failed: -0x%04X",
                 (unsigned int)-rc);
        iv_a_x25519_free(ctx);
        return rc;
    }

    if (ctx->context.MBEDTLS_PRIVATE(var) !=
        MBEDTLS_ECDH_VARIANT_MBEDTLS_2_0) {
        ESP_LOGE(TAG, "Unsupported ECDH context variant");
        iv_a_x25519_free(ctx);
        return -1;
    }

    mbedtls_ecdh_context_mbed *ecdh =
        &ctx->context.MBEDTLS_PRIVATE(ctx)
             .MBEDTLS_PRIVATE(mbed_ecdh);

    rc = mbedtls_mpi_read_binary_le(
        &ecdh->MBEDTLS_PRIVATE(d),
        private_key,
        IV_A_X25519_KEY_SIZE);

    if (rc != 0) {
        ESP_LOGE(TAG, "Private scalar import failed: -0x%04X",
                 (unsigned int)-rc);
        iv_a_x25519_free(ctx);
        return rc;
    }

    /*
     * Reconstruct Q from the persisted scalar.
     * Do not call mbedtls_ecdh_make_public(): it generates a new key pair.
     */
    rc = mbedtls_ecp_mul(
        &ecdh->MBEDTLS_PRIVATE(grp),
        &ecdh->MBEDTLS_PRIVATE(Q),
        &ecdh->MBEDTLS_PRIVATE(d),
        &ecdh->MBEDTLS_PRIVATE(grp).G,
        iv_a_rng,
        NULL);

    if (rc != 0) {
        ESP_LOGE(TAG, "Public-key reconstruction failed: -0x%04X",
                 (unsigned int)-rc);
        iv_a_x25519_free(ctx);
        return rc;
    }

    rc = mbedtls_mpi_write_binary_le(
        &ecdh->MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(X),
        public_key,
        IV_A_X25519_KEY_SIZE);

    if (rc != 0) {
        ESP_LOGE(TAG, "Restored public-key export failed: -0x%04X",
                 (unsigned int)-rc);
        mbedtls_platform_zeroize(public_key, IV_A_X25519_KEY_SIZE);
        iv_a_x25519_free(ctx);
        return rc;
    }

    if (memcmp(public_key, expected_public_key,
               IV_A_X25519_KEY_SIZE) != 0) {
        ESP_LOGE(TAG, "Persisted private/public key pair mismatch");
        mbedtls_platform_zeroize(public_key, IV_A_X25519_KEY_SIZE);
        iv_a_x25519_free(ctx);
        return -1;
    }

    ctx->initialized = true;
    return 0;
#endif
}


void iv_a_x25519_free(iv_a_x25519_context_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    mbedtls_ecdh_free(&ctx->context);
    mbedtls_platform_zeroize(ctx, sizeof(*ctx));
}
