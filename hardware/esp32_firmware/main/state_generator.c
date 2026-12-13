#include "state_generator.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define DRBG_SEED_MATERIAL_MAX \
    (IV_A_DRBG_SEED_SIZE + IV_A_DRBG_NONCE_SIZE + IV_A_DRBG_PERSONAL_SIZE)

static int hmac_sha256(
    const uint8_t key[32],
    const uint8_t *data,
    size_t data_len,
    uint8_t output[32])
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md == NULL || key == NULL || output == NULL ||
        (data == NULL && data_len != 0)) {
        return -1;
    }

    return mbedtls_md_hmac(
        md, key, 32, data, data_len, output
    );
}

/*
 * HMAC-DRBG Update operation (SHA-256).
 *
 * Implements the K/V update sequence used by the
 * HMAC-DRBG construction.
 */
static int drbg_update(
    iv_a_drbg_t *ctx,
    const uint8_t *provided_data,
    size_t provided_data_len)
{
    uint8_t buffer[32 + 1 + DRBG_SEED_MATERIAL_MAX];
    uint8_t next_k[32];
    uint8_t next_v[32];

    if (ctx == NULL ||
        (provided_data == NULL && provided_data_len != 0) ||
        provided_data_len > DRBG_SEED_MATERIAL_MAX) {
        return -1;
    }

    memcpy(buffer, ctx->V, 32);
    buffer[32] = 0x00;

    if (provided_data_len != 0) {
        memcpy(buffer + 33, provided_data, provided_data_len);
    }

    int rc = hmac_sha256(
        ctx->K, buffer, 33 + provided_data_len, next_k
    );

    if (rc != 0) {
        goto cleanup;
    }

    memcpy(ctx->K, next_k, 32);

    rc = hmac_sha256(ctx->K, ctx->V, 32, next_v);
    if (rc != 0) {
        goto cleanup;
    }

    memcpy(ctx->V, next_v, 32);

    if (provided_data_len != 0) {
        memcpy(buffer, ctx->V, 32);
        buffer[32] = 0x01;
        memcpy(buffer + 33, provided_data, provided_data_len);

        rc = hmac_sha256(
            ctx->K, buffer, 33 + provided_data_len, next_k
        );

        if (rc != 0) {
            goto cleanup;
        }

        memcpy(ctx->K, next_k, 32);

        rc = hmac_sha256(ctx->K, ctx->V, 32, next_v);
        if (rc != 0) {
            goto cleanup;
        }

        memcpy(ctx->V, next_v, 32);
    }

cleanup:
    mbedtls_platform_zeroize(buffer, sizeof(buffer));
    mbedtls_platform_zeroize(next_k, sizeof(next_k));
    mbedtls_platform_zeroize(next_v, sizeof(next_v));

    if (rc != 0) {
        mbedtls_platform_zeroize(ctx->K, sizeof(ctx->K));
        mbedtls_platform_zeroize(ctx->V, sizeof(ctx->V));
        ctx->initialized = false;
    }

    return rc;
}

int iv_a_drbg_instantiate(
    iv_a_drbg_t *ctx,
    const uint8_t seed[IV_A_DRBG_SEED_SIZE],
    const uint8_t nonce[IV_A_DRBG_NONCE_SIZE],
    const uint8_t *personalization,
    size_t personalization_len)
{
    uint8_t seed_material[DRBG_SEED_MATERIAL_MAX];
    size_t offset = 0;

    if (ctx == NULL || seed == NULL || nonce == NULL ||
        (personalization == NULL && personalization_len != 0) ||
        personalization_len > IV_A_DRBG_PERSONAL_SIZE) {
        return -1;
    }

    mbedtls_platform_zeroize(ctx, sizeof(*ctx));
    mbedtls_platform_zeroize(seed_material, sizeof(seed_material));

    memcpy(seed_material + offset, seed, IV_A_DRBG_SEED_SIZE);
    offset += IV_A_DRBG_SEED_SIZE;

    memcpy(seed_material + offset, nonce, IV_A_DRBG_NONCE_SIZE);
    offset += IV_A_DRBG_NONCE_SIZE;

    if (personalization_len != 0) {
        memcpy(seed_material + offset,
               personalization, personalization_len);
        offset += personalization_len;
    }

    memset(ctx->K, 0x00, sizeof(ctx->K));
    memset(ctx->V, 0x01, sizeof(ctx->V));

    int rc = drbg_update(ctx, seed_material, offset);

    if (rc == 0) {
        ctx->reseed_counter = 1;
        ctx->initialized = true;
    } else {
        iv_a_drbg_clear(ctx);
    }

    mbedtls_platform_zeroize(seed_material, sizeof(seed_material));
    return rc;
}

int iv_a_drbg_generate(
    iv_a_drbg_t *ctx,
    uint8_t *output,
    size_t output_len,
    const uint8_t *additional_input,
    size_t additional_input_len)
{
    uint8_t next_v[32];
    size_t produced = 0;

    if (ctx == NULL || !ctx->initialized ||
        output == NULL || output_len == 0 ||
        output_len > IV_A_DRBG_MAX_REQUEST ||
        (additional_input == NULL && additional_input_len != 0) ||
        additional_input_len > DRBG_SEED_MATERIAL_MAX ||
        ctx->reseed_counter == 0 ||
        ctx->reseed_counter > UINT64_C(0x0001000000000000)) {
        return -1;
    }

    if (additional_input_len != 0) {
        if (drbg_update(ctx, additional_input,
                        additional_input_len) != 0) {
            goto error;
        }
    }

    while (produced < output_len) {
        if (hmac_sha256(ctx->K, ctx->V, 32, next_v) != 0) {
            goto error;
        }

        memcpy(ctx->V, next_v, 32);

        size_t remaining = output_len - produced;
        size_t take = remaining < 32 ? remaining : 32;

        memcpy(output + produced, ctx->V, take);
        produced += take;
    }

    if (drbg_update(
            ctx,
            additional_input,
            additional_input_len) != 0) {
        goto error;
    }

    ctx->reseed_counter++;

    mbedtls_platform_zeroize(next_v, sizeof(next_v));
    return 0;

error:
    mbedtls_platform_zeroize(output, output_len);
    mbedtls_platform_zeroize(next_v, sizeof(next_v));
    iv_a_drbg_clear(ctx);
    return -1;
}

void iv_a_drbg_clear(iv_a_drbg_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    mbedtls_platform_zeroize(ctx, sizeof(*ctx));
}
