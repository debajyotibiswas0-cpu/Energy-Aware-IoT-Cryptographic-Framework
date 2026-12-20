#include "iv_a_session_transcript.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

static void write_u16_be(uint8_t out[2], size_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void write_u32_be(uint8_t out[4], size_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void write_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

int iv_a_session_transcript_hash(
    const char *device_id,
    const char *center_id,
    uint64_t device_session_counter,
    uint64_t center_session_counter,
    const uint8_t device_nonce[IV_A_SESSION_NONCE_SIZE],
    const uint8_t center_nonce[IV_A_SESSION_NONCE_SIZE],
    const uint8_t device_public_key[IV_A_SESSION_PUBLIC_KEY_SIZE],
    const uint8_t center_public_key[IV_A_SESSION_PUBLIC_KEY_SIZE],
    const uint8_t *request_ciphertext,
    size_t request_ciphertext_length,
    const uint8_t *response_ciphertext,
    size_t response_ciphertext_length,
    uint8_t transcript_hash[IV_A_SESSION_HASH_SIZE])
{
    if (device_id == NULL || center_id == NULL ||
        device_nonce == NULL || center_nonce == NULL ||
        device_public_key == NULL || center_public_key == NULL ||
        request_ciphertext == NULL || response_ciphertext == NULL ||
        transcript_hash == NULL) {
        return -1;
    }

    size_t device_length = strlen(device_id);
    size_t center_length = strlen(center_id);

    if (device_length == 0 || device_length > 64 ||
        center_length == 0 || center_length > 64 ||
        device_session_counter == 0 || center_session_counter == 0 ||
        request_ciphertext_length == 0 ||
        request_ciphertext_length > 256 ||
        response_ciphertext_length == 0 ||
        response_ciphertext_length > 256) {
        return -1;
    }

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) return -1;

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);

    uint8_t length16[2];
    uint8_t length32[4];
    uint8_t counter[8];

    int rc = mbedtls_md_setup(&ctx, md, 0);
    if (rc == 0) rc = mbedtls_md_starts(&ctx);

    static const uint8_t domain[] =
        "EA-IOT-v1/HANDSHAKE-TRANSCRIPT/";

    if (rc == 0) rc = mbedtls_md_update(
        &ctx, domain, sizeof(domain) - 1);

    /* ID_i */
    write_u16_be(length16, device_length);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length16, 2);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, (const unsigned char *)device_id, device_length);

    /* ID_C */
    write_u16_be(length16, center_length);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length16, 2);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, (const unsigned char *)center_id, center_length);

    /* Session counters */
    write_u64_be(counter, device_session_counter);
    if (rc == 0) rc = mbedtls_md_update(&ctx, counter, 8);

    write_u64_be(counter, center_session_counter);
    if (rc == 0) rc = mbedtls_md_update(&ctx, counter, 8);

    /* Nonces and ephemeral public keys */
    write_u32_be(length32, IV_A_SESSION_NONCE_SIZE);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length32, 4);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, device_nonce, IV_A_SESSION_NONCE_SIZE);
    write_u32_be(length32, IV_A_SESSION_NONCE_SIZE);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length32, 4);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, center_nonce, IV_A_SESSION_NONCE_SIZE);
    write_u32_be(length32, IV_A_SESSION_PUBLIC_KEY_SIZE);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length32, 4);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, device_public_key, IV_A_SESSION_PUBLIC_KEY_SIZE);
    write_u32_be(length32, IV_A_SESSION_PUBLIC_KEY_SIZE);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length32, 4);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, center_public_key, IV_A_SESSION_PUBLIC_KEY_SIZE);

    /* Complete authenticated ciphertexts, including AEAD tags. */
    write_u32_be(length32, request_ciphertext_length);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length32, 4);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, request_ciphertext, request_ciphertext_length);

    write_u32_be(length32, response_ciphertext_length);
    if (rc == 0) rc = mbedtls_md_update(&ctx, length32, 4);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, response_ciphertext, response_ciphertext_length);

    if (rc == 0) rc = mbedtls_md_finish(&ctx, transcript_hash);

    mbedtls_md_free(&ctx);
    mbedtls_platform_zeroize(length16, sizeof(length16));
    mbedtls_platform_zeroize(length32, sizeof(length32));
    mbedtls_platform_zeroize(counter, sizeof(counter));

    if (rc != 0) {
        mbedtls_platform_zeroize(
            transcript_hash, IV_A_SESSION_HASH_SIZE);
    }
    return rc;
}
