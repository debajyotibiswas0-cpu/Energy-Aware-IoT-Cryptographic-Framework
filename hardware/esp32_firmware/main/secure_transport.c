#include "secure_transport.h"

#include <string.h>

#include "mbedtls/chachapoly.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define IV_A_PACKET_MAGIC_0 0x49
#define IV_A_PACKET_MAGIC_1 0x56
#define IV_A_PACKET_VERSION 0x01

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t load_u64_be(const uint8_t in[8])
{
    uint64_t value = 0;

    for (size_t i = 0; i < 8; ++i) {
        value = (value << 8) | in[i];
    }

    return value;
}

static int make_nonce(
    const uint8_t k_enc_nonce[32],
    const iv_a_packet_context_t *context,
    uint8_t nonce[12])
{
    static const uint8_t domain[] = "NONCE";

    uint8_t input[
        sizeof(domain) - 1 + 32 + 64 + 1 + 8 + 8
    ];
    uint8_t digest[32];

    if (k_enc_nonce == NULL || context == NULL ||
        nonce == NULL || context->device_id_len == 0 ||
        context->device_id_len > sizeof(context->device_id)) {
        return -1;
    }

    size_t offset = 0;

    memcpy(input + offset, domain, sizeof(domain) - 1);
    offset += sizeof(domain) - 1;

    memcpy(input + offset, context->t_sess, 32);
    offset += 32;

    memcpy(input + offset, context->device_id,
           context->device_id_len);
    offset += context->device_id_len;

    input[offset++] = context->direction;

    store_u64_be(input + offset, context->epoch);
    offset += 8;

    store_u64_be(input + offset, context->sequence);
    offset += 8;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = -1;

    if (md != NULL) {
        rc = mbedtls_md_hmac(
            md, k_enc_nonce, 32,
            input, offset, digest
        );
    }

    if (rc == 0) {
        memcpy(nonce, digest, 12);
    } else {
        mbedtls_platform_zeroize(nonce, 12);
    }

    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(digest, sizeof(digest));

    return rc;
}

static int make_aad(
    const iv_a_packet_context_t *context,
    uint8_t aad[IV_A_PACKET_HEADER_SIZE + 32U])
{
    if (context == NULL || aad == NULL ||
        context->device_id_len == 0 ||
        context->device_id_len > sizeof(context->device_id)) {
        return -1;
    }

    memset(aad, 0, IV_A_PACKET_HEADER_SIZE);

    aad[0] = IV_A_PACKET_MAGIC_0;
    aad[1] = IV_A_PACKET_MAGIC_1;
    aad[2] = IV_A_PACKET_VERSION;
    aad[3] = context->direction;

    store_u64_be(aad + 4, context->epoch);
    store_u64_be(aad + 12, context->sequence);

    aad[20] = context->device_id_len;

    /* Authenticate the complete fixed-width device identity. */
    memcpy(aad + 21, context->device_id,
           context->device_id_len);

    /* Authenticate the complete session context. */
    memcpy(aad + 85, context->t_sess, 32);
    memcpy(aad + IV_A_PACKET_HEADER_SIZE,
           context->state_digest, 32U);

    return 0;
}

int iv_a_secure_packet_encrypt(
    const uint8_t k_aead[32],
    const uint8_t k_enc_nonce[32],
    const iv_a_packet_context_t *context,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *packet,
    size_t packet_capacity,
    size_t *packet_len)
{
    uint8_t nonce[12];
    uint8_t aad[IV_A_PACKET_HEADER_SIZE + 32U];
    uint8_t tag[16];

    if (k_aead == NULL || k_enc_nonce == NULL ||
        context == NULL || plaintext == NULL ||
        plaintext_len == 0 ||
        plaintext_len > IV_A_PACKET_MAX_PAYLOAD ||
        packet == NULL || packet_len == NULL ||
        packet_capacity < IV_A_PACKET_HEADER_SIZE +
                          plaintext_len + IV_A_AEAD_TAG_SIZE) {
        return -1;
    }

    *packet_len = 0;

    if (make_nonce(k_enc_nonce, context, nonce) != 0 ||
        make_aad(context, aad) != 0) {
        goto error;
    }

    mbedtls_chachapoly_context cipher;
    mbedtls_chachapoly_init(&cipher);

    int rc = mbedtls_chachapoly_setkey(&cipher, k_aead);

    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(
            &cipher,
            plaintext_len,
            nonce,
            aad,
            sizeof(aad),
            plaintext,
            packet + IV_A_PACKET_HEADER_SIZE,
            tag
        );
    }

    mbedtls_chachapoly_free(&cipher);

    if (rc != 0) {
        goto error;
    }

    memcpy(packet, aad, IV_A_PACKET_HEADER_SIZE);
    memcpy(packet + IV_A_PACKET_HEADER_SIZE + plaintext_len,
           tag, sizeof(tag));

    *packet_len = IV_A_PACKET_HEADER_SIZE +
                  plaintext_len + sizeof(tag);

    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(tag, sizeof(tag));

    return 0;

error:
    mbedtls_platform_zeroize(packet, packet_capacity);
    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return -1;
}

int iv_a_secure_packet_decrypt(
    const uint8_t k_aead[32],
    const uint8_t k_enc_nonce[32],
    const iv_a_packet_context_t *expected_context,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_len)
{
    uint8_t nonce[12];
    uint8_t aad[IV_A_PACKET_HEADER_SIZE + 32U];

    if (k_aead == NULL || k_enc_nonce == NULL ||
        expected_context == NULL || packet == NULL ||
        plaintext == NULL || plaintext_len == NULL ||
        packet_len < IV_A_PACKET_HEADER_SIZE +
                     IV_A_AEAD_TAG_SIZE) {
        return -1;
    }

    *plaintext_len = 0;

    size_t ciphertext_len =
        packet_len - IV_A_PACKET_HEADER_SIZE - IV_A_AEAD_TAG_SIZE;

    if (ciphertext_len == 0 ||
        ciphertext_len > IV_A_PACKET_MAX_PAYLOAD ||
        ciphertext_len > plaintext_capacity) {
        return -1;
    }

    if (packet[0] != IV_A_PACKET_MAGIC_0 ||
        packet[1] != IV_A_PACKET_MAGIC_1 ||
        packet[2] != IV_A_PACKET_VERSION ||
        packet[3] != expected_context->direction ||
        load_u64_be(packet + 4) != expected_context->epoch ||
        load_u64_be(packet + 12) != expected_context->sequence ||
        packet[20] != expected_context->device_id_len) {
        return -1;
    }

    if (make_nonce(k_enc_nonce, expected_context, nonce) != 0 ||
        make_aad(expected_context, aad) != 0) {
        goto error;
    }

    if (memcmp(packet, aad, IV_A_PACKET_HEADER_SIZE) != 0) {
        goto error;
    }

    mbedtls_chachapoly_context cipher;
    mbedtls_chachapoly_init(&cipher);

    int rc = mbedtls_chachapoly_setkey(&cipher, k_aead);

    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(
            &cipher,
            ciphertext_len,
            nonce,
            aad,
            sizeof(aad),
            packet + IV_A_PACKET_HEADER_SIZE + ciphertext_len,
            packet + IV_A_PACKET_HEADER_SIZE,
            plaintext
        );
    }

    mbedtls_chachapoly_free(&cipher);

    if (rc != 0) {
        goto error;
    }

    *plaintext_len = ciphertext_len;

    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));

    return 0;

error:
    mbedtls_platform_zeroize(plaintext, plaintext_capacity);
    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    return -1;
}
