#include "ack_manager.h"

#include <string.h>

#include "mbedtls/chachapoly.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define ACK_MAGIC_0 0x41
#define ACK_MAGIC_1 0x4B
#define ACK_VERSION 0x01

static void ack_store_u64(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t ack_load_u64(const uint8_t in[8])
{
    uint64_t value = 0;

    for (size_t i = 0; i < 8; ++i) {
        value = (value << 8) | in[i];
    }

    return value;
}

static int ack_validate_context(
    const iv_a_packet_context_t *context)
{
    return context != NULL &&
           context->device_id_len > 0 &&
           context->device_id_len <= sizeof(context->device_id);
}

/*
 * N_ack = Trunc96(
 *   HMAC(K_ACK-NONCE,
 *        "ACK-NONCE" || T_sess || ID_i ||
 *        epoch || acknowledged_sequence || reverse_direction)
 * )
 */
static int ack_make_nonce(
    const uint8_t key[32],
    const iv_a_packet_context_t *context,
    uint8_t nonce[12])
{
    static const uint8_t domain[] = "ACK-NONCE";
    uint8_t input[
        sizeof(domain) - 1 + 32 + 64 + 8 + 8 + 1
    ];
    uint8_t digest[32];
    size_t offset = 0;

    if (key == NULL || nonce == NULL ||
        !ack_validate_context(context)) {
        return -1;
    }

    memcpy(input + offset, domain, sizeof(domain) - 1);
    offset += sizeof(domain) - 1;

    memcpy(input + offset, context->t_sess, 32);
    offset += 32;

    memcpy(input + offset, context->device_id,
           context->device_id_len);
    offset += context->device_id_len;

    ack_store_u64(input + offset, context->epoch);
    offset += 8;

    ack_store_u64(input + offset, context->sequence);
    offset += 8;

    input[offset++] = (uint8_t)(context->direction ^ 0x01);

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = md == NULL ? -1 :
        mbedtls_md_hmac(md, key, 32, input, offset, digest);

    if (rc == 0) {
        memcpy(nonce, digest, 12);
    } else {
        mbedtls_platform_zeroize(nonce, 12);
    }

    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(digest, sizeof(digest));

    return rc;
}

/*
 * ACK AAD binds the transmitted header, full device identity,
 * and complete session transcript identifier.
 */
static int ack_make_aad(
    const iv_a_packet_context_t *context,
    uint8_t header[IV_A_ACK_HEADER_SIZE],
    uint8_t *aad,
    size_t aad_capacity,
    size_t *aad_len)
{
    if (!ack_validate_context(context) ||
        header == NULL || aad == NULL || aad_len == NULL) {
        return -1;
    }

    const size_t required =
        IV_A_ACK_HEADER_SIZE + context->device_id_len + 64U;

    if (aad_capacity < required) {
        return -1;
    }

    header[0] = ACK_MAGIC_0;
    header[1] = ACK_MAGIC_1;
    header[2] = ACK_VERSION;
    header[3] = (uint8_t)(context->direction ^ 0x01);

    ack_store_u64(header + 4, context->epoch);
    ack_store_u64(header + 12, context->sequence);

    size_t offset = 0;

    memcpy(aad + offset, header, IV_A_ACK_HEADER_SIZE);
    offset += IV_A_ACK_HEADER_SIZE;

    memcpy(aad + offset, context->device_id,
           context->device_id_len);
    offset += context->device_id_len;

    memcpy(aad + offset, context->t_sess, 32);
    offset += 32;

    memcpy(aad + offset, context->state_digest, 32U);
    offset += 32U;

    *aad_len = offset;
    return 0;
}

int iv_a_ack_create(
    const uint8_t k_aead[32],
    const uint8_t k_ack_nonce[32],
    const iv_a_packet_context_t *data_context,
    uint8_t status,
    uint8_t *ack,
    size_t ack_capacity,
    size_t *ack_len)
{
    uint8_t nonce[12] = {0};
    uint8_t header[IV_A_ACK_HEADER_SIZE] = {0};
    uint8_t aad[IV_A_ACK_HEADER_SIZE + 64 + 64] = {0};
    uint8_t plaintext[IV_A_ACK_STATUS_SIZE] = {status};
    uint8_t tag[IV_A_AEAD_TAG_SIZE] = {0};
    size_t aad_len = 0;

    if (k_aead == NULL || k_ack_nonce == NULL ||
        !ack_validate_context(data_context) ||
        ack == NULL || ack_len == NULL ||
        ack_capacity < IV_A_ACK_MAX_SIZE) {
        return -1;
    }

    *ack_len = 0;

    if (ack_make_nonce(k_ack_nonce, data_context, nonce) != 0 ||
        ack_make_aad(data_context, header, aad,
                     sizeof(aad), &aad_len) != 0) {
        goto error;
    }

    mbedtls_chachapoly_context cipher;
    mbedtls_chachapoly_init(&cipher);

    int rc = mbedtls_chachapoly_setkey(&cipher, k_aead);

    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(
            &cipher,
            sizeof(plaintext),
            nonce,
            aad,
            aad_len,
            plaintext,
            ack + IV_A_ACK_HEADER_SIZE,
            tag
        );
    }

    mbedtls_chachapoly_free(&cipher);

    if (rc != 0) {
        goto error;
    }

    memcpy(ack, header, sizeof(header));
    memcpy(ack + IV_A_ACK_HEADER_SIZE + sizeof(plaintext),
           tag, sizeof(tag));

    *ack_len = IV_A_ACK_MAX_SIZE;

    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(tag, sizeof(tag));

    return 0;

error:
    mbedtls_platform_zeroize(ack, ack_capacity);
    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return -1;
}

int iv_a_ack_verify(
    const uint8_t k_aead[32],
    const uint8_t k_ack_nonce[32],
    const iv_a_packet_context_t *data_context,
    const uint8_t *ack,
    size_t ack_len,
    uint8_t *status)
{
    uint8_t nonce[12] = {0};
    uint8_t header[IV_A_ACK_HEADER_SIZE] = {0};
    uint8_t aad[IV_A_ACK_HEADER_SIZE + 64 + 64] = {0};
    uint8_t plaintext[IV_A_ACK_STATUS_SIZE] = {0};
    size_t aad_len = 0;

    if (k_aead == NULL || k_ack_nonce == NULL ||
        !ack_validate_context(data_context) ||
        ack == NULL || status == NULL ||
        ack_len != IV_A_ACK_MAX_SIZE) {
        return -1;
    }

    if (ack_make_nonce(k_ack_nonce, data_context, nonce) != 0 ||
        ack_make_aad(data_context, header, aad,
                     sizeof(aad), &aad_len) != 0) {
        goto error;
    }

    if (memcmp(ack, header, sizeof(header)) != 0) {
        goto error;
    }

    mbedtls_chachapoly_context cipher;
    mbedtls_chachapoly_init(&cipher);

    int rc = mbedtls_chachapoly_setkey(&cipher, k_aead);

    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(
            &cipher,
            sizeof(plaintext),
            nonce,
            aad,
            aad_len,
            ack + IV_A_ACK_HEADER_SIZE + sizeof(plaintext),
            ack + IV_A_ACK_HEADER_SIZE,
            plaintext
        );
    }

    mbedtls_chachapoly_free(&cipher);

    if (rc != 0) {
        goto error;
    }

    /*
     * Accept only explicitly defined authenticated ACK statuses.
     *
     * Authentication alone does not establish that an ACK
     * status is supported by the current protocol.
     */
    switch (plaintext[0]) {
        case IV_A_ACK_STATUS_OK:
        case IV_A_ACK_STATUS_REJECTED:
        case IV_A_ACK_STATUS_RETRY:
        case IV_A_ACK_STATUS_KEY_EXPIRED:
        case IV_A_ACK_STATUS_CONFIG_EXPIRED:
            break;

        default:
            goto error;
    }

    *status = plaintext[0];

    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));

    return 0;

error:
    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    return -1;
}
