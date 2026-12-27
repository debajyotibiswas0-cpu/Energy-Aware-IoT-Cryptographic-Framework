#include "iv_a_registration.h"

#include <string.h>

#include "mbedtls/chachapoly.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static int append_field(
    uint8_t *out,
    size_t capacity,
    size_t *offset,
    const uint8_t *data,
    size_t length)
{
    if (length > 255 || *offset + 1 + length > capacity) {
        return -1;
    }

    out[(*offset)++] = (uint8_t)length;
    memcpy(out + *offset, data, length);
    *offset += length;
    return 0;
}

int iv_a_registration_nonce(
    const uint8_t k_mac[32],
    const char *domain,
    uint64_t counter,
    uint8_t nonce[IV_A_REG_NONCE_SIZE])
{
    if (k_mac == NULL || domain == NULL ||
        nonce == NULL || domain[0] == '\0') {
        return -1;
    }

    uint8_t input[64 + 8];
    uint8_t digest[32];
    size_t domain_length = strlen(domain);

    if (domain_length > 64) {
        return -1;
    }

    memcpy(input, domain, domain_length);
    store_u64_be(input + domain_length, counter);

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = md == NULL ? -1 :
        mbedtls_md_hmac(
            md, k_mac, 32,
            input, domain_length + 8,
            digest
        );

    if (rc == 0) {
        memcpy(nonce, digest, IV_A_REG_NONCE_SIZE);
    } else {
        mbedtls_platform_zeroize(nonce, IV_A_REG_NONCE_SIZE);
    }

    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return rc;
}

int iv_a_registration_aad(
    const char *device_id,
    const char *center_id,
    const char *message_type,
    uint64_t counter,
    uint8_t direction,
    uint8_t *aad,
    size_t aad_capacity,
    size_t *aad_length)
{
    static const uint8_t prefix[] = "IV-A-REG-v1";

    if (aad_length != NULL) {
        *aad_length = 0;
    }

    if (device_id == NULL || center_id == NULL ||
        message_type == NULL || aad == NULL ||
        aad_length == NULL || direction > 1) {
        return -1;
    }

    size_t device_length = strlen(device_id);
    size_t center_length = strlen(center_id);
    size_t type_length = strlen(message_type);

    if (device_length == 0 ||
        device_length > IV_A_REG_MAX_ID_SIZE ||
        center_length == 0 ||
        center_length > IV_A_REG_MAX_ID_SIZE ||
        type_length == 0 || type_length > 32) {
        return -1;
    }

    for (size_t i = 0; i < type_length; ++i) {
        if ((unsigned char)message_type[i] > 0x7f) {
            return -1;
        }
    }

    size_t offset = 0;

    if (sizeof(prefix) - 1 > aad_capacity) {
        return -1;
    }

    memcpy(aad + offset, prefix, sizeof(prefix) - 1);
    offset += sizeof(prefix) - 1;

    if (append_field(aad, aad_capacity, &offset,
                     (const uint8_t *)device_id, device_length) != 0 ||
        append_field(aad, aad_capacity, &offset,
                     (const uint8_t *)center_id, center_length) != 0 ||
        append_field(aad, aad_capacity, &offset,
                     (const uint8_t *)message_type, type_length) != 0 ||
        offset + 9 > aad_capacity) {
        return -1;
    }

    aad[offset++] = direction;
    store_u64_be(aad + offset, counter);
    offset += 8;

    *aad_length = offset;
    return 0;
}

int iv_a_registration_encrypt(
    const uint8_t k_aead[32],
    const uint8_t nonce[IV_A_REG_NONCE_SIZE],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *plaintext,
    size_t plaintext_length,
    uint8_t *ciphertext,
    size_t ciphertext_capacity,
    size_t *ciphertext_length)
{
    if (ciphertext_length != NULL) {
        *ciphertext_length = 0;
    }

    if (k_aead == NULL || nonce == NULL ||
        aad == NULL || aad_length == 0 ||
        aad_length > IV_A_REG_MAX_AAD_SIZE ||
        plaintext == NULL || plaintext_length == 0 ||
        plaintext_length > IV_A_REG_MAX_DATA_SIZE ||
        ciphertext == NULL || ciphertext_length == NULL ||
        ciphertext_capacity < plaintext_length + IV_A_REG_TAG_SIZE) {
        return -1;
    }

    *ciphertext_length = 0;

    mbedtls_chachapoly_context ctx;
    uint8_t tag[IV_A_REG_TAG_SIZE];

    mbedtls_chachapoly_init(&ctx);

    int rc = mbedtls_chachapoly_setkey(&ctx, k_aead);

    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(
            &ctx,
            plaintext_length,
            nonce,
            aad,
            aad_length,
            plaintext,
            ciphertext,
            tag
        );
    }

    mbedtls_chachapoly_free(&ctx);

    if (rc == 0) {
        memcpy(ciphertext + plaintext_length, tag, sizeof(tag));
        *ciphertext_length = plaintext_length + sizeof(tag);
    } else {
        mbedtls_platform_zeroize(ciphertext, ciphertext_capacity);
    }

    mbedtls_platform_zeroize(tag, sizeof(tag));
    return rc;
}

int iv_a_registration_decrypt(
    const uint8_t k_aead[32],
    const uint8_t nonce[IV_A_REG_NONCE_SIZE],
    const uint8_t *aad,
    size_t aad_length,
    const uint8_t *ciphertext,
    size_t ciphertext_length,
    uint8_t *plaintext,
    size_t plaintext_capacity,
    size_t *plaintext_length)
{
    if (plaintext_length != NULL) {
        *plaintext_length = 0;
    }

    if (k_aead == NULL || nonce == NULL ||
        aad == NULL || aad_length == 0 ||
        aad_length > IV_A_REG_MAX_AAD_SIZE ||
        ciphertext == NULL ||
        ciphertext_length <= IV_A_REG_TAG_SIZE ||
        plaintext == NULL || plaintext_length == NULL) {
        return -1;
    }

    size_t data_length = ciphertext_length - IV_A_REG_TAG_SIZE;

    if (data_length > IV_A_REG_MAX_DATA_SIZE ||
        data_length > plaintext_capacity) {
        return -1;
    }

    *plaintext_length = 0;

    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);

    int rc = mbedtls_chachapoly_setkey(&ctx, k_aead);

    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(
            &ctx,
            data_length,
            nonce,
            aad,
            aad_length,
            ciphertext + data_length,
            ciphertext,
            plaintext
        );
    }

    mbedtls_chachapoly_free(&ctx);

    if (rc == 0) {
        *plaintext_length = data_length;
    } else {
        mbedtls_platform_zeroize(plaintext, plaintext_capacity);
    }

    return rc;
}
