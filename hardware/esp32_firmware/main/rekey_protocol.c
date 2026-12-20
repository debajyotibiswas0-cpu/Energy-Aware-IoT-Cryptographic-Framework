#include "rekey_protocol.h"

#include <string.h>

#include "rekey.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/platform_util.h"

#define REKEY_MAGIC_0 0x50U
#define REKEY_MAGIC_1 0x52U
#define REKEY_VERSION 2U

#define REKEY_ID_MAX 64U
#define REKEY_PREFIX_SIZE 8U
#define REKEY_COUNTER_SIZE 8U
#define REKEY_DIRECTION_DEVICE "DEVICE_TO_CONTROLLER"
#define REKEY_DIRECTION_CONTROLLER "CONTROLLER_TO_DEVICE"

static const uint8_t label_mac_key[] =
    "EA-IOT-v1/IV-F/PARTIAL-REKEY/MAC-KEY";
static const uint8_t label_aead_key[] =
    "EA-IOT-v1/IV-F/PARTIAL-REKEY/AEAD-KEY";
static const uint8_t label_request_aad[] =
    "EA-IOT-v1/IV-F/PARTIAL-REKEY/REQUEST-AAD";
static const uint8_t label_response_aad[] =
    "EA-IOT-v1/IV-F/PARTIAL-REKEY/RESPONSE-AAD";

static void store_u32_be(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t load_u32_be(const uint8_t in[4])
{
    return ((uint32_t)in[0] << 24) |
           ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) |
           (uint32_t)in[3];
}

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t load_u64_be(const uint8_t in[8])
{
    uint64_t value = 0U;
    for (size_t i = 0U; i < 8U; ++i) {
        value = (value << 8) | in[i];
    }
    return value;
}

static int validate_device_id(const char *device_id, size_t *length)
{
    if (device_id == NULL || length == NULL) {
        return -1;
    }

    size_t n = strlen(device_id);
    if (n == 0U || n > REKEY_ID_MAX) {
        return -1;
    }

    *length = n;
    return 0;
}

/* F(ID) = uint32_be(strlen(ID)) || ID. */
static int append_identity(
    uint8_t *out,
    size_t capacity,
    size_t *offset,
    const char *device_id,
    size_t id_length)
{
    if (out == NULL || offset == NULL ||
        device_id == NULL || id_length == 0U ||
        id_length > REKEY_ID_MAX ||
        *offset > capacity ||
        capacity - *offset < 4U + id_length) {
        return -1;
    }

    store_u32_be(out + *offset, (uint32_t)id_length);
    *offset += 4U;
    memcpy(out + *offset, device_id, id_length);
    *offset += id_length;
    return 0;
}

static int derive_nonce_checked(
    const iv_a_rekey_keys_t *keys,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t counter,
    uint8_t direction,
    uint8_t nonce[12])
{
    if (keys == NULL || !keys->initialized ||
        t_sess == NULL || device_id == NULL || nonce == NULL) {
        return -1;
    }

    return iv_a_rekey_derive_nonce(
        keys->mac_key,
        t_sess,
        device_id,
        counter,
        direction,
        nonce);
}


static int append_field(
    uint8_t *out, size_t capacity, size_t *offset,
    const uint8_t *data, size_t length)
{
    if (out == NULL || offset == NULL || data == NULL ||
        length > UINT32_MAX ||
        *offset > capacity ||
        capacity - *offset < 4U ||
        capacity - *offset - 4U < length) {
        return -1;
    }

    store_u32_be(out + *offset, (uint32_t)length);
    *offset += 4U;

    memcpy(out + *offset, data, length);
    *offset += length;
    return 0;
}

static int append_rekey_identity(
    uint8_t *out, size_t capacity, size_t *offset,
    const char *device_id, size_t id_length,
    const uint8_t t_sess[32])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t session_id[64];

    for (size_t i = 0; i < 32U; ++i) {
        session_id[2U * i] = hex[t_sess[i] >> 4];
        session_id[2U * i + 1U] = hex[t_sess[i] & 0x0fU];
    }

    if (append_identity(out, capacity, offset,
                        device_id, id_length) != 0) {
        return -1;
    }

    return append_field(out, capacity, offset,
                        session_id, sizeof(session_id));
}

static int build_request_aad(
    const uint8_t t_sess[32],
    const char *device_id,
    size_t id_length,
    uint64_t device_counter,
    uint8_t aad[320],
    size_t *aad_length)
{
    static const uint8_t direction[] = REKEY_DIRECTION_DEVICE;
    size_t offset = 0U;

    if (t_sess == NULL || device_id == NULL ||
        aad == NULL || aad_length == NULL) {
        return -1;
    }

    memcpy(aad, label_request_aad, sizeof(label_request_aad) - 1U);
    offset += sizeof(label_request_aad) - 1U;

    if (append_rekey_identity(aad, 320U, &offset,
                              device_id, id_length, t_sess) != 0) {
        return -1;
    }

    store_u64_be(aad + offset, device_counter);
    offset += 8U;

    if (append_field(aad, 320U, &offset, t_sess, 32U) != 0) {
        return -1;
    }

    memcpy(aad + offset, direction, sizeof(direction) - 1U);
    offset += sizeof(direction) - 1U;

    *aad_length = offset;
    return 0;
}

static int build_response_aad(
    const uint8_t t_sess[32],
    const char *device_id,
    size_t id_length,
    uint64_t device_counter,
    uint64_t coordinator_counter,
    const uint8_t nonce_device[12],
    const uint8_t nonce_coordinator[12],
    uint8_t aad[320],
    size_t *aad_length)
{
    static const uint8_t direction[] = REKEY_DIRECTION_CONTROLLER;
    size_t offset = 0U;

    if (t_sess == NULL || device_id == NULL ||
        nonce_device == NULL || nonce_coordinator == NULL ||
        aad == NULL || aad_length == NULL) {
        return -1;
    }

    memcpy(aad, label_response_aad, sizeof(label_response_aad) - 1U);
    offset += sizeof(label_response_aad) - 1U;

    if (append_rekey_identity(aad, 320U, &offset,
                              device_id, id_length, t_sess) != 0) {
        return -1;
    }

    store_u64_be(aad + offset, device_counter);
    offset += 8U;

    store_u64_be(aad + offset, coordinator_counter);
    offset += 8U;

    if (append_field(aad, 320U, &offset, nonce_device, 12U) != 0 ||
        append_field(aad, 320U, &offset, nonce_coordinator, 12U) != 0 ||
        append_field(aad, 320U, &offset, t_sess, 32U) != 0) {
        return -1;
    }

    memcpy(aad + offset, direction, sizeof(direction) - 1U);
    offset += sizeof(direction) - 1U;

    *aad_length = offset;
    return 0;
}

static int write_prefix(
    uint8_t *message,
    size_t capacity,
    uint8_t message_type,
    size_t id_length)
{
    if (message == NULL || id_length == 0U ||
        id_length > REKEY_ID_MAX ||
        capacity < REKEY_PREFIX_SIZE) {
        return -1;
    }

    message[0] = REKEY_MAGIC_0;
    message[1] = REKEY_MAGIC_1;
    message[2] = REKEY_VERSION;
    message[3] = message_type;
    store_u32_be(message + 4U, (uint32_t)id_length);
    return 0;
}

static int check_prefix(
    const uint8_t *message,
    size_t message_length,
    uint8_t expected_type,
    const char *expected_device_id,
    size_t *id_length)
{
    size_t expected_id_length = 0U;

    if (message == NULL || expected_device_id == NULL ||
        id_length == NULL ||
        validate_device_id(expected_device_id, &expected_id_length) != 0 ||
        message_length < REKEY_PREFIX_SIZE) {
        return -1;
    }

    if (message[0] != REKEY_MAGIC_0 ||
        message[1] != REKEY_MAGIC_1 ||
        message[2] != REKEY_VERSION ||
        message[3] != expected_type) {
        return -1;
    }

    uint32_t wire_id_length = load_u32_be(message + 4U);
    if (wire_id_length != expected_id_length ||
        wire_id_length > REKEY_ID_MAX ||
        message_length < REKEY_PREFIX_SIZE + wire_id_length ||
        memcmp(message + REKEY_PREFIX_SIZE,
               expected_device_id, expected_id_length) != 0) {
        return -1;
    }

    *id_length = expected_id_length;
    return 0;
}

int iv_a_rekey_derive_protocol_keys(
    const uint8_t k_m_i[32],
    const uint8_t t_sess[32],
    iv_a_rekey_keys_t *keys)
{
    const uint8_t zero_salt[32] = {0};

    if (k_m_i == NULL || t_sess == NULL || keys == NULL) {
        return -1;
    }

    memset(keys, 0, sizeof(*keys));

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return -1;
    }

    int rc = mbedtls_hkdf(
        md, zero_salt, sizeof(zero_salt),
        k_m_i, 32U,
        label_mac_key, sizeof(label_mac_key) - 1U,
        keys->mac_key, sizeof(keys->mac_key));

    if (rc == 0) {
        rc = mbedtls_hkdf(
            md, zero_salt, sizeof(zero_salt),
            k_m_i, 32U,
            label_aead_key, sizeof(label_aead_key) - 1U,
            keys->aead_key, sizeof(keys->aead_key));
    }

    if (rc != 0) {
        mbedtls_platform_zeroize(keys, sizeof(*keys));
        return -1;
    }

    keys->initialized = 1U;
    return 0;
}

int iv_a_rekey_build_request(
    const iv_a_rekey_keys_t *keys,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t device_counter,
    const uint8_t nonce_device[IV_A_REKEY_PROTOCOL_NONCE_SIZE],
    uint8_t *message,
    size_t message_capacity,
    size_t *message_len)
{
    uint8_t expected_nonce[12] = {0};
    uint8_t aad[320] = {0};
    uint8_t plaintext[4U + REKEY_ID_MAX + 8U + 4U + 12U] = {0};
    uint8_t tag[16] = {0};
    size_t id_length = 0U;
    size_t aad_length = 0U;
    size_t plaintext_length = 0U;
    size_t offset = 0U;
    int rc = -1;
    mbedtls_chachapoly_context cipher;

    if (message_len != NULL) {
        *message_len = 0U;
    }

    if (keys == NULL || !keys->initialized ||
        t_sess == NULL || nonce_device == NULL || device_counter == 0U ||
        message == NULL || message_len == NULL ||
        validate_device_id(device_id, &id_length) != 0) {
        return -1;
    }

    const size_t required =
        REKEY_PREFIX_SIZE + id_length + 8U + 12U +
        (4U + id_length + 8U + 4U + 12U) + 16U;

    if (required > message_capacity ||
        required > IV_A_REKEY_PROTOCOL_MAX_SIZE) {
        return -1;
    }

    if (derive_nonce_checked(
            keys, t_sess, device_id, device_counter,
            IV_A_REKEY_MESSAGE_REQUEST, expected_nonce) != 0 ||
        memcmp(expected_nonce, nonce_device, 12U) != 0 ||
        build_request_aad(
            t_sess, device_id, id_length,
            device_counter, aad, &aad_length) != 0) {
        goto cleanup;
    }

    if (write_prefix(message, message_capacity,
                     IV_A_REKEY_MESSAGE_REQUEST, id_length) != 0) {
        goto cleanup;
    }

    offset = REKEY_PREFIX_SIZE;
    memcpy(message + offset, device_id, id_length);
    offset += id_length;
    store_u64_be(message + offset, device_counter);
    offset += 8U;
    memcpy(message + offset, nonce_device, 12U);
    offset += 12U;

    if (append_identity(plaintext, sizeof(plaintext),
                        &plaintext_length, device_id, id_length) != 0) {
        goto cleanup;
    }
    store_u64_be(plaintext + plaintext_length, device_counter);
    plaintext_length += 8U;
    if (append_field(plaintext, sizeof(plaintext),
                     &plaintext_length, nonce_device, 12U) != 0) {
        goto cleanup;
    }

    mbedtls_chachapoly_init(&cipher);
    rc = mbedtls_chachapoly_setkey(&cipher, keys->aead_key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(
            &cipher,
            plaintext_length,
            nonce_device,
            aad,
            aad_length,
            plaintext,
            message + offset,
            tag);
    }
    mbedtls_chachapoly_free(&cipher);

    if (rc != 0) {
        rc = -1;
        goto cleanup;
    }

    offset += plaintext_length;
    memcpy(message + offset, tag, sizeof(tag));
    offset += sizeof(tag);
    *message_len = offset;
    rc = 0;

cleanup:
    if (rc != 0 && message != NULL && message_capacity != 0U) {
        mbedtls_platform_zeroize(message, message_capacity);
    }
    mbedtls_platform_zeroize(expected_nonce, sizeof(expected_nonce));
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return rc;
}

int iv_a_rekey_accept_response(
    const iv_a_rekey_keys_t *keys,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t expected_device_counter,
    uint64_t minimum_coordinator_counter,
    const uint8_t expected_nonce_device[12],
    const uint8_t *message,
    size_t message_len,
    uint64_t *authenticated_coordinator_counter,
    uint8_t nonce_coordinator[12])
{
    uint8_t aad[320] = {0};
    uint8_t expected_nonce[12] = {0};
    uint8_t plaintext[40] = {0};
    uint8_t expected_plaintext[40] = {0};
    uint8_t tag[16] = {0};
    uint8_t nonce[12] = {0};
    size_t id_length = 0U;
    size_t aad_length = 0U;
    size_t offset = 0U;
    uint64_t device_counter = 0U;
    uint64_t coordinator_counter = 0U;
    int rc = -1;
    mbedtls_chachapoly_context cipher;

    if (nonce_coordinator != NULL) {
        mbedtls_platform_zeroize(nonce_coordinator, 12U);
    }
    if (authenticated_coordinator_counter != NULL) {
        *authenticated_coordinator_counter = 0U;
    }

    if (keys == NULL || !keys->initialized ||
        t_sess == NULL || expected_nonce_device == NULL ||
        message == NULL || authenticated_coordinator_counter == NULL ||
        nonce_coordinator == NULL ||
        check_prefix(message, message_len,
                     IV_A_REKEY_MESSAGE_RESPONSE,
                     device_id, &id_length) != 0) {
        return -1;
    }

    const size_t required =
        REKEY_PREFIX_SIZE + id_length + 8U + 8U + 12U + 12U + 40U + 16U;

    if (message_len != required ||
        required > IV_A_REKEY_PROTOCOL_MAX_SIZE) {
        return -1;
    }

    offset = REKEY_PREFIX_SIZE + id_length;
    device_counter = load_u64_be(message + offset);
    offset += 8U;
    coordinator_counter = load_u64_be(message + offset);
    offset += 8U;

    if (device_counter == 0U || device_counter != expected_device_counter ||
        coordinator_counter <= minimum_coordinator_counter) {
        goto cleanup;
    }

    if (memcmp(message + offset, expected_nonce_device, 12U) != 0) {
        goto cleanup;
    }

    const uint8_t *wire_nonce_device = message + offset;
    offset += 12U;
    const uint8_t *wire_nonce_coordinator = message + offset;
    offset += 12U;
    const uint8_t *ciphertext = message + offset;
    offset += 40U;
    const uint8_t *wire_tag = message + offset;

    if (derive_nonce_checked(
            keys, t_sess, device_id, coordinator_counter,
            IV_A_REKEY_MESSAGE_RESPONSE, expected_nonce) != 0 ||
        memcmp(expected_nonce, wire_nonce_coordinator, 12U) != 0 ||
        build_response_aad(
            t_sess, device_id, id_length,
            device_counter, coordinator_counter,
            wire_nonce_device, wire_nonce_coordinator, aad, &aad_length) != 0) {
        goto cleanup;
    }

    memcpy(nonce, wire_nonce_coordinator, sizeof(nonce));
    mbedtls_chachapoly_init(&cipher);
    rc = mbedtls_chachapoly_setkey(&cipher, keys->aead_key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(
            &cipher, sizeof(plaintext), nonce,
            aad, aad_length, wire_tag,
            ciphertext, plaintext);
    }
    mbedtls_chachapoly_free(&cipher);

    if (rc != 0) {
        rc = -1;
        goto cleanup;
    }

    store_u32_be(expected_plaintext, 12U);
    memcpy(expected_plaintext + 4U, expected_nonce_device, 12U);
    store_u64_be(expected_plaintext + 16U, coordinator_counter);
    store_u32_be(expected_plaintext + 24U, 12U);
    memcpy(expected_plaintext + 28U, wire_nonce_coordinator, 12U);

    if (memcmp(plaintext, expected_plaintext,
               sizeof(expected_plaintext)) != 0) {
        rc = -1;
        goto cleanup;
    }

    memcpy(nonce_coordinator, wire_nonce_coordinator, 12U);
    *authenticated_coordinator_counter = coordinator_counter;
    rc = 0;

cleanup:
    if (rc != 0) {
        mbedtls_platform_zeroize(nonce_coordinator, 12U);
        *authenticated_coordinator_counter = 0U;
    }
    mbedtls_platform_zeroize(aad, sizeof(aad));
    mbedtls_platform_zeroize(expected_nonce, sizeof(expected_nonce));
    mbedtls_platform_zeroize(plaintext, sizeof(plaintext));
    mbedtls_platform_zeroize(expected_plaintext, sizeof(expected_plaintext));
    mbedtls_platform_zeroize(tag, sizeof(tag));
    mbedtls_platform_zeroize(nonce, sizeof(nonce));
    return rc;
}

void iv_a_rekey_clear_protocol_keys(iv_a_rekey_keys_t *keys)
{
    if (keys != NULL) {
        mbedtls_platform_zeroize(keys, sizeof(*keys));
    }
}
