#include "key_manager.h"

#include <string.h>

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define IV_A_MAX_ID_LENGTH 64

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)(value & 0xffU);
        value >>= 8;
    }
}

static int hkdf_sha256(
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *output,
    size_t output_len)
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md == NULL || ikm == NULL || ikm_len == 0 ||
        (salt == NULL && salt_len != 0) ||
        info == NULL || info_len == 0 ||
        output == NULL || output_len == 0) {
        return -1;
    }

    return mbedtls_hkdf(
        md, salt, salt_len,
        ikm, ikm_len,
        info, info_len,
        output, output_len
    );
}

static void store_u32_be(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static int build_initial_session_info(
    const char *device_id,
    const char *center_id,
    uint8_t *info,
    size_t info_capacity,
    size_t *info_len)
{
    static const uint8_t label[] = "SESSION-KEY";

    if (device_id == NULL || center_id == NULL ||
        info == NULL || info_len == NULL) {
        return -1;
    }

    size_t device_len = strlen(device_id);
    size_t center_len = strlen(center_id);
    size_t required = 4U + device_len + 4U + center_len +
                      8U + sizeof(label) - 1U;

    if (device_len == 0U || device_len > IV_A_MAX_ID_LENGTH ||
        center_len == 0U || center_len > IV_A_MAX_ID_LENGTH ||
        required > info_capacity) {
        return -1;
    }

    size_t offset = 0U;

    store_u32_be(info + offset, (uint32_t)device_len);
    offset += 4U;
    memcpy(info + offset, device_id, device_len);
    offset += device_len;

    store_u32_be(info + offset, (uint32_t)center_len);
    offset += 4U;
    memcpy(info + offset, center_id, center_len);
    offset += center_len;

    store_u64_be(info + offset, 0U);
    offset += 8U;

    memcpy(info + offset, label, sizeof(label) - 1U);
    offset += sizeof(label) - 1U;

    *info_len = offset;
    return 0;
}

static int build_identity_info(
    const char *device_id,
    const char *center_id,
    uint64_t epoch,
    const char *label,
    uint8_t *info,
    size_t info_capacity,
    size_t *info_len)
{
    static const uint8_t domain[] = "IV-A/";

    if (device_id == NULL || center_id == NULL ||
        label == NULL || info == NULL || info_len == NULL) {
        return -1;
    }

    size_t device_len = strlen(device_id);
    size_t center_len = strlen(center_id);
    size_t label_len = strlen(label);

    size_t required = sizeof(domain) - 1 +
                      device_len + 1 +
                      center_len + 1 +
                      8 + 1 + label_len;

    if (device_len == 0 || device_len > IV_A_MAX_ID_LENGTH ||
        center_len == 0 || center_len > IV_A_MAX_ID_LENGTH ||
        required > info_capacity) {
        return -1;
    }

    size_t offset = 0;

    memcpy(info + offset, domain, sizeof(domain) - 1);
    offset += sizeof(domain) - 1;

    memcpy(info + offset, device_id, device_len);
    offset += device_len;

    info[offset++] = '/';

    memcpy(info + offset, center_id, center_len);
    offset += center_len;

    info[offset++] = '/';

    store_u64_be(info + offset, epoch);
    offset += 8;

    info[offset++] = '/';

    memcpy(info + offset, label, label_len);
    offset += label_len;

    *info_len = offset;
    return 0;
}

int iv_a_derive_temporary_key(
    const uint8_t w_t[32],
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t epoch,
    uint8_t k_temp[32])
{
    static const uint8_t label[] = "TEMP";
    uint8_t info[32 + IV_A_MAX_ID_LENGTH + 8 + sizeof(label) - 1];
    uint8_t epoch_bytes[8];

    if (w_t == NULL || t_sess == NULL ||
        device_id == NULL || k_temp == NULL) {
        return -1;
    }

    size_t id_len = strlen(device_id);
    if (id_len == 0 || id_len > IV_A_MAX_ID_LENGTH) {
        return -1;
    }

    size_t offset = 0;
    memcpy(info + offset, t_sess, 32);
    offset += 32;
    memcpy(info + offset, device_id, id_len);
    offset += id_len;

    store_u64_be(epoch_bytes, epoch);
    memcpy(info + offset, epoch_bytes, sizeof(epoch_bytes));
    offset += sizeof(epoch_bytes);
    memcpy(info + offset, label, sizeof(label) - 1);
    offset += sizeof(label) - 1;

    int rc = hkdf_sha256(
        w_t, 32, NULL, 0, info, offset, k_temp, 32
    );

    if (rc != 0) {
        mbedtls_platform_zeroize(k_temp, 32);
    }
    mbedtls_platform_zeroize(info, sizeof(info));
    mbedtls_platform_zeroize(epoch_bytes, sizeof(epoch_bytes));
    return rc;
}

int iv_a_key_manager_initialize(
    iv_a_key_manager_t *manager,
    const uint8_t shared_secret[32],
    const uint8_t k_temp_0[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    uint64_t initial_epoch)
{
    uint8_t ikm[64] = {0};
    uint8_t info[192] = {0};
    size_t info_len = 0U;

    if (manager == NULL || shared_secret == NULL ||
        k_temp_0 == NULL || t_sess == NULL ||
        device_id == NULL || center_id == NULL ||
        initial_epoch != 0U) {
        return -1;
    }

    iv_a_key_manager_clear(manager);

    memcpy(ikm, shared_secret, 32U);
    memcpy(ikm + 32U, k_temp_0, 32U);

    int rc = build_initial_session_info(
        device_id, center_id, info, sizeof(info), &info_len);

    if (rc == 0) {
        rc = hkdf_sha256(
            ikm, sizeof(ikm),
            t_sess, 32U,
            info, info_len,
            manager->k_session, 32U);
    }

    if (rc == 0) {
        manager->epoch = 0U;
        manager->initialized = true;
    } else {
        iv_a_key_manager_clear(manager);
    }

    mbedtls_platform_zeroize(ikm, sizeof(ikm));
    mbedtls_platform_zeroize(info, sizeof(info));

    return rc;
}

int iv_a_key_manager_reinitialize_partial(
    iv_a_key_manager_t *manager,
    const uint8_t new_seed_i[32],
    const uint8_t k_temp_0[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id)
{
    uint8_t ikm[64] = {0};
    uint8_t info[192] = {0};
    size_t info_len = 0;

    if (manager == NULL || new_seed_i == NULL ||
        k_temp_0 == NULL || t_sess == NULL ||
        device_id == NULL || center_id == NULL) {
        return -1;
    }

    memcpy(ikm, new_seed_i, 32);
    memcpy(ikm + 32, k_temp_0, 32);

    int rc = build_identity_info(
        device_id,
        center_id,
        0U,
        "PARTIAL-REKEY-SESSION-KEY",
        info,
        sizeof(info),
        &info_len);

    uint8_t candidate_key[32] = {0};

    if (rc == 0) {
        rc = hkdf_sha256(
            ikm,
            sizeof(ikm),
            t_sess,
            32,
            info,
            info_len,
            candidate_key,
            sizeof(candidate_key));
    }

    if (rc == 0) {
        iv_a_key_manager_clear(manager);
        memcpy(manager->k_session, candidate_key, sizeof(candidate_key));
        manager->epoch = 0U;
        manager->initialized = true;
    }

    mbedtls_platform_zeroize(ikm, sizeof(ikm));
    mbedtls_platform_zeroize(info, sizeof(info));
    mbedtls_platform_zeroize(candidate_key, sizeof(candidate_key));

    return rc;
}

int iv_a_key_manager_advance(
    iv_a_key_manager_t *manager,
    const uint8_t k_temp_next[32],
    const uint8_t t_sess[32],
    uint64_t next_epoch)
{
    uint8_t ikm[64];
    uint8_t info[64];
    uint8_t next_key[32];
    uint8_t epoch_bytes[8];

    if (manager == NULL || !manager->initialized ||
        k_temp_next == NULL || t_sess == NULL ||
        manager->epoch >= UINT64_MAX - 1U ||
        next_epoch != manager->epoch + 1U) {
        return -1;
    }

    memcpy(ikm, manager->k_session, 32);
    memcpy(ikm + 32, k_temp_next, 32);

    size_t offset = 0;

    store_u64_be(epoch_bytes, next_epoch);
    memcpy(info + offset, epoch_bytes, sizeof(epoch_bytes));
    offset += sizeof(epoch_bytes);

    static const uint8_t label[] = "KEY-UPDATE";
    memcpy(info + offset, label, sizeof(label) - 1U);
    offset += sizeof(label) - 1U;

    int rc = hkdf_sha256(
        ikm, sizeof(ikm),
        t_sess, 32,
        info, offset,
        next_key, sizeof(next_key)
    );

    if (rc == 0) {
        /*
         * Commit only after successful derivation.
         * The previous session key is erased.
         */
        mbedtls_platform_zeroize(
            manager->k_session, sizeof(manager->k_session)
        );

        memcpy(manager->k_session, next_key, sizeof(next_key));
        manager->epoch = next_epoch;
    } else {
        mbedtls_platform_zeroize(
            manager->k_session, sizeof(manager->k_session)
        );
        manager->initialized = false;
    }

    mbedtls_platform_zeroize(ikm, sizeof(ikm));
    mbedtls_platform_zeroize(info, sizeof(info));
    mbedtls_platform_zeroize(next_key, sizeof(next_key));
    mbedtls_platform_zeroize(epoch_bytes, sizeof(epoch_bytes));

    return rc;
}

int iv_a_key_manager_get_epoch_keys(
    const iv_a_key_manager_t *manager,
    const uint8_t t_sess[32],
    const char *device_id,
    iv_a_epoch_keys_t *keys)
{
    static const char prefix[] =
        "EA-IOT-v1/KEY-DERIVATION/OPERATIONAL/";

    static const char hex[] = "0123456789abcdef";

    static const char *labels[] = {
        "APPLICATION-AEAD",
        "APPLICATION-ENC-NONCE",
        "ACK-AEAD",
        "ACK-NONCE"
    };

    uint8_t info[256];
    size_t offset = 0;
    size_t device_len;

    if (manager == NULL || !manager->initialized ||
        t_sess == NULL || device_id == NULL ||
        keys == NULL) {
        return -1;
    }

    device_len = strlen(device_id);

    if (device_len == 0U || device_len > 64U) {
        return -1;
    }

    uint8_t *outputs[] = {
        keys->k_aead,
        keys->k_enc_nonce,
        keys->k_ack_aead,
        keys->k_ack_nonce
    };

    mbedtls_platform_zeroize(keys, sizeof(*keys));

    memcpy(info + offset, prefix, sizeof(prefix) - 1U);
    offset += sizeof(prefix) - 1U;

    /* Simulation-compatible device identity: BE32 length. */
    info[offset++] = 0U;
    info[offset++] = 0U;
    info[offset++] = 0U;
    info[offset++] = (uint8_t)device_len;

    memcpy(info + offset, device_id, device_len);
    offset += device_len;

    /* Canonical hardware session identifier: lowercase hex(T_sess). */
    info[offset++] = 0U;
    info[offset++] = 0U;
    info[offset++] = 0U;
    info[offset++] = 64U;

    for (size_t i = 0U; i < 32U; ++i) {
        info[offset++] = (uint8_t)hex[t_sess[i] >> 4];
        info[offset++] = (uint8_t)hex[t_sess[i] & 0x0fU];
    }

    /* Explicit epoch binding. */
    for (size_t i = 0U; i < 8U; ++i) {
        info[offset++] =
            (uint8_t)(manager->epoch >> (56U - 8U * i));
    }

    memcpy(info + offset, t_sess, 32U);
    offset += 32U;

    info[offset++] = '/';

    for (size_t i = 0U; i < 4U; ++i) {

        size_t label_len = strlen(labels[i]);

        memcpy(info + offset, labels[i], label_len);

        int rc = hkdf_sha256(
            manager->k_session, 32U,
            NULL, 0U,
            info, offset + label_len,
            outputs[i], 32U
        );

        if (rc != 0) {
            iv_a_epoch_keys_clear(keys);
            mbedtls_platform_zeroize(info, sizeof(info));
            return rc;
        }
    }

    mbedtls_platform_zeroize(info, sizeof(info));

    return 0;
}

void iv_a_key_manager_clear(iv_a_key_manager_t *manager)
{
    if (manager == NULL) {
        return;
    }

    mbedtls_platform_zeroize(manager, sizeof(*manager));
}

void iv_a_epoch_keys_clear(iv_a_epoch_keys_t *keys)
{
    if (keys == NULL) {
        return;
    }

    mbedtls_platform_zeroize(keys, sizeof(*keys));
}
