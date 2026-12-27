#include "iv_a_kdf.h"
#include "mbedtls/platform_util.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"

static int derive_hkdf_sha256(
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t output[IV_A_KDF_KEY_SIZE])
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md == NULL || ikm == NULL || output == NULL ||
        info == NULL || info_len == 0) {
        return -1;
    }

    return mbedtls_hkdf(
        md,
        salt,
        salt_len,
        ikm,
        ikm_len,
        info,
        info_len,
        output,
        IV_A_KDF_KEY_SIZE
    );
}

int iv_a_derive_master_keys(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    iv_a_master_keys_t *keys)
{
    /*
     * Simulation-compatible master-key domains.
     *
     * identity = uint16_be(length) || UTF-8 device ID
     * salt = SHA256(identity)
     * info = "EA-IOT-v1/" || identity || purpose
     */

    if (master_key == NULL || device_id == NULL ||
        device_id[0] == '\0' || keys == NULL) {
        return -1;
    }

    iv_a_clear_master_keys(keys);

    const size_t id_len = strlen(device_id);

    if (id_len == 0 || id_len > 64) {
        return -1;
    }

    static const uint8_t prefix[] = "EA-IOT-v1/";

    static const char *labels[] = {
        "MASTER-MAC",
        "MASTER-AEAD",
        "MASTER-REKEY"
    };

    uint8_t *outputs[] = {
        keys->k_mac,
        keys->k_aead,
        keys->k_rekey
    };

    uint8_t identity[66] = {0};
    uint8_t salt[32] = {0};
    uint8_t info[256] = {0};

    identity[0] = (uint8_t)(id_len >> 8);
    identity[1] = (uint8_t)(id_len & 0xffU);

    memcpy(identity + 2, device_id, id_len);

    const size_t identity_len = id_len + 2;
    const size_t prefix_len = sizeof(prefix) - 1;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = -1;

    if (md == NULL) {
        goto cleanup;
    }

    rc = mbedtls_md(
        md, identity, identity_len, salt
    );

    if (rc != 0) {
        goto cleanup;
    }

    memcpy(info, prefix, prefix_len);

    memcpy(
        info + prefix_len,
        identity,
        identity_len
    );

    const size_t base_len =
        prefix_len + identity_len;

    for (size_t i = 0; i < 3; ++i) {

        const size_t label_len = strlen(labels[i]);

        if (base_len + label_len > sizeof(info)) {
            rc = -1;
            goto cleanup;
        }

        memcpy(
            info + base_len,
            labels[i],
            label_len
        );

        rc = derive_hkdf_sha256(
            master_key,
            IV_A_KDF_KEY_SIZE,
            salt,
            sizeof(salt),
            info,
            base_len + label_len,
            outputs[i]
        );

        if (rc != 0) {
            goto cleanup;
        }
    }

cleanup:

    mbedtls_platform_zeroize(identity, sizeof(identity));
    mbedtls_platform_zeroize(salt, sizeof(salt));
    mbedtls_platform_zeroize(info, sizeof(info));

    if (rc != 0) {
        iv_a_clear_master_keys(keys);
    }

    return rc;
}

int iv_a_derive_session_keys(
    const uint8_t shared_secret[IV_A_KDF_KEY_SIZE],
    const uint8_t transcript_hash[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    iv_a_session_keys_t *keys)
{
    if (shared_secret == NULL || transcript_hash == NULL ||
        device_id == NULL || device_id[0] == '\0' || keys == NULL) {
        return -1;
    }

    iv_a_clear_session_keys(keys);

    static const char *labels[] = {
        "K_mac",
        "K_aead",
        "K_sync",
        "K_nonce",
        "K_rekey"
    };

    uint8_t *outputs[] = {
        keys->k_mac,
        keys->k_aead,
        keys->k_sync,
        keys->k_nonce,
        keys->k_rekey
    };

    char info[256];

    for (size_t i = 0; i < 5; ++i) {
        int written = snprintf(
            info,
            sizeof(info),
            "IV-A/session/v1/%s/%s",
            device_id,
            labels[i]
        );

        if (written < 0 || (size_t)written >= sizeof(info)) {
            iv_a_clear_session_keys(keys);
            return -1;
        }

        int rc = derive_hkdf_sha256(
            shared_secret,
            IV_A_KDF_KEY_SIZE,
            transcript_hash,
            IV_A_KDF_KEY_SIZE,
            (const uint8_t *)info,
            (size_t)written,
            outputs[i]
        );

        if (rc != 0) {
            mbedtls_platform_zeroize(info, sizeof(info));
            iv_a_clear_session_keys(keys);
            return rc;
        }
    }

    mbedtls_platform_zeroize(info, sizeof(info));
    return 0;
}


int iv_a_derive_bootstrap_seed(
    const uint8_t shared_secret[IV_A_KDF_KEY_SIZE],
    const uint8_t transcript_hash[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    const char *center_id,
    uint8_t seed[IV_A_KDF_KEY_SIZE])
{
    /*
     * Simulation-compatible bootstrap context:
     * EA-IOT-v1/ || encoded device identity ||
     * encoded controller identity || BOOTSTRAP
     */
    static const uint8_t prefix[] = "EA-IOT-v1/";
    static const uint8_t label[] = "BOOTSTRAP";

    if (shared_secret == NULL || transcript_hash == NULL ||
        device_id == NULL || center_id == NULL || seed == NULL) {
        return -1;
    }

    mbedtls_platform_zeroize(seed, IV_A_KDF_KEY_SIZE);

    size_t device_len = strlen(device_id);
    size_t center_len = strlen(center_id);
    size_t label_len = sizeof(label) - 1;
    uint8_t info[
        sizeof(prefix) - 1
        + 2 + 64
        + 2 + 64
        + sizeof(label) - 1
    ];

    if (device_len == 0 || device_len > 64 ||
        center_len == 0 || center_len > 64) {
        return -1;
    }

    size_t offset = 0;

    memcpy(info + offset, prefix, sizeof(prefix) - 1);
    offset += sizeof(prefix) - 1;

    info[offset++] = (uint8_t)(device_len >> 8);
    info[offset++] = (uint8_t)(device_len & 0xffU);

    memcpy(info + offset, device_id, device_len);
    offset += device_len;

    info[offset++] = (uint8_t)(center_len >> 8);
    info[offset++] = (uint8_t)(center_len & 0xffU);

    memcpy(info + offset, center_id, center_len);
    offset += center_len;

    memcpy(info + offset, label, label_len);
    offset += label_len;

    int rc = derive_hkdf_sha256(
        shared_secret,
        IV_A_KDF_KEY_SIZE,
        transcript_hash,
        IV_A_KDF_KEY_SIZE,
        info,
        offset,
        seed
    );

    mbedtls_platform_zeroize(info, sizeof(info));
    if (rc != 0) {
        mbedtls_platform_zeroize(seed, IV_A_KDF_KEY_SIZE);
    }
    return rc;
}

int iv_a_derive_session_binding(
    const uint8_t transcript_hash[IV_A_KDF_KEY_SIZE],
    uint8_t token[IV_A_KDF_KEY_SIZE])
{
    static const uint8_t label[] = "SESSION-BIND";
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (token == NULL) {
        return -1;
    }
    mbedtls_platform_zeroize(token, IV_A_KDF_KEY_SIZE);

    if (transcript_hash == NULL || md == NULL) {
        return -1;
    }

    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);

    int rc = mbedtls_md_setup(&ctx, md, 0);
    if (rc == 0) rc = mbedtls_md_starts(&ctx);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, transcript_hash, IV_A_KDF_KEY_SIZE);
    if (rc == 0) rc = mbedtls_md_update(
        &ctx, label, sizeof(label) - 1);
    if (rc == 0) rc = mbedtls_md_finish(&ctx, token);

    mbedtls_md_free(&ctx);

    if (rc != 0) {
        mbedtls_platform_zeroize(token, IV_A_KDF_KEY_SIZE);
    }
    return rc;
}


int iv_a_derive_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE])
{
    static const uint8_t label[] = "IV-A/PENDING-X25519-STORAGE/v1";

    if (master_key == NULL || device_id == NULL ||
        device_id[0] == '\0' || storage_key == NULL) {
        return -1;
    }

    size_t id_len = strlen(device_id);
    if (id_len > 64) {
        return -1;
    }

    uint8_t info[64 + sizeof(label) - 1];

    memcpy(info, device_id, id_len);
    memcpy(info + id_len, label, sizeof(label) - 1);

    int rc = derive_hkdf_sha256(
        master_key,
        IV_A_KDF_KEY_SIZE,
        NULL,
        0,
        info,
        id_len + sizeof(label) - 1,
        storage_key
    );

    mbedtls_platform_zeroize(info, sizeof(info));

    if (rc != 0) {
        mbedtls_platform_zeroize(storage_key, IV_A_KDF_KEY_SIZE);
    }

    return rc;
}


int iv_a_derive_bootstrap_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE])
{
    static const uint8_t label[] =
        "IV-A/BOOTSTRAP-STORAGE/v1";

    if (master_key == NULL || device_id == NULL ||
        device_id[0] == '\0' || storage_key == NULL) {
        return -1;
    }

    size_t id_len = strlen(device_id);
    if (id_len > 64) return -1;

    uint8_t info[64 + sizeof(label) - 1];
    memcpy(info, device_id, id_len);
    memcpy(info + id_len, label, sizeof(label) - 1);

    int rc = derive_hkdf_sha256(
        master_key, IV_A_KDF_KEY_SIZE,
        NULL, 0, info, id_len + sizeof(label) - 1,
        storage_key);

    mbedtls_platform_zeroize(info, sizeof(info));

    if (rc != 0) {
        mbedtls_platform_zeroize(storage_key, IV_A_KDF_KEY_SIZE);
    }
    return rc;
}


int iv_a_derive_partial_rekey_checkpoint_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE])
{
    static const uint8_t label[] =
        "IV-E/PARTIAL-REKEY-CHECKPOINT-STORAGE/v1";

    if (master_key == NULL || device_id == NULL ||
        device_id[0] == '\0' || storage_key == NULL) {
        return -1;
    }

    size_t id_len = strlen(device_id);
    if (id_len == 0U || id_len > 64U) {
        return -1;
    }

    uint8_t info[64U + sizeof(label) - 1U] = {0};
    memcpy(info, device_id, id_len);
    memcpy(info + id_len, label, sizeof(label) - 1U);

    int rc = derive_hkdf_sha256(
        master_key, IV_A_KDF_KEY_SIZE,
        NULL, 0U,
        info, id_len + sizeof(label) - 1U,
        storage_key);

    mbedtls_platform_zeroize(info, sizeof(info));
    if (rc != 0) {
        mbedtls_platform_zeroize(storage_key, IV_A_KDF_KEY_SIZE);
    }
    return rc;
}


static int derive_iv_d_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    const char *label,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE])
{
    if (master_key == NULL || device_id == NULL ||
        device_id[0] == '\0' || label == NULL ||
        storage_key == NULL) {
        return -1;
    }

    size_t id_len = strlen(device_id);
    size_t label_len = strlen(label);

    if (id_len == 0U || id_len > 64U ||
        label_len == 0U || id_len + label_len > 256U) {
        return -1;
    }

    uint8_t info[256] = {0};
    memcpy(info, device_id, id_len);
    memcpy(info + id_len, label, label_len);

    int rc = derive_hkdf_sha256(
        master_key,
        IV_A_KDF_KEY_SIZE,
        NULL,
        0U,
        info,
        id_len + label_len,
        storage_key);

    mbedtls_platform_zeroize(info, sizeof(info));

    if (rc != 0) {
        mbedtls_platform_zeroize(storage_key, IV_A_KDF_KEY_SIZE);
    }

    return rc;
}

int iv_a_derive_iv_d_checkpoint_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE])
{
    return derive_iv_d_storage_key(
        master_key,
        device_id,
        "IV-D/OPERATIONAL-CHECKPOINT-STORAGE/v1",
        storage_key);
}

int iv_a_derive_iv_d_journal_storage_key(
    const uint8_t master_key[IV_A_KDF_KEY_SIZE],
    const char *device_id,
    uint8_t storage_key[IV_A_KDF_KEY_SIZE])
{
    return derive_iv_d_storage_key(
        master_key,
        device_id,
        "IV-D/PENDING-PACKET-JOURNAL-STORAGE/v1",
        storage_key);
}


void iv_a_clear_master_keys(iv_a_master_keys_t *keys)
{
    if (keys != NULL) {
        mbedtls_platform_zeroize(keys, sizeof(*keys));
    }
}

void iv_a_clear_session_keys(iv_a_session_keys_t *keys)
{
    if (keys != NULL) {
        mbedtls_platform_zeroize(keys, sizeof(*keys));
    }
}
