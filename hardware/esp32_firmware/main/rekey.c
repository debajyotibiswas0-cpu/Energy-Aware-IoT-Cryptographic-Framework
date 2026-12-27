#include "rekey.h"
#include "experiment_nvs_namespace.h"

#include <string.h>
#include <limits.h>

#include "mbedtls/md.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/platform_util.h"

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

void iv_a_rekey_init(
    iv_a_rekey_state_t *state,
    uint64_t device_counter,
    uint64_t coordinator_counter)
{
    if (state == NULL) {
        return;
    }

    state->device_counter = device_counter;
    state->coordinator_counter = coordinator_counter;
    state->initialized = true;
}

/*
 * Derive a domain-separated rekey nonce.
 *
 * The direction value distinguishes the device-generated and
 * coordinator-generated nonce domains.
 *
 * Counter values must be persistent and must never be rolled back.
 */
int iv_a_rekey_derive_nonce(
    const uint8_t k_mac[32],
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t transaction_counter,
    uint8_t direction,
    uint8_t nonce[IV_A_REKEY_NONCE_SIZE])
{
    static const uint8_t device_label[] = "PARTIAL-REKEY-D";
    static const uint8_t coordinator_label[] = "PARTIAL-REKEY-C";

    uint8_t input[sizeof(coordinator_label) - 1 + 4 + 64 + 4 + 64 + 8 + 4 + 32];
    uint8_t digest[32];
    uint8_t id_length_be[4];
    const uint8_t *label = NULL;
    size_t label_length = 0U;
    size_t offset = 0U;
    size_t id_length;
    int rc = -1;

    if (k_mac == NULL || t_sess == NULL ||
        device_id == NULL || nonce == NULL) {
        return -1;
    }

    id_length = strlen(device_id);
    if (id_length == 0U || id_length > 64U) {
        return -1;
    }

    if (direction == 0x01U) {
        label = device_label;
        label_length = sizeof(device_label) - 1U;
    } else if (direction == 0x02U) {
        label = coordinator_label;
        label_length = sizeof(coordinator_label) - 1U;
    } else {
        return -1;
    }

    id_length_be[0] = (uint8_t)(id_length >> 24);
    id_length_be[1] = (uint8_t)(id_length >> 16);
    id_length_be[2] = (uint8_t)(id_length >> 8);
    id_length_be[3] = (uint8_t)id_length;

    memcpy(input + offset, label, label_length);
    offset += label_length;

    memcpy(input + offset, id_length_be, sizeof(id_length_be));
    offset += sizeof(id_length_be);

    memcpy(input + offset, device_id, id_length);
    offset += id_length;

    /* Canonical session identity: lowercase hexadecimal T_sess. */
    static const char hex[] = "0123456789abcdef";
    memcpy(input + offset, (const uint8_t[]){0, 0, 0, 64}, 4U);
    offset += 4U;

    for (size_t i = 0; i < 32U; ++i) {
        input[offset++] = hex[t_sess[i] >> 4];
        input[offset++] = hex[t_sess[i] & 0x0fU];
    }

    store_u64_be(input + offset, transaction_counter);
    offset += 8U;

    memcpy(input + offset, (const uint8_t[]){0, 0, 0, 32}, 4U);
    offset += 4U;
    memcpy(input + offset, t_sess, 32U);
    offset += 32U;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md != NULL) {
        rc = mbedtls_md_hmac(md, k_mac, 32, input, offset, digest);
    }

    if (rc == 0) {
        memcpy(nonce, digest, IV_A_REKEY_NONCE_SIZE);
    } else {
        mbedtls_platform_zeroize(nonce, IV_A_REKEY_NONCE_SIZE);
    }

    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(id_length_be, sizeof(id_length_be));

    return rc;
}

int iv_a_rekey_derive_seed(
    const uint8_t k_m_i[32],
    const uint8_t nonce_device[IV_A_REKEY_NONCE_SIZE],
    const uint8_t nonce_coordinator[IV_A_REKEY_NONCE_SIZE],
    uint64_t device_counter,
    uint64_t coordinator_counter,
    const uint8_t t_sess[32],
    uint8_t new_seed_i[32])
{
    static const uint8_t label[] =
        "EA-IOT-v1/IV-F/PARTIAL-REKEY/NEW-SEED";
    static const uint8_t suffix[] = "PARTIAL-REKEY";

    uint8_t info[
        sizeof(label) - 1U +
        4U + IV_A_REKEY_NONCE_SIZE +
        4U + IV_A_REKEY_NONCE_SIZE +
        8U + 8U + 4U + 32U +
        sizeof(suffix) - 1U
    ];
    uint8_t counter_be[8];
    size_t offset = 0U;

    if (k_m_i == NULL || nonce_device == NULL ||
        nonce_coordinator == NULL || t_sess == NULL ||
        new_seed_i == NULL) {
        return -1;
    }

    memcpy(info + offset, label, sizeof(label) - 1U);
    offset += sizeof(label) - 1U;

    memcpy(info + offset, (const uint8_t[]){0, 0, 0, IV_A_REKEY_NONCE_SIZE}, 4U);
    offset += 4U;
    memcpy(info + offset, nonce_device, IV_A_REKEY_NONCE_SIZE);
    offset += IV_A_REKEY_NONCE_SIZE;

    memcpy(info + offset, (const uint8_t[]){0, 0, 0, IV_A_REKEY_NONCE_SIZE}, 4U);
    offset += 4U;
    memcpy(info + offset, nonce_coordinator, IV_A_REKEY_NONCE_SIZE);
    offset += IV_A_REKEY_NONCE_SIZE;

    store_u64_be(counter_be, device_counter);
    memcpy(info + offset, counter_be, sizeof(counter_be));
    offset += sizeof(counter_be);

    store_u64_be(counter_be, coordinator_counter);
    memcpy(info + offset, counter_be, sizeof(counter_be));
    offset += sizeof(counter_be);

    memcpy(info + offset, (const uint8_t[]){0, 0, 0, 32}, 4U);
    offset += 4U;
    memcpy(info + offset, t_sess, 32U);
    offset += 32U;

    memcpy(info + offset, suffix, sizeof(suffix) - 1U);
    offset += sizeof(suffix) - 1U;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = md == NULL ? -1 :
        mbedtls_hkdf(
            md,
            t_sess, 32,
            k_m_i, 32,
            info, offset,
            new_seed_i, 32
        );

    if (rc != 0) {
        mbedtls_platform_zeroize(new_seed_i, 32);
    }

    mbedtls_platform_zeroize(info, sizeof(info));
    mbedtls_platform_zeroize(counter_be, sizeof(counter_be));

    return rc;
}

int iv_a_rekey_advance_counters(
    iv_a_rekey_state_t *state)
{
    if (state == NULL || !state->initialized) {
        return -1;
    }

    if (state->device_counter == UINT64_MAX ||
        state->coordinator_counter == UINT64_MAX) {
        return -2;
    }

    state->device_counter++;
    state->coordinator_counter++;

    return 0;
}


#include "nvs.h"
#include "esp_err.h"

#define IV_A_REKEY_NVS_NAMESPACE IV_A_ACTIVE_NVS_NAMESPACE
#define IV_A_REKEY_DEVICE_KEY    "rekey_dev_ctr"
#define IV_A_REKEY_COORD_KEY     "rekey_coord_ctr"

static int rekey_nvs_read_counter(
    nvs_handle_t handle,
    const char *key,
    uint64_t *value)
{
    esp_err_t err = nvs_get_u64(handle, key, value);

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        *value = 0;
        return 0;
    }

    return err == ESP_OK ? 0 : -1;
}

int iv_a_rekey_load_persistent_counters(
    uint64_t *device_counter,
    uint64_t *coordinator_counter)
{
    if (device_counter == NULL || coordinator_counter == NULL) {
        return -1;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        IV_A_REKEY_NVS_NAMESPACE,
        NVS_READONLY,
        &handle
    );

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        *device_counter = 0;
        *coordinator_counter = 0;
        return 0;
    }

    if (err != ESP_OK) {
        return -1;
    }

    int rc = rekey_nvs_read_counter(
        handle, IV_A_REKEY_DEVICE_KEY, device_counter
    );

    if (rc == 0) {
        rc = rekey_nvs_read_counter(
            handle, IV_A_REKEY_COORD_KEY, coordinator_counter
        );
    }

    nvs_close(handle);
    return rc;
}

/*
 * Reserve and persist the next device counter before using it.
 * A power loss after commit can skip a counter, but cannot reuse it.
 */
int iv_a_rekey_reserve_device_counter(uint64_t *reserved_counter)
{
    if (reserved_counter == NULL) {
        return -1;
    }

    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        IV_A_REKEY_NVS_NAMESPACE,
        NVS_READWRITE,
        &handle
    );

    if (err != ESP_OK) {
        return -1;
    }

    uint64_t current = 0;
    int rc = rekey_nvs_read_counter(
        handle, IV_A_REKEY_DEVICE_KEY, &current
    );

    if (rc != 0 || current == UINT64_MAX) {
        nvs_close(handle);
        return -1;
    }

    uint64_t next = current + 1;

    err = nvs_set_u64(handle, IV_A_REKEY_DEVICE_KEY, next);

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);

    if (err != ESP_OK) {
        return -1;
    }

    *reserved_counter = next;
    return 0;
}

/*
 * Accept only an authenticated coordinator counter that is
 * strictly newer than the last persisted coordinator counter.
 *
 * Authentication of the coordinator message must happen before
 * this function is called.
 */
int iv_a_rekey_accept_coordinator_counter(
    uint64_t authenticated_counter)
{
    nvs_handle_t handle;
    esp_err_t err = nvs_open(
        IV_A_REKEY_NVS_NAMESPACE,
        NVS_READWRITE,
        &handle
    );

    if (err != ESP_OK) {
        return -1;
    }

    uint64_t current = 0;
    int rc = rekey_nvs_read_counter(
        handle, IV_A_REKEY_COORD_KEY, &current
    );

    if (rc != 0 || authenticated_counter <= current) {
        nvs_close(handle);
        return -1;
    }

    err = nvs_set_u64(
        handle,
        IV_A_REKEY_COORD_KEY,
        authenticated_counter
    );

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err == ESP_OK ? 0 : -1;
}
