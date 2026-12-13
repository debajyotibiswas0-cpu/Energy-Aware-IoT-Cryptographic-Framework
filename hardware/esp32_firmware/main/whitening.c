#include "whitening.h"

#include <string.h>

#include "esp_timer.h"

#include "mbedtls/aes.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define IV_A_WHITENING_BLOCK_SIZE 16
#define IV_A_WHITENING_SIZE       32
#define IV_A_MAX_DEVICE_ID        64

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)(value & 0xffU);
        value >>= 8;
    }
}

static int whitening_decision(
    const uint8_t k_white[32],
    const char *device_id,
    uint64_t epoch,
    float probability,
    bool *selected)
{
    static const uint8_t domain[] = "WHITEN";

    uint8_t input[
        sizeof(domain) - 1 + IV_A_MAX_DEVICE_ID + 8
    ];
    uint8_t digest[32];
    uint8_t epoch_bytes[8];

    if (k_white == NULL || device_id == NULL ||
        selected == NULL ||
        (probability != 0.0f &&
         probability != 0.5f &&
         probability != 1.0f)) {
        return -1;
    }

    if (probability == 0.0f) {
        *selected = false;
        return 0;
    }

    if (probability == 1.0f) {
        *selected = true;
        return 0;
    }

    size_t id_len = strlen(device_id);
    if (id_len == 0 || id_len > IV_A_MAX_DEVICE_ID) {
        return -1;
    }

    size_t offset = 0;

    memcpy(input + offset, domain, sizeof(domain) - 1);
    offset += sizeof(domain) - 1;

    memcpy(input + offset, device_id, id_len);
    offset += id_len;

    store_u64_be(epoch_bytes, epoch);
    memcpy(input + offset, epoch_bytes, sizeof(epoch_bytes));
    offset += sizeof(epoch_bytes);

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = -1;

    if (md != NULL) {
        rc = mbedtls_md_hmac(
            md, k_white, 32, input, offset, digest
        );
    }

    if (rc == 0) {
        uint32_t value =
            ((uint32_t)digest[0] << 24) |
            ((uint32_t)digest[1] << 16) |
            ((uint32_t)digest[2] << 8) |
            (uint32_t)digest[3];

        *selected = value < UINT32_C(0x80000000);
    }

    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    mbedtls_platform_zeroize(epoch_bytes, sizeof(epoch_bytes));

    return rc;
}

int iv_a_whitening_apply_measured(
    const uint8_t k_white[32],
    const uint8_t x_t[32],
    const uint8_t ctr_t[16],
    const char *device_id,
    uint64_t epoch,
    float probability,
    uint8_t w_t[32],
    bool *whitening_applied,
    iv_g_whitening_measurement_t *measurement)
{
    int64_t started_us = 0;

    iv_g_cycle_stamp_t cycle_stamp = {0};

    if (measurement != NULL) {
        *measurement = (iv_g_whitening_measurement_t) {
            .decision_us = -1,
            .aes_key_setup_us = -1,
            .aes_ctr_us = -1,
            .xor_us = -1,

            .decision_cycles =
                iv_g_cycle_result_unexecuted(),

            .aes_key_setup_cycles =
                iv_g_cycle_result_unexecuted(),

            .aes_ctr_cycles =
                iv_g_cycle_result_unexecuted(),

            .xor_cycles =
                iv_g_cycle_result_unexecuted(),

            .aes_selected = -1,
            .aes_success = -1
        };
    }
    uint8_t counter[16];
    uint8_t stream[32];
    uint8_t stream_block[16];
    size_t nc_off = 0;
    bool selected = false;

    if (k_white == NULL || x_t == NULL ||
        ctr_t == NULL || device_id == NULL ||
        w_t == NULL || whitening_applied == NULL) {
        return -1;
    }

    *whitening_applied = false;
    memset(stream, 0, sizeof(stream));
    memcpy(w_t, x_t, IV_A_WHITENING_SIZE);

    if (measurement != NULL) {
        started_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&cycle_stamp);
        }
    }

    const int decision_result = whitening_decision(
        k_white, device_id, epoch,
        probability, &selected
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->decision_cycles =
                iv_g_cycle_end(&cycle_stamp);
        }

        measurement->decision_us =
            esp_timer_get_time() - started_us;
    }

    if (decision_result != 0) {
        mbedtls_platform_zeroize(w_t, IV_A_WHITENING_SIZE);
        return -1;
    }

    if (measurement != NULL) {
        measurement->aes_selected = selected ? 1 : 0;
    }

    if (!selected) {
        return 0;
    }

    memcpy(counter, ctr_t, sizeof(counter));

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);

    if (measurement != NULL) {
        started_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&cycle_stamp);
        }
        measurement->aes_success = 0;
    }

    int rc = mbedtls_aes_setkey_enc(&aes, k_white, 256);

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->aes_key_setup_cycles =
                iv_g_cycle_end(&cycle_stamp);
        }

        measurement->aes_key_setup_us =
            esp_timer_get_time() - started_us;
    }

    if (rc == 0) {

        if (measurement != NULL) {
            started_us = esp_timer_get_time();
            if (measurement != NULL) {
                iv_g_cycle_begin(&cycle_stamp);
            }
        }

        rc = mbedtls_aes_crypt_ctr(
            &aes,
            sizeof(stream),
            &nc_off,
            counter,
            stream_block,
            stream,
            stream
        );

        if (measurement != NULL) {
            if (measurement != NULL) {
                measurement->aes_ctr_cycles =
                    iv_g_cycle_end(&cycle_stamp);
            }

            measurement->aes_ctr_us =
                esp_timer_get_time() - started_us;

            measurement->aes_success =
                rc == 0 ? 1 : 0;
        }
    }

    if (rc == 0) {

        if (measurement != NULL) {
            started_us = esp_timer_get_time();
            if (measurement != NULL) {
                iv_g_cycle_begin(&cycle_stamp);
            }
        }

        for (size_t i = 0; i < IV_A_WHITENING_SIZE; ++i) {
            w_t[i] = x_t[i] ^ stream[i];
        }

        if (measurement != NULL) {
            if (measurement != NULL) {
                measurement->xor_cycles =
                    iv_g_cycle_end(&cycle_stamp);
            }

            measurement->xor_us =
                esp_timer_get_time() - started_us;
        }

        *whitening_applied = true;
    } else {
        mbedtls_platform_zeroize(w_t, IV_A_WHITENING_SIZE);
    }

    mbedtls_aes_free(&aes);

    mbedtls_platform_zeroize(counter, sizeof(counter));
    mbedtls_platform_zeroize(stream, sizeof(stream));
    mbedtls_platform_zeroize(stream_block, sizeof(stream_block));

    return rc;
}


/*
 * Compatibility interface for existing initialization
 * and recovery paths that do not request measurements.
 */
int iv_a_whitening_apply(
    const uint8_t k_white[32],
    const uint8_t x_t[32],
    const uint8_t ctr_t[16],
    const char *device_id,
    uint64_t epoch,
    float probability,
    uint8_t w_t[32],
    bool *whitening_applied)
{
    return iv_a_whitening_apply_measured(
        k_white,
        x_t,
        ctr_t,
        device_id,
        epoch,
        probability,
        w_t,
        whitening_applied,
        NULL
    );
}
