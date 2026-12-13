#include "conditioning.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define IV_A_MAX_STATE_INPUT 1024
#define IV_A_MAX_DEVICE_ID   64

static void store_u64_be(uint8_t out[8], uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)(value & 0xffU);
        value >>= 8;
    }
}

int iv_a_condition_state(
    const uint8_t k_cond[32],
    const uint8_t *u_t,
    size_t u_t_len,
    const uint8_t *a_t,
    size_t a_t_len,
    const uint8_t t_sess[32],
    const char *device_id,
    uint64_t epoch,
    uint8_t x_t[IV_A_CONDITIONED_SIZE])
{
    uint8_t input[
        IV_A_MAX_STATE_INPUT +
        IV_A_MAX_STATE_INPUT +
        32 +
        IV_A_MAX_DEVICE_ID +
        8
    ];

    uint8_t epoch_bytes[8];
    size_t id_len;
    size_t offset = 0;

    if (k_cond == NULL || u_t == NULL || a_t == NULL ||
        t_sess == NULL || device_id == NULL || x_t == NULL ||
        u_t_len == 0 || a_t_len == 0 ||
        u_t_len > IV_A_MAX_STATE_INPUT ||
        a_t_len > IV_A_MAX_STATE_INPUT) {
        return -1;
    }

    id_len = strlen(device_id);

    if (id_len == 0 || id_len > IV_A_MAX_DEVICE_ID) {
        return -1;
    }

    memcpy(input + offset, u_t, u_t_len);
    offset += u_t_len;

    memcpy(input + offset, a_t, a_t_len);
    offset += a_t_len;

    memcpy(input + offset, t_sess, 32);
    offset += 32;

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
            md,
            k_cond,
            32,
            input,
            offset,
            x_t
        );
    }

    if (rc != 0) {
        mbedtls_platform_zeroize(x_t, IV_A_CONDITIONED_SIZE);
    }

    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(epoch_bytes, sizeof(epoch_bytes));

    return rc;
}
