#include "recovery_observation.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define REQUEST_PREFIX_SIZE 29U
#define RESPONSE_PREFIX_SIZE 53U
#define OBSERVATION_PREFIX_SIZE 69U

static const uint8_t request_domain[] =
    "IV-G/RECOVERY-FRESHNESS/REQUEST/v1";

static const uint8_t response_domain[] =
    "IV-G/RECOVERY-FRESHNESS/RESPONSE/v1";

static const uint8_t observation_domain[] =
    "IV-G/RECOVERY-FRESHNESS/OBSERVATION/v1";

static void put_u64(uint8_t *out, uint64_t value)
{
    for (size_t i = 0U; i < 8U; ++i) {
        out[7U - i] = (uint8_t)(value & 0xffU);
        value >>= 8U;
    }
}

static uint64_t get_u64(const uint8_t *in)
{
    uint64_t value = 0U;

    for (size_t i = 0U; i < 8U; ++i) {
        value = (value << 8U) | in[i];
    }

    return value;
}

static void put_u32(uint8_t *out, uint32_t value)
{
    for (size_t i = 0U; i < 4U; ++i) {
        out[3U - i] = (uint8_t)(value & 0xffU);
        value >>= 8U;
    }
}

static int equal_bytes(
    const uint8_t *a,
    const uint8_t *b,
    size_t length)
{
    uint8_t difference = 0U;

    for (size_t i = 0U; i < length; ++i) {
        difference |= (uint8_t)(a[i] ^ b[i]);
    }

    return difference == 0U;
}

static int valid_context(
    const iv_g_ro_context_t *context)
{
    if (context == NULL ||
        context->device_id_len == 0U ||
        context->device_id_len > IV_G_RO_DEVICE_ID_MAX ||
        context->device_epoch == UINT64_MAX) {
        return 0;
    }

    for (size_t i = 0U;
         i < context->device_id_len;
         ++i) {
        if (context->device_id[i] == 0U) {
            return 0;
        }
    }

    return 1;
}

/*
 * Authentication material:
 *
 * domain || identity_length || identity ||
 * T_sess || complete_message_prefix
 */
static int make_tag(
    const uint8_t key[32],
    const iv_g_ro_context_t *context,
    const uint8_t *domain,
    size_t domain_len,
    const uint8_t *prefix,
    size_t prefix_len,
    uint8_t tag[32])
{
    uint8_t input[256] = {0};
    size_t offset = 0U;
    int result = -1;

    if (key == NULL ||
        !valid_context(context) ||
        domain == NULL ||
        prefix == NULL ||
        tag == NULL ||
        domain_len > 64U ||
        prefix_len > OBSERVATION_PREFIX_SIZE) {
        goto cleanup;
    }

    if (domain_len + 1U +
        context->device_id_len + 32U +
        prefix_len > sizeof(input)) {
        goto cleanup;
    }

    memcpy(input + offset, domain, domain_len);
    offset += domain_len;

    input[offset++] = context->device_id_len;

    memcpy(
        input + offset,
        context->device_id,
        context->device_id_len
    );

    offset += context->device_id_len;

    memcpy(
        input + offset,
        context->t_sess,
        32U
    );

    offset += 32U;

    memcpy(
        input + offset,
        prefix,
        prefix_len
    );

    offset += prefix_len;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(
            MBEDTLS_MD_SHA256
        );

    if (md == NULL) {
        goto cleanup;
    }

    result = mbedtls_md_hmac(
        md,
        key,
        32U,
        input,
        offset,
        tag
    );

cleanup:
    mbedtls_platform_zeroize(
        input,
        sizeof(input)
    );

    return result;
}

int iv_g_ro_request_encode(
    const uint8_t k_sync[32],
    const iv_g_ro_context_t *context,
    uint8_t *out,
    size_t capacity,
    size_t *out_len)
{
    uint8_t tag[32] = {0};
    int result = -1;

    if (out_len != NULL) {
        *out_len = 0U;
    }

    if (k_sync == NULL ||
        !valid_context(context) ||
        out == NULL ||
        out_len == NULL ||
        capacity < IV_G_RO_REQUEST_SIZE) {
        goto cleanup;
    }

    memcpy(out, "IVRQ", 4U);
    out[4] = IV_G_RO_VERSION;

    memcpy(out + 5U, context->nonce, 16U);

    put_u64(
        out + 21U,
        context->device_epoch
    );

    if (make_tag(
            k_sync,
            context,
            request_domain,
            sizeof(request_domain) - 1U,
            out,
            REQUEST_PREFIX_SIZE,
            tag) != 0) {
        goto cleanup;
    }

    memcpy(
        out + REQUEST_PREFIX_SIZE,
        tag,
        32U
    );

    *out_len = IV_G_RO_REQUEST_SIZE;
    result = 0;

cleanup:
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return result;
}

int iv_g_ro_response_verify(
    const uint8_t k_sync[32],
    const iv_g_ro_context_t *context,
    const uint8_t *wire,
    size_t wire_len,
    iv_g_ro_challenge_t *challenge)
{
    uint8_t expected[32] = {0};
    int result = -1;

    if (challenge != NULL) {
        memset(challenge, 0, sizeof(*challenge));
    }

    if (k_sync == NULL ||
        !valid_context(context) ||
        wire == NULL ||
        challenge == NULL ||
        wire_len != IV_G_RO_RESPONSE_SIZE) {
        goto cleanup;
    }

    if (memcmp(wire, "IVRS", 4U) != 0 ||
        wire[4] != IV_G_RO_VERSION) {
        goto cleanup;
    }

    if (make_tag(
            k_sync,
            context,
            response_domain,
            sizeof(response_domain) - 1U,
            wire,
            RESPONSE_PREFIX_SIZE,
            expected) != 0) {
        goto cleanup;
    }

    if (!equal_bytes(
            expected,
            wire + RESPONSE_PREFIX_SIZE,
            32U) ||
        !equal_bytes(
            context->nonce,
            wire + 5U,
            16U) ||
        get_u64(wire + 37U) !=
            context->device_epoch) {
        goto cleanup;
    }

    const uint64_t server_epoch =
        get_u64(wire + 45U);

    /*
     * Never authorize backward synchronization.
     */
    if (server_epoch < context->device_epoch ||
        server_epoch == UINT64_MAX) {
        goto cleanup;
    }

    memcpy(
        challenge->challenge,
        wire + 21U,
        16U
    );

    challenge->server_epoch = server_epoch;

    result = 0;

cleanup:
    mbedtls_platform_zeroize(
        expected,
        sizeof(expected)
    );

    return result;
}

int iv_g_ro_observation_encode(
    const uint8_t k_sync[32],
    const iv_g_ro_context_t *context,
    const iv_g_ro_challenge_t *challenge,
    const iv_g_ro_measurement_t *measurement,
    uint8_t *out,
    size_t capacity,
    size_t *out_len)
{
    uint8_t tag[32] = {0};
    int result = -1;

    if (out_len != NULL) {
        *out_len = 0U;
    }

    if (k_sync == NULL ||
        !valid_context(context) ||
        challenge == NULL ||
        measurement == NULL ||
        out == NULL ||
        out_len == NULL ||
        capacity < IV_G_RO_OBSERVATION_SIZE) {
        goto cleanup;
    }

    if (challenge->server_epoch <
            context->device_epoch ||
        challenge->server_epoch == UINT64_MAX ||
        measurement->energy_scaled >
            IV_G_RO_ENERGY_SCALE ||
        measurement->energy_age_us >
            IV_G_RO_MAX_ENERGY_AGE_US ||
        measurement->traffic_age_us >=
            IV_G_RO_TRAFFIC_WINDOW_US) {
        goto cleanup;
    }

    memcpy(out, "IVRO", 4U);
    out[4] = IV_G_RO_VERSION;

    memcpy(out + 5U, context->nonce, 16U);

    memcpy(
        out + 21U,
        challenge->challenge,
        16U
    );

    put_u64(
        out + 37U,
        context->device_epoch
    );

    put_u64(
        out + 45U,
        challenge->server_epoch
    );

    put_u32(
        out + 53U,
        measurement->energy_scaled
    );

    put_u32(
        out + 57U,
        measurement->traffic_scaled
    );

    put_u32(
        out + 61U,
        measurement->energy_age_us
    );

    put_u32(
        out + 65U,
        measurement->traffic_age_us
    );

    if (make_tag(
            k_sync,
            context,
            observation_domain,
            sizeof(observation_domain) - 1U,
            out,
            OBSERVATION_PREFIX_SIZE,
            tag) != 0) {
        goto cleanup;
    }

    memcpy(
        out + OBSERVATION_PREFIX_SIZE,
        tag,
        32U
    );

    *out_len = IV_G_RO_OBSERVATION_SIZE;

    result = 0;

cleanup:
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return result;
}
