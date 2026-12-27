#include "sync_protocol.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define REQUEST_HEADER_SIZE 7U
#define RESPONSE_HEADER_SIZE 4U
#define RESPONSE_FIXED_SIZE 56U

#define RESPONSE_INTERVAL_OFFSET 40U
#define RESPONSE_RECOVERY_BUDGET_OFFSET 48U
#define RESPONSE_REKEY_BUDGET_OFFSET 52U
#define RESPONSE_HISTORY_OFFSET 56U

static const uint8_t request_magic[4] = {'I','V','S','R'};
static const uint8_t response_magic[4] = {'I','V','S','S'};
static const uint8_t request_domain[] = "IV-A/SYNC/REQUEST/v1";
static const uint8_t response_domain[] = "IV-A/SYNC/RESPONSE/v2";

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_u64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; --i) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

static int valid_context(const iv_a_sync_request_context_t *ctx)
{
    return ctx != NULL &&
           ctx->device_id_len > 0U &&
           ctx->device_id_len <= IV_A_SYNC_DEVICE_ID_MAX &&
           ctx->maximum_depth > 0U &&
           ctx->maximum_depth <= IV_A_SYNC_MAX_DEPTH &&
           ctx->current_epoch != UINT64_MAX;
}

static int make_hmac(
    const uint8_t key[32],
    const uint8_t *domain, size_t domain_len,
    const uint8_t *data, size_t data_len,
    uint8_t tag[32])
{
    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    uint8_t input[256];
    int rc = -1;

    if (key == NULL || domain == NULL || data == NULL ||
        tag == NULL || domain_len + data_len > sizeof(input))
        return -1;

    memcpy(input, domain, domain_len);
    memcpy(input + domain_len, data, data_len);

    if (md != NULL)
        rc = mbedtls_md_hmac(md, key, 32, input,
                             domain_len + data_len, tag);

    mbedtls_platform_zeroize(input, sizeof(input));
    return rc;
}

static int constant_time_equal(
    const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

int iv_a_sync_request_encode(
    const uint8_t k_sync[32],
    const iv_a_sync_request_context_t *ctx,
    uint8_t *out, size_t capacity, size_t *out_len)
{
    uint8_t tag[32] = {0};
    size_t prefix_len, total_len;
    int rc = -1;

    if (k_sync == NULL || !valid_context(ctx) ||
        out == NULL || out_len == NULL)
        return -1;

    prefix_len = REQUEST_HEADER_SIZE + ctx->device_id_len +
                 32U + IV_A_SYNC_NONCE_SIZE + 8U + 4U;
    total_len = prefix_len + IV_A_SYNC_TAG_SIZE;

    if (capacity < total_len ||
        total_len > IV_A_SYNC_REQUEST_MAX_SIZE)
        return -1;

    size_t o = 0;
    memcpy(out + o, request_magic, 4); o += 4;
    out[o++] = 1U;
    out[o++] = 1U;
    out[o++] = ctx->device_id_len;
    memcpy(out + o, ctx->device_id, ctx->device_id_len);
    o += ctx->device_id_len;
    memcpy(out + o, ctx->t_sess, 32); o += 32;
    memcpy(out + o, ctx->nonce, IV_A_SYNC_NONCE_SIZE);
    o += IV_A_SYNC_NONCE_SIZE;
    put_u64(out + o, ctx->current_epoch); o += 8;
    put_u32(out + o, ctx->maximum_depth); o += 4;

    if (o != prefix_len)
        goto cleanup;

    if (make_hmac(k_sync, request_domain,
                  sizeof(request_domain) - 1U,
                  out, prefix_len, tag) != 0)
        goto cleanup;

    memcpy(out + prefix_len, tag, sizeof(tag));
    *out_len = total_len;
    rc = 0;

cleanup:
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return rc;
}

int iv_a_sync_response_verify(
    const uint8_t k_sync[32],
    const iv_a_sync_request_context_t *ctx,
    const uint8_t *wire, size_t wire_len,
    iv_a_sync_response_t *response)
{
    uint8_t input[256] = {0};
    uint8_t expected[32] = {0};
    size_t prefix_len, expected_len, o = 0;
    uint8_t count;
    uint64_t target;

    uint64_t control_interval_id;
    uint32_t recovery_attempts_remaining;
    uint32_t partial_rekeys_remaining;

    int rc = -1;

    if (k_sync == NULL || !valid_context(ctx) ||
        wire == NULL || response == NULL ||
        wire_len < RESPONSE_FIXED_SIZE + IV_A_SYNC_TAG_SIZE ||
        wire_len > IV_A_SYNC_RESPONSE_MAX_SIZE)
        return -1;

    if (memcmp(wire, response_magic, 4) != 0 ||
        wire[4] != 2U || wire[5] != 2U)
        return -1;

    count = wire[6];

    if (wire[7] > (uint8_t)IV_A_SYNC_ALREADY_SYNCHRONIZED)
        return -1;

    prefix_len = RESPONSE_FIXED_SIZE + count;
    expected_len = prefix_len + IV_A_SYNC_TAG_SIZE;

    if (wire_len != expected_len)
        return -1;

    if (!constant_time_equal(
            wire + 8, ctx->nonce, IV_A_SYNC_NONCE_SIZE) ||
        get_u64(wire + 24) != ctx->current_epoch)
        return -1;

    target = get_u64(wire + 32);

    /*
     * UINT64_MAX is reserved as an exhausted epoch.
     * It must never become an authorized recovery target.
     */
    if (target == UINT64_MAX)
        return -1;

    control_interval_id =
        get_u64(wire + RESPONSE_INTERVAL_OFFSET);

    recovery_attempts_remaining =
        get_u32(wire + RESPONSE_RECOVERY_BUDGET_OFFSET);

    partial_rekeys_remaining =
        get_u32(wire + RESPONSE_REKEY_BUDGET_OFFSET);

    switch ((iv_a_sync_decision_t)wire[7]) {
    case IV_A_SYNC_REPLAY_REQUIRED:
        if (count == 0U ||
            count > ctx->maximum_depth ||
            count > IV_A_SYNC_MAX_DEPTH ||
            target <= ctx->current_epoch ||
            target - ctx->current_epoch != count)
            return -1;
        break;

    case IV_A_SYNC_PARTIAL_REKEY_REQUIRED:
        /*
         * The authenticated control center may require partial rekey
         * even within the bounded replay depth when the whitening
         * history needed for deterministic reconstruction is unavailable.
         * The target must still be strictly ahead of the device epoch.
         */
        if (count != 0U ||
            target <= ctx->current_epoch)
            return -1;
        break;

    case IV_A_SYNC_ALREADY_SYNCHRONIZED:
        if (count != 0U || target != ctx->current_epoch)
            return -1;
        break;

    default:
        return -1;
    }

    for (size_t i = 0; i < count; ++i) {
        if (wire[RESPONSE_HISTORY_OFFSET + i] > 2U)
            return -1;
    }

    /*
     * Bound the complete response authentication context before
     * assembling it in the temporary input buffer.
     */
    if (1U + (size_t)ctx->device_id_len +
        32U + IV_A_SYNC_NONCE_SIZE + 8U + 4U +
        prefix_len > sizeof(input)) {
        goto cleanup;
    }

    memcpy(input + o, &ctx->device_id_len, 1); o += 1;
    memcpy(input + o, ctx->device_id, ctx->device_id_len);
    o += ctx->device_id_len;
    memcpy(input + o, ctx->t_sess, 32); o += 32;
    memcpy(input + o, ctx->nonce, IV_A_SYNC_NONCE_SIZE);
    o += IV_A_SYNC_NONCE_SIZE;
    put_u64(input + o, ctx->current_epoch); o += 8;
    put_u32(input + o, ctx->maximum_depth); o += 4;
    memcpy(input + o, wire, prefix_len); o += prefix_len;

    if (make_hmac(k_sync, response_domain,
                  sizeof(response_domain) - 1U,
                  input, o, expected) != 0)
        goto cleanup;

    if (!constant_time_equal(expected,
                             wire + prefix_len,
                             IV_A_SYNC_TAG_SIZE))
        goto cleanup;

    /*
     * The interval identifier and budget fields are trusted only
     * after verification of the complete IVSS authentication tag.
     */
    if (control_interval_id == 0U ||
        recovery_attempts_remaining >
            IV_A_SYNC_MAX_RECOVERY_ATTEMPTS ||
        partial_rekeys_remaining >
            IV_A_SYNC_MAX_PARTIAL_REKEYS) {
        goto cleanup;
    }

    memset(response, 0, sizeof(*response));

    response->control_interval_id =
        control_interval_id;

    response->recovery_attempts_remaining =
        recovery_attempts_remaining;

    response->partial_rekeys_remaining =
        partial_rekeys_remaining;

    response->decision = (iv_a_sync_decision_t)wire[7];
    response->target_epoch = target;
    response->probability_count = count;

    for (size_t i = 0; i < count; ++i) {
        response->whitening_probability[i] =
            wire[RESPONSE_HISTORY_OFFSET + i] == 0U ? 0.0f :
            wire[RESPONSE_HISTORY_OFFSET + i] == 1U ? 0.5f : 1.0f;
    }

    rc = 0;

cleanup:
    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(expected, sizeof(expected));
    return rc;
}
