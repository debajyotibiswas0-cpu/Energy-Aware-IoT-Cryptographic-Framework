#include "freshness_protocol.h"

#include <string.h>
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

static const uint8_t request_magic[4] = {
    'I', 'V', 'F', 'Q'
};

static const uint8_t response_magic[4] = {
    'I', 'V', 'F', 'S'
};

static const uint8_t request_domain[] =
    "IV-G/FRESHNESS/REQUEST/v1";

static const uint8_t response_domain[] =
    "IV-G/FRESHNESS/RESPONSE/v1";

static const uint8_t mismatch_magic[4] = {
    'I', 'V', 'F', 'M'
};

static const uint8_t mismatch_domain[] =
    "IV-G/FRESHNESS/EPOCH-MISMATCH/v1";

#define REQUEST_PREFIX_SIZE 29U
#define RESPONSE_PREFIX_SIZE 45U
#define MISMATCH_PREFIX_SIZE 37U

static void put_u64(uint8_t *out, uint64_t value)
{
    for (size_t i = 0; i < 8U; ++i) {
        out[7U - i] = (uint8_t)(value & 0xffU);
        value >>= 8;
    }
}

static uint64_t get_u64(const uint8_t *in)
{
    uint64_t value = 0U;

    for (size_t i = 0; i < 8U; ++i) {
        value = (value << 8) | in[i];
    }

    return value;
}

static int equal_bytes(
    const uint8_t *a,
    const uint8_t *b,
    size_t length)
{
    uint8_t difference = 0U;

    for (size_t i = 0; i < length; ++i) {
        difference |= (uint8_t)(a[i] ^ b[i]);
    }

    return difference == 0U;
}

static int valid_context(
    const iv_g_freshness_context_t *context)
{
    if (context == NULL ||
        context->device_id_len == 0U ||
        context->device_id_len >
            IV_G_FRESHNESS_DEVICE_ID_MAX ||
        context->epoch == UINT64_MAX) {
        return 0;
    }

    for (size_t i = 0;
         i < context->device_id_len;
         ++i) {
        if (context->device_id[i] == 0U) {
            return 0;
        }
    }

    return 1;
}

/*
 * Authentication input:
 *
 * domain || identity_length || identity ||
 * T_sess || complete_message_prefix
 */
static int make_freshness_tag(
    const uint8_t key[32],
    const iv_g_freshness_context_t *context,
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
        tag == NULL) {
        goto cleanup;
    }

    if (domain_len > 64U ||
        prefix_len > RESPONSE_PREFIX_SIZE) {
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

    memcpy(input + offset, context->t_sess, 32U);
    offset += 32U;

    memcpy(input + offset, prefix, prefix_len);
    offset += prefix_len;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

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
    mbedtls_platform_zeroize(input, sizeof(input));
    return result;
}

int iv_g_freshness_request_encode(
    const uint8_t k_sync[32],
    const iv_g_freshness_context_t *context,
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
        capacity < IV_G_FRESHNESS_REQUEST_SIZE) {
        goto cleanup;
    }

    memcpy(out, request_magic, 4U);
    out[4] = IV_G_FRESHNESS_VERSION;

    memcpy(out + 5U, context->nonce, 16U);

    put_u64(out + 21U, context->epoch);

    if (make_freshness_tag(
            k_sync,
            context,
            request_domain,
            sizeof(request_domain) - 1U,
            out,
            REQUEST_PREFIX_SIZE,
            tag) != 0) {
        goto cleanup;
    }

    memcpy(out + REQUEST_PREFIX_SIZE, tag, 32U);

    *out_len = IV_G_FRESHNESS_REQUEST_SIZE;
    result = 0;

cleanup:
    mbedtls_platform_zeroize(tag, sizeof(tag));
    return result;
}

int iv_g_freshness_response_verify(
    const uint8_t k_sync[32],
    const iv_g_freshness_context_t *context,
    const uint8_t *wire,
    size_t wire_len,
    uint8_t challenge[IV_G_FRESHNESS_CHALLENGE_SIZE])
{
    uint8_t expected[32] = {0};
    int result = -1;

    if (challenge != NULL) {
        memset(
            challenge,
            0,
            IV_G_FRESHNESS_CHALLENGE_SIZE
        );
    }

    if (k_sync == NULL ||
        !valid_context(context) ||
        wire == NULL ||
        challenge == NULL ||
        wire_len != IV_G_FRESHNESS_RESPONSE_SIZE) {
        goto cleanup;
    }

    if (memcmp(wire, response_magic, 4U) != 0 ||
        wire[4] != IV_G_FRESHNESS_VERSION) {
        goto cleanup;
    }

    if (make_freshness_tag(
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
            32U)) {
        goto cleanup;
    }

    if (!equal_bytes(
            context->nonce,
            wire + 5U,
            16U) ||
        get_u64(wire + 37U) != context->epoch) {
        goto cleanup;
    }

    /*
     * Publish the server challenge only after successful
     * authentication and request-context verification.
     */
    memcpy(challenge, wire + 21U, 16U);

    result = 0;

cleanup:
    mbedtls_platform_zeroize(
        expected,
        sizeof(expected)
    );

    return result;
}


/*
 * IVFM authenticated prefix:
 *
 * offset  0: magic, 4 bytes
 * offset  4: version, 1 byte
 * offset  5: original IVFQ nonce, 16 bytes
 * offset 21: device epoch, 8 bytes, big endian
 * offset 29: server epoch, 8 bytes, big endian
 * offset 37: authentication tag, 32 bytes
 */
int iv_g_freshness_mismatch_verify(
    const uint8_t k_sync[32],
    const iv_g_freshness_context_t *context,
    const uint8_t *wire,
    size_t wire_len,
    uint64_t *server_epoch)
{
    uint8_t expected[IV_G_FRESHNESS_TAG_SIZE] = {0};

    uint64_t authenticated_device_epoch = UINT64_MAX;
    uint64_t authenticated_server_epoch = UINT64_MAX;

    int result = -1;

    if (server_epoch != NULL) {
        *server_epoch = UINT64_MAX;
    }

    if (
        k_sync == NULL ||
        !valid_context(context) ||
        wire == NULL ||
        server_epoch == NULL ||
        wire_len != IV_G_FRESHNESS_MISMATCH_SIZE
    ) {
        goto cleanup;
    }

    if (
        memcmp(wire, mismatch_magic, 4U) != 0 ||
        wire[4] != IV_G_FRESHNESS_VERSION
    ) {
        goto cleanup;
    }

    /*
     * Authenticate the complete indication before
     * interpreting its epoch fields.
     */
    if (make_freshness_tag(
            k_sync,
            context,
            mismatch_domain,
            sizeof(mismatch_domain) - 1U,
            wire,
            MISMATCH_PREFIX_SIZE,
            expected) != 0) {
        goto cleanup;
    }

    if (!equal_bytes(
            expected,
            wire + MISMATCH_PREFIX_SIZE,
            IV_G_FRESHNESS_TAG_SIZE)) {
        goto cleanup;
    }

    /*
     * Bind the response to the exact outstanding
     * authenticated IVFQ transaction.
     */
    if (!equal_bytes(
            context->nonce,
            wire + 5U,
            IV_G_FRESHNESS_NONCE_SIZE)) {
        goto cleanup;
    }

    authenticated_device_epoch =
        get_u64(wire + 21U);

    authenticated_server_epoch =
        get_u64(wire + 29U);

    if (
        authenticated_device_epoch != context->epoch ||
        authenticated_server_epoch == UINT64_MAX ||
        authenticated_server_epoch <=
            authenticated_device_epoch
    ) {
        goto cleanup;
    }

    /*
     * Publish only authenticated mismatch information.
     *
     * No operational key, recovery authorization,
     * controller budget or cryptographic epoch is changed.
     */
    *server_epoch = authenticated_server_epoch;

    result = 0;

cleanup:

    mbedtls_platform_zeroize(
        expected,
        sizeof(expected)
    );

    return result;
}
