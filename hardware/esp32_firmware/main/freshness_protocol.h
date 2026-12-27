#ifndef IV_G_FRESHNESS_PROTOCOL_H
#define IV_G_FRESHNESS_PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#define IV_G_FRESHNESS_VERSION 1U
#define IV_G_FRESHNESS_NONCE_SIZE 16U
#define IV_G_FRESHNESS_CHALLENGE_SIZE 16U
#define IV_G_FRESHNESS_TAG_SIZE 32U

#define IV_G_FRESHNESS_REQUEST_SIZE 61U
#define IV_G_FRESHNESS_RESPONSE_SIZE 77U

/*
 * Independently authenticated epoch-mismatch indication.
 *
 * IVFM:
 * magic(4) || version(1) || request_nonce(16) ||
 * device_epoch(8) || server_epoch(8) || HMAC(32)
 */
#define IV_G_FRESHNESS_MISMATCH_SIZE 69U

#define IV_G_FRESHNESS_DEVICE_ID_MAX 64U

typedef struct {
    uint8_t device_id[IV_G_FRESHNESS_DEVICE_ID_MAX];
    uint8_t device_id_len;
    uint8_t t_sess[32];
    uint8_t nonce[IV_G_FRESHNESS_NONCE_SIZE];
    uint64_t epoch;
} iv_g_freshness_context_t;

int iv_g_freshness_request_encode(
    const uint8_t k_sync[32],
    const iv_g_freshness_context_t *context,
    uint8_t *out,
    size_t capacity,
    size_t *out_len
);

int iv_g_freshness_response_verify(
    const uint8_t k_sync[32],
    const iv_g_freshness_context_t *context,
    const uint8_t *wire,
    size_t wire_len,
    uint8_t challenge[IV_G_FRESHNESS_CHALLENGE_SIZE]
);

/*
 * Authenticate an epoch-mismatch indication against the
 * original IVFQ context.
 *
 * Success establishes only that the authenticated server
 * reports an epoch strictly ahead of the device.
 *
 * A separate authenticated recovery transaction remains
 * mandatory before any cryptographic state modification.
 */
int iv_g_freshness_mismatch_verify(
    const uint8_t k_sync[32],
    const iv_g_freshness_context_t *context,
    const uint8_t *wire,
    size_t wire_len,
    uint64_t *server_epoch
);

#endif
