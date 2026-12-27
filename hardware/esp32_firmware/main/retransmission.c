#include "retransmission.h"

#include <string.h>

#include "mbedtls/platform_util.h"

void iv_a_retransmission_init(iv_a_retransmission_t *state)
{
    if (state == NULL) {
        return;
    }

    mbedtls_platform_zeroize(state, sizeof(*state));
}

int iv_a_retransmission_begin(
    iv_a_retransmission_t *state,
    const uint8_t *protected_packet,
    size_t packet_len)
{
    if (state == NULL || protected_packet == NULL ||
        packet_len < IV_A_PACKET_HEADER_SIZE + IV_A_AEAD_TAG_SIZE ||
        packet_len > sizeof(state->packet)) {
        return -1;
    }

    if (state->pending) {
        return -2;
    }

    mbedtls_platform_zeroize(state->packet, sizeof(state->packet));

    memcpy(state->packet, protected_packet, packet_len);
    state->packet_len = packet_len;
    state->retry_count = 0;
    state->pending = 1;

    return 0;
}

/*
 * Returns the original protected packet unchanged.
 * The caller must transmit these bytes directly.
 * No encryption, nonce generation, or key evolution occurs here.
 *
 * Rmax = 3 means three retries after the initial transmission.
 */
int iv_a_retransmission_get_retry(
    iv_a_retransmission_t *state,
    const uint8_t **packet,
    size_t *packet_len)
{
    if (state == NULL || packet == NULL || packet_len == NULL ||
        !state->pending) {
        return -1;
    }

    if (state->retry_count >= IV_A_RMAX) {
        *packet = NULL;
        *packet_len = 0;
        return 1;
    }

    state->retry_count++;

    *packet = state->packet;
    *packet_len = state->packet_len;

    return 0;
}

void iv_a_retransmission_acknowledged(
    iv_a_retransmission_t *state)
{
    if (state == NULL) {
        return;
    }

    mbedtls_platform_zeroize(state->packet, sizeof(state->packet));
    state->packet_len = 0;
    state->retry_count = 0;
    state->pending = 0;
}

uint8_t iv_a_retransmission_retry_count(
    const iv_a_retransmission_t *state)
{
    if (state == NULL) {
        return 0;
    }

    return state->retry_count;
}
