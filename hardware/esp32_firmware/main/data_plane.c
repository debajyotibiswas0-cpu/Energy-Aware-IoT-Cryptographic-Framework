#include "data_plane.h"

#include <string.h>

#include "ack_manager.h"
#include "mbedtls/platform_util.h"

int iv_a_data_plane_init(
    iv_a_data_plane_t *plane,
    iv_a_operational_state_t *operational_state,
    const char *device_id,
    const uint8_t t_sess[32],
    uint8_t direction,
    uint64_t first_reserved_sequence)
{
    size_t device_id_len;

    if (plane == NULL || operational_state == NULL ||
        !operational_state->initialized ||
        device_id == NULL || t_sess == NULL ||
        first_reserved_sequence == UINT64_MAX) {
        return -1;
    }

    device_id_len = strlen(device_id);

    if (device_id_len == 0U ||
        device_id_len > sizeof(plane->pending_context.device_id)) {
        return -1;
    }

    memset(plane, 0, sizeof(*plane));

    plane->operational_state = operational_state;
    plane->next_sequence = first_reserved_sequence;

    memcpy(plane->pending_context.device_id,
           device_id, device_id_len);
    plane->pending_context.device_id_len = (uint8_t)device_id_len;
    memcpy(plane->pending_context.t_sess, t_sess, 32);
    plane->pending_context.direction = direction;

    iv_a_retransmission_init(&plane->retransmission);

    plane->initialized = true;
    return 0;
}

int iv_a_data_plane_protect(
    iv_a_data_plane_t *plane,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *packet,
    size_t packet_capacity,
    size_t *packet_len)
{
    iv_a_packet_context_t context;
    int rc;

    if (plane == NULL || !plane->initialized ||
        plane->operational_state == NULL ||
        !plane->operational_state->initialized ||
        plaintext == NULL || packet == NULL ||
        packet_len == NULL || plane->awaiting_ack ||
        plane->next_sequence == UINT64_MAX) {
        return -1;
    }

    *packet_len = 0U;

    context = plane->pending_context;
    context.epoch = plane->operational_state->epoch;
    context.sequence = plane->next_sequence;

    memcpy(context.state_digest,
           plane->operational_state->state_digest, 32U);

    rc = iv_a_secure_packet_encrypt(
        plane->operational_state->epoch_keys.k_aead,
        plane->operational_state->epoch_keys.k_enc_nonce,
        &context,
        plaintext,
        plaintext_len,
        packet,
        packet_capacity,
        packet_len
    );

    if (rc != 0) {
        return -1;
    }

    /* Retain exactly the protected bytes for all retries. */
    rc = iv_a_retransmission_begin(
        &plane->retransmission, packet, *packet_len);

    if (rc != 0) {
        mbedtls_platform_zeroize(packet, *packet_len);
        *packet_len = 0U;
        return -1;
    }

    plane->pending_context = context;
    plane->next_sequence++;
    plane->awaiting_ack = true;

    return 0;
}

int iv_a_data_plane_accept_ack(
    iv_a_data_plane_t *plane,
    const uint8_t *ack,
    size_t ack_len,
    uint8_t *status)
{
    int rc;

    if (plane == NULL || !plane->initialized ||
        plane->operational_state == NULL ||
        !plane->operational_state->initialized ||
        !plane->awaiting_ack || ack == NULL || status == NULL) {
        return -1;
    }

    rc = iv_a_ack_verify(
        plane->operational_state->epoch_keys.k_ack_aead,
        plane->operational_state->epoch_keys.k_ack_nonce,
        &plane->pending_context,
        ack,
        ack_len,
        status
    );

    if (rc != 0) {
        return -1;
    }

    iv_a_retransmission_acknowledged(&plane->retransmission);
    plane->awaiting_ack = false;

    return 0;
}

int iv_a_data_plane_get_retry(
    iv_a_data_plane_t *plane,
    const uint8_t **packet,
    size_t *packet_len)
{
    if (plane == NULL || !plane->initialized ||
        !plane->awaiting_ack) {
        return -1;
    }

    return iv_a_retransmission_get_retry(
        &plane->retransmission, packet, packet_len);
}

void iv_a_data_plane_clear(iv_a_data_plane_t *plane)
{
    if (plane == NULL) {
        return;
    }

    mbedtls_platform_zeroize(plane, sizeof(*plane));
}
