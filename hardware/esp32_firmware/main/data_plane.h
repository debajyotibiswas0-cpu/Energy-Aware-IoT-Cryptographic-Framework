#ifndef IV_A_DATA_PLANE_H
#define IV_A_DATA_PLANE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "operational_state.h"
#include "secure_transport.h"
#include "retransmission.h"

typedef struct {
    iv_a_operational_state_t *operational_state;
    iv_a_retransmission_t retransmission;
    iv_a_packet_context_t pending_context;
    uint64_t next_sequence;
    bool initialized;
    bool awaiting_ack;
} iv_a_data_plane_t;

int iv_a_data_plane_init(
    iv_a_data_plane_t *plane,
    iv_a_operational_state_t *operational_state,
    const char *device_id,
    const uint8_t t_sess[32],
    uint8_t direction,
    uint64_t first_reserved_sequence
);

int iv_a_data_plane_protect(
    iv_a_data_plane_t *plane,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *packet,
    size_t packet_capacity,
    size_t *packet_len
);

int iv_a_data_plane_accept_ack(
    iv_a_data_plane_t *plane,
    const uint8_t *ack,
    size_t ack_len,
    uint8_t *status
);

int iv_a_data_plane_get_retry(
    iv_a_data_plane_t *plane,
    const uint8_t **packet,
    size_t *packet_len
);

void iv_a_data_plane_clear(iv_a_data_plane_t *plane);

#endif
