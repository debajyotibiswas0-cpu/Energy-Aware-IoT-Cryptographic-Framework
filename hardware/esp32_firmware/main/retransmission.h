#ifndef IV_A_RETRANSMISSION_H
#define IV_A_RETRANSMISSION_H

#include <stddef.h>
#include <stdint.h>

#include "secure_transport.h"

#define IV_A_RMAX 3
#define IV_A_RETRANSMISSION_BUFFER_SIZE \
    (IV_A_PACKET_HEADER_SIZE + IV_A_PACKET_MAX_PAYLOAD + IV_A_AEAD_TAG_SIZE)

typedef struct {
    uint8_t packet[IV_A_RETRANSMISSION_BUFFER_SIZE];
    size_t packet_len;
    uint8_t retry_count;
    uint8_t pending;
} iv_a_retransmission_t;

void iv_a_retransmission_init(iv_a_retransmission_t *state);

int iv_a_retransmission_begin(
    iv_a_retransmission_t *state,
    const uint8_t *protected_packet,
    size_t packet_len
);

int iv_a_retransmission_get_retry(
    iv_a_retransmission_t *state,
    const uint8_t **packet,
    size_t *packet_len
);

void iv_a_retransmission_acknowledged(
    iv_a_retransmission_t *state
);

uint8_t iv_a_retransmission_retry_count(
    const iv_a_retransmission_t *state
);

#endif
