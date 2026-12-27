#ifndef IV_A_ACK_MANAGER_H
#define IV_A_ACK_MANAGER_H

#include <stddef.h>
#include <stdint.h>

#include "secure_transport.h"

#define IV_A_ACK_HEADER_SIZE 20
#define IV_A_ACK_STATUS_SIZE 1
#define IV_A_ACK_MAX_SIZE \
    (IV_A_ACK_HEADER_SIZE + IV_A_ACK_STATUS_SIZE + IV_A_AEAD_TAG_SIZE)

#define IV_A_ACK_STATUS_OK       0x00
#define IV_A_ACK_STATUS_REJECTED 0x01
#define IV_A_ACK_STATUS_RETRY    0x02
#define IV_A_ACK_STATUS_KEY_EXPIRED 0x03
#define IV_A_ACK_STATUS_CONFIG_EXPIRED 0x04

int iv_a_ack_create(
    const uint8_t k_aead[32],
    const uint8_t k_ack_nonce[32],
    const iv_a_packet_context_t *data_context,
    uint8_t status,
    uint8_t *ack,
    size_t ack_capacity,
    size_t *ack_len
);

int iv_a_ack_verify(
    const uint8_t k_aead[32],
    const uint8_t k_ack_nonce[32],
    const iv_a_packet_context_t *data_context,
    const uint8_t *ack,
    size_t ack_len,
    uint8_t *status
);

#endif
