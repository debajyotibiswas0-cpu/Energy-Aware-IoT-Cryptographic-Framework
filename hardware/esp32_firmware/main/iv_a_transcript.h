#ifndef IV_A_TRANSCRIPT_H
#define IV_A_TRANSCRIPT_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_TRANSCRIPT_HASH_SIZE 32
#define IV_A_TRANSCRIPT_MAX_SIZE 234

int iv_a_build_transcript(
    const char *device_id,
    uint64_t boot_counter,
    uint64_t tx_sequence,
    const uint8_t client_nonce[32],
    const uint8_t server_nonce[32],
    const uint8_t client_public_key[32],
    const uint8_t server_public_key[32],
    uint8_t *output,
    size_t output_capacity,
    size_t *output_length
);

int iv_a_hash_transcript(
    const uint8_t *transcript,
    size_t transcript_length,
    uint8_t hash[IV_A_TRANSCRIPT_HASH_SIZE]
);

#endif
