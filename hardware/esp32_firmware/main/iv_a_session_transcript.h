#ifndef IV_A_SESSION_TRANSCRIPT_H
#define IV_A_SESSION_TRANSCRIPT_H

#include <stddef.h>
#include <stdint.h>

#define IV_A_SESSION_HASH_SIZE 32
#define IV_A_SESSION_NONCE_SIZE 12
#define IV_A_SESSION_PUBLIC_KEY_SIZE 32

/*
 * Hashes the manuscript IV-A transcript:
 * ID_i || ID_C || c_sess_i || c_sess_C ||
 * N_d^(s) || N_s^(s) || A_i || B_C || M_req || M_res.
 *
 * Variable-length fields use uint16/uint32 big-endian length prefixes
 * as an unambiguous binary-encoding convention.
 * M_req and M_res are ciphertext bodies WITHOUT their 16-byte AEAD tags.
 */
int iv_a_session_transcript_hash(
    const char *device_id,
    const char *center_id,
    uint64_t device_session_counter,
    uint64_t center_session_counter,
    const uint8_t device_nonce[IV_A_SESSION_NONCE_SIZE],
    const uint8_t center_nonce[IV_A_SESSION_NONCE_SIZE],
    const uint8_t device_public_key[IV_A_SESSION_PUBLIC_KEY_SIZE],
    const uint8_t center_public_key[IV_A_SESSION_PUBLIC_KEY_SIZE],
    const uint8_t *request_ciphertext,
    size_t request_ciphertext_length,
    const uint8_t *response_ciphertext,
    size_t response_ciphertext_length,
    uint8_t transcript_hash[IV_A_SESSION_HASH_SIZE]
);

#endif
