#include "iv_a_transcript.h"

#include <string.h>
#include "mbedtls/md.h"

static const uint8_t DOMAIN[] = "IV-A-X25519-HANDSHAKE-v1";

static void write_u16_be(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void write_u64_be(uint8_t *out, uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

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
    size_t *output_length)
{
    if (device_id == NULL || client_nonce == NULL ||
        server_nonce == NULL || client_public_key == NULL ||
        server_public_key == NULL || output == NULL ||
        output_length == NULL) {
        return -1;
    }

    size_t device_length = strlen(device_id);
    const size_t domain_length = sizeof(DOMAIN) - 1;

    if (device_length == 0 || device_length > 64) {
        return -1;
    }

    size_t required = domain_length + 2 + device_length + 16 + 128;

    if (output_capacity < required) {
        return -1;
    }

    size_t offset = 0;

    memcpy(output + offset, DOMAIN, domain_length);
    offset += domain_length;

    write_u16_be(output + offset, (uint16_t)device_length);
    offset += 2;

    memcpy(output + offset, device_id, device_length);
    offset += device_length;

    write_u64_be(output + offset, boot_counter);
    offset += 8;

    write_u64_be(output + offset, tx_sequence);
    offset += 8;

    memcpy(output + offset, client_nonce, 32);
    offset += 32;

    memcpy(output + offset, server_nonce, 32);
    offset += 32;

    memcpy(output + offset, client_public_key, 32);
    offset += 32;

    memcpy(output + offset, server_public_key, 32);
    offset += 32;

    *output_length = offset;
    return 0;
}

int iv_a_hash_transcript(
    const uint8_t *transcript,
    size_t transcript_length,
    uint8_t hash[IV_A_TRANSCRIPT_HASH_SIZE])
{
    if (transcript == NULL || transcript_length == 0 || hash == NULL) {
        return -1;
    }

    const mbedtls_md_info_t *md_info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md_info == NULL) {
        return -1;
    }

    mbedtls_md_context_t md;
    mbedtls_md_init(&md);

    int rc = mbedtls_md_setup(&md, md_info, 0);

    if (rc == 0) {
        rc = mbedtls_md_starts(&md);
    }

    if (rc == 0) {
        rc = mbedtls_md_update(&md, transcript, transcript_length);
    }

    if (rc == 0) {
        rc = mbedtls_md_finish(&md, hash);
    }

    mbedtls_md_free(&md);

    if (rc != 0) {
        memset(hash, 0, IV_A_TRANSCRIPT_HASH_SIZE);
    }

    return rc;
}
