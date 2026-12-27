#ifndef IV_G_RECOVERY_OBSERVATION_H
#define IV_G_RECOVERY_OBSERVATION_H

#include <stdint.h>
#include <stddef.h>

#define IV_G_RO_VERSION 1U
#define IV_G_RO_NONCE_SIZE 16U
#define IV_G_RO_CHALLENGE_SIZE 16U
#define IV_G_RO_TAG_SIZE 32U
#define IV_G_RO_DEVICE_ID_MAX 64U

#define IV_G_RO_REQUEST_SIZE 61U
#define IV_G_RO_RESPONSE_SIZE 85U
#define IV_G_RO_OBSERVATION_SIZE 101U

#define IV_G_RO_ENERGY_SCALE 1000000U
#define IV_G_RO_TRAFFIC_SCALE 1000U

#define IV_G_RO_MAX_ENERGY_AGE_US 100000U
#define IV_G_RO_TRAFFIC_WINDOW_US 1000000U

typedef struct {
    uint8_t device_id[IV_G_RO_DEVICE_ID_MAX];
    uint8_t device_id_len;
    uint8_t t_sess[32];
    uint8_t nonce[IV_G_RO_NONCE_SIZE];
    uint64_t device_epoch;
} iv_g_ro_context_t;

typedef struct {
    uint8_t challenge[IV_G_RO_CHALLENGE_SIZE];
    uint64_t server_epoch;
} iv_g_ro_challenge_t;

typedef struct {
    uint32_t energy_scaled;
    uint32_t traffic_scaled;
    uint32_t energy_age_us;
    uint32_t traffic_age_us;
} iv_g_ro_measurement_t;

int iv_g_ro_request_encode(
    const uint8_t k_sync[32],
    const iv_g_ro_context_t *context,
    uint8_t *out,
    size_t capacity,
    size_t *out_len
);

int iv_g_ro_response_verify(
    const uint8_t k_sync[32],
    const iv_g_ro_context_t *context,
    const uint8_t *wire,
    size_t wire_len,
    iv_g_ro_challenge_t *challenge
);

int iv_g_ro_observation_encode(
    const uint8_t k_sync[32],
    const iv_g_ro_context_t *context,
    const iv_g_ro_challenge_t *challenge,
    const iv_g_ro_measurement_t *measurement,
    uint8_t *out,
    size_t capacity,
    size_t *out_len
);

#endif
