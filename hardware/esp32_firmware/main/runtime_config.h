#ifndef IV_A_RUNTIME_CONFIG_H
#define IV_A_RUNTIME_CONFIG_H

#define IV_A_RUNTIME_CONFIG_MAX_BODY_LEN 256
#define IV_G_CONTROL_INTERVAL_MS 10000U

#include <stdint.h>

typedef struct {
    char mode[12];
    float whitening_probability;
    int key_update_interval_s;
    int tx_limit_pps;
    int recovery_depth;
    uint64_t control_interval_id;
    uint32_t control_interval_ms;
    uint32_t valid_for_ms;

    /*
     * Authenticated remaining lifetime of the operational
     * key associated with this configuration.
     *
     * When rekey is set, the lifetime refers to next_epoch.
     */
    uint32_t key_remaining_ms;

    int rekey;
    uint64_t next_epoch;
} iv_a_runtime_config_t;

int iv_a_runtime_config_parse(
    const char *body,
    iv_a_runtime_config_t *config
);

#endif
