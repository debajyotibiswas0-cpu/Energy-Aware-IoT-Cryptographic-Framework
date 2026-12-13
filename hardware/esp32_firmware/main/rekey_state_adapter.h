#ifndef IV_A_REKEY_STATE_ADAPTER_H
#define IV_A_REKEY_STATE_ADAPTER_H

#include <stdint.h>

#include "operational_state.h"
#include "rekey_transaction.h"

typedef struct {
    iv_a_operational_state_t *active_state;
    iv_a_operational_state_t candidate_state;
    uint8_t t_sess[32];
    char device_id[65];
    char center_id[65];
    float whitening_probability;
    bool candidate_prepared;
} iv_a_rekey_state_adapter_t;

int iv_a_rekey_state_adapter_init(
    iv_a_rekey_state_adapter_t *adapter,
    iv_a_operational_state_t *active_state,
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    float whitening_probability
);

void iv_a_rekey_state_adapter_get_callbacks(
    iv_a_rekey_state_adapter_t *adapter,
    iv_a_rekey_transaction_callbacks_t *callbacks
);

void iv_a_rekey_state_adapter_clear(
    iv_a_rekey_state_adapter_t *adapter
);

#endif
