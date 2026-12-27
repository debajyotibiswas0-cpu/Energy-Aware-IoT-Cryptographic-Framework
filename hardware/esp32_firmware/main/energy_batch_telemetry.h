#ifndef IV_G_ENERGY_BATCH_TELEMETRY_H
#define IV_G_ENERGY_BATCH_TELEMETRY_H

#include <stdint.h>

#include "energy_batch.h"

/*
 * Emit the complete physical batch observation.
 *
 * The caller must invoke this function only after
 * active and baseline measurement windows have ended.
 *
 * No cryptographic secrets are included.
 *
 * The run identifier must be supplied even when
 * preparation fails before the first snapshot.
 */

int iv_g_batch_emit_result(
    const char *device_id,
    uint64_t energy_run_id,
    uint64_t batch_attempt_id,
    uint32_t configured_cpu_frequency_mhz,
    uint32_t configured_sample_period_ms,
    const iv_g_batch_result_t *result
);

#endif
