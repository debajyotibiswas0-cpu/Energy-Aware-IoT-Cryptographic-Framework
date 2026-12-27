#ifndef IV_G_ENERGY_BATCH_CONFIG_H
#define IV_G_ENERGY_BATCH_CONFIG_H

#include <stdint.h>

/*
 * Hardware experimental configuration.
 *
 * These parameters do not modify the operational
 * cryptographic protocol or controller policy.
 */

#define IV_G_BATCH_EXECUTIONS              100U
#define IV_G_BATCH_REPETITIONS             30U

#define IV_G_BATCH_NOMINAL_WINDOW_US       1000000LL

#define IV_G_BATCH_MIN_SAMPLE_INTERVALS    10ULL

#define IV_G_BATCH_PAYLOAD_COUNT           4U

#define IV_G_BATCH_PAYLOAD_0               64U
#define IV_G_BATCH_PAYLOAD_1               128U
#define IV_G_BATCH_PAYLOAD_2               256U
#define IV_G_BATCH_PAYLOAD_3               512U

#define IV_G_BATCH_WHITENING_MODE_COUNT     3U

#define IV_G_BATCH_WHITENING_LOW            0.0f
#define IV_G_BATCH_WHITENING_MEDIUM         0.5f
#define IV_G_BATCH_WHITENING_HIGH           1.0f

/*
 * Actual hardware configuration.
 *
 * Do not substitute manuscript target values
 * for measured hardware configuration.
 */

#define IV_G_BATCH_CPU_FREQUENCY_MHZ       160U
#define IV_G_BATCH_NOMINAL_SAMPLE_MS       10U

/*
 * Measurement requirements.
 *
 * Baseline and active measurements must use
 * equivalent experimental conditions.
 *
 * Actual measurement durations must be retained.
 * A batch exceeding the nominal window must
 * never be truncated or reported as one second.
 */

#define IV_G_BATCH_BASELINE_REQUIRED        1U
#define IV_G_BATCH_REQUIRE_COMPLETE_COUNT   1U

#endif
