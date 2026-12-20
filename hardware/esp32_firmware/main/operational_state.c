#include "operational_state.h"
#include "mbedtls/md.h"

#include <stddef.h>
#include <string.h>
#include <inttypes.h>

#include "esp_timer.h"
#include "esp_log.h"

#include "conditioning.h"
#include "whitening.h"

#define IV_A_STATE_BYTES 32U
#define IV_A_CTR_BYTES 16U

static void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}


static int make_state_digest(
    const uint8_t whitened_output[32],
    const uint8_t temporary_material[32],
    uint8_t digest[32])
{
    uint8_t material[64];

    memcpy(material, whitened_output, 32U);
    memcpy(material + 32U, temporary_material, 32U);

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    int rc = md == NULL ? -1 :
        mbedtls_md(md, material, sizeof(material), digest);

    secure_zero(material, sizeof(material));

    if (rc != 0) {
        secure_zero(digest, 32U);
    }

    return rc;
}

static void make_epoch_counter(uint64_t epoch, uint8_t ctr[16])
{
    size_t i;
    memset(ctr, 0, 16U);

    for (i = 0U; i < 8U; ++i) {
        ctr[7U - i] = (uint8_t)(epoch & 0xffU);
        epoch >>= 8U;
    }
}

void iv_a_operational_state_clear(iv_a_operational_state_t *state)
{
    if (state == NULL) {
        return;
    }

    iv_a_operational_secrets_clear(&state->secrets);
    iv_a_drbg_clear(&state->drbg);
    iv_a_auxiliary_clear(&state->auxiliary);
    iv_a_key_manager_clear(&state->key_manager);
    iv_a_epoch_keys_clear(&state->epoch_keys);
    secure_zero(state, sizeof(*state));
}

int iv_a_operational_state_initialize(
    iv_a_operational_state_t *state,
    const uint8_t seed_i[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    float whitening_probability)
{
    iv_a_operational_state_t candidate;
    uint8_t u_t[32] = {0};
    uint8_t a_t[32] = {0};
    uint8_t x_t[32] = {0};
    uint8_t w_t[32] = {0};
    uint8_t k_temp_0[32] = {0};
    uint8_t ctr_t[16] = {0};
    int rc = -1;

    if (state == NULL || seed_i == NULL || t_sess == NULL ||
        device_id == NULL || device_id[0] == '\0' ||
        center_id == NULL || center_id[0] == '\0' ||
        (whitening_probability != 0.0f &&
         whitening_probability != 0.5f &&
         whitening_probability != 1.0f)) {
        return -1;
    }

    memset(&candidate, 0, sizeof(candidate));

    if (iv_a_derive_operational_secrets(
            seed_i, t_sess, device_id, &candidate.secrets) != 0) {
        goto cleanup;
    }

    if (iv_a_drbg_instantiate(
            &candidate.drbg, seed_i,
            candidate.secrets.n_drbg,
            candidate.secrets.pers_i,
            sizeof(candidate.secrets.pers_i)) != 0) {
        goto cleanup;
    }

    if (iv_a_auxiliary_init(
            &candidate.auxiliary,
            candidate.secrets.s_aux) != 0) {
        goto cleanup;
    }

    if (iv_a_drbg_generate(
            &candidate.drbg, u_t, sizeof(u_t), NULL, 0U) != 0 ||
        iv_a_auxiliary_generate(
            &candidate.auxiliary, a_t, sizeof(a_t)) != 0) {
        goto cleanup;
    }

    if (iv_a_condition_state(
            candidate.secrets.k_cond,
            u_t, sizeof(u_t),
            a_t, sizeof(a_t),
            t_sess, device_id, 0U, x_t) != 0) {
        goto cleanup;
    }

    make_epoch_counter(0U, ctr_t);

    if (iv_a_whitening_apply(
            candidate.secrets.k_white,
            x_t, ctr_t, device_id, 0U,
            whitening_probability,
            w_t, &candidate.whitening_applied) != 0) {
        goto cleanup;
    }

    if (iv_a_derive_temporary_key(
            w_t, t_sess, device_id, 0U, k_temp_0) != 0) {
        goto cleanup;
    }

    if (iv_a_key_manager_reinitialize_partial(
            &candidate.key_manager,
            seed_i, k_temp_0, t_sess,
            device_id, center_id) != 0) {
        goto cleanup;
    }

    if (iv_a_key_manager_get_epoch_keys(
            &candidate.key_manager,
            t_sess, device_id, &candidate.epoch_keys) != 0) {
        goto cleanup;
    }

    if (make_state_digest(w_t, k_temp_0,
                          candidate.state_digest) != 0) {
        goto cleanup;
    }

    candidate.epoch = 0U;
    candidate.initialized = true;

    /* Publish only a completely prepared state. */
    iv_a_operational_state_clear(state);
    *state = candidate;
    secure_zero(&candidate, sizeof(candidate));
    rc = 0;

cleanup:
    if (rc != 0) {
        iv_a_operational_state_clear(&candidate);
    }

    secure_zero(u_t, sizeof(u_t));
    secure_zero(a_t, sizeof(a_t));
    secure_zero(x_t, sizeof(x_t));
    secure_zero(w_t, sizeof(w_t));
    secure_zero(k_temp_0, sizeof(k_temp_0));
    secure_zero(ctr_t, sizeof(ctr_t));

    return rc;
}


int iv_a_operational_state_initialize_initial(
    iv_a_operational_state_t *state,
    const uint8_t seed_i[32],
    const uint8_t shared_secret_z[32],
    const uint8_t t_sess[32],
    const char *device_id,
    const char *center_id,
    float whitening_probability)
{
    iv_a_operational_state_t candidate;
    uint8_t u_t[32] = {0};
    uint8_t a_t[32] = {0};
    uint8_t x_t[32] = {0};
    uint8_t w_t[32] = {0};
    uint8_t k_temp_0[32] = {0};
    uint8_t ctr_t[16] = {0};
    int rc = -1;

    if (state == NULL || seed_i == NULL || shared_secret_z == NULL ||
        t_sess == NULL ||
        device_id == NULL || device_id[0] == '\0' ||
        center_id == NULL || center_id[0] == '\0' ||
        (whitening_probability != 0.0f &&
         whitening_probability != 0.5f &&
         whitening_probability != 1.0f)) {
        return -1;
    }

    memset(&candidate, 0, sizeof(candidate));

    if (iv_a_derive_operational_secrets(
            seed_i, t_sess, device_id, &candidate.secrets) != 0) {
        goto cleanup;
    }

    if (iv_a_drbg_instantiate(
            &candidate.drbg, seed_i,
            candidate.secrets.n_drbg,
            candidate.secrets.pers_i,
            sizeof(candidate.secrets.pers_i)) != 0) {
        goto cleanup;
    }

    if (iv_a_auxiliary_init(
            &candidate.auxiliary,
            candidate.secrets.s_aux) != 0) {
        goto cleanup;
    }

    if (iv_a_drbg_generate(
            &candidate.drbg, u_t, sizeof(u_t), NULL, 0U) != 0 ||
        iv_a_auxiliary_generate(
            &candidate.auxiliary, a_t, sizeof(a_t)) != 0) {
        goto cleanup;
    }

    if (iv_a_condition_state(
            candidate.secrets.k_cond,
            u_t, sizeof(u_t),
            a_t, sizeof(a_t),
            t_sess, device_id, 0U, x_t) != 0) {
        goto cleanup;
    }

    make_epoch_counter(0U, ctr_t);

    if (iv_a_whitening_apply(
            candidate.secrets.k_white,
            x_t, ctr_t, device_id, 0U,
            whitening_probability,
            w_t, &candidate.whitening_applied) != 0) {
        goto cleanup;
    }

    if (iv_a_derive_temporary_key(
            w_t, t_sess, device_id, 0U, k_temp_0) != 0) {
        goto cleanup;
    }

    if (iv_a_key_manager_initialize(
            &candidate.key_manager,
            shared_secret_z, k_temp_0, t_sess,
            device_id, center_id, 0U) != 0) {
        goto cleanup;
    }

    if (iv_a_key_manager_get_epoch_keys(
            &candidate.key_manager,
            t_sess, device_id, &candidate.epoch_keys) != 0) {
        goto cleanup;
    }

    if (make_state_digest(w_t, k_temp_0,
                          candidate.state_digest) != 0) {
        goto cleanup;
    }

    candidate.epoch = 0U;
    candidate.initialized = true;

    /* Publish only a completely prepared state. */
    iv_a_operational_state_clear(state);
    *state = candidate;
    secure_zero(&candidate, sizeof(candidate));
    rc = 0;

cleanup:
    if (rc != 0) {
        iv_a_operational_state_clear(&candidate);
    }

    secure_zero(u_t, sizeof(u_t));
    secure_zero(a_t, sizeof(a_t));
    secure_zero(x_t, sizeof(x_t));
    secure_zero(w_t, sizeof(w_t));
    secure_zero(k_temp_0, sizeof(k_temp_0));
    secure_zero(ctr_t, sizeof(ctr_t));

    return rc;
}

int iv_a_operational_state_advance_measured(
    iv_a_operational_state_t *state,
    const uint8_t t_sess[32],
    const char *device_id,
    float whitening_probability,
    iv_g_key_component_measurement_t *measurement)
{
    if (measurement != NULL) {
        *measurement = (iv_g_key_component_measurement_t) {
            .drbg_us = -1,
            .auxiliary_us = -1,
            .conditioning_us = -1,
            .whitening_total_us = -1,
            .temporary_kdf_us = -1,
            .session_kdf_us = -1,
            .operational_kdf_us = -1,

            .drbg_cycles =
                iv_g_cycle_result_unexecuted(),

            .auxiliary_cycles =
                iv_g_cycle_result_unexecuted(),

            .conditioning_cycles =
                iv_g_cycle_result_unexecuted(),

            .whitening_total_cycles =
                iv_g_cycle_result_unexecuted(),

            .temporary_kdf_cycles =
                iv_g_cycle_result_unexecuted(),

            .session_kdf_cycles =
                iv_g_cycle_result_unexecuted(),

            .operational_kdf_cycles =
                iv_g_cycle_result_unexecuted(),

            .whitening_decision = -1,
            .whitening = {
                .decision_us = -1,
                .aes_key_setup_us = -1,
                .aes_ctr_us = -1,
                .xor_us = -1,

                .decision_cycles =
                    iv_g_cycle_result_unexecuted(),

                .aes_key_setup_cycles =
                    iv_g_cycle_result_unexecuted(),

                .aes_ctr_cycles =
                    iv_g_cycle_result_unexecuted(),

                .xor_cycles =
                    iv_g_cycle_result_unexecuted(),

                .aes_selected = -1,
                .aes_success = -1
            }
        };
    }
    iv_a_operational_state_t candidate;
    uint8_t u_t[32] = {0};
    uint8_t a_t[32] = {0};
    uint8_t x_t[32] = {0};
    uint8_t w_t[32] = {0};
    uint8_t k_temp_next[32] = {0};
    uint8_t ctr_t[16] = {0};
    uint64_t next_epoch;
    int rc = -1;

    /*
     * IV-G(c): Component-level elapsed execution timing.
     *
     * A negative duration denotes an operation that was
     * not executed or whose timing was unavailable.
     *
     * These values are not processor-cycle counts or
     * isolated operation-energy measurements.
     */
    int64_t component_start_us = 0;

    iv_g_cycle_stamp_t component_cycle_stamp = {0};

    int64_t drbg_us = -1;
    int64_t auxiliary_us = -1;
    int64_t conditioning_us = -1;
    int64_t whitening_us = -1;
    int64_t temporary_kdf_us = -1;
    int64_t session_kdf_us = -1;
    int64_t operational_kdf_us = -1;

    int component_result = -1;
    int whitening_decision = -1;

    if (state == NULL || !state->initialized ||
        t_sess == NULL || device_id == NULL ||
        device_id[0] == '\0' ||
        (whitening_probability != 0.0f &&
         whitening_probability != 0.5f &&
         whitening_probability != 1.0f) ||
        state->epoch >= UINT64_MAX - 1U) {
        return -1;
    }

    next_epoch = state->epoch + 1U;

    /* Work on a copy so a failed transition does not corrupt active state. */
    candidate = *state;

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_drbg_generate(
        &candidate.drbg, u_t, sizeof(u_t), NULL, 0U
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->drbg_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        drbg_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_auxiliary_generate(
        &candidate.auxiliary, a_t, sizeof(a_t)
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->auxiliary_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        auxiliary_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_condition_state(
        candidate.secrets.k_cond,
        u_t, sizeof(u_t),
        a_t, sizeof(a_t),
        t_sess, device_id, next_epoch, x_t
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->conditioning_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        conditioning_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    make_epoch_counter(next_epoch, ctr_t);

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_whitening_apply_measured(
        candidate.secrets.k_white,
        x_t, ctr_t, device_id, next_epoch,
        whitening_probability,
        w_t, &candidate.whitening_applied,
        measurement != NULL
            ? &measurement->whitening
            : NULL
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->whitening_total_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        whitening_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    whitening_decision =
        candidate.whitening_applied ? 1 : 0;

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_derive_temporary_key(
        w_t, t_sess, device_id,
        next_epoch, k_temp_next
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->temporary_kdf_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        temporary_kdf_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_key_manager_advance(
        &candidate.key_manager,
        k_temp_next, t_sess, next_epoch
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->session_kdf_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        session_kdf_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    iv_a_epoch_keys_clear(&candidate.epoch_keys);

    if (measurement != NULL) {
        component_start_us = esp_timer_get_time();
        if (measurement != NULL) {
            iv_g_cycle_begin(&component_cycle_stamp);
        }
    }

    component_result = iv_a_key_manager_get_epoch_keys(
        &candidate.key_manager,
        t_sess, device_id, &candidate.epoch_keys
    );

    if (measurement != NULL) {
        if (measurement != NULL) {
            measurement->operational_kdf_cycles =
                iv_g_cycle_end(&component_cycle_stamp);
        }

        operational_kdf_us =
            esp_timer_get_time() - component_start_us;
    }

    if (component_result != 0) {
        goto cleanup;
    }

    if (make_state_digest(w_t, k_temp_next,
                          candidate.state_digest) != 0) {
        goto cleanup;
    }

    candidate.epoch = next_epoch;
    candidate.initialized = true;

    /* Commit only after all next-epoch operations succeed. */
    iv_a_operational_state_clear(state);
    *state = candidate;
    secure_zero(&candidate, sizeof(candidate));
    rc = 0;

cleanup:
    if (rc != 0) {
        secure_zero(&candidate, sizeof(candidate));
    }

    secure_zero(u_t, sizeof(u_t));
    secure_zero(a_t, sizeof(a_t));
    secure_zero(x_t, sizeof(x_t));
    secure_zero(w_t, sizeof(w_t));
    secure_zero(k_temp_next, sizeof(k_temp_next));
    secure_zero(ctr_t, sizeof(ctr_t));

    /*
     * Return non-secret timing metadata to the caller.
     * Logging must occur outside the measured key-update
     * execution boundary.
     */
    if (measurement != NULL) {
        measurement->drbg_us = drbg_us;
        measurement->auxiliary_us = auxiliary_us;
        measurement->conditioning_us = conditioning_us;
        measurement->whitening_total_us = whitening_us;
        measurement->temporary_kdf_us = temporary_kdf_us;
        measurement->session_kdf_us = session_kdf_us;
        measurement->operational_kdf_us = operational_kdf_us;
        measurement->whitening_decision = whitening_decision;
    }

    return rc;
}


/*
 * Existing recovery callers retain the original API.
 * No component timing or logging is requested.
 */
int iv_a_operational_state_advance(
    iv_a_operational_state_t *state,
    const uint8_t t_sess[32],
    const char *device_id,
    float whitening_probability)
{
    return iv_a_operational_state_advance_measured(
        state,
        t_sess,
        device_id,
        whitening_probability,
        NULL
    );
}
