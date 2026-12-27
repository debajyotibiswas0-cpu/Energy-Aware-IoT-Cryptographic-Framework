#include "runtime_config.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int parse_u64_field(
    const char **cursor,
    const char *prefix,
    uint64_t maximum,
    uint64_t *value)
{
    if (cursor == NULL ||
        *cursor == NULL ||
        prefix == NULL ||
        value == NULL) {
        return -1;
    }
    const size_t prefix_len = strlen(prefix);
    if (strncmp(*cursor, prefix, prefix_len) != 0) {
        return -1;
    }
    const char *p = *cursor + prefix_len;
    if (*p < '0' || *p > '9') {
        return -1;
    }
    if (*p == '0' &&
        p[1] >= '0' && p[1] <= '9') {
        return -1;
    }
    uint64_t result = 0U;
    while (*p >= '0' && *p <= '9') {
        const uint64_t digit =
            (uint64_t)(*p - '0');
        if (digit > maximum ||
            result > (maximum - digit) / 10U) {
            return -1;
        }
        result = result * 10U + digit;
        p++;
    }
    *cursor = p;
    *value = result;
    return 0;
}
int iv_a_runtime_config_parse(
    const char *body,
    iv_a_runtime_config_t *config
)
{
    if (body == NULL || config == NULL) {
        return -1;
    }

    size_t length = 0U;
    while (length <= IV_A_RUNTIME_CONFIG_MAX_BODY_LEN &&
           body[length] != '\0') {
        length++;
    }

    if (length == 0U || length > IV_A_RUNTIME_CONFIG_MAX_BODY_LEN) {
        return -1;
    }

    char base[IV_A_RUNTIME_CONFIG_MAX_BODY_LEN + 1U] = {0};
    const char *timing =
        strstr(body, ";control_interval_id=");
    if (timing == NULL) {
        return -1;
    }
    size_t base_length =
        (size_t)(timing - body);

    if (base_length == 0U || base_length >= sizeof(base)) {
        return -1;
    }

    memcpy(base, body, base_length);
    base[base_length] = '\0';

    iv_a_runtime_config_t candidate = {0};

    /*
     * Section IV-G(a): accept only configurations produced
     * by the centralized energy-aware runtime controller.
     *
     * HIGH:   key interval 10 or 20 seconds.
     * MEDIUM: key interval 10 or 20 seconds.
     * LOW:    key interval 10 seconds.
     *
     * Whitening probability, transmission limit and recovery
     * depth remain bound to the selected operating mode.
     */

    if (strcmp(
            base,
            "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10"
        ) == 0 ||
        strcmp(
            base,
            "mode=HIGH;p=1.0;key_interval=20;tx_limit=5;recovery_depth=10"
        ) == 0) {

        strcpy(candidate.mode, "HIGH");
        candidate.whitening_probability = 1.0f;

        candidate.key_update_interval_s =
            strstr(base, ";key_interval=20;") != NULL
                ? 20
                : 10;

        candidate.tx_limit_pps = 5;
        candidate.recovery_depth = 10;

    } else if (strcmp(
            base,
            "mode=MEDIUM;p=0.5;key_interval=10;tx_limit=2;recovery_depth=6"
        ) == 0 ||
        strcmp(
            base,
            "mode=MEDIUM;p=0.5;key_interval=20;tx_limit=2;recovery_depth=6"
        ) == 0) {

        strcpy(candidate.mode, "MEDIUM");
        candidate.whitening_probability = 0.5f;

        candidate.key_update_interval_s =
            strstr(base, ";key_interval=20;") != NULL
                ? 20
                : 10;

        candidate.tx_limit_pps = 2;
        candidate.recovery_depth = 6;

    } else if (strcmp(
            base,
            "mode=LOW;p=0.0;key_interval=10;tx_limit=1;recovery_depth=3"
        ) == 0 ||
        strcmp(
            base,
            "mode=LOW;p=0.0;key_interval=20;tx_limit=1;recovery_depth=3"
        ) == 0 ||
        strcmp(
            base,
            "mode=LOW;p=0.0;key_interval=40;tx_limit=1;recovery_depth=3"
        ) == 0) {

        strcpy(candidate.mode, "LOW");
        candidate.whitening_probability = 0.0f;
        candidate.key_update_interval_s =
            strstr(base, ";key_interval=40;") != NULL
                ? 40
                : (strstr(base, ";key_interval=20;") != NULL
                    ? 20 : 10);
        candidate.tx_limit_pps = 1;
        candidate.recovery_depth = 3;

    } else {
        return -1;
    }

    /*
     * Enforce the key-update interval bounds independently
     * of the profile matching above.
     */
    if (candidate.key_update_interval_s < 10 ||
        candidate.key_update_interval_s > 40) {
        return -1;
    }

    const char *cursor = timing;
    uint64_t interval_id = 0U;
    uint64_t interval_ms = 0U;
    uint64_t valid_ms = 0U;
    uint64_t key_remaining_ms = 0U;

    if (parse_u64_field(
            &cursor,
            ";control_interval_id=",
            UINT64_C(9007199254740991),
            &interval_id) != 0 ||
        interval_id == 0U) {
        return -1;
    }
    if (parse_u64_field(
            &cursor,
            ";control_interval_ms=",
            UINT32_MAX,
            &interval_ms) != 0 ||
        interval_ms != IV_G_CONTROL_INTERVAL_MS) {
        return -1;
    }
    if (parse_u64_field(
            &cursor,
            ";valid_for_ms=",
            interval_ms,
            &valid_ms) != 0) {
        return -1;
    }
    const uint64_t maximum_key_lifetime_ms =
        (uint64_t)candidate.key_update_interval_s * 1000U;

    if (parse_u64_field(
            &cursor,
            ";key_remaining_ms=",
            maximum_key_lifetime_ms,
            &key_remaining_ms) != 0) {
        return -1;
    }

    candidate.control_interval_id = interval_id;
    candidate.control_interval_ms = (uint32_t)interval_ms;
    candidate.valid_for_ms = (uint32_t)valid_ms;
    candidate.key_remaining_ms = (uint32_t)key_remaining_ms;

    if (*cursor != '\0') {
        uint64_t rekey_value = 0U;
        uint64_t next_epoch = 0U;
        if (parse_u64_field(
                &cursor,
                ";rekey=",
                1U,
                &rekey_value) != 0 ||
            rekey_value != 1U) {
            return -1;
        }
        if (parse_u64_field(
                &cursor,
                ";next_epoch=",
                UINT64_MAX - 1U,
                &next_epoch) != 0 ||
            next_epoch == 0U ||
            *cursor != '\0') {
            return -1;
        }
        if (
            candidate.valid_for_ms == 0U ||
            key_remaining_ms != maximum_key_lifetime_ms
        ) {
            return -1;
        }

        candidate.rekey = 1;
        candidate.next_epoch = next_epoch;
    }

    /*
     * Publish only after complete profile, timing,
     * lifetime and transition validation.
     */
    *config = candidate;
    return 0;
}
