#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "runtime_config.h"

static void test_valid_profiles(void)
{
    const char *reports[] = {
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10",
        "mode=MEDIUM;p=0.5;key_interval=20;tx_limit=2;recovery_depth=6",
        "mode=LOW;p=0.0;key_interval=30;tx_limit=1;recovery_depth=3"
    };

    const char *names[] = {"HIGH", "MEDIUM", "LOW"};
    const float probabilities[] = {1.0f, 0.5f, 0.0f};
    const int intervals[] = {10, 20, 30};
    const int limits[] = {5, 2, 1};
    const int depths[] = {10, 6, 3};

    for (int i = 0; i < 3; i++) {
        iv_a_runtime_config_t config = {0};

        assert(iv_a_runtime_config_parse(reports[i], &config) == 0);
        assert(strcmp(config.mode, names[i]) == 0);
        assert(config.whitening_probability == probabilities[i]);
        assert(config.key_update_interval_s == intervals[i]);
        assert(config.tx_limit_pps == limits[i]);
        assert(config.recovery_depth == depths[i]);
    }

    puts("PASS: all three valid operating profiles");
}

static void test_invalid_profiles(void)
{
    const char *reports[] = {
        "mode=HIGH;p=0.5;key_interval=10;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=20;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=2;recovery_depth=10",
        "mode=MEDIUM;p=0.5;key_interval=20;tx_limit=2;recovery_depth=10",
        "mode=LOW;p=0.1;key_interval=30;tx_limit=1;recovery_depth=3",
        "mode=UNKNOWN;p=0.0;key_interval=30;tx_limit=1;recovery_depth=3",
        "mode=HIGH;p=nan;key_interval=10;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=inf;key_interval=10;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=0;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=0;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=0",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10;extra=1",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5",
        "",
        " mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10 ",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10abc",
        "mode=HIGH;p=1.0;key_interval=+10;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=010;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1e0;key_interval=10;tx_limit=5;recovery_depth=10",
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10\n",
        "mode=HIGH;p=1.0;tx_limit=5;key_interval=10;recovery_depth=10"
    };

    for (unsigned int i = 0;
         i < sizeof(reports) / sizeof(reports[0]);
         i++) {
        iv_a_runtime_config_t config = {0};

        assert(iv_a_runtime_config_parse(reports[i], &config) != 0);
    }

    puts("PASS: all malformed and non-canonical configurations rejected");
}

static void test_oversized_input(void)
{
    char oversized[IV_A_RUNTIME_CONFIG_MAX_BODY_LEN + 2];

    memset(oversized, 'A', sizeof(oversized));
    oversized[sizeof(oversized) - 1] = '\0';

    iv_a_runtime_config_t config = {0};

    assert(iv_a_runtime_config_parse(oversized, &config) != 0);

    puts("PASS: oversized configuration rejected");
}

static void test_null_arguments(void)
{
    iv_a_runtime_config_t config = {0};

    assert(iv_a_runtime_config_parse(NULL, &config) != 0);

    assert(iv_a_runtime_config_parse(
        "mode=HIGH;p=1.0;key_interval=10;tx_limit=5;recovery_depth=10",
        NULL
    ) != 0);

    puts("PASS: null arguments rejected");
}

static void test_failed_parse_does_not_modify_output(void)
{
    iv_a_runtime_config_t config = {
        .mode = "UNCHANGED",
        .whitening_probability = 0.25f,
        .key_update_interval_s = 77,
        .tx_limit_pps = 8,
        .recovery_depth = 9
    };

    const char *invalid =
        "mode=HIGH;p=0.5;key_interval=10;tx_limit=5;recovery_depth=10";

    assert(iv_a_runtime_config_parse(invalid, &config) != 0);
    assert(strcmp(config.mode, "UNCHANGED") == 0);
    assert(config.whitening_probability == 0.25f);
    assert(config.key_update_interval_s == 77);
    assert(config.tx_limit_pps == 8);
    assert(config.recovery_depth == 9);

    puts("PASS: rejected configuration leaves active output unchanged");
}

int main(void)
{
    test_valid_profiles();
    test_invalid_profiles();
    test_oversized_input();
    test_null_arguments();
    test_failed_parse_does_not_modify_output();

    puts("ALL RUNTIME CONFIGURATION TESTS PASSED");
    return 0;
}
