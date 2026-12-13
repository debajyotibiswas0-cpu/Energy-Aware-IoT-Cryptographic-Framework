#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <math.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include "esp_err.h"
#include "energy_monitor.h"

#define SAMPLE_PERIOD_MS       10U
#define ACQUISITION_LIMIT_US   10000LL
#define SAMPLES_PER_CYCLE      100U
#define TOTAL_CYCLES           10U

static iv_a_energy_monitor_t monitor;

static void production_driver_task(void *argument)
{
    (void)argument;

    unsigned int total_success = 0;
    unsigned int total_failure = 0;
    unsigned int total_deadline_failure = 0;
    unsigned int total_invalid_values = 0;

    int64_t global_max_duration = 0;

    printf("\n===== PRODUCTION DRIVER ACQUISITION TEST =====\n");
    printf("Task core: %d\n", xPortGetCoreID());
    printf("Sampling period: %u ms\n", SAMPLE_PERIOD_MS);
    printf("Acquisition limit: %" PRId64 " us\n",
           (int64_t)ACQUISITION_LIMIT_US);

    for (unsigned int cycle = 1;
         cycle <= TOTAL_CYCLES;
         cycle++) {

        unsigned int success = 0;
        unsigned int failure = 0;
        unsigned int deadline_failure = 0;
        unsigned int invalid_values = 0;

        int64_t minimum_duration = INT64_MAX;
        int64_t maximum_duration = 0;
        int64_t duration_sum = 0;

        TickType_t last_wake = xTaskGetTickCount();

        for (unsigned int i = 0;
             i < SAMPLES_PER_CYCLE;
             i++) {

            iv_a_energy_sample_t sample = {0};

            int64_t start = esp_timer_get_time();

            esp_err_t result =
                iv_a_energy_monitor_read(&monitor, &sample);

            int64_t duration =
                esp_timer_get_time() - start;

            if (duration > global_max_duration) {
                global_max_duration = duration;
            }

            if (result != ESP_OK) {
                failure++;

                printf("Cycle %u sample %u: "
                       "DRIVER_FAILURE=%s duration=%" PRId64 " us\n",
                       cycle, i + 1,
                       esp_err_to_name(result), duration);

            } else if (duration <= 0 ||
                       duration >= ACQUISITION_LIMIT_US) {

                deadline_failure++;

                printf("Cycle %u sample %u: "
                       "DEADLINE_FAILURE duration=%" PRId64 " us\n",
                       cycle, i + 1, duration);

            } else if (!isfinite(sample.current_ma) ||
                       !isfinite(sample.power_mw)) {

                invalid_values++;

            } else {
                success++;

                if (duration < minimum_duration)
                    minimum_duration = duration;

                if (duration > maximum_duration)
                    maximum_duration = duration;

                duration_sum += duration;
            }

            vTaskDelayUntil(
                &last_wake,
                pdMS_TO_TICKS(SAMPLE_PERIOD_MS)
            );
        }

        total_success += success;
        total_failure += failure;
        total_deadline_failure += deadline_failure;
        total_invalid_values += invalid_values;

        printf("\n===== CYCLE %u SUMMARY =====\n", cycle);
        printf("Successful acquisitions: %u/%u\n",
               success, SAMPLES_PER_CYCLE);
        printf("Driver failures: %u\n", failure);
        printf("Deadline failures: %u\n", deadline_failure);
        printf("Nonfinite values: %u\n", invalid_values);

        if (success > 0) {
            printf("Minimum acquisition: %" PRId64 " us\n",
                   minimum_duration);
            printf("Maximum acquisition: %" PRId64 " us\n",
                   maximum_duration);
            printf("Mean acquisition: %.3f us\n",
                   (double)duration_sum / success);
        }

        vTaskDelay(pdMS_TO_TICKS(1000));
    }

    printf("\n===== FINAL PRODUCTION DRIVER SUMMARY =====\n");
    printf("Total acquisitions: %u\n",
           TOTAL_CYCLES * SAMPLES_PER_CYCLE);
    printf("Successful acquisitions: %u\n", total_success);
    printf("Driver failures: %u\n", total_failure);
    printf("Deadline failures: %u\n", total_deadline_failure);
    printf("Nonfinite values: %u\n", total_invalid_values);
    printf("Global maximum duration: %" PRId64 " us\n",
           global_max_duration);

    bool passed =
        total_success == TOTAL_CYCLES * SAMPLES_PER_CYCLE &&
        total_failure == 0 &&
        total_deadline_failure == 0 &&
        total_invalid_values == 0;

    printf("PRODUCTION_DRIVER_TEST: %s\n",
           passed ? "PASS" : "FAIL");

    printf("PHYSICAL_ENERGY_VALIDATED: NO\n");

    esp_err_t result = iv_a_energy_monitor_deinit(&monitor);

    printf("Driver deinitialization: %s\n",
           esp_err_to_name(result));

    vTaskDelete(NULL);
}

void app_main(void)
{
    printf("\n===== PRODUCTION INA219 INITIALIZATION =====\n");

    esp_err_t result = iv_a_energy_monitor_init(
        &monitor,
        I2C_NUM_0,
        25,
        26,
        50000U,
        0.1f,
        2.0f
    );

    if (result != ESP_OK) {
        printf("PRODUCTION_DRIVER_INIT: FAIL %s\n",
               esp_err_to_name(result));
        return;
    }

    printf("PRODUCTION_DRIVER_INIT: PASS\n");
    printf("Calibration: 0x%04X\n",
           (unsigned int)monitor.calibration);

#if CONFIG_FREERTOS_UNICORE
    const BaseType_t core = 0;
#else
    const BaseType_t core = 1;
#endif

    if (xTaskCreatePinnedToCore(
            production_driver_task,
            "production_test",
            4096,
            NULL,
            6,
            NULL,
            core) != pdPASS) {

        printf("PRODUCTION_DRIVER_TASK: FAIL\n");
        iv_a_energy_monitor_deinit(&monitor);
        return;
    }
}
