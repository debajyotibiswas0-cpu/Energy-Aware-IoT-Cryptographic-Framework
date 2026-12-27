#include "energy_monitor.h"

#include <stddef.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"

static const char *ENERGY_TAG = "INA219";

#define INA219_DEFAULT_ADDRESS       0x40

#define INA219_REG_CONFIG            0x00
#define INA219_REG_SHUNT_VOLTAGE     0x01
#define INA219_REG_BUS_VOLTAGE       0x02
#define INA219_REG_POWER             0x03
#define INA219_REG_CURRENT           0x04
#define INA219_REG_CALIBRATION       0x05

#define INA219_CONFIG_RESET          0x8000
#define INA219_CONFIG_32V_320MV_12BIT 0x399F

#define INA219_BUS_VOLTAGE_LSB_UV    4000
#define INA219_SHUNT_VOLTAGE_LSB_UV  10

#define INA219_I2C_TIMEOUT_MS        100

/*
 * ESP32 hardware bus-stall timeout.
 * APB clock: 80 MHz.
 * 80000 APB cycles correspond to 1000 microseconds.
 *
 * This is not an end-to-end transaction deadline.
 */
#define INA219_I2C_HW_TIMEOUT_CYCLES 80000

#define INA219_BUS_CNVR_MASK         0x0002U
#define INA219_BUS_OVF_MASK          0x0001U
#define INA219_CONVERSION_TIMEOUT_US 3000LL
#define INA219_CONVERSION_POLL_US    100U

static esp_err_t ina219_write_register(
    iv_a_energy_monitor_t *monitor,
    uint8_t reg,
    uint16_t value)
{
    uint8_t data[3];

    data[0] = reg;
    data[1] = (uint8_t)(value >> 8);
    data[2] = (uint8_t)value;

    return i2c_master_write_to_device(
        monitor->i2c_port,
        monitor->i2c_address,
        data,
        sizeof(data),
        pdMS_TO_TICKS(INA219_I2C_TIMEOUT_MS)
    );
}

static esp_err_t ina219_read_register(
    iv_a_energy_monitor_t *monitor,
    uint8_t reg,
    uint16_t *value)
{
    uint8_t data[2] = {0};

    if (monitor == NULL || value == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    const int64_t transaction_start_us =
        esp_timer_get_time();

    esp_err_t result = i2c_master_write_read_device(
        monitor->i2c_port,
        monitor->i2c_address,
        &reg,
        1,
        data,
        sizeof(data),
        pdMS_TO_TICKS(INA219_I2C_TIMEOUT_MS)
    );

    if (result != ESP_OK) {
        ESP_LOGE(
            ENERGY_TAG,
            "INA219 register read failed: "
            "reg=0x%02X, error=%s, elapsed_us=%lld",
            (unsigned int)reg,
            esp_err_to_name(result),
            (long long)(
                esp_timer_get_time() -
                transaction_start_us
            )
        );

        return result;
    }

    *value = ((uint16_t)data[0] << 8) | data[1];

    return ESP_OK;
}

esp_err_t iv_a_energy_monitor_init(
    iv_a_energy_monitor_t *monitor,
    i2c_port_t port,
    int sda_gpio,
    int scl_gpio,
    uint32_t i2c_frequency_hz,
    float shunt_resistance_ohm,
    float maximum_current_a)
{
    if (monitor == NULL ||
        sda_gpio < 0 ||
        scl_gpio < 0 ||
        sda_gpio == scl_gpio ||
        i2c_frequency_hz == 0 ||
        shunt_resistance_ohm <= 0.0f ||
        maximum_current_a <= 0.0f) {
        return ESP_ERR_INVALID_ARG;
    }

    memset(monitor, 0, sizeof(*monitor));

    monitor->i2c_port = port;
    monitor->i2c_address = INA219_DEFAULT_ADDRESS;
    monitor->sda_gpio = sda_gpio;
    monitor->scl_gpio = scl_gpio;
    monitor->i2c_frequency_hz = i2c_frequency_hz;
    monitor->shunt_resistance_ohm = shunt_resistance_ohm;
    monitor->maximum_current_a = maximum_current_a;

    /*
     * Select a current LSB that covers the configured maximum
     * current while retaining signed-register measurement range.
     */
    monitor->current_lsb_a = maximum_current_a / 32768.0f;

    if (monitor->current_lsb_a <= 0.0f) {
        return ESP_ERR_INVALID_ARG;
    }

    /*
     * INA219 calibration:
     * CAL = 0.04096 / (Current_LSB * R_shunt)
     */
    float calibration_value =
        0.04096f /
        (monitor->current_lsb_a * shunt_resistance_ohm);

    if (calibration_value < 1.0f ||
        calibration_value > 65535.0f) {
        return ESP_ERR_INVALID_ARG;
    }

    monitor->calibration = (uint16_t)calibration_value;

    i2c_config_t config = {
        .mode = I2C_MODE_MASTER,
        .sda_io_num = sda_gpio,
        .scl_io_num = scl_gpio,
        .sda_pullup_en = GPIO_PULLUP_ENABLE,
        .scl_pullup_en = GPIO_PULLUP_ENABLE,
        .master.clk_speed = i2c_frequency_hz
    };

    esp_err_t result = i2c_param_config(port, &config);

    if (result != ESP_OK) {
        ESP_LOGE(ENERGY_TAG, "I2C configuration failed: %s",
                 esp_err_to_name(result));
        return result;
    }

    result = i2c_driver_install(
        port,
        I2C_MODE_MASTER,
        0,
        0,
        0
    );

    if (result != ESP_OK) {
        ESP_LOGE(ENERGY_TAG, "I2C driver installation failed: %s",
                 esp_err_to_name(result));
        return result;
    }

    /*
     * Configure the hardware bus-stall timeout independently
     * of the legacy driver's software waiting interval.
     */
    result = i2c_set_timeout(
        port,
        INA219_I2C_HW_TIMEOUT_CYCLES
    );

    if (result != ESP_OK) {
        ESP_LOGE(
            ENERGY_TAG,
            "Hardware I2C timeout configuration failed: %s",
            esp_err_to_name(result)
        );
        goto init_error;
    }

    int hardware_timeout_readback = 0;

    result = i2c_get_timeout(
        port,
        &hardware_timeout_readback
    );

    if (result != ESP_OK) {
        ESP_LOGE(
            ENERGY_TAG,
            "Hardware I2C timeout readback failed: %s",
            esp_err_to_name(result)
        );
        goto init_error;
    }

    if (hardware_timeout_readback !=
        INA219_I2C_HW_TIMEOUT_CYCLES) {
        ESP_LOGE(
            ENERGY_TAG,
            "Hardware I2C timeout mismatch: expected=%d actual=%d",
            INA219_I2C_HW_TIMEOUT_CYCLES,
            hardware_timeout_readback
        );
        result = ESP_ERR_INVALID_STATE;
        goto init_error;
    }

    ESP_LOGI(
        ENERGY_TAG,
        "Hardware I2C timeout verified: cycles=%d",
        hardware_timeout_readback
    );

    /*
     * Reset the INA219, then configure continuous bus and
     * shunt measurements at 12-bit conversion resolution.
     */
    result = ina219_write_register(
        monitor,
        INA219_REG_CONFIG,
        INA219_CONFIG_RESET
    );

    if (result != ESP_OK) {
        ESP_LOGE(ENERGY_TAG,
                 "Sensor reset failed at address 0x%02X: %s",
                 (unsigned int)monitor->i2c_address,
                 esp_err_to_name(result));
        goto init_error;
    }

    esp_rom_delay_us(2000);

    result = ina219_write_register(
        monitor,
        INA219_REG_CONFIG,
        INA219_CONFIG_32V_320MV_12BIT
    );

    if (result != ESP_OK) {
        ESP_LOGE(ENERGY_TAG,
                 "Sensor configuration failed at address 0x%02X: %s",
                 (unsigned int)monitor->i2c_address,
                 esp_err_to_name(result));
        goto init_error;
    }

    result = ina219_write_register(
        monitor,
        INA219_REG_CALIBRATION,
        monitor->calibration
    );

    if (result != ESP_OK) {
        ESP_LOGE(ENERGY_TAG,
                 "Sensor calibration failed at address 0x%02X: %s",
                 (unsigned int)monitor->i2c_address,
                 esp_err_to_name(result));
        goto init_error;
    }

    /*
     * Verify the actual sensor configuration before enabling
     * physical energy accounting for Subsection IV-G.
     */
    uint16_t config_readback = 0U;
    uint16_t calibration_readback = 0U;

    result = ina219_read_register(
        monitor,
        INA219_REG_CONFIG,
        &config_readback
    );

    if (result != ESP_OK) {
        ESP_LOGE(
            ENERGY_TAG,
            "Configuration readback failed: %s",
            esp_err_to_name(result)
        );
        goto init_error;
    }

    if (config_readback != INA219_CONFIG_32V_320MV_12BIT) {
        ESP_LOGE(
            ENERGY_TAG,
            "Configuration mismatch: expected=0x%04X actual=0x%04X",
            (unsigned int)INA219_CONFIG_32V_320MV_12BIT,
            (unsigned int)config_readback
        );
        result = ESP_ERR_INVALID_STATE;
        goto init_error;
    }

    result = ina219_read_register(
        monitor,
        INA219_REG_CALIBRATION,
        &calibration_readback
    );

    if (result != ESP_OK) {
        ESP_LOGE(
            ENERGY_TAG,
            "Calibration readback failed: %s",
            esp_err_to_name(result)
        );
        goto init_error;
    }

    if (calibration_readback != monitor->calibration) {
        ESP_LOGE(
            ENERGY_TAG,
            "Calibration mismatch: expected=0x%04X actual=0x%04X",
            (unsigned int)monitor->calibration,
            (unsigned int)calibration_readback
        );
        result = ESP_ERR_INVALID_STATE;
        goto init_error;
    }

    ESP_LOGI(
        ENERGY_TAG,
        "Register verification passed: config=0x%04X calibration=0x%04X",
        (unsigned int)config_readback,
        (unsigned int)calibration_readback
    );

    monitor->initialized = true;

    return ESP_OK;

init_error:
    i2c_driver_delete(port);
    return result;
}

esp_err_t iv_a_energy_monitor_read(
    iv_a_energy_monitor_t *monitor,
    iv_a_energy_sample_t *sample)
{
    if (monitor == NULL || sample == NULL ||
        !monitor->initialized) {
        return ESP_ERR_INVALID_STATE;
    }

    memset(sample, 0, sizeof(*sample));

    esp_err_t result;

    /*
     * Wait for a completed conversion before acquiring
     * the physical measurement registers.
     */
    int64_t conversion_start_us = esp_timer_get_time();

    for (;;) {
        result = ina219_read_register(
            monitor,
            INA219_REG_BUS_VOLTAGE,
            &sample->raw_bus_voltage
        );

        if (result != ESP_OK) {
            return result;
        }

        if ((sample->raw_bus_voltage &
             INA219_BUS_OVF_MASK) != 0U) {
            ESP_LOGE(
                ENERGY_TAG,
                "INA219 measurement overflow"
            );
            return ESP_ERR_INVALID_STATE;
        }

        int64_t conversion_elapsed_us =
            esp_timer_get_time() - conversion_start_us;

        /*
         * Reject invalid timing independently of conversion
         * readiness.
         */
        if (conversion_elapsed_us < 0) {
            ESP_LOGE(
                ENERGY_TAG,
                "INA219 invalid conversion timing"
            );
            return ESP_ERR_INVALID_STATE;
        }

        /*
         * A completed conversion terminates polling.
         * The caller independently enforces the complete
         * physical acquisition deadline.
         */
        if ((sample->raw_bus_voltage &
             INA219_BUS_CNVR_MASK) != 0U) {
            break;
        }

        /*
         * Enforce the polling deadline while the sensor
         * has not reported a completed conversion.
         */
        if (conversion_elapsed_us >=
                INA219_CONVERSION_TIMEOUT_US) {
            ESP_LOGE(
                ENERGY_TAG,
                "INA219 conversion-ready timeout: "
                "elapsed_us=%lld, raw_bus=0x%04X, "
                "cnvr=%u, ovf=%u",
                (long long)conversion_elapsed_us,
                (unsigned int)sample->raw_bus_voltage,
                (unsigned int)(
                    (sample->raw_bus_voltage &
                     INA219_BUS_CNVR_MASK) != 0U
                ),
                (unsigned int)(
                    (sample->raw_bus_voltage &
                     INA219_BUS_OVF_MASK) != 0U
                )
            );
            return ESP_ERR_TIMEOUT;
        }

        esp_rom_delay_us(INA219_CONVERSION_POLL_US);
    }

    uint16_t raw_signed = 0U;

    result = ina219_read_register(
        monitor, INA219_REG_SHUNT_VOLTAGE, &raw_signed
    );
    sample->raw_shunt_voltage = (int16_t)raw_signed;
    if (result != ESP_OK) {
        return result;
    }

    result = ina219_read_register(
        monitor, INA219_REG_CURRENT, &raw_signed
    );
    sample->raw_current = (int16_t)raw_signed;
    if (result != ESP_OK) {
        return result;
    }

    result = ina219_read_register(
        monitor, INA219_REG_POWER,
        &sample->raw_power
    );
    if (result != ESP_OK) {
        return result;
    }

    /*
     * Bus voltage register:
     * bits [15:3] represent 4 mV per LSB.
     */
    sample->bus_voltage_mv =
        (uint32_t)(sample->raw_bus_voltage >> 3) * 4U;

    /*
     * Shunt voltage register:
     * signed 16-bit value, 10 microvolts per LSB.
     */
    sample->shunt_voltage_uv =
        (int32_t)sample->raw_shunt_voltage *
        INA219_SHUNT_VOLTAGE_LSB_UV;

    /*
     * Current register uses the configured calibration.
     * Convert amperes to milliamperes.
     */
    sample->current_ma =
        (float)sample->raw_current *
        monitor->current_lsb_a * 1000.0f;

    /*
     * INA219 power LSB = 20 * Current_LSB.
     * Convert watts to milliwatts.
     */
    sample->power_mw =
        (float)sample->raw_power *
        20.0f *
        monitor->current_lsb_a *
        1000.0f;

    return ESP_OK;
}

esp_err_t iv_a_energy_monitor_deinit(
    iv_a_energy_monitor_t *monitor)
{
    if (monitor == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    if (!monitor->initialized) {
        return ESP_OK;
    }

    esp_err_t result = i2c_driver_delete(monitor->i2c_port);

    if (result == ESP_OK) {
        monitor->initialized = false;
    }

    return result;
}
