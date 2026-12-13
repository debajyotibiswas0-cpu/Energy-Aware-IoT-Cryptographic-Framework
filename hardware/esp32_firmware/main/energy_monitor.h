#ifndef IV_A_ENERGY_MONITOR_H
#define IV_A_ENERGY_MONITOR_H

#include <stdint.h>
#include <stdbool.h>

#include "driver/i2c.h"
#include "esp_err.h"

typedef struct {
    i2c_port_t i2c_port;
    uint8_t i2c_address;
    int sda_gpio;
    int scl_gpio;
    uint32_t i2c_frequency_hz;

    float shunt_resistance_ohm;
    float maximum_current_a;
    float current_lsb_a;

    uint16_t calibration;
    bool initialized;
} iv_a_energy_monitor_t;

typedef struct {
    uint32_t bus_voltage_mv;
    int32_t shunt_voltage_uv;
    float current_ma;
    float power_mw;

    uint16_t raw_bus_voltage;
    int16_t raw_shunt_voltage;
    int16_t raw_current;
    uint16_t raw_power;
} iv_a_energy_sample_t;

esp_err_t iv_a_energy_monitor_init(
    iv_a_energy_monitor_t *monitor,
    i2c_port_t port,
    int sda_gpio,
    int scl_gpio,
    uint32_t i2c_frequency_hz,
    float shunt_resistance_ohm,
    float maximum_current_a
);

esp_err_t iv_a_energy_monitor_read(
    iv_a_energy_monitor_t *monitor,
    iv_a_energy_sample_t *sample
);

esp_err_t iv_a_energy_monitor_deinit(
    iv_a_energy_monitor_t *monitor
);

#endif
