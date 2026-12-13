#!/usr/bin/env bash

# Source this file before launching the desktop server.
# This script only loads configuration.
# It does not launch the server.

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Use: source hardware/desktop_server/load_hardware_config.sh"
    exit 1
fi

_iv_e_config_dir="$(
    cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd
)"

if [[ ! -r "${_iv_e_config_dir}/hardware_controller.env" ]]; then
    echo "Hardware controller configuration missing"
    unset _iv_e_config_dir
    return 1
fi

source "${_iv_e_config_dir}/hardware_controller.env" || {
    unset _iv_e_config_dir
    return 1
}

unset _iv_e_config_dir

echo "Hardware controller configuration loaded"
echo "Controller interval: ${IV_E_CONTROL_INTERVAL_SECONDS} seconds"
