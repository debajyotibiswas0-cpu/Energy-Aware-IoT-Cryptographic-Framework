import copy

import pytest

from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)


def test_loads_manuscript_simulation_parameters():
    config = SimulationConfiguration()

    assert config.number_of_devices == 25
    assert config.monte_carlo_trials == 300
    assert config.time_steps == 200
    assert config.controller_interval_steps == 10
    assert config.seed_start == 1001
    assert config.seed_end == 1300
    assert config.initial_energy == 1.0


def test_loads_all_traffic_scenarios():
    config = SimulationConfiguration()

    assert config.packet_loss_probabilities == [
        0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6
    ]
    assert config.ack_loss_probabilities == [
        0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6
    ]
    assert config.payload_sizes_bytes == [
        64, 128, 256, 512, 1024, 2048, 4096
    ]


def test_trial_seed_mapping_is_reproducible():
    config = SimulationConfiguration()

    assert config.seed_for_trial(0) == 1001
    assert config.seed_for_trial(299) == 1300

    with pytest.raises(ValueError):
        config.seed_for_trial(300)

    with pytest.raises(ValueError):
        config.seed_for_trial(-1)


def test_rejects_inconsistent_trial_and_seed_counts(tmp_path):
    config = SimulationConfiguration()
    data = copy.deepcopy(config.data)
    data["simulation"]["monte_carlo_trials"] = 299

    import yaml

    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(data))

    with pytest.raises(ValueError, match="seed range"):
        SimulationConfiguration(path)


def test_rejects_invalid_packet_loss_probability(tmp_path):
    config = SimulationConfiguration()
    data = copy.deepcopy(config.data)
    data["traffic"]["packet_loss_probabilities"][2] = 1.5

    import yaml

    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(data))

    with pytest.raises(ValueError, match="probabilities"):
        SimulationConfiguration(path)
