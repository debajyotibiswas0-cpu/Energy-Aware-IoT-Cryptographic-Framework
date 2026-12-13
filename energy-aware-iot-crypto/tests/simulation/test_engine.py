import pytest
from itertools import count

from energy_aware_iot_crypto.simulation.engine import FleetSimulationEngine
from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)


@pytest.fixture
def make_engine(tmp_path):
    engine_indices = count(1)

    def factory(seed=1001, number_of_devices=25):
        offered_loads = {
            "DEVICE_{:02d}".format(index): 3.0
            for index in range(1, number_of_devices + 1)
        }

        database_path = tmp_path / (
            "engine_{}.sqlite3".format(next(engine_indices))
        )

        counter_store = CheckpointVersionStore(
            str(database_path)
        )

        return FleetSimulationEngine(
            offered_loads=offered_loads,
            seed=seed,
            packet_loss_probability=0.1,
            payload_bytes=128,
            controller_interval_steps=10,
            counter_store=counter_store,
        )

    return factory


def test_engine_initializes_25_authenticated_devices(make_engine):
    engine = make_engine()

    assert len(engine.device_ids) == 25
    assert engine.fleet.number_of_devices == 25
    assert len(engine.clients) == 25
    assert all(client.configuration is not None for client in engine.clients.values())


def test_initial_configurations_are_authenticated_and_applied(make_engine):
    engine = make_engine()

    for device_id, client in engine.clients.items():
        configuration = client.configuration

        assert configuration.device_id == device_id
        assert configuration.sequence == 1
        assert configuration.issued_epoch == 0


def test_first_step_advances_traffic_and_energy_for_all_devices(make_engine):
    engine = make_engine()
    result = engine.advance(1)

    assert result.step == 1
    assert len(result.traffic) == 25
    assert len(result.energy) == 25
    assert result.configurations == {}

    for device_id in engine.device_ids:
        assert result.energy[device_id].energy_before == 1.0
        assert 0.0 <= result.energy[device_id].energy_after <= 1.0


def test_controller_update_occurs_at_step_10(make_engine):
    engine = make_engine()

    for step in range(1, 10):
        result = engine.advance(step)
        assert result.configurations == {}

    result = engine.advance(10)

    assert len(result.configurations) == 25

    for device_id in engine.device_ids:
        configuration = result.configurations[device_id]
        assert configuration.sequence == 2
        assert engine.clients[device_id].configuration == configuration


def test_controller_update_occurs_again_at_step_20(make_engine):
    engine = make_engine()

    for step in range(1, 21):
        result = engine.advance(step)

    assert len(result.configurations) == 25

    for device_id in engine.device_ids:
        assert result.configurations[device_id].sequence == 3
        assert engine.report_sequences[device_id] == 3
        assert engine.configuration_sequences[device_id] == 3


def test_report_and_configuration_epochs_are_monotonic(make_engine):
    engine = make_engine()

    for step in range(1, 21):
        result = engine.advance(step)

    for device_id in engine.device_ids:
        assert engine.simulation_epochs[device_id] >= 1

        configuration = result.configurations[device_id]

        # Configuration epochs refer to the actual cryptographic device epoch,
        # not the scheduler's independent key-update counter.
        assert configuration.issued_epoch == (
            engine.devices[device_id].current_epoch
        )
        assert configuration.effective_epoch == (
            configuration.issued_epoch + 1
        )


def test_energy_is_independent_between_devices(make_engine):
    engine = make_engine()

    for step in range(1, 11):
        result = engine.advance(step)

    energy_values = [
        result.energy[device_id].energy_after
        for device_id in engine.device_ids
    ]

    assert len(energy_values) == 25
    assert all(0.0 <= value <= 1.0 for value in energy_values)
    assert len(set(energy_values)) > 1


def test_engine_rejects_nonconsecutive_steps(make_engine):
    engine = make_engine()

    with pytest.raises(ValueError, match="consecutively"):
        engine.advance(2)


def test_engine_is_reproducible_for_identical_seeds(make_engine):
    first = make_engine(seed=1234, number_of_devices=3)
    second = make_engine(seed=1234, number_of_devices=3)

    assert first.counter_store is not second.counter_store

    for device_id in first.device_ids:
        assert first.devices[device_id].current_epoch == 0
        assert second.devices[device_id].current_epoch == 0

        assert first.configuration_sequences[device_id] == 1
        assert second.configuration_sequences[device_id] == 1

    for step in range(1, 11):
        first_result = first.advance(step)
        second_result = second.advance(step)

        assert first_result.traffic == second_result.traffic
        assert first_result.energy == second_result.energy

        assert (
            first_result.transport_metrics
            == second_result.transport_metrics
        )

        assert (
            first_result.key_update_events
            == second_result.key_update_events
        )

        assert (
            first_result.partial_rekey_events
            == second_result.partial_rekey_events
        )

        assert (
            first_result.configurations.keys()
            == second_result.configurations.keys()
        )

        # Compare reproducible policy decisions rather than
        # session-specific cryptographic authenticators.
        policy_fields = (
            "device_id",
            "session_id",
            "sequence",
            "whitening_probability",
            "max_recovery_depth",
            "operating_mode",
            "key_update_interval_steps",
            "transmission_frequency_packets_per_second",
            "issued_epoch",
            "effective_epoch",
        )

        for device_id in first_result.configurations:
            first_config = first_result.configurations[device_id]
            second_config = second_result.configurations[device_id]

            for field in policy_fields:
                assert (
                    getattr(first_config, field)
                    == getattr(second_config, field)
                ), "Configuration mismatch: {} {}".format(
                    device_id, field
                )

            # Each configuration must have been independently
            # authenticated and retained by its own control client.
            assert (
                first.clients[device_id].configuration
                == first_config
            )

            assert (
                second.clients[device_id].configuration
                == second_config
            )

            assert isinstance(first_config.authenticator, bytes)
            assert isinstance(second_config.authenticator, bytes)

            assert len(first_config.authenticator) == 32
            assert len(second_config.authenticator) == 32


def test_engine_rejects_invalid_controller_interval():
    with pytest.raises(ValueError, match="controller interval"):
        FleetSimulationEngine(
            offered_loads={"DEVICE_01": 3.0},
            seed=1001,
            packet_loss_probability=0.1,
            payload_bytes=128,
            controller_interval_steps=0,
        )
