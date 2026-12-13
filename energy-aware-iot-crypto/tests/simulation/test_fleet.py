import pytest

from energy_aware_iot_crypto.controller.policy import PolicyDecision
from energy_aware_iot_crypto.simulation.fleet import DeviceFleetScheduler


def make_policy(mode="High"):
    values = {
        "High": (1.0, 10, 5, 10),
        "Medium": (0.5, 20, 2, 6),
        "Low": (0.0, 40, 1, 3),
    }
    probability, interval, frequency, depth = values[mode]
    return PolicyDecision(
        mode=mode,
        whitening_probability=probability,
        key_update_interval_steps=interval,
        transmission_frequency_packets_per_second=frequency,
        max_recovery_depth=depth,
    )


def make_fleet(seed=1001, number_of_devices=25):
    device_ids = [
        "device-{:02d}".format(index)
        for index in range(1, number_of_devices + 1)
    ]
    return DeviceFleetScheduler(
        offered_loads={device_id: 3.0 for device_id in device_ids},
        policies={device_id: make_policy() for device_id in device_ids},
        seed=seed,
        packet_loss_probability=0.1,
    )


def test_fleet_contains_25_devices():
    fleet = make_fleet()
    assert fleet.number_of_devices == 25
    assert len(fleet.device_ids) == 25


def test_fleet_advances_all_devices_on_same_step():
    fleet = make_fleet()
    results = fleet.advance(1)

    assert len(results) == 25
    assert all(result.step == 1 for result in results.values())


def test_fleet_rejects_nonconsecutive_steps():
    fleet = make_fleet()

    with pytest.raises(ValueError, match="consecutively"):
        fleet.advance(2)


def test_fleet_results_are_reproducible():
    first = make_fleet(seed=1001)
    second = make_fleet(seed=1001)

    first_results = [
        first.advance(step) for step in range(1, 21)
    ]
    second_results = [
        second.advance(step) for step in range(1, 21)
    ]

    assert first_results == second_results


def test_different_fleet_seeds_produce_different_results():
    first = make_fleet(seed=1001)
    second = make_fleet(seed=1002)

    first_results = [
        first.advance(step) for step in range(1, 21)
    ]
    second_results = [
        second.advance(step) for step in range(1, 21)
    ]

    assert first_results != second_results


def test_devices_have_independent_traffic_streams():
    fleet = make_fleet(seed=1001)
    results = fleet.advance(1)

    device_arrivals = [
        result.arrivals for result in results.values()
    ]

    assert len(set(device_arrivals)) > 1


def test_policy_update_affects_only_selected_device():
    fleet = make_fleet()
    fleet.advance(1)

    fleet.update_policy(
        "device-01",
        make_policy("Low"),
        effective_step=1,
    )

    results = fleet.advance(2)

    assert results["device-01"].transmitted <= 1
    assert all(
        results[device_id].transmitted <= 5
        for device_id in fleet.device_ids
        if device_id != "device-01"
    )


def test_unknown_device_policy_update_is_rejected():
    fleet = make_fleet()
    fleet.advance(1)

    with pytest.raises(ValueError, match="unknown device"):
        fleet.update_policy(
            "unknown-device",
            make_policy("Low"),
            effective_step=1,
        )


def test_fleet_rejects_missing_device_policy():
    with pytest.raises(ValueError, match="exactly one policy"):
        DeviceFleetScheduler(
            offered_loads={"device-01": 2.0, "device-02": 3.0},
            policies={"device-01": make_policy()},
            seed=1001,
            packet_loss_probability=0.1,
        )
