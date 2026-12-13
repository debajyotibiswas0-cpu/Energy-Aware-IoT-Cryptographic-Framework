from dataclasses import replace
from types import SimpleNamespace

import pytest

from energy_aware_iot_crypto.controller.policy import PolicyDecision
from energy_aware_iot_crypto.simulation.energy_accounting import (
    FleetEnergyAccountant,
)
from energy_aware_iot_crypto.simulation.scheduler import SimulationStepResult


def make_policy(probability=1.0):
    return PolicyDecision(
        mode="High",
        whitening_probability=probability,
        key_update_interval_steps=10,
        transmission_frequency_packets_per_second=5,
        max_recovery_depth=10,
    )


def make_traffic(
    step=1,
    transmitted=1,
    attempts=1,
    delivered=1,
    dropped=0,
    key_update_due=False,
):
    return SimulationStepResult(
        step=step,
        arrivals=transmitted,
        transmitted=transmitted,
        transmission_attempts=attempts,
        delivered=delivered,
        dropped=dropped,
        queue_length=0,
        key_update_due=key_update_due,
    )


def make_accountant(device_ids=("D1", "D2"), policies=None):
    if policies is None:
        policies = {device_id: make_policy() for device_id in device_ids}

    return FleetEnergyAccountant(
        device_ids=device_ids,
        policies=policies,
        payload_bytes=128,
    )


def test_initial_energy_is_independent_for_each_device():
    accountant = make_accountant(
        device_ids=("D1", "D2", "D3")
    )

    assert accountant.residual_energy == {
        "D1": 1.0,
        "D2": 1.0,
        "D3": 1.0,
    }


def test_energy_accounting_updates_all_devices():
    accountant = make_accountant()
    traffic = {
        "D1": make_traffic(transmitted=1, attempts=1, delivered=1),
        "D2": make_traffic(transmitted=2, attempts=3, delivered=1, dropped=1),
    }

    results = accountant.account_step(
        step=1,
        scheduler_results=traffic,
    )

    assert set(results) == {"D1", "D2"}
    assert results["D1"].energy_after < 1.0
    assert results["D2"].energy_after < 1.0
    assert results["D2"].energy_cost.transmission > (
        results["D1"].energy_cost.transmission
    )


def test_transport_duplicate_receptions_are_charged_to_receiver():
    accountant = make_accountant(device_ids=("D1",))
    traffic = {
        "D1": make_traffic(
            transmitted=1, attempts=2, delivered=1, dropped=0
        )
    }
    transport = SimpleNamespace(
        data_receipts=2,
        ack_transmissions=2,
        acknowledged_packets=1,
        recovery_attempts=0,
        recovery_work=0,
        data_decryption_attempts=1,
        ack_receipts=1,
        ack_decryption_attempts=1,
    )

    result = accountant.account_step(
        step=1,
        scheduler_results=traffic,
        transport_metrics={"D1": transport},
    )["D1"]

    model = accountant.energy_model
    communication = model.communication
    expected = (
        2 * (
            communication["reception_fixed_per_successful_packet"]
            + (
                128 + model.data_authentication_tag_bytes
            ) * communication["reception_per_byte"]
        )
        + communication["reception_fixed_per_successful_packet"]
        + model.ack_wire_bytes * communication["reception_per_byte"]
    ) * model.sensitivity

    assert result.energy_cost.reception == pytest.approx(expected)


def test_retransmissions_increase_device_energy_cost():
    accountant = make_accountant()

    traffic = {
        "D1": make_traffic(transmitted=1, attempts=1, delivered=1),
        "D2": make_traffic(transmitted=1, attempts=3, delivered=1),
    }

    results = accountant.account_step(
        step=1,
        scheduler_results=traffic,
    )

    assert results["D2"].energy_cost.transmission == pytest.approx(
        3 * results["D1"].energy_cost.transmission
    )


def test_key_update_cost_uses_actual_whitening_execution():
    policies = {
        "D1": make_policy(1.0),
        "D2": make_policy(0.0),
    }
    accountant = make_accountant(policies=policies)

    traffic = {
        "D1": make_traffic(transmitted=0, attempts=0, delivered=0,
                           key_update_due=True),
        "D2": make_traffic(transmitted=0, attempts=0, delivered=0,
                           key_update_due=True),
    }

    results = accountant.account_step(
        step=1,
        scheduler_results=traffic,
        whitening_events={"D1": True, "D2": False},
    )

    assert results["D1"].energy_cost.key_update > (
        results["D2"].energy_cost.key_update
    )

    model = accountant.energy_model

    expected_difference = (
        model.computation[
            "aes_whitening_per_key_update_when_enabled"
        ] * model.sensitivity
    )

    assert (
        results["D1"].energy_cost.key_update
        - results["D2"].energy_cost.key_update
    ) == pytest.approx(expected_difference)


def test_controller_update_cost_is_applied_to_every_device():
    accountant = make_accountant()

    traffic = {
        device_id: make_traffic(transmitted=0, attempts=0, delivered=0)
        for device_id in accountant.device_ids
    }

    results = accountant.account_step(
        step=1,
        scheduler_results=traffic,
        controller_update_due=True,
    )

    for result in results.values():
        assert result.energy_cost.control == pytest.approx(0.00001)


def test_policy_update_changes_subsequent_energy_accounting():
    accountant = make_accountant()

    accountant.update_policy("D1", make_policy(0.0))

    traffic = {
        "D1": make_traffic(
            transmitted=0,
            attempts=0,
            delivered=0,
            key_update_due=True,
        ),
        "D2": make_traffic(
            transmitted=0,
            attempts=0,
            delivered=0,
            key_update_due=True,
        ),
    }

    assert accountant.policies["D1"].whitening_probability == 0.0
    assert accountant.policies["D2"].whitening_probability == 1.0

    results = accountant.account_step(
        step=1,
        scheduler_results=traffic,
        whitening_events={"D1": False, "D2": True},
    )

    assert results["D1"].energy_cost.key_update < (
        results["D2"].energy_cost.key_update
    )

    model = accountant.energy_model

    expected_difference = (
        model.computation[
            "aes_whitening_per_key_update_when_enabled"
        ] * model.sensitivity
    )

    assert (
        results["D2"].energy_cost.key_update
        - results["D1"].energy_cost.key_update
    ) == pytest.approx(expected_difference)


def test_energy_accounting_rejects_missing_device_result():
    accountant = make_accountant()

    with pytest.raises(ValueError, match="exactly the fleet"):
        accountant.account_step(
            step=1,
            scheduler_results={"D1": make_traffic()},
        )


def test_energy_accounting_requires_consecutive_steps():
    accountant = make_accountant()

    traffic = {
        device_id: make_traffic()
        for device_id in accountant.device_ids
    }

    with pytest.raises(ValueError, match="consecutively"):
        accountant.account_step(
            step=2,
            scheduler_results=traffic,
        )


def test_energy_accounting_rejects_unknown_device_policy():
    accountant = make_accountant()

    with pytest.raises(ValueError, match="unknown device"):
        accountant.update_policy("D3", make_policy())


def test_residual_energy_never_becomes_negative():
    accountant = make_accountant()

    accountant.residual_energy["D1"] = 0.000001
    accountant.residual_energy["D2"] = 0.000001

    traffic = {
        "D1": make_traffic(transmitted=5, attempts=20, delivered=0,
                           dropped=5, key_update_due=True),
        "D2": make_traffic(transmitted=5, attempts=20, delivered=0,
                           dropped=5, key_update_due=True),
    }

    results = accountant.account_step(
        step=1,
        scheduler_results=traffic,
    )

    for result in results.values():
        assert result.energy_after == 0.0
        assert 0.0 <= result.energy_after <= 1.0
