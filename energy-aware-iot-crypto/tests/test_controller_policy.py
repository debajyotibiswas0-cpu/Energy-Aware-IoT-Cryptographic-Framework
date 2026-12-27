from types import SimpleNamespace

import pytest

from energy_aware_iot_crypto.controller.policy import EnergyAwareControllerPolicy


@pytest.fixture
def policy():
    return EnergyAwareControllerPolicy()


def report(energy, load, sigma="Synchronized"):
    return SimpleNamespace(energy=energy, lambda_off=load, sigma=sigma)


@pytest.mark.parametrize(
    "energy,load,mode,probability,interval,frequency,recovery",
    [
        (0.80, 2.00, "High", 1.0, 20, 5, 10),
        (0.80, 2.01, "High", 1.0, 10, 5, 10),
        (0.70, 1.00, "Medium", 0.5, 20, 2, 6),
        (0.30, 1.00, "Low", 0.0, 40, 1, 3),
        (0.29, 1.00, "Low", 0.0, 40, 1, 3),
    ],
)
def test_energy_and_traffic_policy(
    policy, energy, load, mode, probability, interval, frequency, recovery
):
    decision = policy.select(report(energy, load))
    assert decision.mode == mode
    assert decision.whitening_probability == probability
    assert decision.key_update_interval_steps == interval
    assert decision.transmission_frequency_packets_per_second == frequency
    assert decision.max_recovery_depth == recovery


@pytest.mark.parametrize(
    "sigma,expected_interval",
    [("Synchronized", 20), ("Degraded", 20), ("Unsynchronized", 10)],
)
def test_synchronization_adjusts_key_update_interval(
    policy, sigma, expected_interval
):
    decision = policy.select(report(0.80, 1.0, sigma))
    assert decision.key_update_interval_steps == expected_interval


def test_degraded_low_mode_caps_interval_at_medium_interval(policy):
    decision = policy.select(report(0.20, 1.0, "Degraded"))
    assert decision.mode == "Low"
    assert decision.key_update_interval_steps == 20


def test_unsynchronized_low_mode_uses_minimum_interval(policy):
    decision = policy.select(report(0.20, 1.0, "Unsynchronized"))
    assert decision.mode == "Low"
    assert decision.key_update_interval_steps == 10


@pytest.mark.parametrize(
    "energy,load,sigma",
    [
        (-0.1, 1.0, "Synchronized"),
        (1.1, 1.0, "Synchronized"),
        (0.5, 0.4, "Synchronized"),
        (0.5, 5.1, "Synchronized"),
        (0.5, 1.0, "Unknown"),
    ],
)
def test_invalid_runtime_state_is_rejected(policy, energy, load, sigma):
    with pytest.raises(ValueError):
        policy.select(report(energy, load, sigma))
