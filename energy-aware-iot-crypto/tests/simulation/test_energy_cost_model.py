import pytest

from energy_aware_iot_crypto.energy.cost_model import (
    NormalizedEnergyCostModel,
    StepEnergyCost,
)


@pytest.fixture
def model():
    return NormalizedEnergyCostModel()


def test_energy_cost_without_events_is_zero(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=False,
        whitening_probability=1.0,
    )
    assert cost.total == 0.0


def test_key_update_cost_includes_actual_whitening_cost(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=True,
        whitening_probability=1.0,
        whitening_applied=True,
    )
    assert cost.key_update == pytest.approx(0.000065)


def test_no_whitening_reduces_key_update_cost(model):
    high = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=True,
        whitening_probability=1.0,
        whitening_applied=True,
    )
    low = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=True,
        whitening_probability=0.0,
        whitening_applied=False,
    )
    assert high.key_update == pytest.approx(0.000065)
    assert low.key_update == pytest.approx(0.000050)
    assert high.key_update - low.key_update == pytest.approx(
        0.000015
    )


def test_aead_cost_scales_with_payload_and_packet_count(model):
    one = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=1,
        successful_packets=1,
        key_update_due=False,
        whitening_probability=0.0,
    )
    two = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=2,
        transmission_attempts=2,
        successful_packets=2,
        key_update_due=False,
        whitening_probability=0.0,
    )
    assert two.aead == pytest.approx(2 * one.aead)


def test_retransmission_attempts_increase_transmission_cost(model):
    one = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=1,
        successful_packets=1,
        key_update_due=False,
        whitening_probability=0.0,
    )
    three = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=3,
        successful_packets=1,
        key_update_due=False,
        whitening_probability=0.0,
    )
    assert three.transmission == pytest.approx(3 * one.transmission)


def test_reception_cost_counts_received_protected_packets(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=2,
        transmission_attempts=4,
        successful_packets=1,
        key_update_due=False,
        whitening_probability=0.0,
    )
    assert cost.reception == pytest.approx(
        0.00004 + (128 + 16) * 0.000000015
    )


def test_duplicate_data_receipts_increase_reception_cost_without_extra_delivery(model):
    arguments = dict(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=2,
        successful_packets=1,
        key_update_due=False,
        whitening_probability=0.0,
    )
    unique_only = model.calculate_step_cost(**arguments)
    with_duplicate = model.calculate_step_cost(
        **arguments, data_receipts=2
    )

    expected_extra = (
        model.communication["reception_fixed_per_successful_packet"]
        + (128 + 16) * model.communication["reception_per_byte"]
    )
    assert with_duplicate.reception - unique_only.reception == pytest.approx(
        expected_extra
    )
    assert with_duplicate.aead == unique_only.aead


def test_controller_update_cost_is_applied_only_when_due(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=False,
        whitening_probability=0.0,
        controller_update_due=True,
    )
    assert cost.control == pytest.approx(0.00001)


def test_residual_energy_decreases_and_stays_bounded(model):
    cost = StepEnergyCost(
        key_update=0.01,
        aead=0.01,
        transmission=0.01,
        reception=0.01,
        control=0.01,
    )
    assert model.update_residual_energy(1.0, cost) == pytest.approx(0.95)
    assert model.update_residual_energy(0.01, cost) == 0.0


def test_sensitivity_multipliers_scale_energy_cost():
    low = NormalizedEnergyCostModel(sensitivity="low_cost")
    high = NormalizedEnergyCostModel(sensitivity="high_cost")

    arguments = dict(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=1,
        successful_packets=1,
        key_update_due=True,
        whitening_probability=0.5,
        controller_update_due=True,
    )
    low_cost = low.calculate_step_cost(**arguments)
    high_cost = high.calculate_step_cost(**arguments)

    assert high_cost.total == pytest.approx(4 * low_cost.total)


@pytest.mark.parametrize("probability", [-0.1, 1.1])
def test_invalid_whitening_probability_is_rejected(model, probability):
    with pytest.raises(ValueError, match="whitening_probability"):
        model.calculate_step_cost(
            payload_bytes=128,
            encrypted_packets=0,
            transmission_attempts=0,
            successful_packets=0,
            key_update_due=False,
            whitening_probability=probability,
        )


def test_previously_encrypted_packets_can_be_delivered(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=1,
        successful_packets=1,
        data_receipts=1,
        data_decryption_attempts=1,
        key_update_due=False,
        whitening_probability=0.0,
    )

    assert cost.aead == pytest.approx(
        128 * model.computation["aead_per_byte"]
        * model.sensitivity
    )
    assert cost.transmission > 0.0
    assert cost.reception > 0.0


def test_encryption_can_precede_transmission(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=0,
        successful_packets=0,
        data_receipts=0,
        data_decryption_attempts=0,
        key_update_due=False,
        whitening_probability=0.0,
    )

    assert cost.aead == pytest.approx(
        128 * model.computation["aead_per_byte"]
        * model.sensitivity
    )
    assert cost.transmission == 0.0
    assert cost.reception == 0.0



@pytest.mark.parametrize("applied, expected", [
    (False, 0.000050),
    (True, 0.000065),
])
def test_probabilistic_whitening_charges_actual_event(
    model, applied, expected
):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=True,
        whitening_probability=0.5,
        whitening_applied=applied,
    )

    assert cost.key_update == pytest.approx(expected)


def test_whitening_without_key_update_is_rejected(model):
    with pytest.raises(ValueError, match="whitening"):
        model.calculate_step_cost(
            payload_bytes=128,
            encrypted_packets=0,
            transmission_attempts=0,
            successful_packets=0,
            key_update_due=False,
            whitening_probability=0.5,
            whitening_applied=True,
        )


def test_data_receipts_cannot_be_below_deliveries(model):
    with pytest.raises(ValueError, match="data receipts"):
        model.calculate_step_cost(
            payload_bytes=128,
            encrypted_packets=1,
            transmission_attempts=1,
            successful_packets=1,
            data_receipts=0,
            key_update_due=False,
            whitening_probability=0.0,
        )


def test_data_receipts_cannot_exceed_attempts(model):
    with pytest.raises(ValueError, match="data receipts"):
        model.calculate_step_cost(
            payload_bytes=128,
            encrypted_packets=1,
            transmission_attempts=1,
            successful_packets=1,
            data_receipts=2,
            key_update_due=False,
            whitening_probability=0.0,
        )


def test_invalid_data_decryption_counters_are_rejected(model):
    with pytest.raises(ValueError, match="data decryption"):
        model.calculate_step_cost(
            payload_bytes=128,
            encrypted_packets=1,
            transmission_attempts=1,
            successful_packets=1,
            data_receipts=1,
            data_decryption_attempts=2,
            key_update_due=False,
            whitening_probability=0.0,
        )


def test_failed_data_authentication_consumes_aead_energy(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=1,
        successful_packets=0,
        data_receipts=1,
        data_decryption_attempts=1,
        key_update_due=False,
        whitening_probability=0.0,
    )

    assert cost.aead == pytest.approx(
        2 * 128 * model.computation["aead_per_byte"]
        * model.sensitivity
    )


def test_data_and_ack_execution_expenditure(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=1,
        transmission_attempts=2,
        successful_packets=1,
        data_receipts=2,
        data_decryption_attempts=1,
        ack_transmissions=2,
        ack_receipts=1,
        ack_decryption_attempts=1,
        acknowledged_acks=1,
        key_update_due=False,
        whitening_probability=0.0,
    )

    c = model.computation
    n = model.communication

    expected_aead = (
        2 * 128 + 3 * 8
    ) * c["aead_per_byte"]

    expected_tx = (
        2 * (
            n["transmission_fixed_per_attempt"]
            + 144 * n["transmission_per_byte"]
        )
        + 2 * (
            n["transmission_fixed_per_attempt"]
            + 24 * n["transmission_per_byte"]
        )
    )

    expected_rx = (
        2 * (
            n["reception_fixed_per_successful_packet"]
            + 144 * n["reception_per_byte"]
        )
        + (
            n["reception_fixed_per_successful_packet"]
            + 24 * n["reception_per_byte"]
        )
    )

    assert cost.aead == pytest.approx(
        expected_aead * model.sensitivity
    )
    assert cost.transmission == pytest.approx(
        expected_tx * model.sensitivity
    )
    assert cost.reception == pytest.approx(
        expected_rx * model.sensitivity
    )


def test_invalid_ack_execution_counters_are_rejected(model):
    with pytest.raises(ValueError, match="ACK execution"):
        model.calculate_step_cost(
            payload_bytes=128,
            encrypted_packets=0,
            transmission_attempts=0,
            successful_packets=0,
            ack_transmissions=1,
            ack_receipts=0,
            ack_decryption_attempts=1,
            acknowledged_acks=0,
            key_update_due=False,
            whitening_probability=0.0,
        )


def test_recovery_and_partial_rekey_expenditure(model):
    cost = model.calculate_step_cost(
        payload_bytes=128,
        encrypted_packets=0,
        transmission_attempts=0,
        successful_packets=0,
        key_update_due=False,
        whitening_probability=0.0,
        recovery_attempts=2,
        recovery_work=6,
        partial_rekey_count=1,
    )

    c = model.computation

    expected_authentication = (
        2 * c["recovery_authentication_per_attempt"]
        * model.sensitivity
    )

    expected_replay = (
        6 * c["recovery_step_per_epoch"]
        * model.sensitivity
    )

    expected_rekey = (
        c["partial_rekey_per_transaction"]
        * model.sensitivity
    )

    assert cost.recovery_authentication == pytest.approx(
        expected_authentication
    )
    assert cost.recovery_replay == pytest.approx(
        expected_replay
    )
    assert cost.partial_rekey == pytest.approx(
        expected_rekey
    )
    assert cost.total == pytest.approx(
        expected_authentication
        + expected_replay
        + expected_rekey
    )
