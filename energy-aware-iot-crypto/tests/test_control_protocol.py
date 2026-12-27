from dataclasses import replace

import pytest

from energy_aware_iot_crypto.control_server.control_protocol import (
    ControlProtocol,
)
from energy_aware_iot_crypto.device.control_client import (
    ControlClient,
    ControllerConfiguration,
    configuration_tag,
)
from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys


DEVICE_ID = "device-001"
SESSION_ID = "session-001"
AUTH_KEY = b"\x64" * 32


def make_server():
    server = ControlProtocol()
    server.register_device(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=AUTH_KEY,
    )
    return server


def make_client():
    return ControlClient(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=AUTH_KEY,
    )


def make_report(client, sequence=1, epoch=0):
    return client.make_runtime_report(
        epoch=epoch,
        energy=0.75,
        lambda_off=1.0,
        sigma="Synchronized",
        sequence=sequence,
    )


def make_configuration(server, sequence=1, issued_epoch=0, effective_epoch=None):
    client = make_client()
    server.validate_runtime_report(make_report(client))
    return server.create_configuration_from_latest_report(
        device_id=DEVICE_ID,
        sequence=sequence,
        issued_epoch=issued_epoch,
        effective_epoch=(issued_epoch + 1 if effective_epoch is None else effective_epoch),
    )


def test_device_registration_and_duplicate_rejection():
    server = make_server()

    with pytest.raises(ValueError, match="already registered"):
        server.register_device(
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            authentication_key=AUTH_KEY,
        )


def test_registration_rejects_short_authentication_key():
    server = ControlProtocol()

    with pytest.raises(ValueError, match="at least 16 bytes"):
        server.register_device(
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            authentication_key=b"short",
        )


def test_valid_runtime_report_is_accepted():
    server = make_server()
    client = make_client()

    report = make_report(client)
    server.validate_runtime_report(report)

    # A repeated sequence must be rejected.
    with pytest.raises(ValueError, match="stale runtime report"):
        server.validate_runtime_report(report)


def test_invalid_runtime_report_does_not_consume_sequence():
    server = make_server()
    client = make_client()

    report = make_report(client)
    invalid_report = replace(report, energy=-1.0)

    with pytest.raises(ValueError, match="energy must be in"):
        server.validate_runtime_report(invalid_report)

    # The same sequence remains usable after rejection.
    server.validate_runtime_report(report)


def test_runtime_report_epoch_cannot_move_backwards():
    server = make_server()
    client = make_client()

    server.validate_runtime_report(make_report(client, sequence=1, epoch=2))

    older_report = make_report(client, sequence=2, epoch=1)

    with pytest.raises(ValueError, match="moved backwards"):
        server.validate_runtime_report(older_report)


def test_server_configuration_is_accepted_by_device():
    server = make_server()
    client = make_client()

    configuration = make_configuration(server)

    client.apply_configuration(configuration, current_epoch=0)

    assert client.configuration == configuration
    assert client.last_sequence == 1


def test_tampered_configuration_is_rejected_without_state_change():
    server = make_server()
    client = make_client()

    configuration = make_configuration(server)

    tampered = replace(
        configuration,
        whitening_probability=0.5,
    )

    with pytest.raises(ValueError, match="authentication failed"):
        client.apply_configuration(tampered, current_epoch=0)

    assert client.configuration is None
    assert client.last_sequence == 0


def test_stale_configuration_is_rejected():
    server = make_server()
    client = make_client()

    configuration = make_configuration(server)
    client.apply_configuration(configuration, current_epoch=0)

    with pytest.raises(ValueError, match="stale"):
        client.apply_configuration(configuration, current_epoch=0)

    assert client.configuration == configuration
    assert client.last_sequence == 1


def test_configuration_for_future_epoch_is_rejected():
    server = make_server()
    client = make_client()

    configuration = make_configuration(server, issued_epoch=1)

    with pytest.raises(ValueError, match="future epoch"):
        client.apply_configuration(configuration, current_epoch=0)

    assert client.configuration is None
    assert client.last_sequence == 0


def test_tampered_runtime_measurement_is_rejected():
    server = make_server()
    client = make_client()
    report = make_report(client)

    tampered = replace(report, energy=0.80)

    with pytest.raises(ValueError, match="authentication failed"):
        server.validate_runtime_report(tampered)

    server.validate_runtime_report(report)


def test_forged_runtime_report_authenticator_is_rejected():
    server = make_server()
    client = make_client()
    report = make_report(client)

    forged = replace(report, authenticator=b"\x00" * 32)

    with pytest.raises(ValueError, match="authentication failed"):
        server.validate_runtime_report(forged)

    server.validate_runtime_report(report)


def test_runtime_report_from_another_session_is_rejected():
    server = make_server()
    client = make_client()
    report = make_report(client)

    wrong_session = replace(report, session_id="another-session")

    with pytest.raises(ValueError, match="session mismatch"):
        server.validate_runtime_report(wrong_session)

    server.validate_runtime_report(report)


def test_tampered_epoch_is_rejected_without_consuming_sequence():
    server = make_server()
    client = make_client()
    report = make_report(client, sequence=1, epoch=1)

    tampered = replace(report, epoch=2)

    with pytest.raises(ValueError, match="authentication failed"):
        server.validate_runtime_report(tampered)

    server.validate_runtime_report(report)


def make_signed_configuration(sequence, issued_epoch, effective_epoch, probability):
    values = {
        "device_id": DEVICE_ID,
        "session_id": SESSION_ID,
        "sequence": sequence,
        "whitening_probability": probability,
        "max_recovery_depth": 4,
        "operating_mode": "Medium",
        "key_update_interval_steps": 20,
        "transmission_frequency_packets_per_second": 2,
        "issued_epoch": issued_epoch,
        "effective_epoch": effective_epoch,
    }
    return ControllerConfiguration(
        **values,
        authenticator=configuration_tag(
            derive_control_keys(
                AUTH_KEY,
                device_id=DEVICE_ID,
                session_id=SESSION_ID,
            )["configuration_key"],
            **values,
        ),
    )


def test_policy_history_selects_configuration_by_activation_epoch():
    client = make_client()
    first = make_signed_configuration(1, 0, 1, 0.5)
    second = make_signed_configuration(2, 2, 3, 1.0)

    client.apply_configuration(first, current_epoch=0)
    client.apply_configuration(second, current_epoch=2)

    assert client.configuration_for_epoch(1) == first
    assert client.configuration_for_epoch(2) == first
    assert client.configuration_for_epoch(3) == second
    assert client.configuration_for_epoch(4) == second
    assert client.configuration_history == (first, second)


def test_conflicting_policy_activation_epoch_is_rejected():
    client = make_client()
    first = make_signed_configuration(1, 0, 2, 0.5)
    conflicting = make_signed_configuration(2, 0, 2, 1.0)

    client.apply_configuration(first, current_epoch=0)

    with pytest.raises(ValueError, match="conflicting configuration activation epoch"):
        client.apply_configuration(conflicting, current_epoch=0)

    assert client.configuration == first
    assert client.last_sequence == 1
    assert client.configuration_history == (first,)


def test_policy_history_restore_revalidates_authenticators():
    first = make_signed_configuration(1, 0, 1, 0.5)
    second = make_signed_configuration(2, 2, 3, 1.0)

    restored = ControlClient(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=AUTH_KEY,
        initial_sequence=2,
    )
    restored.restore_history((first, second), current_epoch=3)

    assert restored.configuration is None
    assert restored.last_sequence == 2
    assert restored.configuration_history == (first, second)
    assert restored.configuration_for_epoch(2) == first
    assert restored.configuration_for_epoch(3) == second

    tampered = replace(second, whitening_probability=0.5)
    invalid_restore = ControlClient(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=AUTH_KEY,
        initial_sequence=2,
    )

    with pytest.raises(ValueError, match="authentication failed"):
        invalid_restore.restore_history((first, tampered), current_epoch=3)

    assert invalid_restore.configuration_history == ()
    assert invalid_restore.configuration is None


def test_control_keys_are_independent_and_32_bytes():
    keys = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
    )

    assert len(keys["runtime_report_key"]) == 32
    assert len(keys["configuration_key"]) == 32
    assert keys["runtime_report_key"] != keys["configuration_key"]
    assert keys["recovery_request_key"] != keys["runtime_report_key"]
    assert keys["recovery_request_key"] != keys["configuration_key"]
    assert len(keys["recovery_request_key"]) == 32


def test_control_key_derivation_is_deterministic():
    first = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
    )
    second = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
    )

    assert first == second


def test_control_keys_are_bound_to_device_id():
    original = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
    )
    other_device = derive_control_keys(
        AUTH_KEY,
        device_id="device-002",
        session_id=SESSION_ID,
    )

    assert original["runtime_report_key"] != other_device["runtime_report_key"]
    assert original["configuration_key"] != other_device["configuration_key"]


def test_control_keys_are_bound_to_session_id():
    original = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
    )
    other_session = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id="session-002",
    )

    assert original["runtime_report_key"] != other_session["runtime_report_key"]
    assert original["configuration_key"] != other_session["configuration_key"]

def test_rekey_configuration_history_resigns_and_preserves_policy_values():
    old_client = make_client()
    first = make_signed_configuration(1, 0, 1, 0.5)
    second = make_signed_configuration(2, 2, 3, 1.0)
    old_client.apply_configuration(first, current_epoch=0)
    old_client.apply_configuration(second, current_epoch=2)

    new_key = b"\\xA7" * 32
    migrated = old_client.rekey_configuration_history(new_key, current_epoch=3)

    assert migrated.last_sequence == old_client.last_sequence == 2
    assert len(migrated.configuration_history) == 2

    for old, new in zip(
        old_client.configuration_history,
        migrated.configuration_history,
    ):
        assert replace(old, authenticator=b"") == replace(new, authenticator=b"")
        assert new.authenticator != old.authenticator

        expected = configuration_tag(
            derive_control_keys(
                new_key,
                device_id=DEVICE_ID,
                session_id=SESSION_ID,
            )["configuration_key"],
            device_id=new.device_id,
            session_id=new.session_id,
            sequence=new.sequence,
            whitening_probability=new.whitening_probability,
            max_recovery_depth=new.max_recovery_depth,
            operating_mode=new.operating_mode,
            key_update_interval_steps=new.key_update_interval_steps,
            transmission_frequency_packets_per_second=(
                new.transmission_frequency_packets_per_second
            ),
            issued_epoch=new.issued_epoch,
            effective_epoch=new.effective_epoch,
        )
        assert new.authenticator == expected

    assert migrated.configuration_for_epoch(2).sequence == 1
    assert migrated.configuration_for_epoch(3).sequence == 2
    assert migrated.configuration.sequence == 2

    migrated_at_epoch_2 = old_client.rekey_configuration_history(
        new_key, current_epoch=2
    )
    assert migrated_at_epoch_2.configuration.sequence == 1

    migrated_before_first_policy = old_client.rekey_configuration_history(
        new_key, current_epoch=0
    )
    assert migrated_before_first_policy.configuration is None


def test_rekey_configuration_history_does_not_modify_original_client():
    old_client = make_client()
    configuration = make_signed_configuration(1, 0, 1, 0.5)
    old_client.apply_configuration(configuration, current_epoch=0)

    original_history = old_client.configuration_history
    original_configuration = old_client.configuration
    original_sequence = old_client.last_sequence

    migrated = old_client.rekey_configuration_history(b"\\xB8" * 32, current_epoch=1)

    assert old_client.configuration_history == original_history
    assert old_client.configuration == original_configuration
    assert old_client.last_sequence == original_sequence
    assert migrated is not old_client


def test_rekey_configuration_history_preserves_empty_history_and_sequence():
    old_client = ControlClient(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=AUTH_KEY,
        initial_sequence=7,
    )

    migrated = old_client.rekey_configuration_history(b"\\xC9" * 32, current_epoch=0)

    assert migrated.configuration_history == ()
    assert migrated.configuration is None
    assert migrated.last_sequence == 7


def test_rekey_configuration_history_rejects_invalid_new_key():
    client = make_client()

    with pytest.raises(ValueError, match="authentication_key must be non-empty"):
        client.rekey_configuration_history(b"", current_epoch=0)

