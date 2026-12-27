import pytest

from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.device.device_checkpoint import DeviceCheckpointCodec
from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys


DEVICE_ID = "checkpoint-device"
SESSION_ID = "checkpoint-session"
SECRET = b"S" * 32
SHARED_SECRET_Z = b"Z" * 32
AUTH_KEY = b"A" * 32
TRANSCRIPT = b"T" * 32


def make_device():
    return IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
    )


def make_codec(
    device_id=DEVICE_ID,
    session_id=SESSION_ID,
):
    return DeviceCheckpointCodec(
        device_id=device_id,
        session_id=session_id,
        shared_secret=SECRET,
        transcript_hash=TRANSCRIPT,
    )


def make_checkpoint_state(device):
    state = device._checkpoint_state()

    assert set(state) == {
        "generator_checkpoint",
        "epoch_state",
        "packet_sequence",
        "report_sequence",
        "last_generated_epoch",
        "last_key_update_step",
        "control_last_sequence",
        "configuration_history",
        "policy_epoch_origin",
        "pending_packet",
        "pending_application_payload",
        "pending_retransmissions",
        "pending_ack_recovery_attempts",
        "deferred_key_update_step",
        "pending_rekey_reason",
        "application_queue",
    }

    return state


def test_checkpoint_round_trip():
    device = make_device()
    codec = make_codec()

    original = make_checkpoint_state(device)
    payload = codec.encode(original)
    restored = codec.decode(payload)

    assert restored == original


def test_tampered_checkpoint_is_rejected():
    device = make_device()
    codec = make_codec()

    payload = codec.encode(make_checkpoint_state(device))
    tampered = bytearray(payload)
    tampered[-5] ^= 1

    with pytest.raises(ValueError):
        codec.decode(bytes(tampered))


def test_checkpoint_rejected_for_wrong_device():
    device = make_device()
    original_codec = make_codec()
    wrong_codec = make_codec(device_id="another-device")

    payload = original_codec.encode(make_checkpoint_state(device))

    with pytest.raises(ValueError, match="device identity mismatch"):
        wrong_codec.decode(payload)


def test_checkpoint_rejected_for_wrong_session():
    device = make_device()
    original_codec = make_codec()
    wrong_codec = make_codec(session_id="another-session")

    payload = original_codec.encode(make_checkpoint_state(device))

    with pytest.raises(ValueError, match="session identity mismatch"):
        wrong_codec.decode(payload)


def test_device_restores_checkpoint_after_restart(tmp_path):
    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    from energy_aware_iot_crypto.device.control_client import (
        ControllerConfiguration,
        configuration_tag,
    )

    database = str(tmp_path / "device-checkpoint.db")
    store = CheckpointVersionStore(database)

    first = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=store,
    )

    configuration = ControllerConfiguration(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        sequence=1,
        whitening_probability=0.5,
        max_recovery_depth=4,
        operating_mode="Medium",
        key_update_interval_steps=20,
        transmission_frequency_packets_per_second=2,
        issued_epoch=0,
        effective_epoch=1,
        authenticator=configuration_tag(
            derive_control_keys(
                AUTH_KEY,
                device_id=DEVICE_ID,
                session_id=SESSION_ID,
            )["configuration_key"],
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            sequence=1,
            whitening_probability=0.5,
            max_recovery_depth=4,
            operating_mode="Medium",
            key_update_interval_steps=20,
            transmission_frequency_packets_per_second=2,
            issued_epoch=0,
            effective_epoch=1,
        ),
    )
    first.apply_configuration(configuration)
    first.advance_key_epoch(step=1)

    packet = first.protect_packet(b"persistent sensor message")
    saved_generator_state = first._generator.export_checkpoint()
    saved_epoch_state = first._key_manager.committed_state
    saved_configuration_history = first._control.configuration_history
    saved_key_update_step = first._last_key_update_step
    saved_report_sequence = first._report_sequence
    saved_complete_state = first._checkpoint_state()

    assert saved_complete_state["pending_packet"] is not None

    assert (
        saved_complete_state["pending_application_payload"]
        == b"persistent sensor message"
    )

    assert saved_complete_state["application_queue"] == (
        b"persistent sensor message",
    )

    assert packet.epoch == 1
    assert first.current_epoch == 1

    second = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=CheckpointVersionStore(database),
    )

    assert second.current_epoch == first.current_epoch
    assert second._key_manager.committed_state == saved_epoch_state
    assert second._packet_sequence == first._packet_sequence
    assert second._report_sequence == saved_report_sequence
    assert second._last_generated_epoch == first._last_generated_epoch
    assert second._last_key_update_step == saved_key_update_step
    assert second._generator.export_checkpoint() == saved_generator_state
    assert second._control.configuration_history == saved_configuration_history

    assert second._checkpoint_state() == saved_complete_state

    assert second._pending_packet == packet

    assert (
        second._pending_application_payload
        == b"persistent sensor message"
    )

    assert tuple(second._application_queue) == (
        b"persistent sensor message",
    )

    assert (
        second._control.configuration_for_epoch(
            second.current_epoch
        )
        == configuration
    )

    # The latest-configuration pointer is not restored.
    # Authenticated policy history remains available by epoch.
    assert second.configuration is None
    assert second._control.last_sequence == 1


def test_packet_generation_rolls_back_when_checkpoint_save_fails(tmp_path):
    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )
    from energy_aware_iot_crypto.device.control_client import (
        ControllerConfiguration,
        configuration_tag,
    )

    database = str(tmp_path / "rollback-checkpoint.db")
    store = CheckpointVersionStore(database)

    device = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=store,
    )

    configuration = ControllerConfiguration(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        sequence=1,
        whitening_probability=0.5,
        max_recovery_depth=4,
        operating_mode="Medium",
        key_update_interval_steps=20,
        transmission_frequency_packets_per_second=2,
        issued_epoch=0,
        effective_epoch=1,
        authenticator=configuration_tag(
            derive_control_keys(
                AUTH_KEY,
                device_id=DEVICE_ID,
                session_id=SESSION_ID,
            )["configuration_key"],
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            sequence=1,
            whitening_probability=0.5,
            max_recovery_depth=4,
            operating_mode="Medium",
            key_update_interval_steps=20,
            transmission_frequency_packets_per_second=2,
            issued_epoch=0,
            effective_epoch=1,
        ),
    )
    device.apply_configuration(configuration)

    previous_generator = device._generator.export_checkpoint()
    previous_epoch = device.current_epoch
    previous_sequence = device._packet_sequence
    previous_version = store.get_version(DEVICE_ID, SESSION_ID)

    def fail_save(*args, **kwargs):
        raise OSError("simulated checkpoint storage failure")

    store.save_checkpoint = fail_save

    with pytest.raises(OSError, match="simulated checkpoint storage failure"):
        device.protect_packet(b"must not be committed")

    assert device._generator.export_checkpoint() == previous_generator
    assert device.current_epoch == previous_epoch
    assert device._packet_sequence == previous_sequence
    assert store.get_version(DEVICE_ID, SESSION_ID) == previous_version


def test_runtime_report_sequence_is_restored_after_restart(tmp_path):
    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    database = str(tmp_path / "report-checkpoint.db")

    first = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=CheckpointVersionStore(database),
    )

    report = first.make_runtime_report(
        energy=0.72,
        lambda_off=1.0,
        sigma="Synchronized",
    )

    assert report.sequence == 1
    assert first._report_sequence == 1

    second = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=CheckpointVersionStore(database),
    )

    assert second._report_sequence == 1

    next_report = second.make_runtime_report(
        energy=0.68,
        lambda_off=1.0,
        sigma="Synchronized",
    )

    assert next_report.sequence == 2
    assert second._report_sequence == 2


def test_invalid_runtime_report_does_not_increment_sequence():
    device = make_device()

    with pytest.raises(ValueError, match="energy must be in"):
        device.make_runtime_report(
            energy=-0.1,
            lambda_off=1.0,
            sigma="Synchronized",
        )

    assert device._report_sequence == 0


def test_runtime_report_sequence_rolls_back_when_checkpoint_save_fails(
    tmp_path,
):
    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    store = CheckpointVersionStore(
        str(tmp_path / "report-rollback.db")
    )

    device = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=store,
    )

    previous_sequence = device._report_sequence
    previous_version = store.get_version(DEVICE_ID, SESSION_ID)

    def fail_save(*args, **kwargs):
        raise OSError("simulated checkpoint storage failure")

    store.save_checkpoint = fail_save

    with pytest.raises(OSError, match="simulated checkpoint storage failure"):
        device.make_runtime_report(
            energy=0.72,
            lambda_off=1.0,
            sigma="Synchronized",
        )

    assert device._report_sequence == previous_sequence
    assert store.get_version(DEVICE_ID, SESSION_ID) == previous_version


def test_configuration_rolls_back_when_checkpoint_save_fails(tmp_path):
    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )
    from energy_aware_iot_crypto.device.control_client import (
        ControllerConfiguration,
        configuration_tag,
    )

    store = CheckpointVersionStore(
        str(tmp_path / "configuration-rollback.db")
    )

    device = IoTDevice(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        shared_secret=SECRET,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=AUTH_KEY,
        transcript_hash=TRANSCRIPT,
        checkpoint_store=store,
    )

    configuration = ControllerConfiguration(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        sequence=1,
        whitening_probability=0.5,
        max_recovery_depth=4,
        operating_mode="Medium",
        key_update_interval_steps=20,
        transmission_frequency_packets_per_second=2,
        issued_epoch=0,
        effective_epoch=1,
        authenticator=configuration_tag(
            derive_control_keys(
                AUTH_KEY,
                device_id=DEVICE_ID,
                session_id=SESSION_ID,
            )["configuration_key"],
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            sequence=1,
            whitening_probability=0.5,
            max_recovery_depth=4,
            operating_mode="Medium",
            key_update_interval_steps=20,
            transmission_frequency_packets_per_second=2,
            issued_epoch=0,
            effective_epoch=1,
        ),
    )

    previous_control = device._control
    previous_version = store.get_version(DEVICE_ID, SESSION_ID)

    def fail_save(*args, **kwargs):
        raise OSError("simulated checkpoint storage failure")

    store.save_checkpoint = fail_save

    with pytest.raises(OSError, match="simulated checkpoint storage failure"):
        device.apply_configuration(configuration)

    assert device._control is previous_control
    assert device.configuration is None
    assert device._control.last_sequence == 0
    assert store.get_version(DEVICE_ID, SESSION_ID) == previous_version


def _make_test_configuration(
    *,
    device_id=DEVICE_ID,
    session_id=SESSION_ID,
    sequence=1,
):
    from energy_aware_iot_crypto.device.control_client import (
        ControllerConfiguration,
        configuration_tag,
    )

    values = {
        "device_id": device_id,
        "session_id": session_id,
        "sequence": sequence,
        "whitening_probability": 0.5,
        "max_recovery_depth": 4,
        "operating_mode": "Medium",
        "key_update_interval_steps": 20,
        "transmission_frequency_packets_per_second": 2,
        "issued_epoch": 0,
        "effective_epoch": 1,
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


def test_checkpoint_rejects_session_key_with_invalid_length():
    device = make_device()
    codec = make_codec()
    state = make_checkpoint_state(device)
    original = state["epoch_state"]

    from energy_aware_iot_crypto.device.key_manager import EpochState

    state["epoch_state"] = EpochState(
        epoch=original.epoch,
        session_key=b"short",
        state_digest=original.state_digest,
    )

    with pytest.raises(ValueError, match="session_key must be 32 bytes"):
        codec.encode(state)


@pytest.mark.parametrize("counter_name", ["packet_sequence", "report_sequence"])
def test_checkpoint_rejects_counter_outside_uint64(counter_name):
    device = make_device()
    codec = make_codec()
    state = make_checkpoint_state(device)
    state[counter_name] = 1 << 64

    with pytest.raises(ValueError, match="uint64"):
        codec.encode(state)


@pytest.mark.parametrize(
    "configuration",
    [
        _make_test_configuration(device_id="another-device"),
        _make_test_configuration(session_id="another-session"),
    ],
)
def test_checkpoint_rejects_configuration_from_another_identity(
    configuration,
):
    device = make_device()
    codec = make_codec()
    state = make_checkpoint_state(device)
    state["configuration_history"] = (configuration,)
    state["control_last_sequence"] = configuration.sequence

    with pytest.raises(ValueError, match="configuration .* identity mismatch"):
        codec.encode(state)


def test_checkpoint_rejects_configuration_sequence_ahead_of_control_counter():
    device = make_device()
    codec = make_codec()
    state = make_checkpoint_state(device)
    state["configuration_history"] = (_make_test_configuration(),)
    state["control_last_sequence"] = 0

    with pytest.raises(
        ValueError,
        match="configuration sequence exceeds checkpoint control sequence",
    ):
        codec.encode(state)
