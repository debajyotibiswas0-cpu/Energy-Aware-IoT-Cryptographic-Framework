import pytest
import hashlib
import tempfile
from pathlib import Path
from dataclasses import replace

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)

from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.network.receiver import IoTReceiver
from energy_aware_iot_crypto.control_server.control_protocol import ControlProtocol


def make_pair(device_id, session_id, secret, auth_key, transcript):

    # Deterministic, domain-separated test-only secret material.
    identity = (
        device_id.encode()
        + b"\x00"
        + session_id.encode()
    )

    shared_secret_z = hashlib.sha256(
        b"TEST-BOOTSTRAP-Z/" + identity
    ).digest()

    master_rekey_key = hashlib.sha256(
        b"TEST-MASTER-REKEY/" + identity
    ).digest()

    assert shared_secret_z != secret
    assert master_rekey_key != shared_secret_z

    # Each device-receiver pair has independent persistent storage.
    checkpoint_tmpdir = tempfile.TemporaryDirectory(
        prefix="multi-device-checkpoints-"
    )

    device_store = CheckpointVersionStore(
        str(Path(checkpoint_tmpdir.name) / "device.db")
    )

    receiver_store = CheckpointVersionStore(
        str(Path(checkpoint_tmpdir.name) / "receiver.db")
    )

    receiver_store.initialize_recovery_epoch(
        device_id,
        session_id,
        initial_epoch=0,
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=secret,
        shared_secret_z=shared_secret_z,
        authentication_key=auth_key,
        transcript_hash=transcript,
        master_rekey_key=master_rekey_key,
        checkpoint_store=device_store,
        counter_store=device_store,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=secret,
        shared_secret_z=shared_secret_z,
        authentication_key=auth_key,
        transcript_hash=transcript,
        master_rekey_key=master_rekey_key,
        checkpoint_store=receiver_store,
        counter_store=receiver_store,
    )

    # Preserve storage throughout the lifetime of both endpoints.
    device._test_checkpoint_tmpdir = checkpoint_tmpdir
    receiver._test_checkpoint_tmpdir = checkpoint_tmpdir

    return device, receiver


def configure_device(server, device, auth_key, receiver=None):
    server.register_device(
        device_id=device.device_id,
        session_id=device.session_id,
        authentication_key=auth_key,
    )

    report = device.make_runtime_report(
        energy=0.75,
        lambda_off=1.0,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)
    config = server.create_configuration_from_latest_report(
        device_id=device.device_id,
        sequence=1,
        issued_epoch=0,
        effective_epoch=1,
    )

    device.apply_configuration(config)
    if receiver is not None:
        receiver.apply_configuration(config)


def test_two_devices_communicate_independently():
    server = ControlProtocol()

    device_a, receiver_a = make_pair(
        "device-A", "session-A",
        b"A" * 32, b"AUTH-A" * 6, b"A" * 32
    )
    device_b, receiver_b = make_pair(
        "device-B", "session-B",
        b"B" * 32, b"AUTH-B" * 6, b"B" * 32
    )

    configure_device(server, device_a, b"AUTH-A" * 6, receiver_a)
    configure_device(server, device_b, b"AUTH-B" * 6, receiver_b)

    packet_a = device_a.protect_packet(b"message from A")
    packet_b = device_b.protect_packet(b"message from B")

    result_a = receiver_a.receive(packet_a)
    result_b = receiver_b.receive(packet_b)

    assert result_a.accepted
    assert result_b.accepted

    assert result_a.payload == b"message from A"
    assert result_b.payload == b"message from B"

    assert packet_a.sequence == packet_b.sequence == 1

    assert device_a.current_epoch == receiver_a.current_epoch == 0
    assert device_b.current_epoch == receiver_b.current_epoch == 0

    assert device_a._checkpoint_store is not device_b._checkpoint_store
    assert receiver_a._checkpoint_store is not receiver_b._checkpoint_store

    assert device_a._shared_secret_z != device_b._shared_secret_z
    assert device_a._master_rekey_key != device_b._master_rekey_key

    assert (
        device_a._key_manager.committed_state.session_key
        != device_b._key_manager.committed_state.session_key
    )

    ack_a = receiver_a.create_ack(packet_a)
    ack_b = receiver_b.create_ack(packet_b)

    # Cross-device ACKs must not resolve pending packets.
    assert device_a.verify_ack(ack_b, packet_a) is None
    assert device_b.verify_ack(ack_a, packet_b) is None

    assert device_a.pending_packet == packet_a
    assert device_b.pending_packet == packet_b

    assert device_a.verify_ack(ack_a, packet_a) == "accepted"
    assert device_b.verify_ack(ack_b, packet_b) == "accepted"

    assert device_a.pending_packet is None
    assert device_b.pending_packet is None

    assert device_a.application_queue_length == 0
    assert device_b.application_queue_length == 0

    # Advance only device A.
    device_a.advance_key_epoch(step=1)

    updated_packet_a = device_a.protect_packet(
        b"device A updated epoch"
    )

    synchronization_message = (
        device_a.create_current_synchronization_message()
    )

    updated_result_a = receiver_a.receive(
        updated_packet_a,
        synchronization_message=synchronization_message,
    )

    assert updated_result_a.accepted
    assert updated_result_a.payload == b"device A updated epoch"
    assert updated_packet_a.sequence == 2

    updated_ack_a = receiver_a.create_ack(updated_packet_a)

    assert device_a.verify_ack(
        updated_ack_a, updated_packet_a
    ) == "accepted"

    assert device_a.current_epoch == receiver_a.current_epoch == 1

    # Device B must remain unaffected by device A's evolution.
    assert device_b.current_epoch == receiver_b.current_epoch == 0
    assert device_b._packet_sequence == 1
    assert receiver_b.last_sequence == 1

    assert device_a.pending_packet is None
    assert device_b.pending_packet is None


def test_receiver_rejects_packet_from_another_device():
    server = ControlProtocol()

    device_a, receiver_a = make_pair(
        "device-A", "session-A",
        b"A" * 32, b"AUTH-A" * 6, b"A" * 32
    )
    device_b, receiver_b = make_pair(
        "device-B", "session-B",
        b"B" * 32, b"AUTH-B" * 6, b"B" * 32
    )

    configure_device(server, device_a, b"AUTH-A" * 6, receiver_a)
    configure_device(server, device_b, b"AUTH-B" * 6, receiver_b)

    packet_b = device_b.protect_packet(b"message from B")

    result = receiver_a.receive(packet_b)

    assert not result.accepted
    assert result.reason == "device_identity_mismatch"
    assert receiver_a.current_epoch == 0
    assert receiver_a.last_sequence == 0

    legitimate_result = receiver_b.receive(packet_b)

    assert legitimate_result.accepted
    assert legitimate_result.payload == b"message from B"

    ack_b = receiver_b.create_ack(packet_b)

    assert device_b.verify_ack(
        ack_b, packet_b
    ) == "accepted"

    assert device_b.pending_packet is None
    assert device_b.application_queue_length == 0

    assert receiver_a.last_sequence == 0
    assert receiver_b.last_sequence == 1


def test_configuration_for_one_device_is_rejected_by_another():
    server = ControlProtocol()

    device_a, _ = make_pair(
        "device-A", "session-A",
        b"A" * 32, b"AUTH-A" * 6, b"A" * 32
    )
    device_b, _ = make_pair(
        "device-B", "session-B",
        b"B" * 32, b"AUTH-B" * 6, b"B" * 32
    )

    configure_device(server, device_a, b"AUTH-A" * 6)

    config_a = device_a.configuration

    with pytest.raises(ValueError, match="device mismatch"):
        device_b.apply_configuration(config_a)

    assert device_b.configuration is None


def test_different_devices_generate_different_packet_authenticators():
    server = ControlProtocol()

    device_a, _ = make_pair(
        "device-A", "session-A",
        b"A" * 32, b"AUTH-A" * 6, b"A" * 32
    )
    device_b, _ = make_pair(
        "device-B", "session-B",
        b"B" * 32, b"AUTH-B" * 6, b"B" * 32
    )

    configure_device(server, device_a, b"AUTH-A" * 6)
    configure_device(server, device_b, b"AUTH-B" * 6)

    packet_a = device_a.protect_packet(b"same payload")
    packet_b = device_b.protect_packet(b"same payload")

    assert packet_a.authenticator != packet_b.authenticator
    assert packet_a.state_digest != packet_b.state_digest


def test_rejected_cross_device_packet_does_not_change_receiver_state():
    server = ControlProtocol()

    device_a, receiver_a = make_pair(
        "device-A", "session-A",
        b"A" * 32, b"AUTH-A" * 6, b"A" * 32
    )
    device_b, _ = make_pair(
        "device-B", "session-B",
        b"B" * 32, b"AUTH-B" * 6, b"B" * 32
    )

    configure_device(server, device_a, b"AUTH-A" * 6)
    configure_device(server, device_b, b"AUTH-B" * 6)

    packet_b = device_b.protect_packet(b"foreign packet")

    before_epoch = receiver_a.current_epoch
    before_sequence = receiver_a.last_sequence

    before_state = receiver_a._key_manager.committed_state
    before_generator = receiver_a._generator.export_checkpoint()

    before_checkpoint = receiver_a._checkpoint_store.get_checkpoint(
        receiver_a.device_id,
        receiver_a.session_id,
    )

    result = receiver_a.receive(packet_b)

    assert not result.accepted
    assert result.reason == "device_identity_mismatch"
    assert result.payload is None
    assert result.data_decryption_attempts == 0

    assert receiver_a.current_epoch == before_epoch
    assert receiver_a.last_sequence == before_sequence

    assert receiver_a._key_manager.committed_state == before_state
    assert receiver_a._generator.export_checkpoint() == before_generator

    after_checkpoint = receiver_a._checkpoint_store.get_checkpoint(
        receiver_a.device_id,
        receiver_a.session_id,
    )

    assert after_checkpoint == before_checkpoint


def test_25_devices_communicate_concurrently_with_independent_state():
    from concurrent.futures import ThreadPoolExecutor

    server = ControlProtocol()
    devices = []

    number_of_devices = 25

    # Create and configure 25 independent device-receiver pairs.
    for index in range(number_of_devices):
        device_id = "iot-device-{:02d}".format(index + 1)
        session_id = "iot-session-{:02d}".format(index + 1)

        secret = ("SECRET-{}".format(index + 1)).encode().ljust(32, b"S")
        auth_key = ("AUTH-{}".format(index + 1)).encode().ljust(32, b"A")
        transcript = ("TRANSCRIPT-{}".format(index + 1)).encode().ljust(
            32, b"T"
        )

        device, receiver = make_pair(
            device_id,
            session_id,
            secret,
            auth_key,
            transcript,
        )

        configure_device(server, device, auth_key, receiver)

        devices.append((device, receiver))

    # Generate and deliver packets concurrently.
    def communicate(item):
        index, pair = item
        device, receiver = pair

        payload = "sensor measurement from device {}".format(
            index + 1
        ).encode()

        packet = device.protect_packet(payload)
        result = receiver.receive(packet)

        assert result.accepted
        assert result.payload == payload

        ack = receiver.create_ack(packet)

        assert device.verify_ack(ack, packet) == "accepted"

        assert device.pending_packet is None
        assert device.application_queue_length == 0

        return device, receiver, result

    with ThreadPoolExecutor(max_workers=25) as executor:
        results = list(
            executor.map(communicate, enumerate(devices))
        )

    # Verify independent state and successful packet delivery.
    for device, receiver, result in results:
        assert result.accepted
        assert result.sequence == 1
        assert result.epoch == 0
        assert device.current_epoch == 0
        assert receiver.current_epoch == 0
        assert receiver.last_sequence == 1

    assert len(results) == number_of_devices

    assert len({
        device.device_id
        for device, receiver, result in results
    }) == number_of_devices

    assert len({
        device._shared_secret_z
        for device, receiver, result in results
    }) == number_of_devices

    assert len({
        device._key_manager.committed_state.session_key
        for device, receiver, result in results
    }) == number_of_devices

    assert len({
        id(device._checkpoint_store)
        for device, receiver, result in results
    }) == number_of_devices

    assert len({
        id(receiver._checkpoint_store)
        for device, receiver, result in results
    }) == number_of_devices


def test_concurrent_packet_reception_preserves_receiver_state():
    from concurrent.futures import ThreadPoolExecutor

    number_of_receptions = 20

    device, receiver = make_pair(
        "concurrent-device",
        "concurrent-session",
        b"C" * 32,
        b"AUTH-C" * 6,
        b"T" * 32,
    )

    server = ControlProtocol()

    configure_device(
        server, device, b"AUTH-C" * 6, receiver
    )

    # Stop-and-wait permits only one unresolved protected packet.
    payload = b"concurrent measurement"
    packet = device.protect_packet(payload)

    assert packet.sequence == 1
    assert device.pending_packet == packet

    # Concurrent copies represent repeated reception of the
    # same protected packet, not distinct outstanding packets.
    with ThreadPoolExecutor(max_workers=10) as executor:
        results = list(
            executor.map(
                receiver.receive,
                [packet] * number_of_receptions,
            )
        )

    accepted_results = [
        result for result in results
        if result.accepted
    ]

    duplicate_results = [
        result for result in results
        if not result.accepted
    ]

    # Exactly one application delivery is permitted.
    assert len(accepted_results) == 1
    assert len(duplicate_results) == number_of_receptions - 1

    assert accepted_results[0].payload == payload
    assert accepted_results[0].sequence == 1

    for result in duplicate_results:
        assert result.reason == "duplicate_ack_eligible"
        assert result.payload is None
        assert result.data_decryption_attempts == 0
        assert result.recovery_work == 0
        assert not result.recovery_started

    assert sum(
        result.data_decryption_attempts
        for result in results
    ) == 1

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 1

    assert device.pending_packet == packet
    assert device.application_queue_length == 1

    # All regenerated ACKs must be identical.
    with ThreadPoolExecutor(max_workers=10) as executor:
        acknowledgements = list(
            executor.map(
                receiver.create_ack,
                [packet] * number_of_receptions,
            )
        )

    first_ack = acknowledgements[0]

    assert all(
        ack == first_ack
        for ack in acknowledgements
    )

    assert device.verify_ack(first_ack, packet) == "accepted"

    assert device.pending_packet is None
    assert device.application_queue_length == 0

    # A subsequent packet must remain independently acceptable.
    next_packet = device.protect_packet(
        b"subsequent concurrent measurement"
    )

    assert next_packet.sequence == 2

    next_result = receiver.receive(next_packet)

    assert next_result.accepted
    assert next_result.sequence == 2

    next_ack = receiver.create_ack(next_packet)

    assert device.verify_ack(
        next_ack, next_packet
    ) == "accepted"

    # Older packet replay must not change the latest state.
    before_state = receiver._key_manager.committed_state

    replay_result = receiver.receive(packet)

    assert not replay_result.accepted
    assert replay_result.reason == "replayed_or_invalid_sequence"
    assert replay_result.payload is None

    assert receiver._key_manager.committed_state == before_state
    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 2

    with pytest.raises(
        ValueError,
        match="has not been accepted"
    ):
        receiver.create_ack(packet)

    assert receiver.create_ack(next_packet) == next_ack

    assert device.current_epoch == receiver.current_epoch
    assert device._packet_sequence == 2
    assert device.pending_packet is None
    assert device.application_queue_length == 0
