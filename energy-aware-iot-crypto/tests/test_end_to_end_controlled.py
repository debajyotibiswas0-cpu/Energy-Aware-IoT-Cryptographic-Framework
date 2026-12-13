import pytest
import tempfile
from pathlib import Path

from energy_aware_iot_crypto.device.checkpoint_store import CheckpointVersionStore
from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.network.receiver import IoTReceiver
from energy_aware_iot_crypto.control_server.control_protocol import ControlProtocol


def create_test_system():
    device_id = "iot-001"
    session_id = "session-001"
    shared_secret = b"S" * 32
    shared_secret_z = b"Z" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    checkpoint_tmpdir = tempfile.TemporaryDirectory(
        prefix="e2e-checkpoints-"
    )
    device_store = CheckpointVersionStore(
        str(Path(checkpoint_tmpdir.name) / "device.db")
    )
    receiver_store = CheckpointVersionStore(
        str(Path(checkpoint_tmpdir.name) / "receiver.db")
    )
    receiver_store.initialize_recovery_epoch(
        device_id, session_id, initial_epoch=0
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=shared_secret_z,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=device_store,
        counter_store=device_store,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=shared_secret_z,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=receiver_store,
        counter_store=receiver_store,
    )

    # Keep the temporary directory alive for the complete test lifetime.
    device._test_checkpoint_tmpdir = checkpoint_tmpdir
    receiver._test_checkpoint_tmpdir = checkpoint_tmpdir

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )

    return device, receiver, server


def configure_device(device, receiver, server):
    report = device.make_runtime_report(
        energy=0.75,
        lambda_off=1.0,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)
    configuration = server.create_configuration_from_latest_report(
        device_id=device.device_id,
        sequence=1,
        issued_epoch=0,
        effective_epoch=1,
    )
    device.apply_configuration(configuration)
    receiver.apply_configuration(configuration)
    return configuration


def test_controlled_end_to_end_packet_delivery():
    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    report = device.make_runtime_report(
        energy=0.85,
        lambda_off=0.5,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)

    packet = device.protect_packet(b"sensor measurement 001")
    result = receiver.receive(packet)

    assert result.accepted
    assert result.epoch == 0
    assert result.sequence == 1
    assert device.current_epoch == receiver.current_epoch == 0
    assert receiver.last_sequence == 1


def test_multiple_packets_remain_synchronized():
    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    for sequence in range(1, 6):
        packet = device.protect_packet(
            ("sensor measurement {}".format(sequence)).encode()
        )
        result = receiver.receive(packet)

        assert result.accepted
        assert result.sequence == sequence
        assert result.epoch == 0
        assert device.current_epoch == receiver.current_epoch == 0

        ack = receiver.create_ack(packet)
        assert device.verify_ack(ack, packet) == "accepted"

    assert device.current_epoch == 0
    assert receiver.last_sequence == 5
    assert device.pending_packet is None
    assert device.application_queue_length == 0

    device.advance_key_epoch(step=1)
    updated_packet = device.protect_packet(b"measurement after key update")
    synchronization_message = (
        device.create_current_synchronization_message()
    )
    updated_result = receiver.receive(
        updated_packet,
        synchronization_message=synchronization_message,
    )

    assert updated_result.accepted
    assert updated_result.epoch == 1
    assert device.current_epoch == receiver.current_epoch == 1
    assert receiver.last_sequence == 6

    updated_ack = receiver.create_ack(updated_packet)
    assert device.verify_ack(updated_ack, updated_packet) == "accepted"


def test_tampered_packet_is_rejected_without_receiver_state_change():
    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    packet = device.protect_packet(b"original measurement")
    tampered_packet = packet.__class__(
        device_id=packet.device_id,
        session_id=packet.session_id,
        epoch=packet.epoch,
        sequence=packet.sequence,
        payload=packet.payload + b"tampered",
        state_digest=packet.state_digest,
        authenticator=packet.authenticator,
    )

    result = receiver.receive(tampered_packet)

    assert not result.accepted
    assert result.reason == "authentication_failed"
    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 0

    # The original packet must still be acceptable after the failed attempt.
    original_result = receiver.receive(packet)
    assert original_result.accepted
    assert receiver.current_epoch == 0
    assert receiver.last_sequence == packet.sequence

    # Authentication failure must not invalidate the
    # original pending packet or its subsequent ACK.
    assert device.pending_packet == packet

    ack = receiver.create_ack(packet)

    assert device.verify_ack(ack, packet) == "accepted"
    assert device.pending_packet is None
    assert device.application_queue_length == 0


def test_replayed_packet_is_rejected():
    from dataclasses import replace

    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    # --------------------------------------------------------
    # 1. Accept the original authenticated packet.
    # --------------------------------------------------------

    packet = device.protect_packet(b"replay test")
    first_result = receiver.receive(packet)

    assert first_result.accepted
    assert first_result.reason == "accepted"
    assert first_result.payload == b"replay test"
    assert first_result.data_decryption_attempts == 1

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 1

    first_ack = receiver.create_ack(packet)

    # --------------------------------------------------------
    # 2. Exact retransmission after simulated ACK loss.
    # --------------------------------------------------------

    second_result = receiver.receive(packet)

    assert not second_result.accepted
    assert second_result.reason == "duplicate_ack_eligible"
    assert second_result.payload is None
    assert second_result.data_decryption_attempts == 0
    assert second_result.recovery_work == 0
    assert not second_result.recovery_started

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 1

    assert device.pending_packet == packet
    assert device.application_queue_length == 1

    regenerated_ack = receiver.create_ack(packet)

    assert regenerated_ack == first_ack

    # --------------------------------------------------------
    # 3. Modified replay must not qualify for ACK regeneration.
    # --------------------------------------------------------

    tampered_payload = bytearray(packet.payload)
    tampered_payload[0] ^= 1

    modified_packet = replace(
        packet,
        payload=bytes(tampered_payload),
    )

    modified_result = receiver.receive(modified_packet)

    assert not modified_result.accepted
    assert (
        modified_result.reason
        == "replayed_or_invalid_sequence"
    )
    assert modified_result.payload is None
    assert modified_result.data_decryption_attempts == 0

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 1

    with pytest.raises(
        ValueError,
        match="has not been accepted"
    ):
        receiver.create_ack(modified_packet)

    # Modified replay must not invalidate the legitimate ACK.
    assert receiver.create_ack(packet) == first_ack

    assert device.verify_ack(
        regenerated_ack, packet
    ) == "accepted"

    assert device.pending_packet is None
    assert device.application_queue_length == 0

    # --------------------------------------------------------
    # 4. Accept and acknowledge a subsequent packet.
    # --------------------------------------------------------

    next_packet = device.protect_packet(
        b"subsequent measurement"
    )

    assert next_packet.sequence == 2

    next_result = receiver.receive(next_packet)

    assert next_result.accepted
    assert next_result.payload == b"subsequent measurement"

    next_ack = receiver.create_ack(next_packet)

    assert device.verify_ack(
        next_ack, next_packet
    ) == "accepted"

    assert receiver.last_sequence == 2
    assert device.pending_packet is None
    assert device.application_queue_length == 0

    # --------------------------------------------------------
    # 5. Older packet must be rejected without ACK eligibility.
    # --------------------------------------------------------

    stale_result = receiver.receive(packet)

    assert not stale_result.accepted
    assert (
        stale_result.reason
        == "replayed_or_invalid_sequence"
    )
    assert stale_result.payload is None
    assert stale_result.data_decryption_attempts == 0

    with pytest.raises(
        ValueError,
        match="has not been accepted"
    ):
        receiver.create_ack(packet)

    # Receiver state and latest valid ACK remain unchanged.
    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 2
    assert receiver.create_ack(next_packet) == next_ack

    assert device.current_epoch == receiver.current_epoch
    assert device._packet_sequence == 2
    assert device.pending_packet is None
    assert device.application_queue_length == 0


def test_invalid_configuration_prevents_packet_generation():
    device, receiver, server = create_test_system()

    report = device.make_runtime_report(
        energy=0.75,
        lambda_off=1.0,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)
    configuration = server.create_configuration_from_latest_report(
        device_id=device.device_id,
        sequence=1,
        issued_epoch=0,
        effective_epoch=1,
    )

    tampered_configuration = configuration.__class__(
        device_id=configuration.device_id,
        session_id=configuration.session_id,
        sequence=configuration.sequence,
        whitening_probability=0.5,
        max_recovery_depth=configuration.max_recovery_depth,
        operating_mode=configuration.operating_mode,
        key_update_interval_steps=configuration.key_update_interval_steps,
        transmission_frequency_packets_per_second=(
            configuration.transmission_frequency_packets_per_second
        ),
        issued_epoch=configuration.issued_epoch,
        effective_epoch=configuration.effective_epoch,
        authenticator=configuration.authenticator,
    )

    with pytest.raises(ValueError, match="authentication failed"):
        device.apply_configuration(tampered_configuration)

    assert device.configuration is None
    assert device.current_epoch == 0

    with pytest.raises(RuntimeError, match="no authenticated controller"):
        device.protect_packet(b"must not be sent")


def test_runtime_report_is_validated_by_control_server():
    device, receiver, server = create_test_system()

    report = device.make_runtime_report(
        energy=0.72,
        lambda_off=1.0,
        sigma="Synchronized",
    )

    server.validate_runtime_report(report)

    with pytest.raises(ValueError, match="stale runtime report"):
        server.validate_runtime_report(report)


def test_runtime_report_invalid_values_are_rejected():
    device, receiver, server = create_test_system()

    invalid_report = device.make_runtime_report(
        energy=-0.1,
        lambda_off=1.0,
        sigma="Synchronized",
    ) if False else None

    with pytest.raises(ValueError, match="energy must be in"):
        device.make_runtime_report(
            energy=-0.1,
            lambda_off=1.0,
            sigma="Synchronized",
        )


def test_concurrent_packet_generation_is_serialized_per_device():
    from concurrent.futures import ThreadPoolExecutor

    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    number_of_packets = 20
    payload = b"concurrent measurement"

    def generate_packet(index):
        try:
            return device.protect_packet(payload)
        except RuntimeError as exc:
            if "a protected packet is already pending" not in str(exc):
                raise
            return None

    # Concurrent attempts must not allocate multiple packet
    # sequences while one protected packet remains pending.
    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(
            executor.map(generate_packet, range(number_of_packets))
        )

    packets = [
        packet for packet in results
        if packet is not None
    ]

    assert len(packets) == 1
    assert results.count(None) == number_of_packets - 1

    first_packet = packets[0]

    assert first_packet.sequence == 1
    assert first_packet.epoch == 0
    assert device._packet_sequence == 1
    assert device.pending_packet == first_packet
    assert device.application_queue_length == 1

    # Resolve the first pending packet through authenticated ACK.
    first_result = receiver.receive(first_packet)

    assert first_result.accepted

    first_ack = receiver.create_ack(first_packet)

    assert device.verify_ack(
        first_ack, first_packet
    ) == "accepted"

    assert device.pending_packet is None
    assert device.application_queue_length == 0

    # Subsequent packets must receive unique, consecutive
    # sequences after each preceding ACK has been verified.
    sequences = [first_packet.sequence]

    for index in range(2, number_of_packets + 1):
        next_payload = (
            "concurrent measurement {}".format(index)
        ).encode()

        packet = device.protect_packet(next_payload)

        assert packet.sequence == index
        assert packet.epoch == 0

        result = receiver.receive(packet)

        assert result.accepted
        assert result.sequence == index

        ack = receiver.create_ack(packet)

        assert device.verify_ack(ack, packet) == "accepted"

        assert device.pending_packet is None
        assert device.application_queue_length == 0

        sequences.append(packet.sequence)

    assert sequences == list(
        range(1, number_of_packets + 1)
    )

    assert device.current_epoch == receiver.current_epoch == 0
    assert device._packet_sequence == number_of_packets
    assert receiver.last_sequence == number_of_packets


def test_concurrent_runtime_reports_have_unique_sequences():
    from concurrent.futures import ThreadPoolExecutor

    device, receiver, server = create_test_system()

    number_of_reports = 20

    def generate_report(index):
        return device.make_runtime_report(
            energy=0.70 + index * 0.001,
            lambda_off=1.0,
            sigma="Synchronized",
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        reports = list(
            executor.map(generate_report, range(number_of_reports))
        )

    sequences = sorted(report.sequence for report in reports)

    assert sequences == list(range(1, number_of_reports + 1))
    assert device._report_sequence == number_of_reports



def test_authenticated_ack_delivery():
    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    packet = device.protect_packet(b"ACK integration measurement")
    result = receiver.receive(packet)

    assert result.accepted

    ack = receiver.create_ack(packet)

    assert ack.device_id == packet.device_id
    assert ack.session_id == packet.session_id
    assert ack.epoch == packet.epoch
    assert ack.sequence == packet.sequence

    assert device.verify_ack(ack, packet) == "accepted"


def test_ack_can_be_regenerated_after_ack_loss():
    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    packet = device.protect_packet(b"lost ACK measurement")
    result = receiver.receive(packet)

    assert result.accepted

    first_ack = receiver.create_ack(packet)
    regenerated_ack = receiver.create_ack(packet)

    # The same packet and fixed ACK status produce the same ACK.
    assert regenerated_ack == first_ack
    assert device.verify_ack(regenerated_ack, packet) == "accepted"


def test_tampered_ack_is_rejected_by_device():
    from dataclasses import replace

    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    packet = device.protect_packet(b"tampered ACK measurement")
    assert receiver.receive(packet).accepted

    ack = receiver.create_ack(packet)
    tampered_payload = bytearray(ack.payload)
    tampered_payload[0] ^= 1

    tampered_ack = replace(
        ack,
        payload=bytes(tampered_payload),
    )

    assert device.verify_ack(tampered_ack, packet) is None


def test_ack_for_wrong_packet_is_rejected():
    from dataclasses import replace

    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    first_packet = device.protect_packet(b"first measurement")
    assert receiver.receive(first_packet).accepted
    first_ack = receiver.create_ack(first_packet)

    # Alter packet metadata to ensure the ACK cannot be applied
    # to a packet other than the exact pending packet.
    wrong_packet = replace(
        first_packet,
        sequence=first_packet.sequence + 1,
    )

    assert device.verify_ack(first_ack, wrong_packet) is None

    # Rejection of the wrong packet must not destroy valid pending state.
    assert device.verify_ack(first_ack, first_packet) == "accepted"
    assert device.pending_packet is None
    assert device.application_queue_length == 0


def test_receiver_cannot_ack_unaccepted_packet():
    device, receiver, server = create_test_system()
    configure_device(device, receiver, server)

    packet = device.protect_packet(b"not yet accepted")

    with pytest.raises(ValueError, match="has not been accepted"):
        receiver.create_ack(packet)


def test_ack_from_another_device_is_rejected():
    from dataclasses import replace

    device_a, receiver_a, server_a = create_test_system()
    configure_device(device_a, receiver_a, server_a)

    packet_a = device_a.protect_packet(b"device A measurement")
    assert receiver_a.receive(packet_a).accepted
    ack_a = receiver_a.create_ack(packet_a)

    device_b = IoTDevice(
        device_id="iot-002",
        session_id="session-002",
        shared_secret=b"X" * 32,
        shared_secret_z=b"W" * 32,
        authentication_key=b"Y" * 32,
        transcript_hash=b"Z" * 32,
    )

    assert device_b.verify_ack(ack_a, packet_a) is None
