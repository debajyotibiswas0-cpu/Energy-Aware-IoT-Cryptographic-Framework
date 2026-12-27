import pytest
import tempfile
from pathlib import Path

from energy_aware_iot_crypto.device.checkpoint_store import CheckpointVersionStore
from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.network.receiver import IoTReceiver
from energy_aware_iot_crypto.network.transport import ReliablePacketTransport
from energy_aware_iot_crypto.control_server.control_protocol import ControlProtocol


class FixedRNG:
    """Deterministic random stream for channel-loss tests."""

    def __init__(self, values):
        self.values = iter(values)

    def random(self):
        return next(self.values)


def create_configured_system():
    device_id = "iot-transport-001"
    session_id = "transport-session-001"
    shared_secret = b"S" * 32
    shared_secret_z = b"Z" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    checkpoint_tmpdir = tempfile.TemporaryDirectory(
        prefix="network-checkpoints-"
    )
    device_store = CheckpointVersionStore(
        str(Path(checkpoint_tmpdir.name) / "device.db")
    )
    receiver_store = CheckpointVersionStore(
        str(Path(checkpoint_tmpdir.name) / "receiver.db")
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=shared_secret_z,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=device_store,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=shared_secret_z,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=receiver_store,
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

    report = device.make_runtime_report(
        energy=0.75,
        lambda_off=3.0,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)

    configuration = server.create_configuration_from_latest_report(
        device_id=device_id,
        sequence=1,
        issued_epoch=0,
        effective_epoch=1,
    )

    device.apply_configuration(configuration)
    receiver.apply_configuration(configuration)

    return device, receiver


def make_transport(data_loss=0.0, ack_loss=0.0, retries=3, seed=1001):
    return ReliablePacketTransport(
        data_loss_probability=data_loss,
        ack_loss_probability=ack_loss,
        maximum_retransmissions=retries,
        seed=seed,
    )


def test_actual_packet_delivery_and_authenticated_ack():
    device, receiver = create_configured_system()
    transport = make_transport()

    result = transport.transmit(
        device,
        receiver,
        b"temperature=27.5",
    )

    assert result.delivered
    assert result.acknowledged
    assert result.payload == b"temperature=27.5"
    assert result.data_transmissions == 1
    assert result.ack_transmissions == 1
    assert result.data_drops == 0
    assert result.ack_drops == 0
    assert result.duplicate_suppressions == 0
    assert result.final_ack_status == "accepted"


def test_data_packet_loss_is_recovered():
    device, receiver = create_configured_system()
    transport = make_transport(data_loss=0.5, seed=123)

    # Force one data loss followed by successful delivery.
    transport._data_rng = FixedRNG([0.1, 0.9])

    result = transport.transmit(device, receiver, b"data recovery")

    assert result.delivered
    assert result.acknowledged
    assert result.data_transmissions == 2
    assert result.data_drops == 1
    assert result.ack_transmissions == 1
    assert result.retransmissions == 1


def test_ack_loss_causes_same_packet_retransmission_and_duplicate_suppression():
    device, receiver = create_configured_system()
    transport = make_transport(ack_loss=0.5, seed=456)

    # Data reaches receiver twice. First ACK is lost; second is received.
    transport._data_rng = FixedRNG([0.9, 0.9])
    transport._ack_rng = FixedRNG([0.1, 0.9])

    result = transport.transmit(device, receiver, b"ACK recovery")

    assert result.delivered
    assert result.acknowledged
    assert result.data_transmissions == 2
    assert result.ack_transmissions == 2
    assert result.ack_drops == 1
    assert result.duplicate_suppressions == 1

    # The receiver's application state advances only once.
    assert receiver.last_sequence == 1
    assert receiver.current_epoch == 0


def test_all_data_attempts_can_be_lost():
    device, receiver = create_configured_system()
    transport = make_transport(
        data_loss=1.0,
        ack_loss=0.0,
        retries=3,
    )

    result = transport.transmit(device, receiver, b"all data lost")

    assert not result.delivered
    assert not result.acknowledged
    assert result.data_transmissions == 4
    assert result.data_drops == 4
    assert result.ack_transmissions == 0
    assert receiver.last_sequence == 0


def test_all_ack_attempts_can_be_lost_after_delivery():
    device, receiver = create_configured_system()
    transport = make_transport(
        data_loss=0.0,
        ack_loss=1.0,
        retries=3,
    )

    result = transport.transmit(device, receiver, b"all ACKs lost")

    assert result.delivered
    assert not result.acknowledged
    assert result.data_transmissions == 4
    assert result.ack_transmissions == 4
    assert result.ack_drops == 4
    assert result.duplicate_suppressions == 3

    # Delivery and acknowledgement are deliberately separate outcomes.
    assert receiver.last_sequence == 1
    assert receiver.current_epoch == 0


def test_transport_rejects_invalid_loss_probability():
    with pytest.raises(ValueError, match="data_loss_probability"):
        make_transport(data_loss=1.1)

    with pytest.raises(ValueError, match="ack_loss_probability"):
        make_transport(ack_loss=-0.1)


def test_transport_rejects_negative_retransmission_limit():
    with pytest.raises(ValueError, match="maximum_retransmissions"):
        make_transport(retries=-1)


def test_transport_rejects_non_bytes_payload():
    device, receiver = create_configured_system()

    with pytest.raises(TypeError, match="payload must be bytes"):
        make_transport().transmit(device, receiver, "not bytes")
