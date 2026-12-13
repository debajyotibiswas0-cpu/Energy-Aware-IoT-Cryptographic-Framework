"""Engine-level integration validation of IV-A through IV-G."""

import hashlib

import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)

from energy_aware_iot_crypto.device.state_generator import (
    GenerationContext,
    StateGenerator,
)

from energy_aware_iot_crypto.simulation import engine as engine_module

from energy_aware_iot_crypto.simulation.engine import (
    FleetSimulationEngine,
)


DEVICE_ID = "DEVICE_01"
RECEIVER_ID = "receiver::" + DEVICE_ID
CONTROLLER_ID = "CONTROL_CENTER_01"
PAYLOAD = b"B" * 128


@pytest.fixture
def make_engine(tmp_path):
    database = tmp_path / "bootstrap_integration.sqlite3"

    def factory(offered_loads=None, store=None):
        if offered_loads is None:
            offered_loads = {DEVICE_ID: 3.0}

        if store is None:
            store = CheckpointVersionStore(str(database))

        return FleetSimulationEngine(
            offered_loads=offered_loads,
            seed=1001,
            packet_loss_probability=0.0,
            ack_loss_probability=0.0,
            payload_bytes=128,
            controller_interval_steps=10,
            counter_store=store,
        )

    return factory


@pytest.fixture
def engine(make_engine):
    return make_engine()


def endpoints(engine, device_id=DEVICE_ID):
    return (
        engine.devices[device_id],
        engine.receivers[device_id],
    )


def epoch_state(endpoint):
    return endpoint._key_manager.committed_state


def generator_state(endpoint):
    return endpoint._generator.export_checkpoint()


def bootstrap_counters(engine, device_id=DEVICE_ID):
    owner = CONTROLLER_ID + "::" + device_id

    names = (
        (device_id, "initialization"),
        (device_id, "session"),
        (owner, "initialization"),
        (owner, "session"),
        (owner, "accepted_initialization"),
        (owner, "accepted_session"),
        (device_id, "accepted_controller_initialization"),
        (device_id, "accepted_controller_session"),
    )

    return tuple(
        engine.counter_store.get_persistent_counter(
            identity, name
        )
        for identity, name in names
    )


def deliver(device, receiver, payload=PAYLOAD):
    packet = device.protect_packet(payload)

    receiver_epoch_before = receiver.current_epoch
    epoch_gap = packet.epoch - receiver_epoch_before

    assert epoch_gap >= 0

    synchronization_message = None

    if epoch_gap > 0:
        synchronization_message = (
            device.create_current_synchronization_message()
        )

        assert synchronization_message is not None

    result = receiver.receive(
        packet,
        synchronization_message=synchronization_message,
    )

    assert result.accepted is True, result.reason
    assert result.payload == payload
    assert result.epoch == packet.epoch
    assert result.sequence == packet.sequence
    assert result.data_decryption_attempts == 1

    if epoch_gap > 0:
        assert result.reason in ("accepted", "recovered")
        assert result.recovery_started is True
        assert result.recovery_work == epoch_gap
    else:
        assert result.recovery_started is False
        assert result.recovery_work == 0

    assert receiver.current_epoch == device.current_epoch
    assert receiver.last_sequence == packet.sequence

    assert (
        receiver._key_manager.committed_state
        == device._key_manager.committed_state
    )

    ack = receiver.create_ack(packet)

    assert device.verify_ack(ack, packet) == "accepted"
    assert device.pending_packet is None

    return packet


def encode_field(value):
    return len(value).to_bytes(4, "big") + value


def test_fresh_engine_bootstrap(engine):
    device, receiver = endpoints(engine)
    bootstrap = engine.bootstrap_sessions[DEVICE_ID]
    store = engine.counter_store

    assert device.session_id == receiver.session_id

    assert bootstrap.device_id == DEVICE_ID
    assert bootstrap.controller_id == CONTROLLER_ID

    assert device.current_epoch == 0
    assert receiver.current_epoch == 0

    assert device.packet_sequence == 0
    assert receiver.last_sequence == 0

    assert device._shared_secret_z == bootstrap.shared_secret_z
    assert receiver._shared_secret_z == bootstrap.shared_secret_z

    assert device._shared_secret == bootstrap.seed_i
    assert receiver._shared_secret == bootstrap.seed_i

    assert device._transcript_hash == bootstrap.session_binding
    assert receiver._transcript_hash == bootstrap.session_binding

    assert device._master_rekey_key == bootstrap.master_rekey_key
    assert receiver._master_rekey_key == bootstrap.master_rekey_key

    assert bootstrap_counters(engine) == (1,) * 8

    assert store.get_bootstrap_session(
        DEVICE_ID, device.session_id
    ) is not None

    assert store.get_checkpoint(
        DEVICE_ID, device.session_id
    ) is not None

    assert store.get_checkpoint(
        RECEIVER_ID, device.session_id
    ) is not None

    assert store.get_recovery_epoch(
        DEVICE_ID, device.session_id
    ) == 0


def test_device_specific_bootstrap_contexts(make_engine):
    engine = make_engine(
        offered_loads={
            "DEVICE_01": 3.0,
            "DEVICE_02": 3.0,
        }
    )

    first = engine.bootstrap_sessions["DEVICE_01"]
    second = engine.bootstrap_sessions["DEVICE_02"]

    for name in (
        "shared_secret_z",
        "seed_i",
        "transcript_hash",
        "session_binding",
        "master_rekey_key",
    ):
        assert getattr(first, name) != getattr(second, name)

    first_device, first_receiver = endpoints(
        engine, "DEVICE_01"
    )

    second_device, second_receiver = endpoints(
        engine, "DEVICE_02"
    )

    assert first_device.session_id != second_device.session_id

    assert epoch_state(first_device) == epoch_state(first_receiver)
    assert epoch_state(second_device) == epoch_state(second_receiver)

    assert (
        epoch_state(first_device).session_key
        != epoch_state(second_device).session_key
    )

    assert (
        engine.session_authentication_keys["DEVICE_01"]
        != engine.session_authentication_keys["DEVICE_02"]
    )

    assert bootstrap_counters(
        engine, "DEVICE_01"
    ) == (1,) * 8

    assert bootstrap_counters(
        engine, "DEVICE_02"
    ) == (1,) * 8


def test_independent_initial_generator_states(engine):
    device, receiver = endpoints(engine)

    assert device._generator is not receiver._generator

    assert generator_state(device) == generator_state(receiver)

    assert epoch_state(device) == epoch_state(receiver)

    assert device.current_epoch == 0
    assert receiver.current_epoch == 0


def test_initial_session_key_derivation(engine):
    device, receiver = endpoints(engine)
    bootstrap = engine.bootstrap_sessions[DEVICE_ID]

    reference = StateGenerator(
        shared_secret=bootstrap.seed_i,
        context=GenerationContext(
            device_id=DEVICE_ID,
            session_id=device.session_id,
            transcript_hash=bootstrap.session_binding,
            control_center_id=CONTROLLER_ID,
        ),
        initial_epoch=0,
        decision_truncation_bits=(
            device._whitening_decision_truncation_bits
        ),
        half_probability_threshold=(
            device._whitening_half_probability_threshold
        ),
        checkpoint_key=(
            device._persistence_keys["generator_checkpoint"]
        ),
    )

    generated = reference.generate(
        0,
        whitening_probability=0.0,
    )

    info = (
        encode_field(DEVICE_ID.encode("utf-8"))
        + encode_field(CONTROLLER_ID.encode("utf-8"))
        + bytes(8)
        + b"SESSION-KEY"
    )

    expected_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bootstrap.session_binding,
        info=info,
    ).derive(
        bootstrap.shared_secret_z
        + generated.temporary_material
    )

    expected_digest = hashlib.sha256(
        generated.whitened_output
        + generated.temporary_material
    ).digest()

    for endpoint in (device, receiver):
        state = epoch_state(endpoint)

        assert state.epoch == 0
        assert state.session_key == expected_key
        assert state.state_digest == expected_digest

        assert (
            generator_state(endpoint)
            == reference.export_checkpoint()
        )


def test_engine_restart_preserves_bootstrap(make_engine):
    first = make_engine()

    device, receiver = endpoints(first)

    bootstrap = first.bootstrap_sessions[DEVICE_ID]
    counters = bootstrap_counters(first)

    envelope = first.counter_store.get_bootstrap_session(
        DEVICE_ID, device.session_id
    )

    first_device_state = epoch_state(device)
    first_receiver_state = epoch_state(receiver)

    first_device_generator = generator_state(device)
    first_receiver_generator = generator_state(receiver)

    second = make_engine()

    restored_device, restored_receiver = endpoints(second)

    assert second.bootstrap_sessions[DEVICE_ID] == bootstrap

    assert bootstrap_counters(second) == counters

    assert second.counter_store.get_bootstrap_session(
        DEVICE_ID, restored_device.session_id
    ) == envelope

    assert epoch_state(restored_device) == first_device_state
    assert epoch_state(restored_receiver) == first_receiver_state

    assert (
        generator_state(restored_device)
        == first_device_generator
    )

    assert (
        generator_state(restored_receiver)
        == first_receiver_generator
    )


def test_evolved_state_and_sequence_restoration(make_engine):
    first = make_engine()
    device, receiver = endpoints(first)

    initial_state = epoch_state(device)

    device.advance_key_epoch(step=10)

    packet = deliver(device, receiver)

    assert device.current_epoch == 1
    assert receiver.current_epoch == 1

    assert epoch_state(device) != initial_state
    assert epoch_state(device) == epoch_state(receiver)

    expected_state = epoch_state(device)
    expected_generator = generator_state(device)

    assert first.counter_store.get_recovery_epoch(
        DEVICE_ID, device.session_id
    ) == 1

    second = make_engine()

    restored_device, restored_receiver = endpoints(second)

    assert restored_device.current_epoch == 1
    assert restored_receiver.current_epoch == 1

    assert epoch_state(restored_device) == expected_state
    assert epoch_state(restored_receiver) == expected_state

    assert generator_state(restored_device) == expected_generator
    assert generator_state(restored_receiver) == expected_generator

    assert restored_device.packet_sequence == packet.sequence
    assert restored_receiver.last_sequence == packet.sequence

    assert bootstrap_counters(second) == bootstrap_counters(first)

    next_packet = deliver(
        restored_device,
        restored_receiver,
        b"C" * 128,
    )

    assert next_packet.sequence == packet.sequence + 1

    assert next_packet.epoch == 1


@pytest.mark.parametrize(
    "missing_namespaces",
    [
        (DEVICE_ID,),
        (RECEIVER_ID,),
        (DEVICE_ID, RECEIVER_ID),
    ],
)
def test_incomplete_checkpoint_pair_rejected(
    make_engine, monkeypatch, missing_namespaces
):
    first = make_engine()
    device, _ = endpoints(first)

    store = first.counter_store
    original_get = store.get_checkpoint

    before = bootstrap_counters(first)

    def get_checkpoint(owner, session_id):
        if (
            owner in missing_namespaces
            and session_id == device.session_id
        ):
            return None

        return original_get(owner, session_id)

    monkeypatch.setattr(
        store,
        "get_checkpoint",
        get_checkpoint,
    )

    if len(missing_namespaces) == 1:
        expected = "only one endpoint checkpoint exists"
    else:
        expected = "refusing epoch-zero reinitialization"

    with pytest.raises(RuntimeError, match=expected):
        make_engine(store=store)

    assert bootstrap_counters(first) == before


def test_authenticated_policy_history_restoration(make_engine):
    first = make_engine()
    device, receiver = endpoints(first)

    device.advance_key_epoch(step=10)
    deliver(device, receiver)

    history = device.configuration_history
    sequence = device.configuration_sequence
    origin = device.policy_epoch_origin

    assert history
    assert history == receiver.configuration_history

    first_configuration = first.clients[
        DEVICE_ID
    ].configuration_for_epoch(device.current_epoch)

    assert first_configuration is not None

    second = make_engine()

    restored_device, restored_receiver = endpoints(second)

    assert restored_device.configuration_history == history
    assert restored_receiver.configuration_history == history

    assert second.clients[
        DEVICE_ID
    ].configuration_history == history

    assert restored_device.configuration_sequence == sequence
    assert restored_receiver.configuration_sequence == sequence

    assert restored_device.policy_epoch_origin == origin
    assert restored_receiver.policy_epoch_origin == origin

    assert second.clients[
        DEVICE_ID
    ].configuration_for_epoch(
        restored_device.current_epoch
    ) == first_configuration

    assert second.configuration_sequences[DEVICE_ID] == sequence

    assert second.energy.policies[DEVICE_ID] == (
        second._policy_from_configuration(first_configuration)
    )


@pytest.mark.parametrize(
    "fault",
    ["missing", "mismatched"],
)
def test_unsafe_recovery_epoch_restoration_rejected(
    make_engine, monkeypatch, fault
):
    first = make_engine()

    store = first.counter_store
    before = bootstrap_counters(first)

    def invalid_recovery_epoch(*args):
        if fault == "missing":
            raise ValueError("missing recovery epoch")

        return 1

    monkeypatch.setattr(
        store,
        "get_recovery_epoch",
        invalid_recovery_epoch,
    )

    if fault == "missing":
        expected = "no durable server recovery epoch"
    else:
        expected = "durable server recovery epoch disagrees"

    with pytest.raises(RuntimeError, match=expected):
        make_engine(store=store)

    assert bootstrap_counters(first) == before
