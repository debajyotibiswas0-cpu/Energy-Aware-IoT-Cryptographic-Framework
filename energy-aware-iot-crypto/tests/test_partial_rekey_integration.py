"""Integration validation of persistent IV-F partial rekeying."""

from dataclasses import replace
import sqlite3

import pytest

from energy_aware_iot_crypto.crypto.partial_rekey import (
    PartialRekeyAuthenticationError,
    create_partial_rekey_request,
)

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)

from energy_aware_iot_crypto.simulation.engine import (
    FleetSimulationEngine,
)


DEVICE_ID = "DEVICE_01"
RECEIVER_ID = "receiver::" + DEVICE_ID
CONTROLLER_ID = "controller::" + DEVICE_ID


@pytest.fixture
def make_engine(tmp_path):
    database = tmp_path / "partial_rekey.sqlite3"

    def factory():
        return FleetSimulationEngine(
            offered_loads={DEVICE_ID: 3.0},
            seed=1001,
            packet_loss_probability=0.0,
            ack_loss_probability=0.0,
            payload_bytes=128,
            controller_interval_steps=10,
            counter_store=CheckpointVersionStore(str(database)),
        )

    return factory


@pytest.fixture
def engine(make_engine):
    return make_engine()


def endpoints(engine):
    return (
        engine.devices[DEVICE_ID],
        engine.receivers[DEVICE_ID],
    )


def journals(engine):
    device, _ = endpoints(engine)
    store = engine.counter_store

    return (
        store.get_rekey_transaction(
            DEVICE_ID, device.session_id
        ),
        store.get_rekey_transaction(
            CONTROLLER_ID, device.session_id
        ),
    )


def checkpoints(engine):
    device, _ = endpoints(engine)
    store = engine.counter_store

    return (
        store.get_checkpoint(
            DEVICE_ID, device.session_id
        ),
        store.get_checkpoint(
            RECEIVER_ID, device.session_id
        ),
    )


def energy_events(engine):
    device, _ = endpoints(engine)

    return tuple(
        engine.counter_store
        .get_pending_partial_rekey_energy_events(
            DEVICE_ID, device.session_id
        )
    )


def exchange(engine):
    device, _ = endpoints(engine)

    request = device.create_partial_rekey_request()

    response = engine.server.create_partial_rekey_response(
        request
    )

    return request, response


def deliver(device, receiver, payload):
    packet = device.protect_packet(payload)

    result = receiver.receive(packet)

    assert result.accepted is True
    assert result.payload == payload

    ack = receiver.create_ack(packet)

    assert device.verify_ack(ack, packet) == "accepted"
    assert device.pending_packet is None

    return packet


# ============================================================
# PR-01: Persistent device-counter allocation.
# ============================================================


def test_device_request_is_persisted_and_reused(engine):
    device, _ = endpoints(engine)

    before = journals(engine)[0]

    assert before["active"] is None

    request = device.create_partial_rekey_request()

    after = journals(engine)[0]

    assert request.device_counter == before["last_counter"] + 1
    assert after["last_counter"] == request.device_counter
    assert after["active"]["counter"] == request.device_counter
    assert after["active"]["nonce"] == request.nonce
    assert after["active"]["phase"] == "REQUEST_CREATED"

    assert device.create_partial_rekey_request() == request
    assert journals(engine)[0] == after


# ============================================================
# PR-02: Authentication before counter allocation.
# ============================================================


def test_invalid_request_does_not_allocate_controller_counter(
    engine,
):
    device, _ = endpoints(engine)

    request = device.create_partial_rekey_request()

    before = journals(engine)
    old_checkpoints = checkpoints(engine)

    invalid = replace(
        request,
        ciphertext=(
            bytes([request.ciphertext[0] ^ 1])
            + request.ciphertext[1:]
        ),
    )

    with pytest.raises(PartialRekeyAuthenticationError):
        engine.server.create_partial_rekey_response(invalid)

    assert journals(engine) == before
    assert checkpoints(engine) == old_checkpoints
    assert energy_events(engine) == ()

    response = engine.server.create_partial_rekey_response(
        request
    )

    assert response.controller_counter == (
        before[1]["last_counter"] + 1
    )


# ============================================================
# PR-03: Exact pending-response reconstruction.
# ============================================================


def test_pending_request_returns_identical_response(engine):
    request, response = exchange(engine)

    before = journals(engine)

    assert before[1]["active"]["phase"] == "RESPONSE_ISSUED"
    assert before[1]["active"]["counter"] == (
        response.controller_counter
    )

    assert engine.server.create_partial_rekey_response(
        request
    ) == response

    assert journals(engine) == before
    assert energy_events(engine) == ()


# ============================================================
# PR-04: Modified and competing pending requests.
# ============================================================


def test_modified_pending_request_is_rejected(engine):
    request, response = exchange(engine)

    before = journals(engine)

    modified = replace(
        request,
        ciphertext=(
            bytes([request.ciphertext[0] ^ 1])
            + request.ciphertext[1:]
        ),
    )

    with pytest.raises(PartialRekeyAuthenticationError):
        engine.server.create_partial_rekey_response(modified)

    assert journals(engine) == before

    assert engine.server.create_partial_rekey_response(
        request
    ) == response


def test_competing_authenticated_request_is_rejected(engine):
    request, response = exchange(engine)

    bootstrap = engine.bootstrap_sessions[DEVICE_ID]

    competing = create_partial_rekey_request(
        master_rekey_key=bootstrap.master_rekey_key,
        session_binding=bootstrap.session_binding,
        device_id=DEVICE_ID,
        session_id=request.session_id,
        device_counter=request.device_counter + 1,
    )

    before = journals(engine)

    with pytest.raises(
        ValueError,
        match="another partial-rekey transaction",
    ):
        engine.server.create_partial_rekey_response(competing)

    assert journals(engine) == before

    assert engine.server.create_partial_rekey_response(
        request
    ) == response


# ============================================================
# PR-06: Independent endpoint candidate derivation.
# ============================================================


def test_independent_endpoint_derivation_does_not_commit(engine):
    device, receiver = endpoints(engine)

    request, response = exchange(engine)

    before = checkpoints(engine)

    device_result = device.derive_partial_rekey_result(
        request=request,
        response=response,
    )

    receiver_result = receiver.derive_partial_rekey_result(
        request=request,
        response=response,
    )

    assert device_result == receiver_result

    device_candidate = device.prepare_partial_rekey_candidate(
        device_result.new_seed
    )

    receiver_candidate = (
        receiver.prepare_partial_rekey_candidate(
            receiver_result.new_seed
        )
    )

    assert device_candidate["candidate_state"] == (
        receiver_candidate["candidate_state"]
    )

    assert device_candidate["candidate_state"].epoch == 0

    assert device_candidate["candidate_state"].session_key != (
        device_candidate["expected_current"].session_key
    )

    assert checkpoints(engine) == before
    assert energy_events(engine) == ()


# ============================================================
# PR-05 and PR-07: Atomic commitment and replay rejection.
# ============================================================


def test_paired_commit_and_completed_request_replay(engine):
    device, receiver = endpoints(engine)

    request, response = exchange(engine)

    before_versions = (
        engine.counter_store.get_version(
            DEVICE_ID, device.session_id
        ),
        engine.counter_store.get_version(
            RECEIVER_ID, device.session_id
        ),
    )

    engine._run_partial_rekey(DEVICE_ID)

    assert device.current_epoch == 0
    assert receiver.current_epoch == 0

    assert engine.counter_store.get_version(
        DEVICE_ID, device.session_id
    ) == before_versions[0] + 1

    assert engine.counter_store.get_version(
        RECEIVER_ID, device.session_id
    ) == before_versions[1] + 1

    device_journal, controller_journal = journals(engine)

    assert device_journal["active"] is None
    assert controller_journal["active"] is None

    assert device_journal["last_counter"] == (
        request.device_counter
    )

    assert controller_journal["last_counter"] == (
        response.controller_counter
    )

    assert engine.counter_store.get_recovery_epoch(
        DEVICE_ID, device.session_id
    ) == 0

    assert energy_events(engine) == (
        (
            request.device_counter,
            response.controller_counter,
        ),
    )

    committed = checkpoints(engine)

    with pytest.raises(ValueError, match="stale or replayed"):
        engine.server.create_partial_rekey_response(request)

    assert checkpoints(engine) == committed

    next_request = device.create_partial_rekey_request()

    assert next_request.device_counter == (
        request.device_counter + 1
    )

    next_response = engine.server.create_partial_rekey_response(
        next_request
    )

    assert next_response.controller_counter == (
        response.controller_counter + 1
    )


# ============================================================
# PR-08: Failure during atomic SQLite commitment.
# ============================================================


def test_paired_commit_rolls_back_on_database_failure(
    engine,
    tmp_path,
):
    device, receiver = endpoints(engine)

    exchange(engine)

    old_checkpoints = checkpoints(engine)
    old_journals = journals(engine)
    old_device_state = device._checkpoint_state()

    database = tmp_path / "partial_rekey.sqlite3"

    with sqlite3.connect(str(database)) as connection:
        connection.execute("""
            CREATE TRIGGER injected_rekey_failure
            BEFORE INSERT ON partial_rekey_energy_events
            BEGIN
                SELECT RAISE(ABORT, 'injected rekey failure');
            END;
        """)

    try:
        with pytest.raises(
            Exception,
            match="injected rekey failure",
        ):
            engine._run_partial_rekey(DEVICE_ID)

        assert checkpoints(engine) == old_checkpoints
        assert journals(engine) == old_journals
        assert device._checkpoint_state() == old_device_state
        assert energy_events(engine) == ()

    finally:
        with sqlite3.connect(str(database)) as connection:
            connection.execute(
                "DROP TRIGGER injected_rekey_failure"
            )


# ============================================================
# PR-09: Restoration after completed partial rekey.
# ============================================================


def test_completed_rekey_survives_engine_restart(make_engine):
    first = make_engine()
    device, receiver = endpoints(first)

    original_session = device.session_id

    first._run_partial_rekey(DEVICE_ID)

    packet = deliver(
        device,
        receiver,
        b"before restart",
    )

    committed_state = device._checkpoint_state()["epoch_state"]
    committed_journals = journals(first)
    committed_events = energy_events(first)

    second = make_engine()

    restored_device, restored_receiver = endpoints(second)

    assert restored_device.session_id == original_session
    assert restored_device.current_epoch == 0
    assert restored_receiver.current_epoch == 0

    assert restored_device._checkpoint_state()["epoch_state"] == (
        committed_state
    )

    assert restored_device.packet_sequence == packet.sequence
    assert restored_receiver.last_sequence == packet.sequence

    assert journals(second) == committed_journals
    assert energy_events(second) == committed_events

    next_packet = deliver(
        restored_device,
        restored_receiver,
        b"after restart",
    )

    assert next_packet.sequence == packet.sequence + 1


# ============================================================
# PR-09: Startup recovery of interrupted transactions.
# ============================================================


@pytest.mark.parametrize(
    "response_issued",
    [False, True],
)
def test_interrupted_rekey_resumes_on_restart(
    make_engine,
    response_issued,
):
    first = make_engine()
    device, _ = endpoints(first)

    request = device.create_partial_rekey_request()

    if response_issued:
        first.server.create_partial_rekey_response(request)

    second = make_engine()

    restored_device, restored_receiver = endpoints(second)

    assert restored_device.current_epoch == 0
    assert restored_receiver.current_epoch == 0

    device_journal, controller_journal = journals(second)

    assert device_journal["active"] is None
    assert controller_journal["active"] is None

    assert device_journal["last_counter"] == (
        request.device_counter
    )

    assert len(energy_events(second)) == 1

    deliver(
        restored_device,
        restored_receiver,
        b"resumed transaction",
    )


# ============================================================
# PR-10 and PR-11: FIFO preservation and fresh encryption.
# ============================================================


def test_pending_payload_survives_partial_rekey(engine):
    device, receiver = endpoints(engine)

    first_payload = b"pending application payload"
    second_payload = b"next application payload"

    device.enqueue_application_payloads(
        (first_payload, second_payload)
    )

    old_packet = device.protect_packet(first_payload)

    device.defer_partial_rekey(
        "recovery_depth_exceeded"
    )

    assert device.application_queue_length == 2
    assert device.pending_packet == old_packet

    engine._run_partial_rekey(DEVICE_ID)

    assert device.pending_packet is None
    assert device.pending_rekey_reason is None
    assert device.pending_retransmissions == 0
    assert device.pending_ack_recovery_attempts == 0

    assert device.application_queue_length == 2
    assert device.peek_application_payload() == first_payload

    new_packet = deliver(
        device,
        receiver,
        first_payload,
    )

    assert new_packet.sequence > old_packet.sequence
    assert new_packet.payload != old_packet.payload

    assert device.application_queue_length == 1
    assert device.peek_application_payload() == second_payload

    deliver(device, receiver, second_payload)

    assert device.application_queue_length == 0


# ============================================================
# PR-12: Monotonic policy timeline across epoch reset.
# ============================================================


def test_policy_epoch_does_not_regress_after_rekey(engine):
    device, receiver = endpoints(engine)

    device.advance_key_epoch(step=10)

    assert device.current_epoch == 1

    previous_policy_epoch = device.policy_epoch
    previous_history = device.configuration_history

    engine._run_partial_rekey(DEVICE_ID)

    assert device.current_epoch == 0
    assert receiver.current_epoch == 0

    assert device.policy_epoch >= previous_policy_epoch
    assert device.policy_epoch == receiver.policy_epoch

    assert device.configuration_history == previous_history
    assert receiver.configuration_history == previous_history

    assert device.policy_epoch_origin == (
        receiver.policy_epoch_origin
    )


# ============================================================
# PR-13: Persistent energy-event lifecycle.
# ============================================================


def test_partial_rekey_energy_event_is_consumed_once(engine):
    device, _ = endpoints(engine)

    engine._run_partial_rekey(DEVICE_ID)

    events = energy_events(engine)

    assert len(events) == 1

    engine.counter_store.consume_partial_rekey_energy_events(
        DEVICE_ID,
        device.session_id,
        events,
    )

    assert energy_events(engine) == ()

    with pytest.raises(
        ValueError,
        match="missing or already consumed",
    ):
        engine.counter_store.consume_partial_rekey_energy_events(
            DEVICE_ID,
            device.session_id,
            events,
        )

    assert energy_events(engine) == ()
