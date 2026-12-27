import pytest
from dataclasses import replace

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)
from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.network.receiver import IoTReceiver
from energy_aware_iot_crypto.control_server.control_protocol import ControlProtocol


SHARED_SECRET_Z = b"Z" * 32
MASTER_REKEY_KEY = b"M" * 32


def create_recovery_stores(tmp_path, device_id, session_id):
    device_store = CheckpointVersionStore(
        str(tmp_path / "device.sqlite3")
    )

    receiver_store = CheckpointVersionStore(
        str(tmp_path / "receiver.sqlite3")
    )

    receiver_store.initialize_recovery_epoch(
        device_id,
        session_id,
        initial_epoch=0,
    )

    return device_store, receiver_store


def accepted_sync_counter(store, device_id):
    return store.get_persistent_counter(
        "controller::" + device_id,
        "synchronization_device",
    )


def complete_ack(device, receiver, packet):
    ack = receiver.create_ack(packet)

    assert device.verify_ack(ack, packet) == "accepted"
    assert device.pending_packet is None
    assert device.application_queue_length == 0

    return ack


def test_receiver_recovers_two_missing_epochs_and_authenticates_packet(tmp_path):
    device_id = "recovery-device-001"
    session_id = "recovery-session-001"
    shared_secret = b"S" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    device_store, receiver_store = create_recovery_stores(
        tmp_path, device_id, session_id
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=device_store,
        counter_store=device_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=receiver_store,
        counter_store=receiver_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )

    # Initial authenticated policy becomes effective at epoch 1.
    report = device.make_runtime_report(
        energy=0.75,
        lambda_off=1.0,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)
    first_config = server.create_configuration_from_latest_report(
        device_id=device_id,
        sequence=1,
        issued_epoch=0,
        effective_epoch=1,
    )
    device.apply_configuration(first_config)
    receiver.apply_configuration(first_config)

    # Advance the sender to epoch 1.
    device.advance_key_epoch(step=1)

    # Issue the next authenticated policy for epoch 2.
    report = device.make_runtime_report(
        energy=0.75,
        lambda_off=1.0,
        sigma="Synchronized",
    )
    server.validate_runtime_report(report)
    second_config = server.create_configuration_from_latest_report(
        device_id=device_id,
        sequence=2,
        issued_epoch=1,
        effective_epoch=2,
    )
    device.apply_configuration(second_config)
    receiver.apply_configuration(second_config)

    # Advance the sender to epoch 2; receiver remains at epoch 0.
    device.advance_key_epoch(step=2)
    assert device.current_epoch == 2
    assert receiver.current_epoch == 0

    packet = device.protect_packet(b"measurement after two key updates")

    before_counter = accepted_sync_counter(
        receiver_store, device_id
    )

    before_version = receiver._checkpoint_version

    # Missing synchronization must not authorize reconstruction.
    missing_sync = receiver.receive(packet)

    assert not missing_sync.accepted
    assert missing_sync.reason == "synchronization_message_required"
    assert missing_sync.recovery_work == 0
    assert not missing_sync.recovery_started
    assert missing_sync.data_decryption_attempts == 0
    assert receiver.current_epoch == 0

    sync = device.create_current_synchronization_message()

    result = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert result.recovery_started
    assert result.recovery_work == 2
    assert result.data_decryption_attempts == 1

    assert accepted_sync_counter(
        receiver_store, device_id
    ) == sync.synchronization_counter

    assert sync.synchronization_counter > before_counter
    assert receiver._checkpoint_version == before_version + 1

    assert result.accepted
    assert result.reason == "recovered"
    assert result.epoch == 2
    assert result.payload == b"measurement after two key updates"
    assert device.current_epoch == receiver.current_epoch == 2
    assert receiver.last_sequence == packet.sequence

    assert (
        device._key_manager.committed_state
        == receiver._key_manager.committed_state
    )

    complete_ack(device, receiver, packet)


def test_tampered_recovery_packet_does_not_commit_receiver_state(tmp_path):
    from dataclasses import replace

    device_id = "recovery-negative-001"
    session_id = "recovery-negative-session"
    shared_secret = b"R" * 32
    authentication_key = b"A" * 32
    transcript_hash = b"X" * 32

    device_store, receiver_store = create_recovery_stores(
        tmp_path, device_id, session_id
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=device_store,
        counter_store=device_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )
    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=receiver_store,
        counter_store=receiver_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )

    report = device.make_runtime_report(
        energy=0.75, lambda_off=1.0, sigma="Synchronized"
    )
    server.validate_runtime_report(report)
    first = server.create_configuration_from_latest_report(
        device_id=device_id, sequence=1,
        issued_epoch=0, effective_epoch=1,
    )
    device.apply_configuration(first)
    receiver.apply_configuration(first)

    device.advance_key_epoch(step=1)

    report = device.make_runtime_report(
        energy=0.75, lambda_off=1.0, sigma="Synchronized"
    )
    server.validate_runtime_report(report)
    second = server.create_configuration_from_latest_report(
        device_id=device_id, sequence=2,
        issued_epoch=1, effective_epoch=2,
    )
    device.apply_configuration(second)
    receiver.apply_configuration(second)

    device.advance_key_epoch(step=2)
    packet = device.protect_packet(b"recovery authentication test")

    initial_checkpoint = receiver._generator.export_checkpoint()
    initial_epoch = receiver.current_epoch
    initial_sequence = receiver.last_sequence

    initial_state = receiver._key_manager.committed_state
    initial_version = receiver._checkpoint_version

    initial_counter = accepted_sync_counter(
        receiver_store, device_id
    )

    sync = device.create_current_synchronization_message()

    tampered = replace(
        packet,
        payload=packet.payload + b"tampered",
    )

    rejected = receiver.receive(
        tampered,
        synchronization_message=sync,
    )

    assert not rejected.accepted
    assert rejected.reason == "synchronization_packet_mismatch"
    assert rejected.payload is None
    assert rejected.recovery_started
    assert rejected.recovery_work == 0
    assert rejected.data_decryption_attempts == 0

    assert receiver.current_epoch == initial_epoch
    assert receiver.last_sequence == initial_sequence
    assert receiver._generator.export_checkpoint() == initial_checkpoint
    assert receiver._key_manager.committed_state == initial_state
    assert receiver._checkpoint_version == initial_version

    assert accepted_sync_counter(
        receiver_store, device_id
    ) == initial_counter

    assert device.pending_packet == packet

    # The rejected packet did not consume the synchronization counter.
    accepted = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert accepted.recovery_started
    assert accepted.recovery_work == 2
    assert accepted.data_decryption_attempts == 1

    assert accepted_sync_counter(
        receiver_store, device_id
    ) == sync.synchronization_counter

    assert accepted.accepted
    assert accepted.reason == "recovered"
    assert accepted.payload == b"recovery authentication test"
    assert receiver.current_epoch == 2
    assert receiver.last_sequence == packet.sequence

    complete_ack(device, receiver, packet)


def test_receiver_rejects_recovery_beyond_authenticated_depth_limit(tmp_path):
    device_id = "recovery-depth-001"
    session_id = "recovery-depth-session"
    shared_secret = b"D" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    device_store, receiver_store = create_recovery_stores(
        tmp_path, device_id, session_id
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=device_store,
        counter_store=device_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )
    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=receiver_store,
        counter_store=receiver_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )

    for sequence, issued_epoch, effective_epoch in (
        (1, 0, 1),
        (2, 1, 2),
    ):
        configuration = server.create_configuration(
            device_id=device_id,
            sequence=sequence,
            whitening_probability=1.0,
            max_recovery_depth=1,
            operating_mode="High",
            key_update_interval_steps=10,
            transmission_frequency_packets_per_second=5,
            issued_epoch=issued_epoch,
            effective_epoch=effective_epoch,
        )
        device.apply_configuration(configuration)
        receiver.apply_configuration(configuration)

        device.advance_key_epoch(step=effective_epoch)

    assert device.current_epoch == 2
    assert receiver.current_epoch == 0

    packet = device.protect_packet(b"excessive recovery gap")

    initial_checkpoint = receiver._generator.export_checkpoint()
    initial_sequence = receiver.last_sequence

    initial_state = receiver._key_manager.committed_state
    initial_version = receiver._checkpoint_version

    initial_counter = accepted_sync_counter(
        receiver_store, device_id
    )

    # An unauthenticated excessive gap cannot authorize rekeying.
    missing_sync = receiver.receive(packet)

    assert not missing_sync.accepted
    assert missing_sync.reason == "synchronization_message_required"
    assert not missing_sync.recovery_started

    assert accepted_sync_counter(
        receiver_store, device_id
    ) == initial_counter

    sync = device.create_current_synchronization_message()

    result = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert not result.accepted
    assert result.reason == "recovery_depth_exceeded"
    assert result.payload is None
    assert result.recovery_started
    assert result.recovery_work == 0
    assert result.data_decryption_attempts == 0

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == initial_sequence
    assert receiver._generator.export_checkpoint() == initial_checkpoint
    assert receiver._key_manager.committed_state == initial_state
    assert receiver._checkpoint_version == initial_version

    # Authenticated failure consumes only the synchronization counter.
    assert accepted_sync_counter(
        receiver_store, device_id
    ) == sync.synchronization_counter

    assert device.pending_packet == packet
    assert device.application_queue_length == 1

    with pytest.raises(
        ValueError,
        match="has not been accepted"
    ):
        receiver.create_ack(packet)


def test_receiver_restores_persistent_replay_state_after_restart(tmp_path):
    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    device_id = "receiver-persistence-001"
    session_id = "receiver-persistence-session"
    shared_secret = b"P" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    store = CheckpointVersionStore(
        str(tmp_path / "receiver-checkpoint.sqlite3")
    )

    store.initialize_recovery_epoch(
        device_id,
        session_id,
        initial_epoch=0,
    )

    device_store = CheckpointVersionStore(
        str(tmp_path / "device.sqlite3")
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=device_store,
        counter_store=device_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        counter_store=store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=store,
    )

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )

    for sequence, issued_epoch, effective_epoch in (
        (1, 0, 1),
        (2, 1, 2),
    ):
        report = device.make_runtime_report(
            energy=0.75,
            lambda_off=1.0,
            sigma="Synchronized",
        )
        server.validate_runtime_report(report)

        configuration = server.create_configuration_from_latest_report(
            device_id=device_id,
            sequence=sequence,
            issued_epoch=issued_epoch,
            effective_epoch=effective_epoch,
        )

        device.apply_configuration(configuration)
        receiver.apply_configuration(configuration)
        device.advance_key_epoch(step=effective_epoch)

    packet = device.protect_packet(b"persistent replay protection")

    sync = device.create_current_synchronization_message()

    result = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert result.recovery_work == 2
    assert result.recovery_started
    assert result.data_decryption_attempts == 1

    assert accepted_sync_counter(
        store, device_id
    ) == sync.synchronization_counter

    original_ack = receiver.create_ack(packet)

    assert result.accepted
    assert result.epoch == 2
    assert result.sequence == packet.sequence
    assert receiver.current_epoch == 2

    saved_version = receiver._checkpoint_version
    saved_state = receiver._key_manager.committed_state
    saved_generator = receiver._generator.export_checkpoint()

    assert saved_version > 1

    # Simulate a receiver process restart using the same persistent store.
    restarted_receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        counter_store=store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=store,
    )

    assert restarted_receiver.current_epoch == 2
    assert restarted_receiver.last_sequence == packet.sequence
    assert len(restarted_receiver._control.configuration_history) == 2
    assert restarted_receiver._control.last_sequence == 2

    # The packet accepted before restart must not be accepted again.
    replay_result = restarted_receiver.receive(packet)

    assert not replay_result.accepted
    assert replay_result.reason == "duplicate_ack_eligible"
    assert replay_result.payload is None
    assert replay_result.recovery_work == 0
    assert replay_result.data_decryption_attempts == 0

    assert restarted_receiver.current_epoch == 2
    assert restarted_receiver.last_sequence == packet.sequence

    assert restarted_receiver._checkpoint_version == saved_version
    assert restarted_receiver._key_manager.committed_state == saved_state
    assert restarted_receiver._generator.export_checkpoint() == saved_generator

    assert accepted_sync_counter(
        store, device_id
    ) == sync.synchronization_counter

    regenerated_ack = restarted_receiver.create_ack(packet)

    assert regenerated_ack == original_ack

    assert device.verify_ack(
        regenerated_ack, packet
    ) == "accepted"

    assert device.pending_packet is None
    assert device.application_queue_length == 0


def test_receiver_does_not_accept_packet_when_checkpoint_save_fails(tmp_path):
    import pytest

    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    device_id = "receiver-persistence-failure-001"
    session_id = "receiver-persistence-failure-session"
    shared_secret = b"F" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    store = CheckpointVersionStore(
        str(tmp_path / "receiver-failure.sqlite3")
    )

    store.initialize_recovery_epoch(
        device_id,
        session_id,
        initial_epoch=0,
    )

    device_store = CheckpointVersionStore(
        str(tmp_path / "device.sqlite3")
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=device_store,
        counter_store=device_store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        counter_store=store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=store,
    )

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )
    configuration = server.create_configuration(
        device_id=device_id,
        sequence=1,
        whitening_probability=1.0,
        max_recovery_depth=2,
        operating_mode="High",
        key_update_interval_steps=10,
        transmission_frequency_packets_per_second=5,
        issued_epoch=0,
        effective_epoch=1,
    )
    device.apply_configuration(configuration)
    receiver.apply_configuration(configuration)

    packet = device.protect_packet(b"checkpoint failure test")

    initial_epoch = receiver.current_epoch
    initial_sequence = receiver.last_sequence
    initial_generator = receiver._generator.export_checkpoint()
    initial_version = store.get_version(receiver._checkpoint_namespace, session_id)

    def fail_save(*args, **kwargs):
        raise OSError("simulated persistent storage failure")

    store.save_checkpoint = fail_save

    with pytest.raises(RuntimeError, match="checkpoint persistence failed"):
        receiver.receive(packet)

    assert receiver.current_epoch == initial_epoch
    assert receiver.last_sequence == initial_sequence
    assert receiver._generator.export_checkpoint() == initial_generator
    assert store.get_version(receiver._checkpoint_namespace, session_id) == initial_version

    # The same packet can be retried after storage becomes available.
    del store.save_checkpoint

    result = receiver.receive(packet)

    assert result.accepted
    assert result.payload == b"checkpoint failure test"
    assert receiver.last_sequence == packet.sequence

    complete_ack(device, receiver, packet)


def test_receiver_does_not_activate_configuration_when_checkpoint_save_fails(
    tmp_path,
):
    import pytest

    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    device_id = "receiver-config-failure-001"
    session_id = "receiver-config-failure-session"
    authentication_key = b"K" * 32
    shared_secret = b"C" * 32
    transcript_hash = b"T" * 32

    store = CheckpointVersionStore(
        str(tmp_path / "receiver-config-failure.sqlite3")
    )

    store.initialize_recovery_epoch(
        device_id,
        session_id,
        initial_epoch=0,
    )
    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        master_rekey_key=MASTER_REKEY_KEY,
        counter_store=store,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        checkpoint_store=store,
    )

    server = ControlProtocol()
    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )
    configuration = server.create_configuration(
        device_id=device_id,
        sequence=1,
        whitening_probability=1.0,
        max_recovery_depth=2,
        operating_mode="High",
        key_update_interval_steps=10,
        transmission_frequency_packets_per_second=5,
        issued_epoch=0,
        effective_epoch=1,
    )

    initial_version = store.get_version(receiver._checkpoint_namespace, session_id)

    def fail_save(*args, **kwargs):
        raise OSError("simulated checkpoint storage failure")

    store.save_checkpoint = fail_save

    with pytest.raises(RuntimeError, match="checkpoint persistence failed"):
        receiver.apply_configuration(configuration)

    assert receiver.configuration is None
    assert receiver._control.last_sequence == 0
    assert receiver._control.configuration_history == ()
    assert store.get_version(receiver._checkpoint_namespace, session_id) == initial_version

    del store.save_checkpoint
    receiver.apply_configuration(configuration)

    assert receiver._control.last_sequence == 1
    assert len(receiver._control.configuration_history) == 1



def create_bounded_recovery_system(tmp_path, depth):
    device_id = "bounded-recovery-device"
    session_id = "bounded-recovery-session"

    shared_secret = b"S" * 32
    authentication_key = b"K" * 32
    transcript_hash = b"T" * 32

    device_store, receiver_store = create_recovery_stores(
        tmp_path, device_id, session_id
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=device_store,
        counter_store=device_store,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared_secret,
        shared_secret_z=SHARED_SECRET_Z,
        authentication_key=authentication_key,
        transcript_hash=transcript_hash,
        master_rekey_key=MASTER_REKEY_KEY,
        checkpoint_store=receiver_store,
        counter_store=receiver_store,
    )

    server = ControlProtocol()

    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=authentication_key,
    )

    configuration = server.create_configuration(
        device_id=device_id,
        sequence=1,
        whitening_probability=1.0,
        max_recovery_depth=depth,
        operating_mode="High",
        key_update_interval_steps=10,
        transmission_frequency_packets_per_second=5,
        issued_epoch=0,
        effective_epoch=1,
    )

    device.apply_configuration(configuration)
    receiver.apply_configuration(configuration)

    device.advance_key_epoch(step=1)
    device.advance_key_epoch(step=2)

    assert device.current_epoch == 2
    assert receiver.current_epoch == 0

    return device, receiver, receiver_store


# ============================================================
# 10. Authenticated failed recovery must consume its counter.
# ============================================================

def test_authenticated_recovery_failure_counter_cannot_be_replayed(
    tmp_path,
):
    device, receiver, store = create_bounded_recovery_system(
        tmp_path,
        depth=1,
    )

    packet = device.protect_packet(
        b"authenticated excessive recovery gap"
    )

    sync = device.create_current_synchronization_message()

    before_state = receiver._key_manager.committed_state
    before_generator = receiver._generator.export_checkpoint()
    before_version = receiver._checkpoint_version

    first = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert not first.accepted
    assert first.reason == "recovery_depth_exceeded"
    assert first.recovery_started
    assert first.recovery_work == 0

    assert accepted_sync_counter(
        store, device.device_id
    ) == sync.synchronization_counter

    # The same authenticated failure cannot be authorized twice.
    replay = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert not replay.accepted
    assert replay.reason == "synchronization_counter_replayed"
    assert replay.recovery_work == 0
    assert replay.data_decryption_attempts == 0

    assert receiver._key_manager.committed_state == before_state
    assert receiver._generator.export_checkpoint() == before_generator
    assert receiver._checkpoint_version == before_version

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 0

    assert accepted_sync_counter(
        store, device.device_id
    ) == sync.synchronization_counter

    assert device.pending_packet == packet
    assert device.application_queue_length == 1


# ============================================================
# 11. Atomic synchronization recovery persistence failure.
# ============================================================

def test_atomic_recovery_persistence_failure_preserves_state(
    tmp_path,
    monkeypatch,
):
    device, receiver, store = create_bounded_recovery_system(
        tmp_path,
        depth=2,
    )

    packet = device.protect_packet(
        b"atomic synchronization recovery"
    )

    sync = device.create_current_synchronization_message()

    before_state = receiver._key_manager.committed_state
    before_generator = receiver._generator.export_checkpoint()
    before_version = receiver._checkpoint_version

    before_counter = accepted_sync_counter(
        store, device.device_id
    )

    before_checkpoint = store.get_checkpoint(
        receiver._checkpoint_namespace,
        receiver.session_id,
    )

    def fail_atomic_commit(*args, **kwargs):
        raise OSError("simulated atomic recovery persistence failure")

    # Inject a failure before the atomic transaction commits.
    with monkeypatch.context() as patch:
        patch.setattr(
            store,
            "accept_counter_and_save_checkpoint",
            fail_atomic_commit,
        )

        with pytest.raises(
            (OSError, RuntimeError),
        ):
            receiver.receive(
                packet,
                synchronization_message=sync,
            )

    assert receiver.current_epoch == 0
    assert receiver.last_sequence == 0
    assert receiver._key_manager.committed_state == before_state
    assert receiver._generator.export_checkpoint() == before_generator
    assert receiver._checkpoint_version == before_version

    assert accepted_sync_counter(
        store, device.device_id
    ) == before_counter

    assert store.get_checkpoint(
        receiver._checkpoint_namespace,
        receiver.session_id,
    ) == before_checkpoint

    assert device.pending_packet == packet
    assert device.application_queue_length == 1

    # The same authenticated synchronization remains usable
    # because the failed transaction consumed no counter.
    result = receiver.receive(
        packet,
        synchronization_message=sync,
    )

    assert result.accepted
    assert result.reason == "recovered"
    assert result.payload == b"atomic synchronization recovery"
    assert result.recovery_started
    assert result.recovery_work == 2
    assert result.data_decryption_attempts == 1

    assert receiver.current_epoch == device.current_epoch == 2

    assert (
        receiver._key_manager.committed_state
        == device._key_manager.committed_state
    )

    assert receiver._checkpoint_version == before_version + 1

    assert accepted_sync_counter(
        store, device.device_id
    ) == sync.synchronization_counter

    complete_ack(device, receiver, packet)
