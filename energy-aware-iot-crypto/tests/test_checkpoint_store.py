import pytest

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)


def test_new_session_starts_at_version_zero(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    assert store.get_version("device-01", "session-01") == 0


def test_version_advances_sequentially(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    store.advance_version(
        "device-01",
        "session-01",
        expected_version=0,
        new_version=1,
    )

    assert store.get_version("device-01", "session-01") == 1

    store.advance_version(
        "device-01",
        "session-01",
        expected_version=1,
        new_version=2,
    )

    assert store.get_version("device-01", "session-01") == 2


def test_stale_version_is_rejected(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    store.advance_version(
        "device-01",
        "session-01",
        expected_version=0,
        new_version=1,
    )

    with pytest.raises(ValueError, match="stale or out of sequence"):
        store.advance_version(
            "device-01",
            "session-01",
            expected_version=0,
            new_version=1,
        )

    assert store.get_version("device-01", "session-01") == 1


def test_version_persists_after_reopening_store(tmp_path):
    database = str(tmp_path / "checkpoints.db")

    first_store = CheckpointVersionStore(database)
    first_store.advance_version(
        "device-01",
        "session-01",
        expected_version=0,
        new_version=1,
    )

    second_store = CheckpointVersionStore(database)

    assert second_store.get_version("device-01", "session-01") == 1


def test_versions_are_isolated_by_device_and_session(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    store.advance_version(
        "device-01",
        "session-01",
        expected_version=0,
        new_version=1,
    )

    assert store.get_version("device-01", "session-01") == 1
    assert store.get_version("device-02", "session-01") == 0
    assert store.get_version("device-01", "session-02") == 0


def test_invalid_version_jump_is_rejected(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    with pytest.raises(ValueError, match="exactly expected_version"):
        store.advance_version(
            "device-01",
            "session-01",
            expected_version=0,
            new_version=2,
        )


def test_invalid_identity_is_rejected(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    with pytest.raises(ValueError):
        store.get_version("", "session-01")


def test_checkpoint_payload_and_version_are_saved_atomically(tmp_path):
    database = str(tmp_path / "checkpoints.db")
    store = CheckpointVersionStore(database)

    payload = b"device-checkpoint-version-one"

    store.save_checkpoint(
        "device-01",
        "session-01",
        expected_version=0,
        new_version=1,
        payload=payload,
    )

    reopened = CheckpointVersionStore(database)
    result = reopened.get_checkpoint("device-01", "session-01")

    assert result == (1, payload)


def test_stale_checkpoint_update_preserves_existing_payload(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    original_payload = b"original-checkpoint"
    replacement_payload = b"replacement-checkpoint"

    store.save_checkpoint(
        "device-01",
        "session-01",
        expected_version=0,
        new_version=1,
        payload=original_payload,
    )

    with pytest.raises(ValueError, match="stale or out of sequence"):
        store.save_checkpoint(
            "device-01",
            "session-01",
            expected_version=0,
            new_version=1,
            payload=replacement_payload,
        )

    assert store.get_checkpoint("device-01", "session-01") == (
        1,
        original_payload,
    )


def test_rekey_transaction_persists_and_counter_is_retained_after_clear(tmp_path):
    database = str(tmp_path / "checkpoints.db")
    store = CheckpointVersionStore(database)

    store.begin_rekey_transaction(
        "device-01",
        "session-01",
        counter=1,
        nonce=b"N" * 12,
        phase="PREPARED",
        payload=b"protected-transaction",
    )

    reopened = CheckpointVersionStore(database)
    state = reopened.get_rekey_transaction("device-01", "session-01")

    assert state["last_counter"] == 1
    assert state["active"] == {
        "counter": 1,
        "nonce": b"N" * 12,
        "phase": "PREPARED",
        "payload": b"protected-transaction",
    }

    reopened.clear_rekey_transaction(
        "device-01",
        "session-01",
        expected_counter=1,
        expected_phase="PREPARED",
    )

    state = reopened.get_rekey_transaction("device-01", "session-01")
    assert state == {"last_counter": 1, "active": None}


def test_rekey_counter_must_increase_sequentially(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    with pytest.raises(ValueError):
        store.begin_rekey_transaction(
            "device-01",
            "session-01",
            counter=2,
            nonce=b"N" * 12,
            phase="PREPARED",
            payload=b"protected-transaction",
        )

    store.begin_rekey_transaction(
        "device-01",
        "session-01",
        counter=1,
        nonce=b"N" * 12,
        phase="PREPARED",
        payload=b"protected-transaction",
    )

    with pytest.raises(ValueError):
        store.begin_rekey_transaction(
            "device-01",
            "session-01",
            counter=1,
            nonce=b"M" * 12,
            phase="PREPARED",
            payload=b"another-transaction",
        )


def test_rekey_transaction_update_requires_expected_phase(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    store.begin_rekey_transaction(
        "device-01",
        "session-01",
        counter=1,
        nonce=b"N" * 12,
        phase="PREPARED",
        payload=b"prepared-payload",
    )

    with pytest.raises(ValueError):
        store.update_rekey_transaction(
            "device-01",
            "session-01",
            expected_counter=1,
            expected_phase="CONFIRM_SENT",
            new_phase="COMMITTED",
            payload=b"committed-payload",
        )

    store.update_rekey_transaction(
        "device-01",
        "session-01",
        expected_counter=1,
        expected_phase="PREPARED",
        new_phase="CONFIRM_SENT",
        payload=b"confirm-payload",
    )

    state = store.get_rekey_transaction("device-01", "session-01")
    assert state["active"]["phase"] == "CONFIRM_SENT"
    assert state["active"]["payload"] == b"confirm-payload"


def test_rekey_transaction_rejects_invalid_nonce_and_payload(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    with pytest.raises(ValueError):
        store.begin_rekey_transaction(
            "device-01",
            "session-01",
            counter=1,
            nonce=b"short",
            phase="PREPARED",
            payload=b"protected-transaction",
        )

    with pytest.raises(ValueError):
        store.begin_rekey_transaction(
            "device-01",
            "session-01",
            counter=1,
            nonce=b"N" * 12,
            phase="PREPARED",
            payload=b"",
        )


def test_rekey_transactions_are_isolated_by_device_and_session(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    store.begin_rekey_transaction(
        "device-01",
        "session-01",
        counter=1,
        nonce=b"N" * 12,
        phase="PREPARED",
        payload=b"device-one",
    )

    assert store.get_rekey_transaction("device-01", "session-01")[
        "last_counter"
    ] == 1
    assert store.get_rekey_transaction("device-02", "session-01") == {
        "last_counter": 0,
        "active": None,
    }
    assert store.get_rekey_transaction("device-01", "session-02") == {
        "last_counter": 0,
        "active": None,
    }


def test_rekey_transaction_cannot_be_cleared_with_stale_state(tmp_path):
    store = CheckpointVersionStore(str(tmp_path / "checkpoints.db"))

    store.begin_rekey_transaction(
        "device-01",
        "session-01",
        counter=1,
        nonce=b"N" * 12,
        phase="PREPARED",
        payload=b"protected-transaction",
    )

    with pytest.raises(ValueError):
        store.clear_rekey_transaction(
            "device-01",
            "session-01",
            expected_counter=1,
            expected_phase="CONFIRM_SENT",
        )

    assert store.get_rekey_transaction(
        "device-01", "session-01"
    )["active"]["phase"] == "PREPARED"
