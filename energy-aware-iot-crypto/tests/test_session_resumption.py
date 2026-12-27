"""IV-A authenticated bootstrap persistence and resumption tests."""

import pytest

from cryptography.exceptions import InvalidTag

from energy_aware_iot_crypto.crypto import (
    session_resumption as sr,
)

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)


DEVICE_ID = "DEVICE_01"
CONTROLLER_ID = "CONTROL_CENTER_01"
CONTROLLER_OWNER = CONTROLLER_ID + "::" + DEVICE_ID
SESSION_ID = "simulation-session-DEVICE_01"
MASTER_KEY = b"M" * 32


@pytest.fixture
def store(tmp_path):
    return CheckpointVersionStore(
        str(tmp_path / "resumption.sqlite3")
    )


def resume(
    store,
    device_id=DEVICE_ID,
    controller_id=CONTROLLER_ID,
    session_id=SESSION_ID,
    master_key=MASTER_KEY,
):
    return sr.resume_or_establish_bootstrap_session(
        store=store,
        device_id=device_id,
        controller_id=controller_id,
        session_id=session_id,
        master_key=master_key,
        counter_store=store,
    )


def counters(store):
    names = (
        (DEVICE_ID, "initialization"),
        (DEVICE_ID, "session"),
        (CONTROLLER_OWNER, "initialization"),
        (CONTROLLER_OWNER, "session"),
        (CONTROLLER_OWNER, "accepted_initialization"),
        (CONTROLLER_OWNER, "accepted_session"),
        (DEVICE_ID, "accepted_controller_initialization"),
        (DEVICE_ID, "accepted_controller_session"),
    )

    return tuple(
        store.get_persistent_counter(owner, name)
        for owner, name in names
    )


def test_first_bootstrap_is_persisted(store):
    assert store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    ) is None

    session = resume(store)

    envelope = store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    )

    assert isinstance(envelope, bytes)
    assert len(envelope) > 28
    assert counters(store) == (1,) * 8

    restored = sr._open(
        envelope,
        MASTER_KEY,
        DEVICE_ID,
        CONTROLLER_ID,
        SESSION_ID,
    )

    assert restored == session


def test_resumption_does_not_repeat_bootstrap(
    store, monkeypatch
):
    first = resume(store)

    original_envelope = store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    )

    original_counters = counters(store)

    def unexpected_bootstrap(*args, **kwargs):
        pytest.fail("Existing session repeated bootstrap")

    monkeypatch.setattr(
        sr,
        "establish_bootstrap_session",
        unexpected_bootstrap,
    )

    second = resume(store)

    assert second == first
    assert counters(store) == original_counters

    assert store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    ) == original_envelope


def test_resumption_after_database_restart(tmp_path):
    database = tmp_path / "restart.sqlite3"

    first_store = CheckpointVersionStore(str(database))
    first = resume(first_store)

    envelope = first_store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    )

    before = counters(first_store)

    second_store = CheckpointVersionStore(str(database))
    second = resume(second_store)

    assert second == first
    assert counters(second_store) == before

    assert second_store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    ) == envelope


def test_new_session_namespace_establishes_fresh_context(
    store
):
    first = resume(store)

    second_session_id = SESSION_ID + "-NEW"

    second = resume(
        store,
        session_id=second_session_id,
    )

    assert counters(store) == (2,) * 8

    assert second.initialization_counter == 2
    assert second.device_session_counter == 2
    assert second.controller_initialization_counter == 2
    assert second.controller_session_counter == 2

    for name in (
        "device_nonce",
        "controller_nonce",
        "device_public_key",
        "controller_public_key",
        "shared_secret_z",
        "seed_i",
        "transcript_hash",
        "session_binding",
    ):
        assert getattr(first, name) != getattr(second, name)

    assert first.master_rekey_key == second.master_rekey_key

    assert resume(store) == first

    assert resume(
        store,
        session_id=second_session_id,
    ) == second

    assert counters(store) == (2,) * 8


@pytest.mark.parametrize(
    "component",
    ["nonce", "ciphertext", "tag"],
)
def test_corrupted_persisted_session_rejected(
    store, monkeypatch, component
):
    resume(store)

    envelope = store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    )

    before = counters(store)

    positions = {
        "nonce": 0,
        "ciphertext": 12,
        "tag": len(envelope) - 1,
    }

    position = positions[component]

    modified = (
        envelope[:position]
        + bytes([envelope[position] ^ 1])
        + envelope[position + 1:]
    )

    monkeypatch.setattr(
        store,
        "get_bootstrap_session",
        lambda *args: modified,
    )

    with pytest.raises(InvalidTag):
        resume(store)

    assert counters(store) == before


def test_wrong_master_key_rejected(store):
    first = resume(store)

    before = counters(store)

    with pytest.raises(InvalidTag):
        resume(store, master_key=b"N" * 32)

    assert counters(store) == before
    assert resume(store) == first


def test_wrong_controller_identity_rejected(store):
    first = resume(store)

    before = counters(store)

    with pytest.raises(
        ValueError,
        match="controller identity mismatch",
    ):
        resume(
            store,
            controller_id="CONTROL_CENTER_02",
        )

    assert counters(store) == before
    assert resume(store) == first


@pytest.mark.parametrize(
    "modified_context",
    ["device", "session"],
)
def test_persisted_envelope_context_binding(
    store, modified_context
):
    resume(store)

    envelope = store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    )

    device_id = DEVICE_ID
    session_id = SESSION_ID

    if modified_context == "device":
        device_id = "DEVICE_02"
    else:
        session_id = SESSION_ID + "-OTHER"

    with pytest.raises(InvalidTag):
        sr._open(
            envelope,
            MASTER_KEY,
            device_id,
            CONTROLLER_ID,
            session_id,
        )


@pytest.mark.parametrize(
    "envelope",
    [b"", bytes(12), bytes(27)],
)
def test_malformed_envelope_rejected(envelope):
    with pytest.raises(
        ValueError,
        match="envelope is malformed",
    ):
        sr._open(
            envelope,
            MASTER_KEY,
            DEVICE_ID,
            CONTROLLER_ID,
            SESSION_ID,
        )


def test_bootstrap_record_cannot_be_overwritten(store):
    first = resume(store)

    original = store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    )

    before = counters(store)

    alternative = sr._seal(
        first,
        MASTER_KEY,
        SESSION_ID,
    )

    assert alternative != original

    winning = store.save_bootstrap_session_if_absent(
        DEVICE_ID,
        SESSION_ID,
        alternative,
    )

    assert winning == original

    assert store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    ) == original

    assert resume(store) == first
    assert counters(store) == before


def test_invalidated_session_cannot_resume(
    store, monkeypatch
):
    resume(store)

    before = counters(store)

    monkeypatch.setattr(
        store,
        "is_session_invalidated",
        lambda *args: True,
    )

    with pytest.raises(
        RuntimeError,
        match="durably invalidated",
    ):
        resume(store)

    assert counters(store) == before


@pytest.mark.parametrize(
    "namespace",
    [DEVICE_ID, "receiver::" + DEVICE_ID],
)
def test_orphan_endpoint_checkpoint_rejected(
    store, monkeypatch, namespace
):
    original_get = store.get_checkpoint

    def get_checkpoint(owner, session_id):
        if owner == namespace and session_id == SESSION_ID:
            return object()

        return original_get(owner, session_id)

    monkeypatch.setattr(
        store,
        "get_checkpoint",
        get_checkpoint,
    )

    before = counters(store)

    with pytest.raises(
        RuntimeError,
        match="checkpoint exists without",
    ):
        resume(store)

    assert counters(store) == before

    assert store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    ) is None


@pytest.mark.parametrize(
    "namespace",
    [
        DEVICE_ID,
        "receiver::" + DEVICE_ID,
        "controller::" + DEVICE_ID,
    ],
)
def test_orphan_rekey_history_rejected(
    store, monkeypatch, namespace
):
    original_get = store.get_rekey_transaction

    def get_transaction(owner, session_id):
        if owner == namespace and session_id == SESSION_ID:
            return {
                "active": None,
                "last_counter": 1,
            }

        return original_get(owner, session_id)

    monkeypatch.setattr(
        store,
        "get_rekey_transaction",
        get_transaction,
    )

    before = counters(store)

    with pytest.raises(
        RuntimeError,
        match="journal history exists without",
    ):
        resume(store)

    assert counters(store) == before

    assert store.get_bootstrap_session(
        DEVICE_ID, SESSION_ID
    ) is None
