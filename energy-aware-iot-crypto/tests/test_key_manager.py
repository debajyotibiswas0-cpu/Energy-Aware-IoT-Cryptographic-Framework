import pytest

from energy_aware_iot_crypto.device.key_manager import (
    EpochState,
    KeyManager,
)


@pytest.mark.parametrize(
    "session_key",
    [b"", b"K" * 31, b"K" * 33],
)
def test_key_manager_rejects_invalid_initial_session_key(session_key):
    state = EpochState(
        epoch=0,
        session_key=session_key,
        state_digest=b"D" * 32,
    )

    with pytest.raises(ValueError, match="session_key must be 32 bytes"):
        KeyManager(state)


def test_recovery_rejects_invalid_session_key_without_committing():
    initial = EpochState(
        epoch=0,
        session_key=b"K" * 32,
        state_digest=b"D" * 32,
    )
    manager = KeyManager(initial)

    invalid_candidate = EpochState(
        epoch=2,
        session_key=b"short",
        state_digest=b"R" * 32,
    )

    with pytest.raises(ValueError, match="session_key must be 32 bytes"):
        manager.commit_recovered_range(
            invalid_candidate,
            expected_current=initial,
            expected_steps=2,
            validate=lambda candidate, previous: True,
        )

    assert manager.committed_state == initial
    assert manager.committed_state.epoch == 0
    assert manager.committed_state.session_key == b"K" * 32

def test_root_replacement_commits_new_state_at_same_epoch():
    initial = EpochState(5, b"K" * 32, b"D" * 32)
    replacement = EpochState(5, b"R" * 32, b"S" * 32)
    manager = KeyManager(initial)

    manager.commit_root_replacement(
        replacement,
        expected_current=initial,
        validate=lambda candidate, previous: True,
    )

    assert manager.committed_state == replacement
    assert manager.committed_state.epoch == 5


def test_root_replacement_rejects_epoch_change_without_committing():
    initial = EpochState(5, b"K" * 32, b"D" * 32)
    replacement = EpochState(6, b"R" * 32, b"S" * 32)
    manager = KeyManager(initial)

    with pytest.raises(ValueError, match="must preserve the committed epoch"):
        manager.commit_root_replacement(
            replacement,
            expected_current=initial,
            validate=lambda candidate, previous: True,
        )

    assert manager.committed_state == initial


def test_root_replacement_rejects_stale_expected_state():
    initial = EpochState(5, b"K" * 32, b"D" * 32)
    stale = EpochState(5, b"X" * 32, b"D" * 32)
    replacement = EpochState(5, b"R" * 32, b"S" * 32)
    manager = KeyManager(initial)

    with pytest.raises(ValueError, match="changed during root replacement"):
        manager.commit_root_replacement(
            replacement,
            expected_current=stale,
            validate=lambda candidate, previous: True,
        )

    assert manager.committed_state == initial


def test_root_replacement_rejects_failed_validation_without_committing():
    initial = EpochState(5, b"K" * 32, b"D" * 32)
    replacement = EpochState(5, b"R" * 32, b"S" * 32)
    manager = KeyManager(initial)

    with pytest.raises(ValueError, match="root replacement validation failed"):
        manager.commit_root_replacement(
            replacement,
            expected_current=initial,
            validate=lambda candidate, previous: False,
        )

    assert manager.committed_state == initial

