import pytest

from energy_aware_iot_crypto.control_server.recovery_manager import (
    RecoveryAuthorization,
    ServerRecoveryManager,
    ServerRecoveryRequest,
    recovery_request_tag,
)
from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys


DEVICE_ID = "recovery-device-001"
SESSION_ID = "recovery-session-001"
AUTH_KEY = b"\x71" * 32


def make_manager():
    manager = ServerRecoveryManager()
    manager.register_device(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        authentication_key=AUTH_KEY,
        max_recovery_depth=4,
        committed_epoch=0,
    )
    return manager


def make_request(
    committed_epoch=0,
    target_epoch=2,
    nonce=b"\x91" * 16,
):
    recovery_key = derive_control_keys(
        AUTH_KEY,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
    )["recovery_request_key"]
    tag = recovery_request_tag(
        recovery_key,
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        committed_epoch=committed_epoch,
        target_epoch=target_epoch,
        nonce=nonce,
    )

    return ServerRecoveryRequest(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        committed_epoch=committed_epoch,
        target_epoch=target_epoch,
        nonce=nonce,
        authenticator=tag,
    )


def test_valid_recovery_request_is_authorized():
    manager = make_manager()

    authorization = manager.authorize(make_request())

    assert isinstance(authorization, RecoveryAuthorization)
    assert authorization.device_id == DEVICE_ID
    assert authorization.committed_epoch == 0
    assert authorization.target_epoch == 2
    assert authorization.recovery_depth == 2


def test_replayed_recovery_nonce_is_rejected():
    manager = make_manager()
    request = make_request()

    manager.authorize(request)

    with pytest.raises(ValueError, match="replayed recovery nonce"):
        manager.authorize(request)


def test_recovery_depth_above_limit_is_rejected():
    manager = make_manager()
    request = make_request(target_epoch=5)

    with pytest.raises(ValueError, match="exceeds configured maximum"):
        manager.authorize(request)


def test_invalid_recovery_candidate_does_not_commit_epoch():
    manager = make_manager()
    authorization = manager.authorize(make_request())

    with pytest.raises(ValueError, match="not validated"):
        manager.record_recovery_result(
            authorization,
            candidate_valid=False,
            validate_candidate=lambda: True,
        )

    assert manager._devices[DEVICE_ID].committed_epoch == 0


def test_recovery_requires_external_candidate_validation():
    manager = make_manager()
    authorization = manager.authorize(make_request())

    with pytest.raises(ValueError, match="not validated"):
        manager.record_recovery_result(
            authorization,
            candidate_valid=True,
        )

    assert manager._devices[DEVICE_ID].committed_epoch == 0


def test_validated_recovery_commits_target_epoch():
    manager = make_manager()
    authorization = manager.authorize(make_request())

    manager.record_recovery_result(
        authorization,
        candidate_valid=True,
        validate_candidate=lambda: True,
    )

    assert manager._devices[DEVICE_ID].committed_epoch == 2

    audit = manager.audit_records
    assert audit[-1].accepted
    assert audit[-1].reason == "recovery committed"



def test_recovery_key_rotation_accepts_new_key_and_rejects_old_key():
    manager = make_manager()
    old_key = derive_control_keys(
        AUTH_KEY, device_id=DEVICE_ID, session_id=SESSION_ID
    )["recovery_request_key"]
    new_key = b"\xa5" * 32

    manager.rotate_recovery_key(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        expected_old_recovery_key=old_key,
        new_recovery_key=new_key,
    )

    nonce = b"\x92" * 16
    new_request = ServerRecoveryRequest(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        committed_epoch=0,
        target_epoch=2,
        nonce=nonce,
        authenticator=recovery_request_tag(
            new_key,
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            committed_epoch=0,
            target_epoch=2,
            nonce=nonce,
        ),
    )
    assert manager.authorize(new_request).target_epoch == 2

    old_nonce = b"\x93" * 16
    old_request = ServerRecoveryRequest(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        committed_epoch=0,
        target_epoch=2,
        nonce=old_nonce,
        authenticator=recovery_request_tag(
            old_key,
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            committed_epoch=0,
            target_epoch=2,
            nonce=old_nonce,
        ),
    )
    with pytest.raises(ValueError, match="authentication failed"):
        manager.authorize(old_request)


def test_recovery_key_rotation_preserves_replay_state_epoch_limit_and_audit():
    manager = make_manager()
    old_key = derive_control_keys(
        AUTH_KEY, device_id=DEVICE_ID, session_id=SESSION_ID
    )["recovery_request_key"]
    request = make_request(nonce=b"\x94" * 16)
    manager.authorize(request)

    previous_audit = manager.audit_records
    previous_nonces = set(manager._seen_nonces[DEVICE_ID])

    manager.rotate_recovery_key(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        expected_old_recovery_key=old_key,
        new_recovery_key=b"\xa6" * 32,
    )

    record = manager._devices[DEVICE_ID]
    assert record.committed_epoch == 0
    assert record.max_recovery_depth == 4
    assert manager._seen_nonces[DEVICE_ID] == previous_nonces
    assert manager.audit_records == previous_audit

    rotated_key = b"\xa6" * 32
    replay_with_new_key = ServerRecoveryRequest(
        device_id=DEVICE_ID,
        session_id=SESSION_ID,
        committed_epoch=0,
        target_epoch=2,
        nonce=request.nonce,
        authenticator=recovery_request_tag(
            rotated_key,
            device_id=DEVICE_ID,
            session_id=SESSION_ID,
            committed_epoch=0,
            target_epoch=2,
            nonce=request.nonce,
        ),
    )
    with pytest.raises(ValueError, match="replayed recovery nonce"):
        manager.authorize(replay_with_new_key)


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"expected_old_recovery_key": b"\x00" * 32},
         "current recovery key does not match"),
        ({"session_id": "wrong-session"},
         "recovery session mismatch"),
        ({"new_recovery_key": derive_control_keys(
            AUTH_KEY, device_id=DEVICE_ID, session_id=SESSION_ID
        )["recovery_request_key"]},
         "must differ from old key"),
    ],
)
def test_invalid_recovery_key_rotation_does_not_change_state(overrides, message):
    manager = make_manager()
    old_key = derive_control_keys(
        AUTH_KEY, device_id=DEVICE_ID, session_id=SESSION_ID
    )["recovery_request_key"]
    new_key = b"\xa7" * 32

    arguments = {
        "device_id": DEVICE_ID,
        "session_id": SESSION_ID,
        "expected_old_recovery_key": old_key,
        "new_recovery_key": new_key,
    }
    arguments.update(overrides)

    previous_record = manager._devices[DEVICE_ID]
    previous_audit = manager.audit_records
    previous_nonces = set(manager._seen_nonces[DEVICE_ID])

    with pytest.raises(ValueError, match=message):
        manager.rotate_recovery_key(**arguments)

    assert manager._devices[DEVICE_ID] == previous_record
    assert manager.audit_records == previous_audit
    assert manager._seen_nonces[DEVICE_ID] == previous_nonces


def test_concurrent_recovery_requests_cannot_reuse_nonce():
    from concurrent.futures import ThreadPoolExecutor

    manager = make_manager()
    request = make_request()

    def authorize_request(_):
        try:
            manager.authorize(request)
            return "authorized"
        except ValueError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=10) as executor:
        outcomes = list(executor.map(authorize_request, range(20)))

    assert outcomes.count("authorized") == 1
    assert outcomes.count("replayed recovery nonce") == 19
