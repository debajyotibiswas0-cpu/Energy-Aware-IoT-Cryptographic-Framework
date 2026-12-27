"""Server-side validation and coordination for device state recovery."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from contextlib import contextmanager
from threading import RLock
from typing import Callable, Dict, Optional

from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys


@dataclass(frozen=True)
class ServerRecoveryRequest:
    device_id: str
    session_id: str
    committed_epoch: int
    target_epoch: int
    nonce: bytes
    authenticator: bytes


@dataclass(frozen=True)
class RecoveryAuthorization:
    device_id: str
    session_id: str
    committed_epoch: int
    target_epoch: int
    recovery_depth: int


@dataclass(frozen=True)
class RecoveryAuditRecord:
    device_id: str
    committed_epoch: int
    target_epoch: int
    accepted: bool
    reason: str


@dataclass(frozen=True)
class _DeviceRecoveryRecord:
    session_id: str
    recovery_request_key: bytes
    max_recovery_depth: int
    committed_epoch: int = 0
    recovery_policy_history: tuple = ()


def _uint64(name: str, value: int) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value < (1 << 64)
    ):
        raise ValueError("{} must be a uint64".format(name))


def recovery_request_tag(
    authentication_key: bytes,
    *,
    device_id: str,
    session_id: str,
    committed_epoch: int,
    target_epoch: int,
    nonce: bytes,
) -> bytes:
    """Authenticate a canonical recovery request with a domain-separated HMAC."""
    if not isinstance(authentication_key, bytes) or not authentication_key:
        raise ValueError("authentication_key must be non-empty bytes")
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be non-empty")
    _uint64("committed_epoch", committed_epoch)
    _uint64("target_epoch", target_epoch)

    if not isinstance(nonce, bytes) or len(nonce) < 16:
        raise ValueError("nonce must contain at least 16 bytes")
    if target_epoch <= committed_epoch:
        raise ValueError("target_epoch must exceed committed_epoch")

    fields = (
        device_id.encode("utf-8"),
        session_id.encode("utf-8"),
        committed_epoch.to_bytes(8, "big"),
        target_epoch.to_bytes(8, "big"),
        nonce,
    )
    message = bytearray(b"EA-IOT-v1/RECOVERY-REQUEST/")
    for field in fields:
        message.extend(len(field).to_bytes(4, "big"))
        message.extend(field)

    import hashlib

    return hmac.new(
        authentication_key, bytes(message), hashlib.sha256
    ).digest()


class ServerRecoveryManager:
    """Authorize bounded recovery requests and record their outcomes."""

    def __init__(self, persistent_store=None) -> None:
        self._persistent_store = persistent_store
        self._devices: Dict[str, _DeviceRecoveryRecord] = {}
        self._seen_nonces: Dict[str, set[bytes]] = {}
        self._audit: list[RecoveryAuditRecord] = []
        self._partial_rekey_commits = {}
        self._state_lock = RLock()

    @contextmanager
    def synchronization_recovery_guard(self):
        """Serialize validation, durable persistence, and epoch update."""
        with self._state_lock:
            yield

    @property
    def audit_records(self) -> tuple[RecoveryAuditRecord, ...]:
        with self._state_lock:
            return tuple(self._audit)

    def register_device(
        self,
        *,
        device_id: str,
        session_id: str,
        authentication_key: bytes,
        max_recovery_depth: int,
        committed_epoch: int = 0,
    ) -> None:
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("device_id must be non-empty")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("session_id must be non-empty")
            if not isinstance(authentication_key, bytes) or len(authentication_key) < 16:
                raise ValueError("authentication_key must contain at least 16 bytes")
            if (
                not isinstance(max_recovery_depth, int)
                or isinstance(max_recovery_depth, bool)
                or max_recovery_depth < 1
            ):
                raise ValueError("max_recovery_depth must be positive")
            _uint64("committed_epoch", committed_epoch)

            if device_id in self._devices:
                raise ValueError("device is already registered")

            control_keys = derive_control_keys(
                authentication_key,
                device_id=device_id,
                session_id=session_id,
            )
            self._devices[device_id] = _DeviceRecoveryRecord(
                session_id=session_id,
                recovery_request_key=control_keys["recovery_request_key"],
                max_recovery_depth=max_recovery_depth,
                committed_epoch=committed_epoch,
                recovery_policy_history=((0, max_recovery_depth),),
            )
            self._seen_nonces[device_id] = set()

    def register_device_with_recovery_key(
        self,
        *,
        device_id: str,
        session_id: str,
        recovery_request_key: bytes,
        max_recovery_depth: int,
        committed_epoch: int = 0,
        effective_epoch: int = 0,
    ) -> None:
        """Register a device using its independently derived recovery key."""
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("device_id must be non-empty")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("session_id must be non-empty")
            if (
                not isinstance(recovery_request_key, bytes)
                or len(recovery_request_key) != 32
            ):
                raise ValueError("recovery_request_key must be 32 bytes")
            if (
                not isinstance(max_recovery_depth, int)
                or isinstance(max_recovery_depth, bool)
                or max_recovery_depth < 1
            ):
                raise ValueError("max_recovery_depth must be positive")
            _uint64("committed_epoch", committed_epoch)
            _uint64("effective_epoch", effective_epoch)
            if device_id in self._devices:
                raise ValueError("device is already registered")

            durable_epoch = committed_epoch
            if self._persistent_store is not None:
                durable_epoch = self._persistent_store.initialize_recovery_epoch(
                    device_id, session_id, committed_epoch
                )

            if self._persistent_store is not None:
                history = self._persistent_store.get_recovery_policy_history(
                    device_id, session_id
                )
                if not history:
                    self._persistent_store.record_recovery_policy(
                        device_id, session_id, effective_epoch,
                        max_recovery_depth
                    )
                    history = ((effective_epoch, max_recovery_depth),)
                else:
                    existing = dict(history)
                    if effective_epoch in existing:
                        if existing[effective_epoch] != max_recovery_depth:
                            raise ValueError(
                                "registered recovery policy conflicts with durable history"
                            )
                    elif effective_epoch > history[-1][0]:
                        self._persistent_store.record_recovery_policy(
                            device_id, session_id, effective_epoch,
                            max_recovery_depth
                        )
                        history = history + ((effective_epoch, max_recovery_depth),)
                    else:
                        raise ValueError(
                            "registration policy epoch predates durable policy history"
                        )
            else:
                history = ((effective_epoch, max_recovery_depth),)

            self._devices[device_id] = _DeviceRecoveryRecord(
                session_id=session_id,
                recovery_request_key=recovery_request_key,
                max_recovery_depth=history[-1][1],
                committed_epoch=durable_epoch,
                recovery_policy_history=history,
            )
            self._seen_nonces[device_id] = set()

    @staticmethod
    def _recovery_depth_for_policy_epoch(
        record: _DeviceRecoveryRecord, policy_epoch: int
    ) -> int:
        """Select the recovery bound effective at the requested policy epoch."""
        _uint64("target_policy_epoch", policy_epoch)

        history = record.recovery_policy_history
        if not history:
            raise ValueError("server recovery policy history is unavailable")

        selected = None
        for effective_epoch, maximum_depth in history:
            if effective_epoch <= policy_epoch:
                selected = maximum_depth
            else:
                break

        if selected is None:
            raise ValueError(
                "no server recovery policy is effective at target policy epoch"
            )
        return selected

    def update_recovery_limit(
        self,
        *,
        device_id: str,
        session_id: str,
        max_recovery_depth: int,
        effective_epoch: Optional[int] = None,
    ) -> None:
        """Append a policy version without changing earlier epoch decisions."""
        with self._state_lock:
            if (
                not isinstance(max_recovery_depth, int)
                or isinstance(max_recovery_depth, bool)
                or not 1 <= max_recovery_depth < (1 << 63)
            ):
                raise ValueError("max_recovery_depth must be a positive integer")

            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("device is not registered")
            if record.session_id != session_id:
                raise ValueError("recovery session mismatch")

            history = record.recovery_policy_history
            if not history:
                raise ValueError("server recovery policy history is unavailable")

            if effective_epoch is None:
                if history[-1][0] == (1 << 64) - 1:
                    raise ValueError("recovery policy epoch space exhausted")
                effective_epoch = history[-1][0] + 1

            _uint64("effective_epoch", effective_epoch)

            existing = dict(history)
            if effective_epoch in existing:
                if existing[effective_epoch] != max_recovery_depth:
                    raise ValueError(
                        "conflicting recovery policy at an existing epoch"
                    )
                updated_history = history
            else:
                if effective_epoch <= history[-1][0]:
                    raise ValueError("recovery policy epochs must increase")
                if self._persistent_store is not None:
                    self._persistent_store.record_recovery_policy(
                        device_id, session_id, effective_epoch,
                        max_recovery_depth
                    )
                updated_history = history + ((effective_epoch, max_recovery_depth),)

            self._devices[device_id] = _DeviceRecoveryRecord(
                session_id=record.session_id,
                recovery_request_key=record.recovery_request_key,
                max_recovery_depth=updated_history[-1][1],
                committed_epoch=record.committed_epoch,
                recovery_policy_history=updated_history,
            )

    def rotate_recovery_key(
        self,
        *,
        device_id: str,
        session_id: str,
        expected_old_recovery_key: bytes,
        new_recovery_key: bytes,
    ) -> None:
        """Atomically replace a recovery key without resetting recovery state."""
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("device_id must be non-empty")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("session_id must be non-empty")
            if (
                not isinstance(expected_old_recovery_key, bytes)
                or len(expected_old_recovery_key) != 32
            ):
                raise ValueError("expected_old_recovery_key must be 32 bytes")
            if (
                not isinstance(new_recovery_key, bytes)
                or len(new_recovery_key) != 32
            ):
                raise ValueError("new_recovery_key must be 32 bytes")
            if hmac.compare_digest(expected_old_recovery_key, new_recovery_key):
                raise ValueError("new recovery key must differ from old key")

            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("device is not registered")
            if record.session_id != session_id:
                raise ValueError("recovery session mismatch")
            if not hmac.compare_digest(
                record.recovery_request_key,
                expected_old_recovery_key,
            ):
                raise ValueError("current recovery key does not match")

            self._devices[device_id] = _DeviceRecoveryRecord(
                session_id=record.session_id,
                recovery_request_key=new_recovery_key,
                max_recovery_depth=record.max_recovery_depth,
                committed_epoch=record.committed_epoch,
                recovery_policy_history=record.recovery_policy_history,
            )

    def authorize(
        self,
        request: ServerRecoveryRequest,
    ) -> RecoveryAuthorization:
        with self._state_lock:
            """Authenticate request identity, freshness, and recovery bounds."""
            if not isinstance(request, ServerRecoveryRequest):
                raise TypeError("request must be a ServerRecoveryRequest")

            record = self._devices.get(request.device_id)
            if record is None:
                raise ValueError("unregistered recovery requester")

            try:
                if request.session_id != record.session_id:
                    raise ValueError("recovery session mismatch")

                expected = recovery_request_tag(
                    record.recovery_request_key,
                    device_id=request.device_id,
                    session_id=request.session_id,
                    committed_epoch=request.committed_epoch,
                    target_epoch=request.target_epoch,
                    nonce=request.nonce,
                )

                if not isinstance(request.authenticator, bytes) or not hmac.compare_digest(
                    expected, request.authenticator
                ):
                    raise ValueError("recovery request authentication failed")

                if request.nonce in self._seen_nonces[request.device_id]:
                    raise ValueError("replayed recovery nonce")
                if request.committed_epoch != record.committed_epoch:
                    raise ValueError("request committed epoch is stale")

                depth = request.target_epoch - request.committed_epoch
                if depth <= 0:
                    raise ValueError("recovery target must be ahead of committed epoch")
                if depth > record.max_recovery_depth:
                    raise ValueError("recovery depth exceeds configured maximum")

                self._seen_nonces[request.device_id].add(request.nonce)

                authorization = RecoveryAuthorization(
                    device_id=request.device_id,
                    session_id=request.session_id,
                    committed_epoch=request.committed_epoch,
                    target_epoch=request.target_epoch,
                    recovery_depth=depth,
                )
                self._audit.append(
                    RecoveryAuditRecord(
                        request.device_id,
                        request.committed_epoch,
                        request.target_epoch,
                        True,
                        "authorized",
                    )
                )
                return authorization

            except (ValueError, TypeError) as exc:
                self._audit.append(
                    RecoveryAuditRecord(
                        request.device_id,
                        request.committed_epoch,
                        request.target_epoch,
                        False,
                        str(exc),
                    )
                )
                raise

    def record_recovery_result(
        self,
        authorization: RecoveryAuthorization,
        *,
        candidate_valid: bool,
        validate_candidate: Optional[Callable[[], bool]] = None,
    ) -> None:
        with self._state_lock:
            """Advance the server epoch only after candidate validation succeeds."""
            if not isinstance(authorization, RecoveryAuthorization):
                raise TypeError("authorization must be a RecoveryAuthorization")
            if not isinstance(candidate_valid, bool):
                raise TypeError("candidate_valid must be bool")

            record = self._devices.get(authorization.device_id)
            if record is None:
                raise ValueError("device is not registered")
            if authorization.session_id != record.session_id:
                raise ValueError("authorization session mismatch")
            if authorization.committed_epoch != record.committed_epoch:
                raise ValueError("authorization is stale")

            depth = authorization.target_epoch - authorization.committed_epoch
            if depth <= 0 or depth > record.max_recovery_depth:
                raise ValueError("authorization recovery depth is invalid")

            externally_validated = (
                validate_candidate is not None and validate_candidate() is True
            )
            if not candidate_valid or not externally_validated:
                self._audit.append(
                    RecoveryAuditRecord(
                        authorization.device_id,
                        authorization.committed_epoch,
                        authorization.target_epoch,
                        False,
                        "candidate validation failed",
                    )
                )
                raise ValueError("recovered candidate was not validated")

            self._devices[authorization.device_id] = _DeviceRecoveryRecord(
                session_id=record.session_id,
                recovery_request_key=record.recovery_request_key,
                max_recovery_depth=record.max_recovery_depth,
                committed_epoch=authorization.target_epoch,
                recovery_policy_history=record.recovery_policy_history,
            )
            self._audit.append(
                RecoveryAuditRecord(
                    authorization.device_id,
                    authorization.committed_epoch,
                    authorization.target_epoch,
                    True,
                    "recovery committed",
                )
            )

    def record_partial_rekey_commit(
        self,
        *,
        device_id: str,
        session_id: str,
        expected_current_epoch: int,
        device_counter: int,
        controller_counter: int,
        device_nonce: bytes,
        candidate_valid: bool,
    ) -> None:
        """Record authenticated partial-rekey commits, including later rekeys.

        Exact transaction identities make retries idempotent. New
        transactions are accepted only at the expected server epoch;
        persistent counters and paired journals provide replay protection.
        """
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("invalid device identity")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("invalid session identity")

            _uint64("expected_current_epoch", expected_current_epoch)
            _uint64("device_counter", device_counter)
            _uint64("controller_counter", controller_counter)

            if device_counter == 0 or controller_counter == 0:
                raise ValueError("partial-rekey counters must be non-zero")
            if not isinstance(device_nonce, bytes) or len(device_nonce) != 12:
                raise ValueError("device_nonce must contain exactly 12 bytes")
            if candidate_valid is not True:
                raise ValueError("partial-rekey candidate was not validated")

            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("device is not registered")
            if record.session_id != session_id:
                raise ValueError("partial-rekey session mismatch")

            transaction_identity = (
                session_id,
                device_counter,
                controller_counter,
                bytes(device_nonce),
            )

            committed_identities = self._partial_rekey_commits.setdefault(
                device_id, set()
            )

            if transaction_identity in committed_identities:
                if record.committed_epoch != 0:
                    raise ValueError(
                        "previously committed transaction has inconsistent epoch"
                    )
                return

            if record.committed_epoch != expected_current_epoch:
                raise ValueError("server partial-rekey epoch is stale")

            if self._persistent_store is not None:
                durable_epoch = self._persistent_store.get_recovery_epoch(
                    device_id, session_id
                )
                if durable_epoch != 0:
                    raise ValueError(
                        "durable server epoch was not reset by paired rekey commit"
                    )

            self._devices[device_id] = _DeviceRecoveryRecord(
                session_id=record.session_id,
                recovery_request_key=record.recovery_request_key,
                max_recovery_depth=record.max_recovery_depth,
                committed_epoch=0,
                recovery_policy_history=record.recovery_policy_history,
            )

            committed_identities.add(transaction_identity)

            self._audit.append(
                RecoveryAuditRecord(
                    device_id,
                    expected_current_epoch,
                    0,
                    True,
                    "authenticated partial rekey committed",
                )
            )

    def validate_synchronization_recovery(
        self,
        *,
        device_id: str,
        session_id: str,
        expected_current_epoch: int,
        target_epoch: int,
        candidate_valid: bool,
        target_policy_epoch: Optional[int] = None,
    ) -> None:
        """Validate an IV-F recovery without mutating server state."""
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("invalid device identity")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("invalid session identity")

            _uint64("expected_current_epoch", expected_current_epoch)
            _uint64("target_epoch", target_epoch)

            if candidate_valid is not True:
                raise ValueError("candidate authentication was not successful")

            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("device is not registered")
            if record.session_id != session_id:
                raise ValueError("synchronization session mismatch")
            if record.committed_epoch != expected_current_epoch:
                raise ValueError("server synchronization epoch is stale")

            gap = target_epoch - expected_current_epoch
            maximum_depth = (
                record.max_recovery_depth
                if target_policy_epoch is None
                else self._recovery_depth_for_policy_epoch(
                    record, target_policy_epoch
                )
            )
            if gap <= 0 or gap > maximum_depth:
                raise ValueError("synchronization recovery depth is invalid")

    def record_synchronization_recovery(
        self,
        *,
        device_id: str,
        session_id: str,
        expected_current_epoch: int,
        target_epoch: int,
        candidate_valid: bool,
        target_policy_epoch: Optional[int] = None,
    ) -> None:
        """Commit a receiver-authenticated IV-F synchronization recovery.

        The caller must first verify the synchronization AEAD envelope,
        candidate-session-key token, packet AEAD, and persistent counter.
        This method independently enforces the registered session,
        expected epoch, and authorized recovery-depth bound.
        """
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("invalid device identity")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("invalid session identity")

            _uint64("expected_current_epoch", expected_current_epoch)
            _uint64("target_epoch", target_epoch)

            if candidate_valid is not True:
                raise ValueError("candidate authentication was not successful")

            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("device is not registered")
            if record.session_id != session_id:
                raise ValueError("synchronization session mismatch")
            if record.committed_epoch != expected_current_epoch:
                raise ValueError("server synchronization epoch is stale")

            gap = target_epoch - expected_current_epoch
            maximum_depth = (
                record.max_recovery_depth
                if target_policy_epoch is None
                else self._recovery_depth_for_policy_epoch(
                    record, target_policy_epoch
                )
            )
            if gap <= 0 or gap > maximum_depth:
                raise ValueError("synchronization recovery depth is invalid")

            if self._persistent_store is not None:
                durable_epoch = self._persistent_store.get_recovery_epoch(
                    device_id, session_id
                )
                if durable_epoch != target_epoch:
                    raise ValueError(
                        "durable server epoch was not committed before memory update"
                    )

            self._devices[device_id] = _DeviceRecoveryRecord(
                session_id=record.session_id,
                recovery_request_key=record.recovery_request_key,
                max_recovery_depth=record.max_recovery_depth,
                committed_epoch=target_epoch,
                recovery_policy_history=record.recovery_policy_history,
            )

            self._audit.append(
                RecoveryAuditRecord(
                    device_id,
                    expected_current_epoch,
                    target_epoch,
                    True,
                    "synchronization recovery committed",
                )
            )

