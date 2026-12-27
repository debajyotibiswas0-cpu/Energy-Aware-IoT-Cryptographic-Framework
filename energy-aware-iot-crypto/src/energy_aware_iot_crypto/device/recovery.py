"""Bounded epoch recovery with validation before state commitment."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from .key_manager import EpochState, KeyManager


@dataclass(frozen=True)
class RecoveryRequest:
    device_id: str
    session_id: str
    committed_epoch: int
    target_epoch: int
    nonce: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.device_id, str) or not self.device_id:
            raise ValueError("device_id must be non-empty")
        if not isinstance(self.session_id, str) or not self.session_id:
            raise ValueError("session_id must be non-empty")

        for name, value in (
            ("committed_epoch", self.committed_epoch),
            ("target_epoch", self.target_epoch),
        ):
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < (1 << 64)
            ):
                raise ValueError("{} must be a uint64".format(name))

        if not isinstance(self.nonce, bytes) or len(self.nonce) < 16:
            raise ValueError("nonce must contain at least 16 bytes")
        if self.target_epoch <= self.committed_epoch:
            raise ValueError("target_epoch must exceed committed_epoch")


@dataclass(frozen=True)
class RecoveryResult:
    previous_epoch: int
    recovered_epoch: int
    recovered_steps: int
    committed: bool


class RecoveryManager:
    """Replay missing epochs and commit only an explicitly validated candidate."""

    def __init__(
        self,
        *,
        key_manager: KeyManager,
        max_recovery_depth: int,
    ) -> None:
        if (
            not isinstance(max_recovery_depth, int)
            or isinstance(max_recovery_depth, bool)
            or max_recovery_depth < 1
        ):
            raise ValueError("max_recovery_depth must be positive")

        self._key_manager = key_manager
        self._max_recovery_depth = max_recovery_depth

    @property
    def max_recovery_depth(self) -> int:
        return self._max_recovery_depth

    def build_request(
        self,
        *,
        device_id: str,
        session_id: str,
        target_epoch: int,
        nonce: bytes,
    ) -> RecoveryRequest:
        current = self._key_manager.committed_state
        gap = target_epoch - current.epoch

        if gap <= 0:
            raise ValueError("target epoch must exceed committed epoch")
        if gap > self._max_recovery_depth:
            raise ValueError("recovery gap exceeds configured maximum")

        return RecoveryRequest(
            device_id=device_id,
            session_id=session_id,
            committed_epoch=current.epoch,
            target_epoch=target_epoch,
            nonce=nonce,
        )

    def recover(
        self,
        request: RecoveryRequest,
        *,
        replay_epoch: Callable[[int, EpochState], EpochState],
        validate_candidate: Callable[[RecoveryRequest, EpochState], bool],
        authenticate_request: Optional[
            Callable[[RecoveryRequest], bool]
        ] = None,
        before_commit: Optional[
            Callable[[RecoveryRequest, EpochState], None]
        ] = None,
    ) -> RecoveryResult:
        if not isinstance(request, RecoveryRequest):
            raise TypeError("request must be a RecoveryRequest")
        if not callable(replay_epoch) or not callable(validate_candidate):
            raise TypeError("replay and validation callbacks must be callable")
        if before_commit is not None and not callable(before_commit):
            raise TypeError("before_commit must be callable")

        current = self._key_manager.committed_state

        if request.committed_epoch != current.epoch:
            raise ValueError("request committed epoch is stale")
        if request.target_epoch <= current.epoch:
            raise ValueError("target epoch must exceed committed epoch")

        gap = request.target_epoch - current.epoch
        if gap > self._max_recovery_depth:
            raise ValueError("recovery gap exceeds configured maximum")

        if authenticate_request is not None:
            if not callable(authenticate_request):
                raise TypeError("authenticate_request must be callable")
            if authenticate_request(request) is not True:
                raise ValueError("recovery request authentication failed")

        candidate = current

        # Replay locally; do not change KeyManager state during reconstruction.
        for epoch in range(current.epoch + 1, request.target_epoch + 1):
            candidate = replay_epoch(epoch, candidate)

            if not isinstance(candidate, EpochState):
                raise TypeError("replay_epoch must return EpochState")
            if candidate.epoch != epoch:
                raise ValueError("replay returned an unexpected epoch")

        if validate_candidate(request, candidate) is not True:
            raise ValueError("recovered candidate validation failed")

        # Persist externally supplied state before changing the live key manager.
        # If persistence fails, the candidate is deliberately not committed.
        if before_commit is not None:
            before_commit(request, candidate)

        # Commit only after validation and the optional durable-state callback.
        self._key_manager.commit_recovered_range(
            candidate,
            expected_current=current,
            expected_steps=gap,
            validate=lambda proposed, previous: (
                proposed == candidate and previous == current
            ),
        )

        return RecoveryResult(
            previous_epoch=current.epoch,
            recovered_epoch=candidate.epoch,
            recovered_steps=gap,
            committed=True,
        )
