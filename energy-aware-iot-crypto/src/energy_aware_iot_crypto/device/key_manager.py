"""Validated epoch-state management for the EA-IoT protocol.

Operational-key derivation is implemented exclusively in
crypto.key_derivation. This module manages committed epoch state.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


_MAX_EPOCH = (1 << 64) - 1


def _require_bytes(name: str, value: bytes) -> None:
    if not isinstance(value, bytes):
        raise TypeError("{} must be bytes".format(name))


@dataclass(frozen=True)
class EpochState:
    """Cryptographic state associated with a committed epoch."""

    epoch: int
    session_key: bytes
    state_digest: bytes


class KeyManager:
    """Commit epoch state only after explicit protocol validation."""

    def __init__(self, initial_state: EpochState) -> None:
        self._validate_state(initial_state)
        self._committed = initial_state

    @staticmethod
    def _validate_state(state: EpochState) -> None:
        if not isinstance(state, EpochState):
            raise TypeError("state must be an EpochState")

        if (
            not isinstance(state.epoch, int)
            or isinstance(state.epoch, bool)
            or not 0 <= state.epoch <= _MAX_EPOCH
        ):
            raise ValueError("invalid epoch")

        _require_bytes("session_key", state.session_key)
        if len(state.session_key) != 32:
            raise ValueError("session_key must be 32 bytes")

        _require_bytes("state_digest", state.state_digest)
        if len(state.state_digest) != 32:
            raise ValueError("state_digest must be 32 bytes")

    @property
    def committed_state(self) -> EpochState:
        return self._committed

    def commit_candidate(
        self,
        candidate: EpochState,
        *,
        validate: Callable[[EpochState, EpochState], bool],
    ) -> None:
        """Commit exactly the next epoch after successful validation."""
        self._validate_state(candidate)

        if self._committed.epoch >= _MAX_EPOCH:
            raise OverflowError("epoch space exhausted")

        if candidate.epoch != self._committed.epoch + 1:
            raise ValueError(
                "candidate epoch must be the next committed epoch"
            )

        if not callable(validate):
            raise TypeError("validate must be callable")

        if validate(candidate, self._committed) is not True:
            raise ValueError("candidate state validation failed")

        self._committed = candidate

    def commit_root_replacement(
        self,
        candidate: EpochState,
        *,
        expected_current: EpochState,
        validate: Callable[[EpochState, EpochState], bool],
    ) -> None:
        """Commit an authenticated replacement root at the same epoch."""
        self._validate_state(candidate)

        if self._committed != expected_current:
            raise ValueError(
                "committed state changed during root replacement"
            )

        if candidate.epoch != expected_current.epoch:
            raise ValueError(
                "root replacement must preserve the committed epoch"
            )

        if not callable(validate):
            raise TypeError("validate must be callable")

        if validate(candidate, expected_current) is not True:
            raise ValueError("root replacement validation failed")

        self._committed = candidate

    def commit_partial_rekey_reset(
        self,
        candidate: EpochState,
        *,
        expected_current: EpochState,
        validate: Callable[[EpochState, EpochState], bool],
    ) -> None:
        """Commit an authenticated partial-rekey root and reset to epoch 0.

        The caller must authenticate the complete partial-rekey transaction
        and independently reconstruct the candidate state before invoking
        this method. The current state is compared again before commitment.
        """
        self._validate_state(candidate)

        if not isinstance(expected_current, EpochState):
            raise TypeError("expected_current must be an EpochState")

        if self._committed != expected_current:
            raise ValueError(
                "committed state changed during partial-rekey reset"
            )

        if candidate.epoch != 0:
            raise ValueError(
                "partial-rekey replacement state must start at epoch 0"
            )

        if not callable(validate):
            raise TypeError("validate must be callable")

        if validate(candidate, expected_current) is not True:
            raise ValueError(
                "partial-rekey replacement state validation failed"
            )

        self._committed = candidate

    def commit_recovered_range(
        self,
        candidate: EpochState,
        *,
        expected_current: EpochState,
        expected_steps: int,
        validate: Callable[[EpochState, EpochState], bool],
    ) -> None:
        """Atomically commit a validated multi-epoch recovery result."""
        self._validate_state(candidate)

        if self._committed != expected_current:
            raise ValueError("committed state changed during recovery")

        if (
            not isinstance(expected_steps, int)
            or isinstance(expected_steps, bool)
            or expected_steps < 1
        ):
            raise ValueError("expected_steps must be a positive integer")

        if candidate.epoch != expected_current.epoch + expected_steps:
            raise ValueError(
                "candidate epoch does not match recovery range"
            )

        if not callable(validate):
            raise TypeError("validate must be callable")

        if validate(candidate, expected_current) is not True:
            raise ValueError("recovered candidate validation failed")

        self._committed = candidate
