"""Typed messages exchanged by IoT devices and the receiver."""

from dataclasses import dataclass


@dataclass(frozen=True)
class AckMessage:
    """Authenticated acknowledgement for one original data packet."""

    device_id: str
    session_id: str
    epoch: int
    sequence: int
    state_digest: bytes
    payload: bytes
    authenticator: bytes
