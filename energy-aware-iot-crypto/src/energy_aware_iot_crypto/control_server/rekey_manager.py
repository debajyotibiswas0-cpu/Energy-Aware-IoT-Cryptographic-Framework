"""Server-side authenticated root-rekey transaction coordinator.

The server retains the old root until an authenticated CONFIRM is received.
Duplicate PREPARE and CONFIRM messages are handled idempotently in memory.
Durable transaction journaling is intentionally a later integration stage.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Dict, Optional

from energy_aware_iot_crypto.crypto.key_derivation import derive_rekey_material


_HASH_LEN = 32
_NONCE_LEN = 12
_MAX_UINT64 = (1 << 64) - 1

_LABEL_PREPARE = b"EA-IOT-v1/ROOT-REKEY/PREPARE/"
_LABEL_RESPONSE = b"EA-IOT-v1/ROOT-REKEY/RESPONSE/"
_LABEL_CONFIRM = b"EA-IOT-v1/ROOT-REKEY/CONFIRM/"
_LABEL_CONFIRM_ACK = b"EA-IOT-v1/ROOT-REKEY/CONFIRM-ACK/"


def _uint64(name: str, value: int) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= _MAX_UINT64
    ):
        raise ValueError("{} must be a uint64".format(name))


def _bytes(name: str, value: bytes, length: Optional[int] = None) -> None:
    if not isinstance(value, bytes) or not value:
        raise ValueError("{} must be non-empty bytes".format(name))
    if length is not None and len(value) != length:
        raise ValueError("{} must be exactly {} bytes".format(name, length))


def _identity(device_id: str, session_id: str) -> None:
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be a non-empty string")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be a non-empty string")


def _field(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _context(
    *,
    device_id: str,
    session_id: str,
    counter: int,
    epoch: int,
    nonce: bytes,
    transcript_hash: bytes,
) -> bytes:
    _identity(device_id, session_id)
    _uint64("counter", counter)
    _uint64("epoch", epoch)
    _bytes("nonce", nonce, _NONCE_LEN)
    _bytes("transcript_hash", transcript_hash, _HASH_LEN)
    return b"".join(
        _field(part)
        for part in (
            device_id.encode("utf-8"),
            session_id.encode("utf-8"),
            counter.to_bytes(8, "big"),
            epoch.to_bytes(8, "big"),
            nonce,
            transcript_hash,
        )
    )


def _tag(key: bytes, label: bytes, context: bytes, extra: bytes = b"") -> bytes:
    _bytes("authentication key", key)
    return hmac.new(key, label + context + _field(extra), hashlib.sha256).digest()


@dataclass(frozen=True)
class ServerRekeyRequest:
    device_id: str
    session_id: str
    epoch: int
    counter: int
    nonce: bytes
    transcript_hash: bytes
    authenticator: bytes


@dataclass(frozen=True)
class ServerRekeyResponse:
    device_id: str
    session_id: str
    epoch: int
    counter: int
    nonce: bytes
    transcript_hash: bytes
    response_digest: bytes
    authenticator: bytes


@dataclass(frozen=True)
class ServerRekeyConfirm:
    device_id: str
    session_id: str
    epoch: int
    counter: int
    nonce: bytes
    response_digest: bytes
    authenticator: bytes


@dataclass(frozen=True)
class ServerRekeyConfirmAck:
    device_id: str
    session_id: str
    epoch: int
    counter: int
    nonce: bytes
    response_digest: bytes
    authenticator: bytes


@dataclass
class _PendingRekey:
    request: ServerRekeyRequest
    response: ServerRekeyResponse
    new_shared_secret: bytes
    new_authentication_key: bytes
    confirmation_key: bytes


@dataclass
class _RekeyRecord:
    session_id: str
    transcript_hash: bytes
    authentication_key: bytes
    bootstrap_seed: bytes
    last_counter: int
    last_epoch: int
    pending: Optional[_PendingRekey] = None
    last_ack: Optional[ServerRekeyConfirmAck] = None
    last_confirm: Optional[ServerRekeyConfirm] = None


class ServerRekeyManager:
    """Authenticate PREPARE/CONFIRM and commit root replacement on CONFIRM."""

    def __init__(self) -> None:
        self._records: Dict[str, _RekeyRecord] = {}
        self._seen_nonces: Dict[str, set] = {}

    def register_device(
        self,
        *,
        device_id: str,
        session_id: str,
        authentication_key: bytes,
        bootstrap_seed: bytes,
        transcript_hash: bytes,
        initial_counter: int = 0,
        initial_epoch: int = 0,
    ) -> None:
        _identity(device_id, session_id)
        _bytes("authentication_key", authentication_key)
        _bytes("bootstrap_seed", bootstrap_seed)
        _bytes("transcript_hash", transcript_hash, _HASH_LEN)
        _uint64("initial_counter", initial_counter)
        _uint64("initial_epoch", initial_epoch)

        if device_id in self._records:
            raise ValueError("device is already registered")

        self._records[device_id] = _RekeyRecord(
            session_id=session_id,
            transcript_hash=transcript_hash,
            authentication_key=authentication_key,
            bootstrap_seed=bootstrap_seed,
            last_counter=initial_counter,
            last_epoch=initial_epoch,
        )
        self._seen_nonces[device_id] = set()

    def process_request(
        self,
        request: ServerRekeyRequest,
    ) -> ServerRekeyResponse:
        """Authenticate PREPARE and create or replay its pending RESPONSE."""
        if not isinstance(request, ServerRekeyRequest):
            raise TypeError("request must be a ServerRekeyRequest")

        record = self._records.get(request.device_id)
        if record is None:
            raise ValueError("unregistered rekey requester")
        if request.session_id != record.session_id:
            raise ValueError("rekey session mismatch")

        context = _context(
            device_id=request.device_id,
            session_id=request.session_id,
            counter=request.counter,
            epoch=request.epoch,
            nonce=request.nonce,
            transcript_hash=request.transcript_hash,
        )
        if not hmac.compare_digest(
            request.transcript_hash, record.transcript_hash
        ):
            raise ValueError("rekey transcript mismatch")

        expected = _tag(record.authentication_key, _LABEL_PREPARE, context)
        if not isinstance(request.authenticator, bytes) or not hmac.compare_digest(
            expected, request.authenticator
        ):
            raise ValueError("rekey PREPARE authentication failed")

        pending = record.pending
        if pending is not None:
            if pending.request == request:
                return pending.response
            raise ValueError("another rekey transaction is pending")

        if request.counter <= record.last_counter:
            raise ValueError("rekey counter is stale")
        if request.epoch < record.last_epoch:
            raise ValueError("rekey epoch moved backwards")
        if request.nonce in self._seen_nonces[request.device_id]:
            raise ValueError("replayed rekey nonce")

        material = derive_rekey_material(
            record.bootstrap_seed,
            transaction_nonce=request.nonce,
            rekey_counter=request.counter,
            device_id=request.device_id,
            session_id=request.session_id,
            transcript_hash=record.transcript_hash,
        )
        response_digest = hashlib.sha256(
            b"EA-IOT-v1/ROOT-REKEY/RESPONSE-DIGEST/"
            + context
            + material["new_shared_secret"]
            + material["new_authentication_key"]
        ).digest()
        response = ServerRekeyResponse(
            device_id=request.device_id,
            session_id=request.session_id,
            epoch=request.epoch,
            counter=request.counter,
            nonce=request.nonce,
            transcript_hash=record.transcript_hash,
            response_digest=response_digest,
            authenticator=_tag(
                record.authentication_key,
                _LABEL_RESPONSE,
                context,
                response_digest,
            ),
        )

        record.pending = _PendingRekey(
            request=request,
            response=response,
            new_shared_secret=material["new_shared_secret"],
            new_authentication_key=material["new_authentication_key"],
            confirmation_key=material["confirmation_key"],
        )
        return response

    def process_confirm(
        self,
        confirm: ServerRekeyConfirm,
    ) -> ServerRekeyConfirmAck:
        """Commit the pending root only after a valid transaction CONFIRM."""
        if not isinstance(confirm, ServerRekeyConfirm):
            raise TypeError("confirm must be a ServerRekeyConfirm")

        record = self._records.get(confirm.device_id)
        if record is None:
            raise ValueError("unregistered rekey confirmer")
        if confirm.session_id != record.session_id:
            raise ValueError("rekey confirmation session mismatch")

        pending = record.pending
        if pending is None:
            # A committed transaction may be acknowledged again if the
            # exact same CONFIRM is retransmitted after its ACK was lost.
            if (
                record.last_ack is not None
                and record.last_confirm is not None
                and confirm == record.last_confirm
            ):
                return record.last_ack
            raise ValueError("there is no pending rekey transaction")

        request = pending.request
        response = pending.response
        if (
            confirm.epoch != request.epoch
            or confirm.counter != request.counter
            or not hmac.compare_digest(confirm.nonce, request.nonce)
            or not hmac.compare_digest(
                confirm.response_digest, response.response_digest
            )
        ):
            raise ValueError("rekey confirmation context mismatch")

        context = _context(
            device_id=request.device_id,
            session_id=request.session_id,
            counter=request.counter,
            epoch=request.epoch,
            nonce=request.nonce,
            transcript_hash=request.transcript_hash,
        )
        expected = _tag(
            pending.confirmation_key,
            _LABEL_CONFIRM,
            context,
            response.response_digest,
        )
        if not isinstance(confirm.authenticator, bytes) or not hmac.compare_digest(
            expected, confirm.authenticator
        ):
            raise ValueError("rekey confirmation authentication failed")

        ack = ServerRekeyConfirmAck(
            device_id=request.device_id,
            session_id=request.session_id,
            epoch=request.epoch,
            counter=request.counter,
            nonce=request.nonce,
            response_digest=response.response_digest,
            authenticator=_tag(
                pending.new_authentication_key,
                _LABEL_CONFIRM_ACK,
                context,
                response.response_digest,
            ),
        )

        # Commit only after CONFIRM authentication and ACK construction.
        record.bootstrap_seed = pending.new_shared_secret
        record.authentication_key = pending.new_authentication_key
        record.last_counter = request.counter
        record.last_epoch = request.epoch
        self._seen_nonces[confirm.device_id].add(request.nonce)
        record.pending = None
        record.last_ack = ack
        record.last_confirm = confirm
        return ack

    def current_root(self, device_id: str) -> bytes:
        """Return the registered root for controlled integration/testing."""
        record = self._records.get(device_id)
        if record is None:
            raise ValueError("device is not registered")
        return record.bootstrap_seed

    def current_authentication_key(self, device_id: str) -> bytes:
        """Return the registered authentication key for integration/testing."""
        record = self._records.get(device_id)
        if record is None:
            raise ValueError("device is not registered")
        return record.authentication_key

    def last_counter(self, device_id: str) -> int:
        record = self._records.get(device_id)
        if record is None:
            raise ValueError("device is not registered")
        return record.last_counter
