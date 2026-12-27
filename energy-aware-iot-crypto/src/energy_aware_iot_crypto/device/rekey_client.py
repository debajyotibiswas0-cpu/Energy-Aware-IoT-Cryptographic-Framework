"""Device-side authenticated root-rekey transaction.

The client derives replacement material locally. It never receives a root
secret over the protocol. A transaction remains pending until CONFIRM_ACK
has been authenticated, allowing CONFIRM to be retransmitted after loss.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional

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
class RekeyRequest:
    device_id: str
    session_id: str
    epoch: int
    request_counter: int
    nonce: bytes
    transcript_hash: bytes
    authenticator: bytes


@dataclass(frozen=True)
class RekeyResponse:
    device_id: str
    session_id: str
    epoch: int
    request_counter: int
    nonce: bytes
    transcript_hash: bytes
    response_digest: bytes
    authenticator: bytes


@dataclass(frozen=True)
class RekeyConfirm:
    device_id: str
    session_id: str
    epoch: int
    request_counter: int
    nonce: bytes
    response_digest: bytes
    authenticator: bytes


@dataclass(frozen=True)
class RekeyConfirmAck:
    device_id: str
    session_id: str
    epoch: int
    request_counter: int
    nonce: bytes
    response_digest: bytes
    authenticator: bytes


@dataclass
class _PendingTransaction:
    request: RekeyRequest
    response: Optional[RekeyResponse] = None
    new_shared_secret: Optional[bytes] = None
    new_authentication_key: Optional[bytes] = None
    confirmation_key: Optional[bytes] = None
    confirm: Optional[RekeyConfirm] = None


class RekeyClient:
    """Create and authenticate the device side of a four-message rekey."""

    def __init__(
        self,
        *,
        device_id: str,
        session_id: str,
        bootstrap_seed: bytes,
        authentication_key: bytes,
        transcript_hash: bytes,
        initial_counter: int = 0,
    ) -> None:
        _identity(device_id, session_id)
        _bytes("bootstrap_seed", bootstrap_seed)
        _bytes("authentication_key", authentication_key)
        _bytes("transcript_hash", transcript_hash, _HASH_LEN)
        _uint64("initial_counter", initial_counter)

        self._device_id = device_id
        self._session_id = session_id
        self._bootstrap_seed = bootstrap_seed
        self._authentication_key = authentication_key
        self._transcript_hash = transcript_hash
        self._counter = initial_counter
        self._pending: Optional[_PendingTransaction] = None

    @property
    def bootstrap_seed(self) -> bytes:
        return self._bootstrap_seed

    @property
    def authentication_key(self) -> bytes:
        return self._authentication_key

    @property
    def request_counter(self) -> int:
        return self._counter

    @property
    def pending_request(self) -> Optional[RekeyRequest]:
        return None if self._pending is None else self._pending.request

    @property
    def pending_response(self) -> Optional[RekeyResponse]:
        return None if self._pending is None else self._pending.response

    @property
    def pending_shared_secret(self) -> Optional[bytes]:
        if self._pending is None:
            return None
        return self._pending.new_shared_secret

    def create_request(self, *, epoch: int, nonce: bytes) -> RekeyRequest:
        _uint64("epoch", epoch)
        _bytes("nonce", nonce, _NONCE_LEN)
        if self._pending is not None:
            raise RuntimeError("a rekey transaction is already pending")
        if self._counter == _MAX_UINT64:
            raise OverflowError("rekey counter exhausted")

        counter = self._counter + 1
        context = _context(
            device_id=self._device_id,
            session_id=self._session_id,
            counter=counter,
            epoch=epoch,
            nonce=nonce,
            transcript_hash=self._transcript_hash,
        )
        request = RekeyRequest(
            device_id=self._device_id,
            session_id=self._session_id,
            epoch=epoch,
            request_counter=counter,
            nonce=nonce,
            transcript_hash=self._transcript_hash,
            authenticator=_tag(
                self._authentication_key, _LABEL_PREPARE, context
            ),
        )
        self._counter = counter
        self._pending = _PendingTransaction(request=request)
        return request

    def accept_response(self, response: RekeyResponse) -> None:
        pending = self._pending
        if pending is None:
            raise RuntimeError("there is no pending rekey transaction")
        if not isinstance(response, RekeyResponse):
            raise TypeError("response must be a RekeyResponse")

        request = pending.request
        if (
            response.device_id != request.device_id
            or response.session_id != request.session_id
            or response.epoch != request.epoch
            or response.request_counter != request.request_counter
            or not hmac.compare_digest(response.nonce, request.nonce)
            or not hmac.compare_digest(
                response.transcript_hash, request.transcript_hash
            )
        ):
            raise ValueError("rekey response context mismatch")

        context = _context(
            device_id=response.device_id,
            session_id=response.session_id,
            counter=response.request_counter,
            epoch=response.epoch,
            nonce=response.nonce,
            transcript_hash=response.transcript_hash,
        )
        expected = _tag(
            self._authentication_key,
            _LABEL_RESPONSE,
            context,
            response.response_digest,
        )
        if not hmac.compare_digest(expected, response.authenticator):
            raise ValueError("rekey response authentication failed")

        material = derive_rekey_material(
            self._bootstrap_seed,
            transaction_nonce=request.nonce,
            rekey_counter=request.request_counter,
            device_id=self._device_id,
            session_id=self._session_id,
            transcript_hash=self._transcript_hash,
        )
        expected_digest = hashlib.sha256(
            b"EA-IOT-v1/ROOT-REKEY/RESPONSE-DIGEST/"
            + context
            + material["new_shared_secret"]
            + material["new_authentication_key"]
        ).digest()
        if not hmac.compare_digest(expected_digest, response.response_digest):
            raise ValueError("rekey response digest mismatch")

        pending.response = response
        pending.new_shared_secret = material["new_shared_secret"]
        pending.new_authentication_key = material["new_authentication_key"]
        pending.confirmation_key = material["confirmation_key"]

    def create_confirm(self) -> RekeyConfirm:
        pending = self._pending
        if pending is None or pending.response is None:
            raise RuntimeError("an authenticated rekey response is required")
        if pending.confirm is not None:
            return pending.confirm

        request = pending.request
        response = pending.response
        context = _context(
            device_id=request.device_id,
            session_id=request.session_id,
            counter=request.request_counter,
            epoch=request.epoch,
            nonce=request.nonce,
            transcript_hash=request.transcript_hash,
        )
        assert pending.confirmation_key is not None
        confirm = RekeyConfirm(
            device_id=request.device_id,
            session_id=request.session_id,
            epoch=request.epoch,
            request_counter=request.request_counter,
            nonce=request.nonce,
            response_digest=response.response_digest,
            authenticator=_tag(
                pending.confirmation_key,
                _LABEL_CONFIRM,
                context,
                response.response_digest,
            ),
        )
        pending.confirm = confirm
        return confirm

    def accept_confirm_ack(self, ack: RekeyConfirmAck) -> None:
        pending = self._pending
        if pending is None or pending.response is None or pending.confirm is None:
            raise RuntimeError("there is no confirmed rekey transaction")
        if not isinstance(ack, RekeyConfirmAck):
            raise TypeError("ack must be a RekeyConfirmAck")

        request = pending.request
        response = pending.response
        if (
            ack.device_id != request.device_id
            or ack.session_id != request.session_id
            or ack.epoch != request.epoch
            or ack.request_counter != request.request_counter
            or not hmac.compare_digest(ack.nonce, request.nonce)
            or not hmac.compare_digest(
                ack.response_digest, response.response_digest
            )
        ):
            raise ValueError("rekey confirmation acknowledgement context mismatch")

        context = _context(
            device_id=request.device_id,
            session_id=request.session_id,
            counter=request.request_counter,
            epoch=request.epoch,
            nonce=request.nonce,
            transcript_hash=request.transcript_hash,
        )
        assert pending.new_authentication_key is not None
        expected = _tag(
            pending.new_authentication_key,
            _LABEL_CONFIRM_ACK,
            context,
            response.response_digest,
        )
        if not hmac.compare_digest(expected, ack.authenticator):
            raise ValueError("rekey confirmation acknowledgement authentication failed")

        # Install replacement root only after the server's authenticated ACK.
        assert pending.new_shared_secret is not None
        self._bootstrap_seed = pending.new_shared_secret
        self._authentication_key = pending.new_authentication_key
        self._pending = None
