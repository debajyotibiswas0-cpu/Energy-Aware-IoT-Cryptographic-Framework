"""Authenticated IV-G observation freshness wire protocol.

This module implements message encoding and authentication only.
Challenge issuance, expiry, consumption and runtime admission are
owned by the active server connection handler.
"""

import hashlib
import hmac
import struct

from dataclasses import dataclass


VERSION = 1

REQUEST_MAGIC = b"IVFQ"
RESPONSE_MAGIC = b"IVFS"
MISMATCH_MAGIC = b"IVFM"

REQUEST_DOMAIN = b"IV-G/FRESHNESS/REQUEST/v1"
RESPONSE_DOMAIN = b"IV-G/FRESHNESS/RESPONSE/v1"
MISMATCH_DOMAIN = b"IV-G/FRESHNESS/EPOCH-MISMATCH/v1"

NONCE_SIZE = 16
CHALLENGE_SIZE = 16
TAG_SIZE = 32

REQUEST_SIZE = 61
RESPONSE_SIZE = 77
MISMATCH_SIZE = 69

REQUEST_PREFIX_SIZE = 29
RESPONSE_PREFIX_SIZE = 45
MISMATCH_PREFIX_SIZE = 37

MAX_DEVICE_ID_LENGTH = 64
MAX_EPOCH = (1 << 64) - 1


@dataclass(frozen=True)
class FreshnessRequest:
    device_id: str
    t_sess: bytes
    nonce: bytes
    epoch: int


def _validate_context(
    k_sync,
    device_id,
    t_sess,
):
    if not isinstance(k_sync, bytes) or len(k_sync) != 32:
        raise ValueError("Invalid freshness authentication key")

    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
    ):
        raise ValueError("Invalid freshness device identity")

    identity = device_id.encode("utf-8")

    if not 1 <= len(identity) <= MAX_DEVICE_ID_LENGTH:
        raise ValueError("Invalid freshness identity length")

    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("Invalid freshness session binding")

    return identity


def _validate_epoch(epoch):
    if type(epoch) is not int or not 0 <= epoch < MAX_EPOCH:
        raise ValueError("Invalid freshness cryptographic epoch")


def _make_tag(
    k_sync,
    domain,
    identity,
    t_sess,
    prefix,
):
    material = (
        domain
        + bytes([len(identity)])
        + identity
        + t_sess
        + prefix
    )

    return hmac.new(
        k_sync,
        material,
        hashlib.sha256,
    ).digest()


def parse_freshness_request(
    packet,
    *,
    k_sync,
    expected_device_id,
    expected_t_sess,
    expected_epoch,
    allow_behind_epoch=False,
):
    """Authenticate IVFQ and enforce the selected epoch policy.

    Strict equality remains the default.

    Explicit behind-epoch admission permits only an
    authenticated device epoch below the committed server
    epoch. It does not authorize ordinary freshness
    challenges or cryptographic recovery.
    """

    if type(allow_behind_epoch) is not bool:
        raise ValueError("Invalid freshness epoch policy")

    identity = _validate_context(
        k_sync,
        expected_device_id,
        expected_t_sess,
    )

    _validate_epoch(expected_epoch)

    if not isinstance(packet, bytes) or len(packet) != REQUEST_SIZE:
        raise ValueError("Invalid IVFQ request length")

    if packet[:4] != REQUEST_MAGIC or packet[4] != VERSION:
        raise ValueError("Invalid IVFQ header")

    prefix = packet[:REQUEST_PREFIX_SIZE]
    received_tag = packet[REQUEST_PREFIX_SIZE:]

    expected_tag = _make_tag(
        k_sync,
        REQUEST_DOMAIN,
        identity,
        expected_t_sess,
        prefix,
    )

    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("IVFQ authentication failed")

    nonce = packet[5:21]
    epoch = struct.unpack(">Q", packet[21:29])[0]

    _validate_epoch(epoch)

    if epoch > expected_epoch:
        raise ValueError(
            "Authenticated IVFQ device epoch is ahead "
            "of the committed server epoch"
        )

    if epoch != expected_epoch and not allow_behind_epoch:
        raise ValueError("IVFQ cryptographic epoch mismatch")

    return FreshnessRequest(
        device_id=expected_device_id,
        t_sess=expected_t_sess,
        nonce=nonce,
        epoch=epoch,
    )


def build_freshness_response(
    *,
    k_sync,
    request,
    challenge,
):
    """Encode an authenticated IVFS response for an IVFQ context."""

    if not isinstance(request, FreshnessRequest):
        raise ValueError("Invalid authenticated freshness context")

    identity = _validate_context(
        k_sync,
        request.device_id,
        request.t_sess,
    )

    _validate_epoch(request.epoch)

    if (
        not isinstance(request.nonce, bytes)
        or len(request.nonce) != NONCE_SIZE
    ):
        raise ValueError("Invalid freshness request nonce")

    if (
        not isinstance(challenge, bytes)
        or len(challenge) != CHALLENGE_SIZE
    ):
        raise ValueError("Invalid server freshness challenge")

    prefix = (
        RESPONSE_MAGIC
        + bytes([VERSION])
        + request.nonce
        + challenge
        + struct.pack(">Q", request.epoch)
    )

    tag = _make_tag(
        k_sync,
        RESPONSE_DOMAIN,
        identity,
        request.t_sess,
        prefix,
    )

    return prefix + tag



def build_freshness_mismatch_response(
    *,
    k_sync,
    request,
    server_epoch,
):
    """Encode an independently authenticated IVFM indication.

    The caller must supply an authenticated IVFQ request
    and the actual committed server epoch.

    IVFM is a synchronization indication only. It does
    not issue a freshness challenge, reserve recovery
    work, authorize partial rekey or change operational
    cryptographic state.
    """

    if not isinstance(request, FreshnessRequest):
        raise ValueError(
            "Invalid authenticated freshness context"
        )

    identity = _validate_context(
        k_sync,
        request.device_id,
        request.t_sess,
    )

    _validate_epoch(request.epoch)
    _validate_epoch(server_epoch)

    if server_epoch <= request.epoch:
        raise ValueError(
            "IVFM requires a strictly greater server epoch"
        )

    if (
        not isinstance(request.nonce, bytes)
        or len(request.nonce) != NONCE_SIZE
    ):
        raise ValueError(
            "Invalid authenticated freshness request nonce"
        )

    prefix = (
        MISMATCH_MAGIC
        + bytes([VERSION])
        + request.nonce
        + struct.pack(
            ">QQ",
            request.epoch,
            server_epoch,
        )
    )

    if len(prefix) != MISMATCH_PREFIX_SIZE:
        raise RuntimeError(
            "Invalid IVFM prefix construction"
        )

    tag = _make_tag(
        k_sync,
        MISMATCH_DOMAIN,
        identity,
        request.t_sess,
        prefix,
    )

    wire = prefix + tag

    if len(wire) != MISMATCH_SIZE:
        raise RuntimeError(
            "Invalid IVFM wire construction"
        )

    return wire
