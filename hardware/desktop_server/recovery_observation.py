"""Authenticated recovery observations for manuscript IV-G.

Independent of operational AEAD synchronization.

This module owns wire encoding and authentication.
The connection handler owns challenge freshness, single-use
consumption, synchronization classification and policy admission.
"""

import hashlib
import hmac
import struct

from dataclasses import dataclass


VERSION = 1

REQUEST_MAGIC = b"IVRQ"
RESPONSE_MAGIC = b"IVRS"
OBSERVATION_MAGIC = b"IVRO"

REQUEST_DOMAIN = (
    b"IV-G/RECOVERY-FRESHNESS/REQUEST/v1"
)

RESPONSE_DOMAIN = (
    b"IV-G/RECOVERY-FRESHNESS/RESPONSE/v1"
)

OBSERVATION_DOMAIN = (
    b"IV-G/RECOVERY-FRESHNESS/OBSERVATION/v1"
)

NONCE_SIZE = 16
CHALLENGE_SIZE = 16
TAG_SIZE = 32

REQUEST_SIZE = 61
RESPONSE_SIZE = 85
OBSERVATION_SIZE = 101

REQUEST_PREFIX_SIZE = 29
RESPONSE_PREFIX_SIZE = 53
OBSERVATION_PREFIX_SIZE = 69

MAX_DEVICE_ID_LENGTH = 64
MAX_EPOCH = (1 << 64) - 1

ENERGY_SCALE = 1_000_000
TRAFFIC_SCALE = 1_000

MAX_ENERGY_AGE_US = 100_000
TRAFFIC_WINDOW_US = 1_000_000


@dataclass(frozen=True)
class RecoveryObservationRequest:
    device_id: str
    t_sess: bytes
    nonce: bytes
    device_epoch: int


@dataclass(frozen=True)
class RecoveryObservation:
    device_id: str
    t_sess: bytes
    nonce: bytes
    challenge: bytes
    device_epoch: int
    server_epoch: int
    energy: float
    offered_traffic_pps: float
    energy_age_us: int
    traffic_age_us: int


def _validate_context(
    k_sync,
    device_id,
    t_sess,
):
    if (
        not isinstance(k_sync, bytes)
        or len(k_sync) != 32
    ):
        raise ValueError(
            "Invalid recovery authentication key"
        )

    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
    ):
        raise ValueError(
            "Invalid recovery observation identity"
        )

    identity = device_id.encode("utf-8")

    if not 1 <= len(identity) <= MAX_DEVICE_ID_LENGTH:
        raise ValueError(
            "Invalid recovery observation identity length"
        )

    if (
        not isinstance(t_sess, bytes)
        or len(t_sess) != 32
    ):
        raise ValueError(
            "Invalid recovery observation session binding"
        )

    return identity


def _validate_epoch(epoch):
    if (
        type(epoch) is not int
        or not 0 <= epoch < MAX_EPOCH
    ):
        raise ValueError(
            "Invalid recovery observation epoch"
        )


def _validate_nonce(nonce):
    if (
        not isinstance(nonce, bytes)
        or len(nonce) != NONCE_SIZE
    ):
        raise ValueError(
            "Invalid recovery observation nonce"
        )


def _validate_challenge(challenge):
    if (
        not isinstance(challenge, bytes)
        or len(challenge) != CHALLENGE_SIZE
    ):
        raise ValueError(
            "Invalid recovery observation challenge"
        )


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


def _verify_packet(
    packet,
    *,
    k_sync,
    identity,
    t_sess,
    magic,
    domain,
    expected_size,
    prefix_size,
):
    if (
        not isinstance(packet, bytes)
        or len(packet) != expected_size
    ):
        raise ValueError(
            "Invalid recovery observation message length"
        )

    if (
        packet[:4] != magic
        or packet[4] != VERSION
    ):
        raise ValueError(
            "Invalid recovery observation message header"
        )

    prefix = packet[:prefix_size]

    expected_tag = _make_tag(
        k_sync,
        domain,
        identity,
        t_sess,
        prefix,
    )

    if not hmac.compare_digest(
        packet[prefix_size:],
        expected_tag,
    ):
        raise ValueError(
            "Recovery observation authentication failed"
        )

    return prefix


def parse_recovery_observation_request(
    packet,
    *,
    k_sync,
    expected_device_id,
    expected_t_sess,
    server_epoch,
):
    """Authenticate IVRQ without requiring epoch equality."""

    identity = _validate_context(
        k_sync,
        expected_device_id,
        expected_t_sess,
    )

    _validate_epoch(server_epoch)

    prefix = _verify_packet(
        packet,
        k_sync=k_sync,
        identity=identity,
        t_sess=expected_t_sess,
        magic=REQUEST_MAGIC,
        domain=REQUEST_DOMAIN,
        expected_size=REQUEST_SIZE,
        prefix_size=REQUEST_PREFIX_SIZE,
    )

    nonce = prefix[5:21]

    device_epoch = struct.unpack(
        ">Q",
        prefix[21:29],
    )[0]

    _validate_nonce(nonce)
    _validate_epoch(device_epoch)

    if device_epoch > server_epoch:
        raise ValueError(
            "Recovery request would require backward "
            "server synchronization"
        )

    return RecoveryObservationRequest(
        device_id=expected_device_id,
        t_sess=expected_t_sess,
        nonce=nonce,
        device_epoch=device_epoch,
    )


def build_recovery_observation_response(
    *,
    k_sync,
    request,
    challenge,
    server_epoch,
):
    """Build an IVRS challenge bound to both epochs."""

    if not isinstance(
        request,
        RecoveryObservationRequest,
    ):
        raise TypeError(
            "Invalid recovery observation request context"
        )

    identity = _validate_context(
        k_sync,
        request.device_id,
        request.t_sess,
    )

    _validate_nonce(request.nonce)
    _validate_challenge(challenge)
    _validate_epoch(request.device_epoch)
    _validate_epoch(server_epoch)

    if server_epoch < request.device_epoch:
        raise ValueError(
            "Backward recovery synchronization rejected"
        )

    prefix = (
        RESPONSE_MAGIC
        + bytes([VERSION])
        + request.nonce
        + challenge
        + struct.pack(
            ">QQ",
            request.device_epoch,
            server_epoch,
        )
    )

    return prefix + _make_tag(
        k_sync,
        RESPONSE_DOMAIN,
        identity,
        request.t_sess,
        prefix,
    )


def parse_recovery_observation(
    packet,
    *,
    k_sync,
    request,
    expected_challenge,
    expected_server_epoch,
):
    """Authenticate IVRO and verify its complete context."""

    if not isinstance(
        request,
        RecoveryObservationRequest,
    ):
        raise TypeError(
            "Invalid recovery observation request context"
        )

    identity = _validate_context(
        k_sync,
        request.device_id,
        request.t_sess,
    )

    _validate_nonce(request.nonce)
    _validate_challenge(expected_challenge)
    _validate_epoch(request.device_epoch)
    _validate_epoch(expected_server_epoch)

    if expected_server_epoch < request.device_epoch:
        raise ValueError(
            "Invalid recovery observation epoch ordering"
        )

    prefix = _verify_packet(
        packet,
        k_sync=k_sync,
        identity=identity,
        t_sess=request.t_sess,
        magic=OBSERVATION_MAGIC,
        domain=OBSERVATION_DOMAIN,
        expected_size=OBSERVATION_SIZE,
        prefix_size=OBSERVATION_PREFIX_SIZE,
    )

    nonce = prefix[5:21]
    challenge = prefix[21:37]

    if not hmac.compare_digest(
        nonce,
        request.nonce,
    ):
        raise ValueError(
            "Recovery observation nonce mismatch"
        )

    if not hmac.compare_digest(
        challenge,
        expected_challenge,
    ):
        raise ValueError(
            "Recovery observation challenge mismatch"
        )

    (
        device_epoch,
        server_epoch,
        energy_scaled,
        traffic_scaled,
        energy_age_us,
        traffic_age_us,
    ) = struct.unpack(
        ">QQIIII",
        prefix[37:69],
    )

    if (
        device_epoch != request.device_epoch
        or server_epoch != expected_server_epoch
    ):
        raise ValueError(
            "Recovery observation epoch context mismatch"
        )

    if energy_scaled > ENERGY_SCALE:
        raise ValueError(
            "Recovery energy outside normalized bounds"
        )

    if energy_age_us > MAX_ENERGY_AGE_US:
        raise ValueError(
            "Recovery energy measurement is stale"
        )

    if traffic_age_us >= TRAFFIC_WINDOW_US:
        raise ValueError(
            "Recovery traffic measurement is stale"
        )

    return RecoveryObservation(
        device_id=request.device_id,
        t_sess=request.t_sess,
        nonce=nonce,
        challenge=challenge,
        device_epoch=device_epoch,
        server_epoch=server_epoch,
        energy=energy_scaled / ENERGY_SCALE,
        offered_traffic_pps=(
            traffic_scaled / TRAFFIC_SCALE
        ),
        energy_age_us=energy_age_us,
        traffic_age_us=traffic_age_us,
    )
