"""Manuscript IV-A authenticated X25519 session establishment."""

import hashlib
import hmac
import json
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from iv_a_registration import (
    derive_registration_nonce,
    build_registration_aad,
    registration_encrypt,
    registration_decrypt,
)
from iv_a_registration_server import (
    CENTER_ID,
    derive_master_subkeys,
    get_center_session_counter,
    get_session_cache_state,
    get_pending_session_state,
    store_pending_session_state,
    clear_pending_session_state,
)
from iv_a_session_transcript import session_transcript_hash
from session_manager import (
    generate_ephemeral_keypair,
    compute_shared_secret,
    derive_bootstrap_seed,
    derive_session_binding_token,
    serialize_ephemeral_private_key,
    restore_ephemeral_private_key,
)

NONCE_SIZE = 12
PUBLIC_KEY_SIZE = 32
TAG_SIZE = 16
MAX_COUNTER = 9007199254740991


def _decode_hex(value, name, expected_length=None):
    if (
        not isinstance(value, str)
        or not value.isascii()
        or len(value) % 2 != 0
        or any(character not in "0123456789abcdefABCDEF"
               for character in value)
    ):
        raise ValueError(f"{name} must be strict hexadecimal text")

    result = bytes.fromhex(value)

    if expected_length is not None and len(result) != expected_length:
        raise ValueError(f"Invalid {name} length")

    return result


def _validate_counter(value, name):
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 1 <= value <= MAX_COUNTER
    ):
        raise ValueError(f"Invalid {name}")
    return value


def _encode_request_plaintext(device_id, counter, nonce, public_key):
    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
    ):
        raise ValueError("Invalid device identity")

    identity = device_id.encode("utf-8")
    _validate_counter(counter, "device session counter")

    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(nonce, bytes)
        or not isinstance(public_key, bytes)
        or len(nonce) != NONCE_SIZE
        or len(public_key) != PUBLIC_KEY_SIZE
    ):
        raise ValueError("Invalid M_req nonce or public key")

    return (
        bytes((len(identity),))
        + identity
        + struct.pack(">Q", counter)
        + nonce
        + public_key
    )


def _decode_request_plaintext(plaintext):
    if not isinstance(plaintext, bytes) or len(plaintext) < 1:
        raise ValueError("Malformed M_req plaintext")

    identity_length = plaintext[0]
    expected = 1 + identity_length + 8 + NONCE_SIZE + PUBLIC_KEY_SIZE
    if not 1 <= identity_length <= 64 or len(plaintext) != expected:
        raise ValueError("Invalid M_req plaintext length")

    offset = 1
    try:
        device_id = plaintext[offset:offset + identity_length].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid M_req identity") from exc

    if not device_id or "\x00" in device_id:
        raise ValueError("Invalid M_req identity")

    offset += identity_length

    counter = struct.unpack(">Q", plaintext[offset:offset + 8])[0]
    _validate_counter(counter, "authenticated device session counter")
    offset += 8
    nonce = plaintext[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    public_key = plaintext[offset:offset + PUBLIC_KEY_SIZE]

    return device_id, counter, nonce, public_key


def _encode_response_plaintext(device_nonce, center_counter,
                               center_nonce, center_public_key):
    _validate_counter(center_counter, "center session counter")

    if (
        not isinstance(device_nonce, bytes)
        or not isinstance(center_nonce, bytes)
        or not isinstance(center_public_key, bytes)
        or len(device_nonce) != NONCE_SIZE
        or len(center_nonce) != NONCE_SIZE
        or len(center_public_key) != PUBLIC_KEY_SIZE
    ):
        raise ValueError("Invalid M_res fields")

    return (
        device_nonce
        + struct.pack(">Q", center_counter)
        + center_nonce
        + center_public_key
    )



def _session_cache_key(master_key, device_id):
    """Derive a cache-protection key independent of protocol traffic keys."""
    identity = device_id.encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=identity + b"SESSION-CACHE",
    ).derive(master_key)


def _session_cache_aad(device_id, counter):
    identity = device_id.encode("utf-8")
    return (
        b"IV-A-SESSION-CACHE-v1"
        + bytes((len(identity),))
        + identity
        + struct.pack(">Q", counter)
    )


def _pending_session_aad(device_id, counter):
    identity = device_id.encode("utf-8")
    return (
        b"IV-A-SESSION-PENDING-v1"
        + bytes((len(identity),))
        + identity
        + struct.pack(">Q", counter)
    )


def _request_fingerprint(device_id, counter, nonce, ciphertext):
    return hashlib.sha256(
        device_id.encode("utf-8")
        + b"\x00"
        + struct.pack(">Q", counter)
        + nonce
        + struct.pack(">I", len(ciphertext))
        + ciphertext
    ).hexdigest()


def _restore_cached_result(
    cache, cache_key, keys, device_id,
    device_counter, center_counter, supplied_nonce
):
    if not isinstance(cache, dict):
        raise ValueError("Invalid persisted session cache")

    cache_nonce = _decode_hex(
        cache.get("nonce"), "session cache nonce", NONCE_SIZE
    )
    cache_ciphertext = _decode_hex(
        cache.get("ciphertext"), "session cache ciphertext"
    )

    if len(cache_ciphertext) <= TAG_SIZE:
        raise ValueError("Persisted session cache ciphertext is too short")

    plaintext = ChaCha20Poly1305(cache_key).decrypt(
        cache_nonce,
        cache_ciphertext,
        _session_cache_aad(device_id, center_counter),
    )

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Malformed persisted session cache payload") from exc

    if not isinstance(payload, dict):
        raise ValueError("Persisted session cache payload must be an object")

    legacy_fields = {
        "message",
        "transcript_hash",
        "bootstrap_seed",
        "session_binding_token",
    }
    expected_fields = legacy_fields | {"shared_secret_z"}

    if set(payload) == legacy_fields:
        raise ValueError(
            "Legacy session cache lacks encrypted X25519 shared secret Z; "
            "a new authenticated session is required"
        )
    if set(payload) != expected_fields:
        raise ValueError("Unexpected persisted session cache fields")

    response = payload["message"]
    if not isinstance(response, dict):
        raise ValueError("Invalid cached M_res message")

    if set(response) != {
        "type",
        "device_id",
        "device_counter",
        "center_counter",
        "nonce",
        "ciphertext",
    }:
        raise ValueError("Unexpected cached M_res fields")

    if (
        response.get("type") != "M_res"
        or response.get("device_id") != device_id
    ):
        raise ValueError("Persisted M_res identity or type mismatch")

    _validate_counter(response.get("device_counter"), "cached device counter")
    _validate_counter(response.get("center_counter"), "cached center counter")

    if (
        response["device_counter"] != device_counter
        or response["center_counter"] != center_counter
    ):
        raise ValueError("Persisted M_res counter mismatch")

    response_nonce = _decode_hex(
        response.get("nonce"), "cached M_res nonce", NONCE_SIZE
    )
    response_ciphertext = _decode_hex(
        response.get("ciphertext"), "cached M_res ciphertext"
    )

    # M_res plaintext is exactly 64 bytes; ChaCha20-Poly1305 adds a 16-byte tag.
    if len(response_ciphertext) != 64 + TAG_SIZE:
        raise ValueError("Invalid cached M_res ciphertext length")

    expected_response_nonce = derive_registration_nonce(
        keys["K_MAC"], b"SESSION-RESP", center_counter
    )
    if not hmac.compare_digest(response_nonce, expected_response_nonce):
        raise ValueError("Cached M_res deterministic nonce mismatch")

    response_aad = build_registration_aad(
        device_id, CENTER_ID, "M_res", center_counter, 1
    )
    response_plaintext = registration_decrypt(
        keys["K_AEAD"],
        response_nonce,
        response_aad,
        response_ciphertext,
    )

    if len(response_plaintext) != 64:
        raise ValueError("Invalid authenticated cached M_res plaintext length")

    cached_device_nonce = response_plaintext[:NONCE_SIZE]
    cached_center_counter = struct.unpack(
        ">Q", response_plaintext[NONCE_SIZE:NONCE_SIZE + 8]
    )[0]
    cached_center_nonce = response_plaintext[
        NONCE_SIZE + 8:NONCE_SIZE + 8 + NONCE_SIZE
    ]
    cached_center_public_key = response_plaintext[
        NONCE_SIZE + 8 + NONCE_SIZE:
    ]

    if not hmac.compare_digest(cached_device_nonce, supplied_nonce):
        raise ValueError("Cached M_res device nonce mismatch")
    if cached_center_counter != center_counter:
        raise ValueError("Cached M_res authenticated counter mismatch")
    if not hmac.compare_digest(cached_center_nonce, response_nonce):
        raise ValueError("Cached M_res authenticated nonce mismatch")
    if len(cached_center_public_key) != PUBLIC_KEY_SIZE:
        raise ValueError("Invalid cached M_res public key")

    transcript_hash = _decode_hex(
        payload["transcript_hash"], "cached transcript hash", 32
    )
    bootstrap_seed = _decode_hex(
        payload["bootstrap_seed"], "cached bootstrap seed", 32
    )
    session_binding = _decode_hex(
        payload["session_binding_token"], "cached session binding token", 32
    )
    shared_secret_z = _decode_hex(
        payload["shared_secret_z"], "cached X25519 shared secret Z", 32
    )

    expected_session_binding = hashlib.sha256(
        transcript_hash + b"SESSION-BIND"
    ).digest()
    if not hmac.compare_digest(session_binding, expected_session_binding):
        raise ValueError("Cached session binding token does not match transcript")

    return {
        "message": response,
        "transcript_hash": transcript_hash,
        "bootstrap_seed": bootstrap_seed,
        "session_binding_token": session_binding,
        "shared_secret_z": shared_secret_z,
        "center_session_counter": center_counter,
        "session_cache_restored": True,
    }


def process_session_request(message, device_id, master_key):
    """Authenticate M_req and persist an idempotent, encrypted M_res cache.

    The caller must serialize this operation per device.
    """
    if not isinstance(message, dict) or message.get("type") != "M_req":
        raise ValueError("Expected M_req")
    if message.get("device_id") != device_id:
        raise ValueError("M_req device identity mismatch")

    device_counter = _validate_counter(
        message.get("device_counter"), "device session counter"
    )
    supplied_nonce = _decode_hex(
        message.get("nonce"), "M_req nonce", NONCE_SIZE
    )
    request_ciphertext = _decode_hex(
        message.get("ciphertext"), "M_req ciphertext"
    )
    if not 54 + TAG_SIZE <= len(request_ciphertext) <= 117 + TAG_SIZE:
        raise ValueError("M_req ciphertext length must be between 70 and 133 bytes")

    keys = derive_master_subkeys(master_key, device_id)

    expected_nonce = derive_registration_nonce(
        keys["K_MAC"], b"SESSION", device_counter
    )
    if not hmac.compare_digest(supplied_nonce, expected_nonce):
        raise ValueError("M_req session nonce mismatch")

    request_aad = build_registration_aad(
        device_id, CENTER_ID, "M_req", device_counter, 0
    )
    request_plaintext = registration_decrypt(
        keys["K_AEAD"], supplied_nonce, request_aad, request_ciphertext
    )

    inner_id, inner_counter, inner_nonce, device_public_key = (
        _decode_request_plaintext(request_plaintext)
    )
    if inner_id != device_id:
        raise ValueError("Authenticated M_req identity mismatch")
    if inner_counter != device_counter:
        raise ValueError("Authenticated M_req counter mismatch")
    if not hmac.compare_digest(inner_nonce, supplied_nonce):
        raise ValueError("Authenticated M_req nonce mismatch")

    center_counter = _validate_counter(
        get_center_session_counter(device_id),
        "center session counter",
    )

    # Both endpoints must use the same registered session counter.
    # Reject divergence before restoring or generating X25519 state.
    if device_counter != center_counter:
        raise ValueError(
            "Device and center session counters are not synchronized"
        )

    fingerprint = _request_fingerprint(
        device_id, device_counter, supplied_nonce, request_ciphertext
    )
    cache_key = _session_cache_key(master_key, device_id)
    cached = get_session_cache_state(device_id, center_counter)

    if cached is not None:
        if not hmac.compare_digest(cached["fingerprint"], fingerprint):
            raise ValueError(
                "Different M_req already used this session counter"
            )
        restored = _restore_cached_result(
            cached,
            cache_key,
            keys,
            device_id,
            device_counter,
            center_counter,
            supplied_nonce,
        )
        clear_pending_session_state(
            device_id, center_counter, fingerprint
        )
        return restored

    # Persist the center ephemeral key before any M_res encryption. A retry
    # must restore this exact key to avoid deterministic response-nonce reuse.
    pending = get_pending_session_state(device_id, center_counter)

    if pending is not None:
        if not hmac.compare_digest(pending["fingerprint"], fingerprint):
            raise ValueError(
                "Different M_req already has a pending session at this counter"
            )

        pending_nonce = _decode_hex(
            pending["nonce"], "pending-session nonce", NONCE_SIZE
        )
        pending_ciphertext = _decode_hex(
            pending["ciphertext"], "pending-session ciphertext", 48
        )
        private_key_bytes = ChaCha20Poly1305(cache_key).decrypt(
            pending_nonce,
            pending_ciphertext,
            _pending_session_aad(device_id, center_counter),
        )
        center_private_key = restore_ephemeral_private_key(private_key_bytes)
        center_public_key = center_private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    else:
        center_private_key, center_public_key = generate_ephemeral_keypair()
        private_key_bytes = serialize_ephemeral_private_key(center_private_key)
        pending_nonce = os.urandom(NONCE_SIZE)
        pending_ciphertext = ChaCha20Poly1305(cache_key).encrypt(
            pending_nonce,
            private_key_bytes,
            _pending_session_aad(device_id, center_counter),
        )
        store_pending_session_state(
            device_id,
            center_counter,
            fingerprint,
            pending_nonce.hex(),
            pending_ciphertext.hex(),
        )
    shared_secret = compute_shared_secret(
        center_private_key, device_public_key
    )

    center_nonce = derive_registration_nonce(
        keys["K_MAC"], b"SESSION-RESP", center_counter
    )

    response_plaintext = _encode_response_plaintext(
        supplied_nonce,
        center_counter,
        center_nonce,
        center_public_key,
    )
    response_aad = build_registration_aad(
        device_id, CENTER_ID, "M_res", center_counter, 1
    )
    response_ciphertext = registration_encrypt(
        keys["K_AEAD"], center_nonce, response_aad, response_plaintext
    )

    transcript_hash = session_transcript_hash(
        device_id,
        CENTER_ID,
        device_counter,
        center_counter,
        supplied_nonce,
        center_nonce,
        device_public_key,
        center_public_key,
        request_ciphertext[:-TAG_SIZE],
        response_ciphertext[:-TAG_SIZE],
    )

    bootstrap_seed = derive_bootstrap_seed(
        shared_secret, transcript_hash, device_id, CENTER_ID
    )
    session_binding = derive_session_binding_token(transcript_hash)

    response = {
        "type": "M_res",
        "device_id": device_id,
        "device_counter": device_counter,
        "center_counter": center_counter,
        "nonce": center_nonce.hex(),
        "ciphertext": response_ciphertext.hex(),
    }

    result_payload = {
        "message": response,
        "transcript_hash": transcript_hash.hex(),
        "bootstrap_seed": bootstrap_seed.hex(),
        "session_binding_token": session_binding.hex(),
        "shared_secret_z": shared_secret.hex(),
    }
    serialized = json.dumps(
        result_payload, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")

    cache_nonce = os.urandom(NONCE_SIZE)
    cache_ciphertext = ChaCha20Poly1305(cache_key).encrypt(
        cache_nonce,
        serialized,
        _session_cache_aad(device_id, center_counter),
    )

    # Keep the encrypted cache material in memory until server.py has
    # constructed the epoch-zero IV-D checkpoint. Both records and pending
    # request cleanup are then committed in one persistent transaction.
    return {
        "message": response,
        "transcript_hash": transcript_hash,
        "bootstrap_seed": bootstrap_seed,
        "session_binding_token": session_binding,
        "shared_secret_z": shared_secret,
        "center_session_counter": center_counter,
        "authenticated_device_session_counter": device_counter,
        "session_cache_restored": False,
        "session_request_fingerprint": fingerprint,
        "session_cache_nonce": cache_nonce.hex(),
        "session_cache_ciphertext": cache_ciphertext.hex(),
    }
