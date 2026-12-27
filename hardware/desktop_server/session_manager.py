"""IV-A X25519 session establishment and HKDF-SHA256 key derivation."""

import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF



KEY_SIZE = 32



def generate_ephemeral_keypair():
    """Generate a fresh X25519 ephemeral keypair."""
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, public_key


def serialize_ephemeral_private_key(private_key):
    """Serialize an X25519 ephemeral private key as exactly 32 raw bytes."""
    if not isinstance(private_key, X25519PrivateKey):
        raise ValueError("Expected an X25519 private key")
    raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if len(raw) != KEY_SIZE:
        raise ValueError("Invalid serialized X25519 private-key length")
    return raw


def restore_ephemeral_private_key(raw):
    """Restore an X25519 ephemeral private key from exactly 32 raw bytes."""
    if not isinstance(raw, bytes) or len(raw) != KEY_SIZE:
        raise ValueError("Serialized X25519 private key must contain 32 bytes")
    return X25519PrivateKey.from_private_bytes(raw)


def compute_shared_secret(private_key, peer_public_bytes):
    """Compute X25519 shared secret and reject invalid/all-zero results."""
    if len(peer_public_bytes) != KEY_SIZE:
        raise ValueError("X25519 public key must contain exactly 32 bytes")

    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_bytes)
    shared_secret = private_key.exchange(peer_public_key)

    if len(shared_secret) != KEY_SIZE or not any(shared_secret):
        raise ValueError("Invalid all-zero X25519 shared secret")

    return shared_secret


def derive_bootstrap_seed(shared_secret, transcript_hash, device_id, center_id):
    """Derive the IV-A bootstrap seed from X25519 and the session transcript."""
    if not isinstance(shared_secret, bytes) or len(shared_secret) != KEY_SIZE:
        raise ValueError("Shared secret must contain 32 bytes")
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
        raise ValueError("Transcript hash must contain 32 bytes")
    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
    ):
        raise ValueError("Invalid device identity")
    if (
        not isinstance(center_id, str)
        or not center_id
        or "\x00" in center_id
    ):
        raise ValueError("Invalid center identity")

    device = device_id.encode("utf-8")
    center = center_id.encode("utf-8")
    if not 1 <= len(device) <= 64 or not 1 <= len(center) <= 64:
        raise ValueError("Identity length must be between 1 and 64 bytes")

    device_identity = (
        len(device).to_bytes(2, "big") + device
    )

    center_identity = (
        len(center).to_bytes(2, "big") + center
    )

    info = (
        b"EA-IOT-v1/"
        + device_identity
        + center_identity
        + b"BOOTSTRAP"
    )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=transcript_hash,
        info=info,
    ).derive(shared_secret)


def derive_session_binding_token(transcript_hash):
    """Compute T_sess = SHA256(T_hs || SESSION-BIND)."""
    if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
        raise ValueError("Transcript hash must contain 32 bytes")
    return hashlib.sha256(transcript_hash + b"SESSION-BIND").digest()

