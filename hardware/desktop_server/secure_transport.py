"""Hardware desktop-server transport matching ESP32 secure_transport.c
and ack_manager.c.

Packet direction:
    direction=0: device -> control centre
    direction=1: control centre -> device ACK

The module deliberately accepts operational keys from the caller.
It does not derive or introduce additional operational keys.
"""

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


PACKET_MAGIC = b"IV"
PACKET_VERSION = 1
PACKET_HEADER_SIZE = 117
PACKET_TAG_SIZE = 16
PACKET_MAX_PAYLOAD = 1024

ACK_MAGIC = b"AK"
ACK_VERSION = 1
ACK_HEADER_SIZE = 20
ACK_STATUS_OK = 0x00
ACK_STATUS_REJECTED = 0x01
ACK_STATUS_RETRY = 0x02
ACK_STATUS_KEY_EXPIRED = 0x03
ACK_STATUS_CONFIG_EXPIRED = 0x04
ACK_SIZE = ACK_HEADER_SIZE + 1 + 16


def _validate_context(device_id, t_sess, epoch, sequence, direction):
    if not isinstance(device_id, str):
        raise ValueError("device_id must be a string")

    identity = device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("device_id must contain 1..64 UTF-8 bytes")

    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")

    if type(epoch) is not int or not 0 <= epoch < (1 << 64):
        raise ValueError("Invalid epoch")

    if type(sequence) is not int or not 0 <= sequence < (1 << 64):
        raise ValueError("Invalid sequence")

    if type(direction) is not int or direction not in (0, 1):
        raise ValueError("Direction must be 0 or 1")

    return identity


def _data_header(identity, t_sess, epoch, sequence, direction):
    # Matches make_aad() in ESP32 secure_transport.c.
    return (
        PACKET_MAGIC
        + bytes((PACKET_VERSION, direction))
        + struct.pack(">QQ", epoch, sequence)
        + bytes((len(identity),))
        + identity.ljust(64, b"\x00")
        + t_sess
    )


def _data_nonce(k_enc_nonce, identity, t_sess,
                epoch, sequence, direction):
    if not isinstance(k_enc_nonce, bytes) or len(k_enc_nonce) != 32:
        raise ValueError("K_ENC-NONCE must be 32 bytes")

    material = (
        b"NONCE"
        + t_sess
        + identity
        + bytes((direction,))
        + struct.pack(">QQ", epoch, sequence)
    )
    return hmac.new(k_enc_nonce, material, hashlib.sha256).digest()[:12]




def _validated_state_digest(digest):

    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValueError("State digest must contain exactly 32 bytes")

    return digest


def encrypt_data_packet(k_aead, k_enc_nonce, device_id, t_sess,
                        epoch, sequence, direction, plaintext, *, state_digest):
    """Create a data packet matching ESP32 secure_transport.c."""
    if not isinstance(k_aead, bytes) or len(k_aead) != 32:
        raise ValueError("K_AEAD must be 32 bytes")

    if not isinstance(plaintext, bytes):
        raise ValueError("Plaintext must be bytes")

    if not 1 <= len(plaintext) <= PACKET_MAX_PAYLOAD:
        raise ValueError("Plaintext length must be 1..1024 bytes")

    identity = _validate_context(
        device_id, t_sess, epoch, sequence, direction
    )

    header = _data_header(
        identity, t_sess, epoch, sequence, direction
    )
    nonce = _data_nonce(
        k_enc_nonce, identity, t_sess,
        epoch, sequence, direction
    )

    ciphertext_and_tag = ChaCha20Poly1305(k_aead).encrypt(
        nonce, plaintext, header + _validated_state_digest(state_digest)
    )

    packet = header + ciphertext_and_tag

    if len(packet) > PACKET_HEADER_SIZE + PACKET_MAX_PAYLOAD + PACKET_TAG_SIZE:
        raise ValueError("Encrypted packet exceeds maximum size")

    return packet


def decrypt_data_packet(k_aead, k_enc_nonce, device_id, t_sess,
                        expected_epoch, expected_direction, packet, *, state_digest):
    """Authenticate and decrypt one ESP32 data packet.

    Returns (sequence, plaintext). Rejects mismatched identity, session,
    epoch, direction, malformed length, and invalid authentication tag.
    """
    if not isinstance(k_aead, bytes) or len(k_aead) != 32:
        raise ValueError("K_AEAD must be 32 bytes")

    identity = _validate_context(
        device_id, t_sess, expected_epoch, 0, expected_direction
    )

    if not isinstance(packet, bytes):
        raise ValueError("Packet must be bytes")

    if not PACKET_HEADER_SIZE + PACKET_TAG_SIZE < len(packet):
        raise ValueError("Packet is too short")

    if len(packet) > PACKET_HEADER_SIZE + PACKET_MAX_PAYLOAD + PACKET_TAG_SIZE:
        raise ValueError("Packet exceeds maximum size")

    header = packet[:PACKET_HEADER_SIZE]

    if header[:4] != (
        PACKET_MAGIC + bytes((PACKET_VERSION, expected_direction))
    ):
        raise ValueError("Invalid packet magic, version, or direction")

    epoch, sequence = struct.unpack(">QQ", header[4:20])
    identity_len = header[20]

    if epoch != expected_epoch:
        raise ValueError("Unexpected packet epoch")

    if identity_len != len(identity):
        raise ValueError("Device identity length mismatch")

    if header[21:85] != identity.ljust(64, b"\x00"):
        raise ValueError("Device identity mismatch")

    if not hmac.compare_digest(header[85:117], t_sess):
        raise ValueError("Session binding mismatch")

    expected_header = _data_header(
        identity, t_sess, epoch, sequence, expected_direction
    )

    if not hmac.compare_digest(header, expected_header):
        raise ValueError("Packet header mismatch")

    nonce = _data_nonce(
        k_enc_nonce, identity, t_sess,
        epoch, sequence, expected_direction
    )

    plaintext = ChaCha20Poly1305(k_aead).decrypt(
        nonce, packet[PACKET_HEADER_SIZE:],
        header + _validated_state_digest(state_digest)
    )

    if not 1 <= len(plaintext) <= PACKET_MAX_PAYLOAD:
        raise ValueError("Invalid plaintext length")

    return sequence, plaintext


def _ack_nonce(k_ack_nonce, identity, t_sess,
               epoch, sequence, data_direction):
    if not isinstance(k_ack_nonce, bytes) or len(k_ack_nonce) != 32:
        raise ValueError("K_ACK-NONCE must be 32 bytes")

    material = (
        b"ACK-NONCE"
        + t_sess
        + identity
        + struct.pack(">QQ", epoch, sequence)
        + bytes((data_direction ^ 0x01,))
    )
    return hmac.new(k_ack_nonce, material, hashlib.sha256).digest()[:12]


def create_ack(k_aead, k_ack_nonce, device_id, t_sess,
               epoch, sequence, data_direction, status=ACK_STATUS_OK, *, state_digest):
    """Create an ACK matching ESP32 ack_manager.c."""
    if not isinstance(k_aead, bytes) or len(k_aead) != 32:
        raise ValueError("K_AEAD must be 32 bytes")

    identity = _validate_context(
        device_id, t_sess, epoch, sequence, data_direction
    )

    if type(status) is not int or status not in (
        ACK_STATUS_OK,
        ACK_STATUS_REJECTED,
        ACK_STATUS_RETRY,
        ACK_STATUS_KEY_EXPIRED,
        ACK_STATUS_CONFIG_EXPIRED,
    ):
        raise ValueError("Invalid ACK status")

    reverse_direction = data_direction ^ 0x01
    header = (
        ACK_MAGIC
        + bytes((ACK_VERSION, reverse_direction))
        + struct.pack(">QQ", epoch, sequence)
    )

    aad = header + identity + t_sess + _validated_state_digest(state_digest)
    nonce = _ack_nonce(
        k_ack_nonce, identity, t_sess,
        epoch, sequence, data_direction
    )

    encrypted_status = ChaCha20Poly1305(k_aead).encrypt(
        nonce, bytes((status,)), aad
    )

    ack = header + encrypted_status

    if len(ack) != ACK_SIZE:
        raise ValueError("Internal ACK length error")

    return ack


def verify_ack(k_aead, k_ack_nonce, device_id, t_sess,
               epoch, sequence, data_direction, ack, *, state_digest):
    """Verify an ACK generated by the ESP32 ACK implementation."""
    identity = _validate_context(
        device_id, t_sess, epoch, sequence, data_direction
    )

    if not isinstance(ack, bytes) or len(ack) != ACK_SIZE:
        raise ValueError("Invalid ACK length")

    reverse_direction = data_direction ^ 0x01
    expected_header = (
        ACK_MAGIC
        + bytes((ACK_VERSION, reverse_direction))
        + struct.pack(">QQ", epoch, sequence)
    )

    if not hmac.compare_digest(ack[:ACK_HEADER_SIZE], expected_header):
        raise ValueError("ACK header mismatch")

    aad = expected_header + identity + t_sess + _validated_state_digest(state_digest)
    nonce = _ack_nonce(
        k_ack_nonce, identity, t_sess,
        epoch, sequence, data_direction
    )

    plaintext = ChaCha20Poly1305(k_aead).decrypt(
        nonce, ack[ACK_HEADER_SIZE:], aad
    )

    if len(plaintext) != 1 or plaintext[0] not in (
        ACK_STATUS_OK,
        ACK_STATUS_REJECTED,
        ACK_STATUS_RETRY,
        ACK_STATUS_KEY_EXPIRED,
        ACK_STATUS_CONFIG_EXPIRED,
    ):
        raise ValueError("Invalid authenticated ACK status")

    return plaintext[0]
