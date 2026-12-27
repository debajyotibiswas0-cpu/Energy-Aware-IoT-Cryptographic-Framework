#!/usr/bin/env python3
"""Four-device desktop control server.

Implements the IV-A authenticated registration and X25519 session
establishment exchange:
    M_reg -> M_ack -> M_req -> M_res

Persistent initialization/session counters and exact-request replay
handling are provided by the IV-A registration and session modules.
The server retains runtime configuration and telemetry helpers for
subsequent methodology stages, but does not yet enable application
traffic or claim completion of the later cryptographic data plane.
"""
import asyncio
import json
import logging
import math
import os
import sys
import time
import hashlib
import hmac
import struct
import socket
from dataclasses import dataclass, asdict
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from secure_transport import (
    PACKET_HEADER_SIZE,
    PACKET_MAX_PAYLOAD,
    PACKET_TAG_SIZE,
    ACK_STATUS_OK,
    ACK_STATUS_REJECTED,
    ACK_STATUS_KEY_EXPIRED,
    ACK_STATUS_CONFIG_EXPIRED,
    decrypt_data_packet,
    create_ack,
    encrypt_data_packet,
)

# Make the shared simulation implementation importable when server.py
# is launched directly from hardware/desktop_server.
PROJECT_SRC = (
    Path(__file__).resolve().parents[2]
    / "energy-aware-iot-crypto"
    / "src"
)
if str(PROJECT_SRC) not in sys.path:
    sys.path.insert(0, str(PROJECT_SRC))

from iv_a_registration_server import (
    IVAPersistenceOutcomeUncertain,
    process_registration_request,
    get_iv_d_checkpoint_state,
    commit_iv_d_epoch_transition,
    get_iv_d_transition_replay,
    clear_iv_d_transition_replay,
    commit_iv_d_recovery_probe,
    commit_session_and_iv_d_checkpoint,
    derive_master_subkeys,
    process_iv_e_partial_rekey,
)
from iv_a_session_server import (
    CENTER_ID,
    process_session_request,
)
from energy_aware_iot_crypto.device.state_generator import (
    GenerationContext,
    StateGenerator,
)
from energy_aware_iot_crypto.crypto.auxiliary_generator import AuxiliaryState
from energy_aware_iot_crypto.device.key_manager import EpochState, KeyManager
from energy_aware_iot_crypto.crypto.key_evolution import (
    derive_initial_session_key,
    derive_partial_rekey_session_key,
    evolve_session_key,
)

from recovery_observation import (
    parse_recovery_observation_request,
    build_recovery_observation_response,
    parse_recovery_observation,
    CHALLENGE_SIZE as IV_G_RO_CHALLENGE_SIZE,
)

from freshness_protocol import (
    parse_freshness_request,
    build_freshness_response,
    build_freshness_mismatch_response,
    CHALLENGE_SIZE as IV_G_CHALLENGE_SIZE,
)

from iv_e_partial_rekey import (
    parse_request as parse_iv_e_request,
    build_response as build_iv_e_response,
    PartialRekeyProtocolError,
)

def derive_hardware_epoch_keys(
    session_key: bytes,
    t_sess: bytes,
    device_id: str,
    epoch: int,
) -> dict:
    """Derive four context-bound operational keys."""

    if not isinstance(session_key, bytes) or len(session_key) != 32:
        raise ValueError("Invalid session key")

    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("Invalid session binding")

    if not isinstance(device_id, str) or not device_id:
        raise ValueError("Invalid device identity")

    if type(epoch) is not int or not 0 <= epoch < (1 << 64):
        raise ValueError("Invalid epoch")

    device = device_id.encode("utf-8")

    if not 1 <= len(device) <= 64:
        raise ValueError("Invalid device identity length")

    session = t_sess.hex().encode("ascii")

    context = (
        len(device).to_bytes(4, "big") + device
        + len(session).to_bytes(4, "big") + session
        + epoch.to_bytes(8, "big")
        + t_sess
    )

    def derive(label):
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=(
                b"EA-IOT-v1/KEY-DERIVATION/OPERATIONAL/"
                + context + b"/" + label
            ),
        ).derive(session_key)

    return {
        "k_aead": derive(b"APPLICATION-AEAD"),
        "k_enc_nonce": derive(b"APPLICATION-ENC-NONCE"),
        "k_ack_aead": derive(b"ACK-AEAD"),
        "k_ack_nonce": derive(b"ACK-NONCE"),
    }


IV_D_SYNC_REQUEST_DOMAIN = b"IV-A/SYNC/REQUEST/v1"
IV_D_SYNC_RESPONSE_DOMAIN = b"IV-A/SYNC/RESPONSE/v2"

IV_D_SYNC_REPLAY_REQUIRED = 0
IV_D_SYNC_PARTIAL_REKEY_REQUIRED = 1
IV_D_SYNC_ALREADY_SYNCHRONIZED = 2
IV_D_SYNC_MAX_DEPTH = 10

IV_D_SYNC_RESPONSE_VERSION = 2
IV_D_SYNC_RESPONSE_FIXED_SIZE = 56
IV_D_SYNC_RESPONSE_MAX_SIZE = 98

IV_D_SYNC_MAX_RECOVERY_ATTEMPTS = 5
IV_D_SYNC_MAX_PARTIAL_REKEYS = 1

from iv_a_registration_server import (
    get_iv_e_control_budget,
    reserve_iv_e_recovery_attempt,
    calculate_iv_e_control_interval,
    bind_iv_e_control_interval_duration,
)


# ============================================================
# Independent controller interval for bounded recovery.
#
# This interval is independent of:
#   - IV-D cryptographic epoch;
#   - runtime key-update interval;
#   - partial-rekey epoch reset;
#   - TCP connection lifetime.
# ============================================================

_IV_E_CONTROL_INTERVAL_SECONDS = None


def configure_iv_e_control_interval() -> int:
    """Load the explicitly configured hardware control interval."""

    global _IV_E_CONTROL_INTERVAL_SECONDS

    raw = os.getenv("IV_E_CONTROL_INTERVAL_SECONDS")

    if raw is None:
        raise RuntimeError(
            "IV_E_CONTROL_INTERVAL_SECONDS must be explicitly "
            "configured for the hardware experiment"
        )

    try:
        seconds = int(raw)
    except ValueError as exc:
        raise RuntimeError(
            "IV_E_CONTROL_INTERVAL_SECONDS must be an integer"
        ) from exc

    if seconds <= 0:
        raise RuntimeError(
            "IV_E_CONTROL_INTERVAL_SECONDS must be positive"
        )

    if (
        _IV_E_CONTROL_INTERVAL_SECONDS is not None
        and _IV_E_CONTROL_INTERVAL_SECONDS != seconds
    ):
        raise RuntimeError(
            "Controller interval cannot change during execution"
        )

    # Persistent configuration must agree before the
    # controller interval becomes active.
    seconds = bind_iv_e_control_interval_duration(
        seconds
    )

    _IV_E_CONTROL_INTERVAL_SECONDS = seconds

    return seconds


def current_iv_e_control_interval() -> int:
    """Return the server-authoritative controller interval ID.

    Absolute time provides a stable interval reference across
    server-process restarts. Persistent state rejects backward
    interval transitions.

    This function must not be called using device-supplied time.
    """

    seconds = _IV_E_CONTROL_INTERVAL_SECONDS

    if seconds is None:
        seconds = configure_iv_e_control_interval()

    return calculate_iv_e_control_interval(
        seconds
    )





# Authenticated IVRP envelope. The encrypted IVRP packet itself retains
# the existing IV-D secure-transport wire format.
IVRP_ENVELOPE_DOMAIN = b"IV-A/IVRP-ENVELOPE/V1"
IVRP_ENVELOPE_MAGIC = b"IVRE"
IVRP_ENVELOPE_VERSION = 1
IVRP_ENVELOPE_HEADER_SIZE = 25
IVRP_ENVELOPE_TAG_SIZE = 32
IVRP_ENVELOPE_MAX_SIZE = (
    IVRP_ENVELOPE_HEADER_SIZE
    + PACKET_HEADER_SIZE
    + PACKET_MAX_PAYLOAD
    + PACKET_TAG_SIZE
    + IVRP_ENVELOPE_TAG_SIZE
)


def verify_ivrp_envelope(
    packet: bytes,
    sync_context: dict,
    expected_device_id: str,
    expected_t_sess: bytes,
    expected_epoch: int,
) -> tuple:
    """Authenticate and parse one IVRP envelope bound to the original IVSR."""

    if not isinstance(packet, bytes):
        raise ValueError("IVRP envelope must be bytes")

    if not isinstance(sync_context, dict):
        raise ValueError("IVRP synchronization context is unavailable")

    k_sync = sync_context.get("k_sync")
    request = sync_context.get("request")

    if not isinstance(k_sync, bytes) or len(k_sync) != 32:
        raise ValueError("Invalid IVRP envelope synchronization key")

    if not isinstance(request, dict):
        raise ValueError("Invalid retained IVSR request")

    if (
        not isinstance(expected_device_id, str)
        or not expected_device_id
        or "\x00" in expected_device_id
    ):
        raise ValueError("Invalid IVRP envelope device identity")

    identity = expected_device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid IVRP envelope identity length")

    if (
        request.get("device_id") != expected_device_id
        or not isinstance(expected_t_sess, bytes)
        or len(expected_t_sess) != 32
        or not isinstance(request.get("t_sess"), bytes)
        or not hmac.compare_digest(request["t_sess"], expected_t_sess)
    ):
        raise ValueError("IVRP envelope session or identity mismatch")

    nonce = request.get("nonce")
    current_epoch = request.get("current_epoch")
    maximum_depth = request.get("maximum_depth")

    if not isinstance(nonce, bytes) or len(nonce) != 16:
        raise ValueError("Invalid retained IVSR nonce")

    if (
        not isinstance(current_epoch, int)
        or isinstance(current_epoch, bool)
        or not 0 <= current_epoch <= (1 << 64) - 2
    ):
        raise ValueError("Invalid retained IVSR epoch")

    if (
        not isinstance(maximum_depth, int)
        or isinstance(maximum_depth, bool)
        or not 1 <= maximum_depth <= IV_D_SYNC_MAX_DEPTH
    ):
        raise ValueError("Invalid retained IVSR recovery depth")

    if (
        not isinstance(expected_epoch, int)
        or isinstance(expected_epoch, bool)
        or not 0 <= expected_epoch <= (1 << 64) - 2
        or expected_epoch <= current_epoch
    ):
        raise ValueError("Invalid IVRP candidate epoch")

    minimum_length = (
        IVRP_ENVELOPE_HEADER_SIZE
        + PACKET_HEADER_SIZE
        + PACKET_TAG_SIZE
        + IVRP_ENVELOPE_TAG_SIZE
    )

    if not minimum_length <= len(packet) <= IVRP_ENVELOPE_MAX_SIZE:
        raise ValueError("Invalid IVRP envelope length")

    if (
        packet[:4] != IVRP_ENVELOPE_MAGIC
        or packet[4] != IVRP_ENVELOPE_VERSION
    ):
        raise ValueError("Invalid IVRP envelope magic or version")

    candidate_epoch = struct.unpack(">Q", packet[5:13])[0]
    packet_sequence = struct.unpack(">Q", packet[13:21])[0]
    encrypted_length = struct.unpack(">I", packet[21:25])[0]

    if candidate_epoch != expected_epoch:
        raise ValueError("IVRP envelope candidate epoch mismatch")

    if (
        encrypted_length < PACKET_HEADER_SIZE + PACKET_TAG_SIZE
        or encrypted_length >
            PACKET_HEADER_SIZE + PACKET_MAX_PAYLOAD + PACKET_TAG_SIZE
    ):
        raise ValueError("Invalid encrypted IVRP packet length")

    expected_total = (
        IVRP_ENVELOPE_HEADER_SIZE
        + encrypted_length
        + IVRP_ENVELOPE_TAG_SIZE
    )
    if len(packet) != expected_total:
        raise ValueError("IVRP envelope framing length mismatch")

    encrypted_packet = packet[
        IVRP_ENVELOPE_HEADER_SIZE:
        IVRP_ENVELOPE_HEADER_SIZE + encrypted_length
    ]
    received_tag = packet[-IVRP_ENVELOPE_TAG_SIZE:]

    # Bind the envelope to the exact authenticated IVSR context and to
    # the exact encrypted packet bytes. All integer fields are big-endian.
    authenticated_input = (
        IVRP_ENVELOPE_DOMAIN
        + bytes((len(identity),))
        + identity
        + expected_t_sess
        + nonce
        + struct.pack(">Q", current_epoch)
        + struct.pack(">I", maximum_depth)
        + struct.pack(">Q", candidate_epoch)
        + struct.pack(">Q", packet_sequence)
        + struct.pack(">I", encrypted_length)
        + encrypted_packet
    )

    expected_tag = hmac.new(
        k_sync,
        authenticated_input,
        hashlib.sha256,
    ).digest()

    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("IVRP envelope HMAC authentication failed")

    # The envelope metadata must agree with the encrypted packet header.
    if len(encrypted_packet) < PACKET_HEADER_SIZE + PACKET_TAG_SIZE:
        raise ValueError("Truncated encrypted IVRP packet")

    inner_epoch, inner_sequence = struct.unpack(
        ">QQ", encrypted_packet[4:20]
    )

    if inner_epoch != candidate_epoch:
        raise ValueError("IVRP envelope and packet epoch mismatch")

    if inner_sequence != packet_sequence:
        raise ValueError("IVRP envelope and packet sequence mismatch")

    return candidate_epoch, packet_sequence, encrypted_packet



def derive_iv_d_sync_key(
    bootstrap_seed: bytes,
    t_sess: bytes,
    device_id: str,
) -> bytes:
    """Derive K_sync exactly as IV-A state_derivation.c does."""
    if not isinstance(bootstrap_seed, bytes) or len(bootstrap_seed) != 32:
        raise ValueError("Bootstrap seed must be exactly 32 bytes")
    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid synchronization device identity")

    identity = device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid synchronization device identity length")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=t_sess,
        info=b"IV-A/" + identity + b"/RESYNC-CHANNEL",
    ).derive(bootstrap_seed)


def parse_iv_d_sync_request(
    packet: bytes,
    k_sync: bytes,
    expected_device_id: str,
    expected_t_sess: bytes,
) -> dict:
    """Authenticate and strictly parse one firmware IVSR request."""
    if not isinstance(packet, bytes):
        raise ValueError("IVSR request must be bytes")
    if not isinstance(k_sync, bytes) or len(k_sync) != 32:
        raise ValueError("K_sync must be exactly 32 bytes")
    if not isinstance(expected_t_sess, bytes) or len(expected_t_sess) != 32:
        raise ValueError("Expected T_sess must be exactly 32 bytes")

    if (
        not isinstance(expected_device_id, str)
        or not expected_device_id
        or "\x00" in expected_device_id
    ):
        raise ValueError("Invalid expected device identity")

    identity = expected_device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid expected device identity length")

    # Fixed fields: magic, version, type, identity length, T_sess,
    # nonce, current epoch, maximum depth, and authentication tag.
    expected_length = 4 + 3 + len(identity) + 32 + 16 + 8 + 4 + 32
    if len(packet) != expected_length:
        raise ValueError("Invalid IVSR request length")

    if packet[:4] != b"IVSR" or packet[4] != 1 or packet[5] != 1:
        raise ValueError("Invalid IVSR magic, version, or message type")

    identity_length = packet[6]
    if identity_length != len(identity):
        raise ValueError("IVSR device identity length mismatch")

    offset = 7
    received_identity = packet[offset:offset + identity_length]
    offset += identity_length

    if not hmac.compare_digest(received_identity, identity):
        raise ValueError("IVSR device identity mismatch")

    received_t_sess = packet[offset:offset + 32]
    offset += 32
    if not hmac.compare_digest(received_t_sess, expected_t_sess):
        raise ValueError("IVSR session binding mismatch")

    nonce = packet[offset:offset + 16]
    offset += 16

    current_epoch = struct.unpack(">Q", packet[offset:offset + 8])[0]
    offset += 8

    maximum_depth = struct.unpack(">I", packet[offset:offset + 4])[0]
    offset += 4

    if current_epoch == (1 << 64) - 1:
        raise ValueError("IVSR current epoch is exhausted")
    if not 1 <= maximum_depth <= IV_D_SYNC_MAX_DEPTH:
        raise ValueError("Invalid IVSR maximum recovery depth")

    authenticated_prefix = packet[:offset]
    received_tag = packet[offset:]
    expected_tag = hmac.new(
        k_sync,
        IV_D_SYNC_REQUEST_DOMAIN + authenticated_prefix,
        hashlib.sha256,
    ).digest()

    if not hmac.compare_digest(received_tag, expected_tag):
        raise ValueError("IVSR authentication failed")

    return {
        "device_id": expected_device_id,
        "t_sess": received_t_sess,
        "nonce": nonce,
        "current_epoch": current_epoch,
        "maximum_depth": maximum_depth,
    }


def build_iv_d_sync_response(
    *,
    k_sync: bytes,
    device_id: str,
    t_sess: bytes,
    nonce: bytes,
    current_epoch: int,
    maximum_depth: int,
    decision: int,
    target_epoch: int,
    probability_codes: list,
    control_interval_id: int,
    recovery_attempts_remaining: int,
    partial_rekeys_remaining: int,
) -> bytes:
    """Build the firmware-compatible authenticated IVSS response."""
    if not isinstance(k_sync, bytes) or len(k_sync) != 32:
        raise ValueError("K_sync must be exactly 32 bytes")
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid IVSS device identity")

    identity = device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid IVSS device identity length")
    if not isinstance(t_sess, bytes) or len(t_sess) != 32:
        raise ValueError("T_sess must be exactly 32 bytes")
    if not isinstance(nonce, bytes) or len(nonce) != 16:
        raise ValueError("IVSS nonce must be exactly 16 bytes")

    for name, value, upper in (
        # UINT64_MAX is reserved as an exhausted epoch.
        ("current epoch", current_epoch, (1 << 64) - 2),
        ("target epoch", target_epoch, (1 << 64) - 2),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 0 <= value <= upper
        ):
            raise ValueError("Invalid IVSS " + name)

    if (
        not isinstance(maximum_depth, int)
        or isinstance(maximum_depth, bool)
        or not 1 <= maximum_depth <= IV_D_SYNC_MAX_DEPTH
    ):
        raise ValueError("Invalid IVSS maximum depth")

    if (
        not isinstance(decision, int)
        or isinstance(decision, bool)
        or decision not in (
            IV_D_SYNC_REPLAY_REQUIRED,
            IV_D_SYNC_PARTIAL_REKEY_REQUIRED,
            IV_D_SYNC_ALREADY_SYNCHRONIZED,
        )
    ):
        raise ValueError("Invalid IVSS decision")

    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= (1 << 64) - 1
    ):
        raise ValueError("Invalid IVSS control interval identifier")

    if (
        type(recovery_attempts_remaining) is not int
        or not 0 <= recovery_attempts_remaining
            <= IV_D_SYNC_MAX_RECOVERY_ATTEMPTS
    ):
        raise ValueError("Invalid IVSS remaining recovery budget")

    if (
        type(partial_rekeys_remaining) is not int
        or not 0 <= partial_rekeys_remaining
            <= IV_D_SYNC_MAX_PARTIAL_REKEYS
    ):
        raise ValueError("Invalid IVSS remaining partial-rekey budget")

    if not isinstance(probability_codes, list):
        raise ValueError("IVSS probability codes must be a list")
    if any(type(code) is not int or code not in (0, 1, 2)
           for code in probability_codes):
        raise ValueError("Invalid IVSS whitening probability code")

    count = len(probability_codes)
    if decision == IV_D_SYNC_REPLAY_REQUIRED:
        if (
            not 1 <= count <= maximum_depth
            or target_epoch <= current_epoch
            or target_epoch - current_epoch != count
        ):
            raise ValueError("Invalid IVSS replay response")
    elif decision == IV_D_SYNC_PARTIAL_REKEY_REQUIRED:
        if count != 0 or target_epoch <= current_epoch:
            raise ValueError("Invalid IVSS partial-rekey response")
    else:
        if count != 0 or target_epoch != current_epoch:
            raise ValueError("Invalid IVSS already-synchronized response")

    response_prefix = (
        b"IVSS"
        + bytes((IV_D_SYNC_RESPONSE_VERSION, 2, count, decision))
        + nonce
        + struct.pack(">QQ", current_epoch, target_epoch)
        + struct.pack(
            ">QII",
            control_interval_id,
            recovery_attempts_remaining,
            partial_rekeys_remaining,
        )
        + bytes(probability_codes)
    )

    if len(response_prefix) != (
        IV_D_SYNC_RESPONSE_FIXED_SIZE + count
    ):
        raise ValueError("Invalid IVSS response prefix length")

    authenticated_context = (
        bytes((len(identity),))
        + identity
        + t_sess
        + nonce
        + struct.pack(">Q", current_epoch)
        + struct.pack(">I", maximum_depth)
    )

    authenticated_input = (
        IV_D_SYNC_RESPONSE_DOMAIN
        + authenticated_context
        + response_prefix
    )

    if len(authenticated_input) > 256:
        raise ValueError("IVSS authentication input exceeds firmware capacity")

    tag = hmac.new(
        k_sync,
        authenticated_input,
        hashlib.sha256,
    ).digest()

    response = response_prefix + tag

    if not (
        IV_D_SYNC_RESPONSE_FIXED_SIZE + 32
        <= len(response)
        <= IV_D_SYNC_RESPONSE_MAX_SIZE
    ):
        raise ValueError("Invalid IVSS response length")

    return response


HOST = os.getenv("SERVER_HOST", "0.0.0.0")
PORT = int(os.getenv("SERVER_PORT", "8765"))
DEVICE_FILE = Path(os.getenv("DEVICE_FILE", "devices.json"))
LOG_FILE = Path(os.getenv("LOG_FILE", "server_events.jsonl"))

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("control-server")


def load_devices() -> dict:
    if not DEVICE_FILE.exists():
        raise SystemExit(
            f"{DEVICE_FILE} not found. Copy devices.example.json to devices.json "
            "and provision a unique 32-byte key for each ESP32."
        )
    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON device identity: {key}")
            result[key] = value
        return result

    try:
        raw = json.loads(
            DEVICE_FILE.read_text(encoding="utf-8"),
            object_pairs_hook=reject_duplicate_keys,
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise SystemExit(f"Cannot safely load device provisioning file: {exc}") from exc

    if not isinstance(raw, dict) or not raw:
        raise SystemExit("Device provisioning file must contain a non-empty object")

    result = {}
    seen_master_keys = set()

    for device_id, item in raw.items():
        if (
            not isinstance(device_id, str)
            or not device_id
            or "\x00" in device_id
            or not 1 <= len(device_id.encode("utf-8")) <= 64
        ):
            raise SystemExit("Invalid provisioned device identity")

        if not isinstance(item, dict):
            raise SystemExit(f"{device_id}: provisioning entry must be an object")

        key_hex = item.get("key_hex")
        if not isinstance(key_hex, str) or len(key_hex) != 64:
            raise SystemExit(f"{device_id}: key_hex must contain exactly 64 hex characters")

        try:
            key = bytes.fromhex(key_hex)
        except ValueError as exc:
            raise SystemExit(f"{device_id}: key_hex is not valid hexadecimal") from exc

        if len(key) != 32:
            raise SystemExit(f"{device_id}: master key must be exactly 32 bytes")

        if key in seen_master_keys:
            raise SystemExit(
                f"{device_id}: master key is already assigned to another device"
            )
        seen_master_keys.add(key)

        result[device_id] = {
            "key": key,
            "connected": False,
            "last_seen": None,
            "state": {},
            "writer": None,
            "iv_a_bootstrap": None,
            "iv_b_state": None,
            "iv_c_state": None,
            "iv_d_state": None,
            "connection_lock": asyncio.Lock()
        }
    return result


DEVICES = load_devices()


# Explicit experiment-source configuration.
# Physical mode preserves the existing server behavior.
_IV_G_ENERGY_INPUT_SOURCE = "physical"
_IV_G_CONTROLLED_ENERGY_PERCENT = None
_IV_G_CONTROLLED_DYNAMIC_ENERGY = False
_IV_G_CONTROLLED_LOG_FILE = None
_IV_G_CONTROLLED_CAMPAIGN_ID = None


def configure_iv_g_energy_source(configuration):
    """
    Configure experiment provenance without modifying
    authenticated protocol messages or controller policy.

    Server-side configuration identifies the expected
    experimental condition. Firmware provenance must
    be independently verified against device logs.
    """

    global _IV_G_ENERGY_INPUT_SOURCE
    global _IV_G_CONTROLLED_ENERGY_PERCENT
    global _IV_G_CONTROLLED_DYNAMIC_ENERGY
    global _IV_G_CONTROLLED_LOG_FILE
    global _IV_G_CONTROLLED_CAMPAIGN_ID

    source = os.getenv(
        "IV_G_ENERGY_INPUT_SOURCE",
        "physical"
    )

    if source not in ("physical", "controlled"):
        raise RuntimeError(
            "Invalid IV_G_ENERGY_INPUT_SOURCE"
        )

    raw_dynamic = os.getenv(
        "IV_G_CONTROLLED_DYNAMIC_ENERGY",
        "0"
    )

    if raw_dynamic not in ("0", "1"):
        raise RuntimeError(
            "IV_G_CONTROLLED_DYNAMIC_ENERGY must be 0 or 1"
        )

    dynamic_energy = raw_dynamic == "1"

    raw_percent = os.getenv(
        "IV_G_CONTROLLED_ENERGY_PERCENT"
    )

    raw_directory = os.getenv(
        "IV_G_CONTROLLED_RESULTS_DIR"
    )

    if source == "physical":

        if (
            raw_percent is not None
            or raw_directory is not None
            or dynamic_energy
        ):
            raise RuntimeError(
                "Controlled experiment settings supplied "
                "while physical mode is selected"
            )

        _IV_G_ENERGY_INPUT_SOURCE = "physical"
        _IV_G_CONTROLLED_ENERGY_PERCENT = None
        _IV_G_CONTROLLED_DYNAMIC_ENERGY = False
        _IV_G_CONTROLLED_LOG_FILE = None
        _IV_G_CONTROLLED_CAMPAIGN_ID = None

        log.info(
            "IV-G energy input source: physical"
        )

        return

    if configuration is None:
        raise RuntimeError(
            "Controlled energy requires experimental UDP mode"
        )

    if raw_percent not in ("90", "50", "20"):
        raise RuntimeError(
            "Controlled energy must be 90, 50 or 20 percent"
        )

    if dynamic_energy and raw_percent != "90":
        raise RuntimeError(
            "Dynamic controlled energy requires "
            "initial energy of 90 percent"
        )

    if not raw_directory or not raw_directory.strip():
        raise RuntimeError(
            "IV_G_CONTROLLED_RESULTS_DIR must be explicitly configured"
        )

    controlled_directory = (
        Path(raw_directory).expanduser().resolve()
    )

    physical_log = LOG_FILE.resolve()

    controlled_log = (
        controlled_directory / "controlled_server_events.jsonl"
    ).resolve()

    if controlled_log == physical_log:
        raise RuntimeError(
            "Controlled and physical event logs must be separate"
        )

    # Require a new campaign directory to prevent accidental
    # mixing of independent controlled experiments.
    controlled_directory.mkdir(
        parents=True,
        exist_ok=False
    )

    with controlled_log.open("x", encoding="utf-8"):
        pass

    campaign_id = hashlib.sha256(
        os.urandom(32)
    ).hexdigest()

    manifest = {
        "campaign_id": campaign_id,
        "energy_input_source": "controlled",
        "controlled_energy_percent": int(raw_percent),
        "configured_residual_energy": int(raw_percent) / 100.0,
        "physical_energy_measurement_enabled": False,
        "physical_energy_measurement_valid": False,
        "firmware_source_verified": False,
        "configuration_scope": "server_expected_condition",
        "experimental_udp_configuration": configuration,
        "created_at_unix": time.time(),
    }

    if dynamic_energy:
        manifest.pop("controlled_energy_percent")
        manifest.pop("configured_residual_energy")

        manifest.update({
            "controlled_initial_energy_percent": 90,
            "controlled_energy_mode": "dynamic",
            "controlled_energy_schedule": "90:50:20",
            "controlled_energy_stage_duration_s": 300,
            "controlled_energy_total_duration_s": 900,
        })

    manifest_path = (
        controlled_directory / "server_experiment_manifest.json"
    )

    with manifest_path.open("x", encoding="utf-8") as f:
        json.dump(
            manifest,
            f,
            indent=2,
            sort_keys=True,
            allow_nan=False
        )
        f.write("\n")

    _IV_G_ENERGY_INPUT_SOURCE = "controlled"
    _IV_G_CONTROLLED_ENERGY_PERCENT = int(raw_percent)
    _IV_G_CONTROLLED_DYNAMIC_ENERGY = dynamic_energy
    _IV_G_CONTROLLED_LOG_FILE = controlled_log
    _IV_G_CONTROLLED_CAMPAIGN_ID = campaign_id

    if dynamic_energy:
        log.warning(
            "IV-G dynamic controlled experiment: "
            "campaign_id=%s, "
            "controlled_initial_energy_percent=90, "
            "controlled_energy_schedule=90:50:20, "
            "controlled_energy_stage_duration_s=300, "
            "controlled_energy_total_duration_s=900, "
            "physical_energy_measurement_valid=0, "
            "firmware_source_verified=0",
            campaign_id,
        )
    else:
        log.warning(
            "IV-G controlled experiment: "
            "campaign_id=%s, "
            "configured_energy_percent=%d, "
            "physical_energy_measurement_valid=0, "
            "firmware_source_verified=0",
            campaign_id,
            _IV_G_CONTROLLED_ENERGY_PERCENT,
        )

    log.info(
        "Controlled event log: %s",
        controlled_log
    )


def log_event(event: dict):

    if _IV_G_ENERGY_INPUT_SOURCE == "controlled":

        if (
            _IV_G_CONTROLLED_LOG_FILE is None
            or _IV_G_CONTROLLED_CAMPAIGN_ID is None
            or _IV_G_CONTROLLED_ENERGY_PERCENT not in (90, 50, 20)
        ):
            raise RuntimeError(
                "Controlled experiment configuration incomplete"
            )

        record = dict(event)

        record["time_unix"] = time.time()

        record["campaign_id"] = (
            _IV_G_CONTROLLED_CAMPAIGN_ID
        )

        record["energy_input_source"] = "controlled"

        if _IV_G_CONTROLLED_DYNAMIC_ENERGY:
            record.update({
                "controlled_initial_energy_percent": 90,
                "controlled_energy_mode": "dynamic",
                "controlled_energy_schedule": "90:50:20",
                "controlled_energy_stage_duration_s": 300,
                "controlled_energy_total_duration_s": 900,
            })
        else:
            record["controlled_energy_percent"] = (
                _IV_G_CONTROLLED_ENERGY_PERCENT
            )

        record["physical_energy_measurement_enabled"] = False
        record["physical_energy_measurement_valid"] = False
        record["firmware_source_verified"] = False

        record["configuration_scope"] = (
            "server_expected_condition"
        )

        with _IV_G_CONTROLLED_LOG_FILE.open(
            "a",
            encoding="utf-8"
        ) as f:
            f.write(
                json.dumps(
                    record,
                    separators=(",", ":"),
                    allow_nan=False
                ) + "\n"
            )

        return

    # Preserve original physical-mode logging behavior.
    event["time_unix"] = time.time()
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, separators=(",", ":")) + "\n")



def _iv_d_persistence_keys(master_key: bytes, device_id: str):
    """Derive independent IV-D checkpoint encryption and authentication keys."""
    if not isinstance(master_key, bytes) or len(master_key) != 32:
        raise ValueError("Provisioned master key must be exactly 32 bytes")
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid IV-D checkpoint device identity")

    identity = device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid IV-D checkpoint device identity length")

    prefix = len(identity).to_bytes(4, "big") + identity
    encryption_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=prefix + b"IV-D-STATE-ENCRYPTION",
    ).derive(master_key)
    checkpoint_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=prefix + b"IV-D-CHECKPOINT-AUTH",
    ).derive(master_key)
    return encryption_key, checkpoint_key


def _iv_d_checkpoint_aad(device_id: str, session_counter: int, epoch: int):
    identity = device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid IV-D checkpoint device identity")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter < (1 << 64)
    ):
        raise ValueError("Invalid IV-D checkpoint session counter")
    if (
        not isinstance(epoch, int)
        or isinstance(epoch, bool)
        or not 0 <= epoch < (1 << 64) - 1
    ):
        raise ValueError("Invalid IV-D checkpoint epoch")

    return (
        b"IV-D-STATE-CACHE-v1"
        + len(identity).to_bytes(4, "big")
        + identity
        + session_counter.to_bytes(8, "big")
        + epoch.to_bytes(8, "big")
    )


def _iv_g_current_boot_id() -> str:
    """Return the Linux boot identity for monotonic clock binding."""
    boot_id = Path(
        "/proc/sys/kernel/random/boot_id"
    ).read_text(encoding="ascii").strip()

    if (
        len(boot_id) != 36
        or any(
            boot_id[index] != "-"
            for index in (8, 13, 18, 23)
        )
        or any(
            character not in "0123456789abcdef"
            for index, character in enumerate(boot_id)
            if index not in (8, 13, 18, 23)
        )
    ):
        raise RuntimeError("Invalid Linux boot identifier")

    return boot_id


def _iv_g_validate_key_lifetime(
    boot_id: str,
    origin_ns: int,
) -> dict:
    """Validate authenticated key-lifetime checkpoint metadata."""
    if (
        not isinstance(boot_id, str)
        or len(boot_id) != 36
        or any(
            boot_id[index] != "-"
            for index in (8, 13, 18, 23)
        )
        or any(
            character not in "0123456789abcdef"
            for index, character in enumerate(boot_id)
            if index not in (8, 13, 18, 23)
        )
    ):
        raise ValueError("Invalid key-lifetime boot identity")

    if (
        not isinstance(origin_ns, int)
        or isinstance(origin_ns, bool)
        or not 0 < origin_ns < (1 << 63)
    ):
        raise ValueError("Invalid key-lifetime monotonic origin")

    return {
        "key_lifetime_boot_id": boot_id,
        "key_lifetime_origin_ns": origin_ns,
    }


def _iv_g_new_key_lifetime() -> dict:
    """Capture the lifetime origin of a newly generated key."""
    return _iv_g_validate_key_lifetime(
        _iv_g_current_boot_id(),
        time.monotonic_ns(),
    )


def _seal_iv_d_checkpoint(
    *,
    master_key: bytes,
    device_id: str,
    session_counter: int,
    session_namespace: str,
    session_binding: bytes,
    bootstrap_seed: bytes,
    epoch_state: EpochState,
    generator_checkpoint: dict,
    whitening_history: list,
    key_lifetime: dict,
):
    """Serialize and encrypt one complete server-side IV-D checkpoint."""

    if not isinstance(key_lifetime, dict) or set(key_lifetime) != {
        "key_lifetime_boot_id",
        "key_lifetime_origin_ns",
    }:
        raise ValueError("Invalid key-lifetime checkpoint fields")

    key_lifetime = _iv_g_validate_key_lifetime(
        key_lifetime["key_lifetime_boot_id"],
        key_lifetime["key_lifetime_origin_ns"],
    )

    if (
        key_lifetime["key_lifetime_boot_id"]
        != _iv_g_current_boot_id()
        or key_lifetime["key_lifetime_origin_ns"]
        > time.monotonic_ns()
    ):
        raise ValueError("Invalid new-key lifetime clock binding")

    if not isinstance(epoch_state, EpochState):
        raise TypeError("epoch_state must be an EpochState")

    if (
        not isinstance(epoch_state.epoch, int)
        or isinstance(epoch_state.epoch, bool)
        or not 0 <= epoch_state.epoch <= (1 << 64) - 2
    ):
        raise ValueError(
            "Invalid operational epoch for IV-D checkpoint"
        )

    required = {
        "context", "seed", "condition_key", "last_epoch",
        "drbg_state", "auxiliary_state", "authenticator",
    }
    if not isinstance(generator_checkpoint, dict):
        raise TypeError("generator_checkpoint must be a dictionary")
    if set(generator_checkpoint) != required:
        raise ValueError("Invalid generator checkpoint fields")

    context = generator_checkpoint["context"]
    if not isinstance(context, GenerationContext):
        raise TypeError("Invalid generator checkpoint context")
    if (
        context.device_id != device_id
        or context.session_id != session_namespace
        or context.transcript_hash != session_binding
        or context.control_center_id != CENTER_ID
    ):
        raise ValueError("Generator checkpoint context mismatch")

    operational_seed = generator_checkpoint["seed"]
    if (
        generator_checkpoint["last_epoch"] != epoch_state.epoch
        or not isinstance(operational_seed, bytes)
        or len(operational_seed) != 32
        or len(epoch_state.session_key) != 32
        or len(epoch_state.state_digest) != 32
        or len(session_binding) != 32
        or len(bootstrap_seed) != 32
    ):
        raise ValueError("Inconsistent IV-D checkpoint state")

    drbg = generator_checkpoint["drbg_state"]
    auxiliary = generator_checkpoint["auxiliary_state"]
    if not isinstance(drbg, tuple) or len(drbg) != 3:
        raise ValueError("Invalid checkpoint DRBG state")
    if not isinstance(auxiliary, AuxiliaryState):
        raise ValueError("Invalid checkpoint auxiliary state")

    if (
        not isinstance(whitening_history, list)
        or len(whitening_history) != epoch_state.epoch
        or any(
            item is not None
            and (
                not isinstance(item, int)
                or isinstance(item, bool)
                or item not in (0, 1, 2)
            )
            for item in whitening_history
        )
    ):
        raise ValueError("Invalid IV-D whitening history")

    payload = {
        "schema": 4,
        "key_lifetime_boot_id":
            key_lifetime["key_lifetime_boot_id"],
        "key_lifetime_origin_ns":
            key_lifetime["key_lifetime_origin_ns"],
        "whitening_history": whitening_history,
        "device_id": device_id,
        "session_counter": session_counter,
        "session_namespace": session_namespace,
        "session_binding": session_binding.hex(),
        "bootstrap_seed": bootstrap_seed.hex(),
        "operational_seed": operational_seed.hex(),
        "epoch": epoch_state.epoch,
        "session_key": epoch_state.session_key.hex(),
        "state_digest": epoch_state.state_digest.hex(),
        "generator_checkpoint": {
            "seed": generator_checkpoint["seed"].hex(),
            "condition_key": generator_checkpoint["condition_key"].hex(),
            "last_epoch": generator_checkpoint["last_epoch"],
            "drbg_state": [drbg[0].hex(), drbg[1].hex(), drbg[2]],
            "auxiliary_state": {
                "version": auxiliary.version,
                "tinymt_state": list(auxiliary.tinymt_state),
                "xorshift_state": auxiliary.xorshift_state,
                "generated_bytes": auxiliary.generated_bytes,
            },
            "authenticator": generator_checkpoint["authenticator"].hex(),
        },
    }

    serialized = json.dumps(
        payload, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")

    encryption_key, _ = _iv_d_persistence_keys(master_key, device_id)
    nonce = os.urandom(12)
    ciphertext = ChaCha20Poly1305(encryption_key).encrypt(
        nonce,
        serialized,
        _iv_d_checkpoint_aad(device_id, session_counter, epoch_state.epoch),
    )
    return {
        "session_counter": session_counter,
        "epoch": epoch_state.epoch,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def _open_iv_d_checkpoint(
    *,
    master_key: bytes,
    device_id: str,
    session_counter: int,
    stored_record: dict,
    expected_session_binding: bytes,
    expected_bootstrap_seed: bytes,
    session_namespace: str,
):
    """Decrypt and reconstruct a checkpoint for StateGenerator.restore_checkpoint."""
    if not isinstance(stored_record, dict):
        raise TypeError("Stored IV-D checkpoint must be an object")
    if stored_record.get("session_counter") != session_counter:
        raise ValueError("Stored IV-D session counter mismatch")

    epoch = stored_record.get("epoch")
    nonce_hex = stored_record.get("nonce")
    ciphertext_hex = stored_record.get("ciphertext")
    if not isinstance(nonce_hex, str) or not isinstance(ciphertext_hex, str):
        raise ValueError("Malformed stored IV-D checkpoint")

    try:
        nonce = bytes.fromhex(nonce_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)
    except ValueError as exc:
        raise ValueError("Malformed IV-D checkpoint encoding") from exc
    if len(nonce) != 12 or len(ciphertext) <= 16:
        raise ValueError("Invalid IV-D checkpoint nonce or ciphertext")

    encryption_key, _ = _iv_d_persistence_keys(master_key, device_id)
    plaintext = ChaCha20Poly1305(encryption_key).decrypt(
        nonce,
        ciphertext,
        _iv_d_checkpoint_aad(device_id, session_counter, epoch),
    )
    payload = json.loads(plaintext.decode("utf-8"))

    if not isinstance(payload, dict):
        raise ValueError("Invalid decrypted IV-D checkpoint schema")
    schema = payload.get("schema")
    common_fields = {
        "schema", "device_id", "session_counter", "session_namespace",
        "session_binding", "bootstrap_seed", "epoch", "session_key",
        "state_digest", "generator_checkpoint",
    }
    if schema == 1:
        expected_fields = common_fields
    elif schema == 2:
        expected_fields = common_fields | {"operational_seed"}
    elif schema == 3:
        expected_fields = common_fields | {
            "operational_seed", "whitening_history"
        }
    elif schema == 4:
        expected_fields = common_fields | {
            "operational_seed",
            "whitening_history",
            "key_lifetime_boot_id",
            "key_lifetime_origin_ns",
        }
    else:
        raise ValueError("Invalid decrypted IV-D checkpoint schema")

    if set(payload) != expected_fields:
        raise ValueError("Invalid decrypted IV-D checkpoint schema")

    if (
        payload["device_id"] != device_id
        or payload["session_counter"] != session_counter
        or payload["session_namespace"] != session_namespace
        or payload["epoch"] != epoch
    ):
        raise ValueError("IV-D checkpoint identity or epoch mismatch")

    def decode_hex(value, field, length):
        if not isinstance(value, str):
            raise ValueError("Invalid IV-D checkpoint field: " + field)
        try:
            decoded = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("Invalid IV-D checkpoint field: " + field) from exc
        if len(decoded) != length:
            raise ValueError("Invalid IV-D checkpoint field length: " + field)
        return decoded

    binding = decode_hex(payload["session_binding"], "session_binding", 32)
    bootstrap_seed = decode_hex(
        payload["bootstrap_seed"], "bootstrap_seed", 32
    )
    operational_seed = (
        decode_hex(payload["operational_seed"], "operational_seed", 32)
        if schema in (2, 3, 4) else bootstrap_seed
    )

    if schema in (3, 4):
        whitening_history = payload["whitening_history"]
        if (
            not isinstance(whitening_history, list)
            or len(whitening_history) != epoch
            or any(
                item is not None
                and (
                    not isinstance(item, int)
                    or isinstance(item, bool)
                    or item not in (0, 1, 2)
                )
                for item in whitening_history
            )
        ):
            raise ValueError("Invalid serialized IV-D whitening history")
        whitening_history = list(whitening_history)
    else:
        # Older checkpoints did not persist transition probabilities.
        whitening_history = [None] * epoch

    if schema == 4:
        key_lifetime = _iv_g_validate_key_lifetime(
            payload["key_lifetime_boot_id"],
            payload["key_lifetime_origin_ns"],
        )

        if (
            key_lifetime["key_lifetime_boot_id"]
            == _iv_g_current_boot_id()
            and key_lifetime["key_lifetime_origin_ns"]
            > time.monotonic_ns()
        ):
            raise ValueError(
                "Restored key-lifetime origin is in the future"
            )
    else:
        # Legacy checkpoints contain no authenticated lifetime origin.
        # Do not manufacture a new lifetime during restoration.
        key_lifetime = None

    if (
        binding != expected_session_binding
        or bootstrap_seed != expected_bootstrap_seed
    ):
        raise ValueError("IV-D checkpoint bootstrap binding mismatch")

    saved = payload["generator_checkpoint"]
    if not isinstance(saved, dict) or set(saved) != {
        "seed", "condition_key", "last_epoch", "drbg_state",
        "auxiliary_state", "authenticator",
    }:
        raise ValueError("Invalid serialized generator checkpoint")

    drbg = saved["drbg_state"]
    if not isinstance(drbg, list) or len(drbg) != 3:
        raise ValueError("Invalid serialized DRBG state")

    auxiliary = saved["auxiliary_state"]
    if not isinstance(auxiliary, dict) or set(auxiliary) != {
        "version", "tinymt_state", "xorshift_state", "generated_bytes",
    }:
        raise ValueError("Invalid serialized auxiliary state")
    tiny_state = auxiliary["tinymt_state"]
    if not isinstance(tiny_state, list) or len(tiny_state) != 4:
        raise ValueError("Invalid serialized TinyMT state")

    context = GenerationContext(
        device_id=device_id,
        session_id=session_namespace,
        transcript_hash=binding,
        control_center_id=CENTER_ID,
    )
    generator_checkpoint = {
        "context": context,
        "seed": decode_hex(saved["seed"], "checkpoint seed", 32),
        "condition_key": decode_hex(saved["condition_key"], "condition key", 32),
        "last_epoch": saved["last_epoch"],
        "drbg_state": (
            decode_hex(drbg[0], "DRBG key", 32),
            decode_hex(drbg[1], "DRBG value", 32),
            drbg[2],
        ),
        "auxiliary_state": AuxiliaryState(
            version=auxiliary["version"],
            tinymt_state=tuple(tiny_state),
            xorshift_state=auxiliary["xorshift_state"],
            generated_bytes=auxiliary["generated_bytes"],
        ),
        "authenticator": decode_hex(
            saved["authenticator"], "checkpoint authenticator", 32
        ),
    }

    if (
        generator_checkpoint["last_epoch"] != epoch
        or generator_checkpoint["seed"] != operational_seed
    ):
        raise ValueError("Generator checkpoint epoch or seed mismatch")

    return {
        "epoch_state": EpochState(
            epoch=epoch,
            session_key=decode_hex(payload["session_key"], "session_key", 32),
            state_digest=decode_hex(payload["state_digest"], "state_digest", 32),
        ),
        "generator_checkpoint": generator_checkpoint,
        "session_namespace": session_namespace,
        "session_binding": binding,
        "bootstrap_seed": bootstrap_seed,
        "operational_seed": operational_seed,
        "key_lifetime": key_lifetime,
        "whitening_history": whitening_history,
        "whitening_history_complete": all(
            item is not None for item in whitening_history
        ),
    }


# Centralized Section IV-G runtime adaptation policy.
from controller import (
    choose_config,
    RuntimeConfig,
    ControllerDecision,
    select_interval_config,
    effective_transmission_rate,
)


def runtime_config_timing(interval_id: int):
    """Return the duration and remaining validity in milliseconds."""
    if (
        type(interval_id) is not int
        or not 1 <= interval_id <= 9007199254740991
    ):
        raise ValueError("Invalid runtime controller interval")
    seconds = _IV_E_CONTROL_INTERVAL_SECONDS
    if seconds is None:
        seconds = configure_iv_e_control_interval()
    if seconds != 10:
        raise ValueError(
            "Hardware runtime controller requires a 10-second interval"
        )
    interval_ns = seconds * 1_000_000_000
    now_ns = time.time_ns()
    if now_ns < 0:
        raise RuntimeError("Invalid controller clock")
    current_id = 1 + now_ns // interval_ns
    if interval_id > current_id:
        raise ValueError(
            "Future controller configuration rejected"
        )
    remaining_ns = max(
        0,
        interval_id * interval_ns - now_ns,
    )
    valid_for_ms = min(
        seconds * 1000,
        remaining_ns // 1_000_000,
    )
    return seconds * 1000, valid_for_ms
def _iv_g_resolve_key_lifetime(
    key_lifetime,
    evaluated_at_monotonic: float,
) -> dict:
    """Resolve an authenticated lifetime without manufacturing an origin."""

    import math

    if (
        isinstance(evaluated_at_monotonic, bool)
        or not isinstance(
            evaluated_at_monotonic, (int, float)
        )
        or not math.isfinite(evaluated_at_monotonic)
        or evaluated_at_monotonic < 0.0
    ):
        raise ValueError(
            "Invalid monotonic key-lifetime evaluation timestamp"
        )

    if key_lifetime is None:
        return {
            "origin_known": False,
            "origin_monotonic": None,
            "origin_status": "LEGACY_CHECKPOINT",
        }

    if (
        not isinstance(key_lifetime, dict)
        or set(key_lifetime) != {
            "key_lifetime_boot_id",
            "key_lifetime_origin_ns",
        }
    ):
        raise ValueError(
            "Invalid authenticated key-lifetime metadata"
        )

    validated = _iv_g_validate_key_lifetime(
        key_lifetime["key_lifetime_boot_id"],
        key_lifetime["key_lifetime_origin_ns"],
    )

    if (
        validated["key_lifetime_boot_id"]
        != _iv_g_current_boot_id()
    ):
        return {
            "origin_known": False,
            "origin_monotonic": None,
            "origin_status": "PREVIOUS_LINUX_BOOT",
        }

    origin_monotonic = (
        validated["key_lifetime_origin_ns"]
        / 1_000_000_000.0
    )

    if origin_monotonic > evaluated_at_monotonic:
        raise ValueError(
            "Authenticated key-lifetime origin is in the future"
        )

    return {
        "origin_known": True,
        "origin_monotonic": origin_monotonic,
        "origin_status": "AUTHENTICATED_CURRENT_BOOT",
    }


def runtime_key_update_timing(
    *,
    config: RuntimeConfig,
    key_lifetime,
    evaluated_at_monotonic: float,
) -> dict:
    """Evaluate the authoritative authenticated key lifetime."""

    import math

    if not isinstance(config, RuntimeConfig):
        raise TypeError(
            "Invalid runtime key-update configuration"
        )

    interval_s = config.key_update_interval_s

    if (
        type(interval_s) is not int
        or interval_s not in (10, 20, 40)
        or (interval_s == 40 and config.mode != "LOW")
    ):
        raise ValueError(
            "Invalid adaptive key-update interval"
        )

    lifetime = _iv_g_resolve_key_lifetime(
        key_lifetime,
        evaluated_at_monotonic,
    )

    if not lifetime["origin_known"]:

        # A legacy checkpoint or previous-boot checkpoint
        # cannot establish a trustworthy current-clock origin.
        #
        # Fail closed for application admission, while
        # retaining authenticated CONTROL coordination.

        return {
            "interval_s": interval_s,
            "origin_known": False,
            "origin_status": lifetime["origin_status"],
            "last_update_monotonic": None,
            "evaluated_at_monotonic":
                evaluated_at_monotonic,
            "deadline_monotonic": None,
            "elapsed_s": None,
            "remaining_ms": 0,
            "due": True,
        }

    origin_monotonic = lifetime["origin_monotonic"]

    elapsed_s = (
        evaluated_at_monotonic - origin_monotonic
    )

    deadline_monotonic = (
        origin_monotonic + interval_s
    )

    remaining_s = max(
        0.0,
        deadline_monotonic - evaluated_at_monotonic,
    )

    remaining_ms = min(
        interval_s * 1000,
        max(
            0,
            math.floor(remaining_s * 1000.0),
        ),
    )

    return {
        "interval_s": interval_s,
        "origin_known": True,
        "origin_status": lifetime["origin_status"],
        "last_update_monotonic": origin_monotonic,
        "evaluated_at_monotonic":
            evaluated_at_monotonic,
        "deadline_monotonic": deadline_monotonic,
        "elapsed_s": elapsed_s,
        "remaining_ms": remaining_ms,
        "due": (
            evaluated_at_monotonic
            >= deadline_monotonic
        ),
    }



def serialize_config(
    config: RuntimeConfig,
    *,
    control_interval_id: int,
    control_interval_ms: int,
    valid_for_ms: int,
    key_remaining_ms: int,
    rekey: bool = False,
    next_epoch: int = 0,
) -> str:
    """Serialize an authenticated runtime profile and its validity."""
    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= 9007199254740991
    ):
        raise ValueError("Invalid configuration interval identifier")
    if (
        type(control_interval_ms) is not int
        or control_interval_ms != 10000
    ):
        raise ValueError("Invalid configuration interval duration")
    if (
        type(valid_for_ms) is not int
        or not 0 <= valid_for_ms <= control_interval_ms
    ):
        raise ValueError("Invalid configuration validity")

    if not isinstance(config, RuntimeConfig):
        raise TypeError("Invalid runtime configuration")

    if (
        type(config.key_update_interval_s) is not int
        or config.key_update_interval_s not in (10, 20, 40)
        or (config.key_update_interval_s == 40 and config.mode != "LOW")
    ):
        raise ValueError(
            "Invalid runtime key-update interval"
        )

    maximum_key_lifetime_ms = (
        config.key_update_interval_s * 1000
    )

    if (
        type(key_remaining_ms) is not int
        or not 0 <= key_remaining_ms <= maximum_key_lifetime_ms
    ):
        raise ValueError(
            "Invalid remaining operational-key lifetime"
        )

    if type(rekey) is not bool:
        raise ValueError("Invalid forward-transition flag")

    if rekey and (
        valid_for_ms == 0
        or key_remaining_ms != maximum_key_lifetime_ms
    ):
        raise ValueError(
            "Invalid replacement-key lifetime"
        )

    if not rekey and next_epoch != 0:
        raise ValueError(
            "Unexpected next epoch without transition"
        )

    body = (
        f"mode={config.mode};"
        f"p={config.whitening_probability:.1f};"
        f"key_interval={config.key_update_interval_s};"
        f"tx_limit={config.tx_limit_pps};"
        f"recovery_depth={config.recovery_depth};"
        f"control_interval_id={control_interval_id};"
        f"control_interval_ms={control_interval_ms};"
        f"valid_for_ms={valid_for_ms};"
        f"key_remaining_ms={key_remaining_ms}"
    )
    if not rekey:
        return body
    if (
        not isinstance(next_epoch, int)
        or isinstance(next_epoch, bool)
        or not 1 <= next_epoch < (1 << 64) - 1
    ):
        raise ValueError("invalid next IV-D epoch")
    return body + f";rekey=1;next_epoch={next_epoch}"





async def _advance_server_key_epoch_locked(
    device_id: str,
    config: RuntimeConfig,
    request_digest: bytes,
    ack_frame: bytes,
    config_frame: bytes,
    *,
    runtime_interval_id: int,
    runtime_authorization,
) -> EpochState:
    """Advance and durably commit one epoch while the device lock is held."""
    if not isinstance(device_id, str) or device_id not in DEVICES:
        raise ValueError("unknown device identity")
    if not isinstance(config, RuntimeConfig):
        raise TypeError("config must be a RuntimeConfig")

    probability = config.whitening_probability
    if probability not in (0.0, 0.5, 1.0):
        raise ValueError("invalid whitening probability")

    record = DEVICES[device_id]

    generator_state = record.get("iv_b_state")
    iv_c_state = record.get("iv_c_state")
    iv_d_state = record.get("iv_d_state")
    bootstrap = record.get("iv_a_bootstrap")

    if not all((generator_state, iv_c_state, iv_d_state, bootstrap)):
        raise RuntimeError("device IV-A through IV-D state is not initialized")

    generator = generator_state["generator"]
    key_manager = iv_d_state["key_manager"]
    previous_epoch_state = key_manager.committed_state

    next_epoch = previous_epoch_state.epoch + 1
    if next_epoch >= (1 << 64) - 1:
        raise OverflowError(
            "IV-D admissible operational epoch space exhausted"
        )

    if generator.last_epoch != previous_epoch_state.epoch:
        raise RuntimeError("generator and key-manager epochs are inconsistent")

    if (
        type(runtime_interval_id) is not int
        or not 1 <= runtime_interval_id <= 9007199254740991
    ):
        raise ValueError(
            "Invalid runtime forward-transition interval"
        )

    if not callable(runtime_authorization):
        raise TypeError(
            "Mandatory runtime forward-transition authorization "
            "must be callable"
        )

    runtime_authorization()

    previous_generator_checkpoint = generator.export_checkpoint()
    persistence_committed = False

    try:
        generated = generator.generate(
            next_epoch,
            whitening_probability=probability,
        )

        candidate_key = evolve_session_key(
            previous_session_key=previous_epoch_state.session_key,
            temporary_material=generated.temporary_material,
            session_binding=bootstrap["session_binding_token"],
            next_epoch=next_epoch,
        )

        candidate_digest = hashlib.sha256(
            generated.whitened_output
            + generated.temporary_material
        ).digest()

        candidate_state = EpochState(
            epoch=next_epoch,
            session_key=candidate_key,
            state_digest=candidate_digest,
        )

        operational_keys = derive_hardware_epoch_keys(
            candidate_key,
            bootstrap["session_binding_token"],
            device_id,
            next_epoch,
        )
        operational_keys["state_digest"] = candidate_digest

        # Construct a separate manager; do not mutate the committed one.
        candidate_key_manager = KeyManager(previous_epoch_state)
        candidate_key_manager.commit_candidate(
            candidate_state,
            validate=lambda candidate, previous: (
                candidate.epoch == previous.epoch + 1
                and candidate.epoch == next_epoch
                and len(candidate.session_key) == 32
                and len(candidate.state_digest) == 32
            ),
        )

        # Prepare every replacement record before persistent commitment.
        candidate_generator_state = dict(generator_state)
        candidate_generator_state["drbg_output"] = generated.drbg_output

        candidate_iv_c_state = dict(iv_c_state)
        candidate_iv_c_state.update({
            "auxiliary_output": generated.auxiliary_output,
            "conditioned_output": generated.conditioned_output,
            "whitening_applied": generated.whitening_applied,
            "whitened_output": generated.whitened_output,
            "temporary_material": generated.temporary_material,
        })

        candidate_iv_d_state = dict(iv_d_state)
        candidate_history = list(
            iv_d_state.get("whitening_history", [])
        )
        if len(candidate_history) != previous_epoch_state.epoch:
            raise RuntimeError("IV-D whitening history length mismatch")

        probability_code = {0.0: 0, 0.5: 1, 1.0: 2}[probability]
        candidate_history.append(probability_code)

        candidate_iv_d_state.update({
            "key_manager": candidate_key_manager,
            "operational_keys": operational_keys,
            "state_digest": candidate_digest,
            "whitening_history": candidate_history,
            "whitening_history_complete": all(
                item is not None for item in candidate_history
            ),
        })

        # Bind the new lifetime to the candidate operational key.
        candidate_key_lifetime = _iv_g_new_key_lifetime()
        candidate_iv_d_state["key_lifetime"] = (
            candidate_key_lifetime
        )

        # Seal the complete candidate state, including the generator
        # state after generating next_epoch.
        sealed_checkpoint = _seal_iv_d_checkpoint(
            master_key=record["key"],
            device_id=device_id,
            session_counter=bootstrap["center_session_counter"],
            session_namespace=iv_d_state["session_namespace"],
            session_binding=bootstrap["session_binding_token"],
            bootstrap_seed=bootstrap["bootstrap_seed"],
            epoch_state=candidate_state,
            generator_checkpoint=generator.export_checkpoint(),
            whitening_history=candidate_history,
            key_lifetime=candidate_key_lifetime,
        )

        # IV-G: candidate generation and checkpoint sealing
        # must not extend the lifetime of the authorization
        # that permitted this forward transition.
        #
        # Revalidate immediately before entering persistence.
        # Failure remains inside the generator rollback boundary.
        runtime_authorization()

        # The next epoch and its exact old-epoch response must be
        # persisted atomically for every server-driven transition.
        commit_iv_d_epoch_transition(
            device_id=device_id,
            session_counter=bootstrap["center_session_counter"],
            previous_epoch=previous_epoch_state.epoch,
            checkpoint=sealed_checkpoint,
            request_digest=request_digest,
            ack_frame=ack_frame,
            config_frame=config_frame,
            control_interval_id=runtime_interval_id,
            runtime_authorization=runtime_authorization,
        )
        persistence_committed = True

        # No awaits or fallible cryptographic operations after persistence.
        record["iv_b_state"] = candidate_generator_state
        record["iv_c_state"] = candidate_iv_c_state
        record["iv_d_state"] = candidate_iv_d_state

        return candidate_state

    except IVAPersistenceOutcomeUncertain:
        # Atomic replacement may already have published the
        # candidate checkpoint. Restoring the previous generator
        # would create an unsafe persistent/runtime divergence.
        #
        # Invalidate all active cryptographic state and propagate
        # the fatal persistence outcome to the connection owner.

        record["iv_a_bootstrap"] = None
        record["iv_b_state"] = None
        record["iv_c_state"] = None
        record["iv_d_state"] = None

        raise

    except Exception:
        # Ordinary pre-replacement failures remain reversible.
        if not persistence_committed:
            generator.restore_checkpoint(previous_generator_checkpoint)
        raise

# Forward evolution is intentionally available only through
# the authenticated runtime CONTROL transaction.
# No independent public forward-evolution wrapper is exposed.




def _commit_server_partial_rekey(
    *,
    device_id: str,
    packet: bytes,
    request_digest: bytes,
    session_counter: int,
    t_sess: bytes,
    allow_duplicate_only: bool,
    control_interval_id,
):
    """Authenticate, durably commit and activate one IV-E transition.

    The persistence transaction commits the response, counters, replay
    cache and replacement checkpoint together. Runtime state is replaced
    only after the persisted checkpoint has been reopened and authenticated.
    """
    if type(allow_duplicate_only) is not bool:
        raise ValueError(
            "Invalid IV-E duplicate-only admission flag"
        )

    current_interval_id = current_iv_e_control_interval()

    if allow_duplicate_only:

        # The persistence helper requires a valid interval
        # argument even when only cached responses are allowed.
        control_interval_id = current_interval_id

    else:
        if (
            type(control_interval_id) is not int
            or not 1 <= control_interval_id <= 9007199254740991
        ):
            raise ValueError(
                "Missing authenticated IV-E interval authorization"
            )

        if control_interval_id != current_interval_id:

            # An expired authorization must never admit a new
            # transaction. However, an authenticated exact
            # committed duplicate may still retrieve its
            # previously persisted response.
            #
            # The persistent transaction helper enforces
            # duplicate-only admission before budget reservation
            # or replacement-state construction.
            allow_duplicate_only = True
            control_interval_id = current_interval_id

    record = DEVICES[device_id]
    bootstrap = record.get("iv_a_bootstrap")
    current_iv_d = record.get("iv_d_state")
    current_iv_c = record.get("iv_c_state")

    if not all((bootstrap, current_iv_d, current_iv_c)):
        raise RuntimeError("IV-E requires initialized IV-A through IV-D state")

    if bootstrap.get("center_session_counter") != session_counter:
        raise ValueError("IV-E session counter does not match active session")

    if bootstrap.get("session_binding_token") != t_sess:
        raise ValueError("IV-E session binding mismatch")

    master_key = record["key"]
    k_rekey = derive_master_subkeys(master_key, device_id)["K_REKEY"]

    parsed = parse_iv_e_request(
        k_rekey,
        t_sess,
        device_id,
        packet,
    )

    device_counter = parsed["device_counter"]
    nonce_device = parsed["nonce_device"]

    probability = current_iv_d.get("whitening_probability", 0.0)
    if probability not in (0.0, 0.5, 1.0):
        raise ValueError("Invalid active IV-E whitening probability")

    session_namespace = current_iv_d["session_namespace"]
    _, checkpoint_key = _iv_d_persistence_keys(master_key, device_id)

    generation_context = GenerationContext(
        device_id=device_id,
        session_id=session_namespace,
        transcript_hash=t_sess,
        control_center_id=CENTER_ID,
    )

    def build_transaction(controller_counter):
        response, new_seed = build_iv_e_response(
            k_rekey,
            t_sess,
            device_id,
            device_counter,
            nonce_device,
            controller_counter,
        )

        candidate_generator = StateGenerator(
            shared_secret=new_seed,
            context=generation_context,
            initial_epoch=0,
            checkpoint_key=checkpoint_key,
        )

        generated = candidate_generator.generate(
            0,
            whitening_probability=0.0,
        )

        candidate_session_key = derive_partial_rekey_session_key(
            new_seed=new_seed,
            temporary_material_0=generated.temporary_material,
            session_binding=t_sess,
            device_id=device_id,
            controller_id=CENTER_ID,
        )

        candidate_digest = hashlib.sha256(
            generated.whitened_output
            + generated.temporary_material
        ).digest()

        candidate_epoch_state = EpochState(
            epoch=0,
            session_key=candidate_session_key,
            state_digest=candidate_digest,
        )

        sealed_checkpoint = _seal_iv_d_checkpoint(
            master_key=master_key,
            device_id=device_id,
            session_counter=session_counter,
            session_namespace=session_namespace,
            session_binding=t_sess,
            bootstrap_seed=bootstrap["bootstrap_seed"],
            epoch_state=candidate_epoch_state,
            generator_checkpoint=candidate_generator.export_checkpoint(),
            whitening_history=[],
            key_lifetime=_iv_g_new_key_lifetime(),
        )

        return {
            "response": response,
            "checkpoint": sealed_checkpoint,
        }

    # This call commits the exact response, both IV-E counters, replay
    # fingerprint and epoch-zero checkpoint atomically. On an exact
    # duplicate, it returns the original durable response/checkpoint.
    committed = process_iv_e_partial_rekey(
        device_id=device_id,
        session_counter=session_counter,
        device_counter=device_counter,
        request_fingerprint=request_digest.hex(),
        build_transaction=build_transaction,
        allow_duplicate_only=allow_duplicate_only,
        control_interval_id=control_interval_id,
    )

    # Reconcile the committed transaction with the current durable
    # checkpoint before activating any replacement runtime state.
    #
    # Comparing epochs alone is insufficient: separate partial-rekey
    # transactions can independently establish epoch zero.
    active_checkpoint = get_iv_d_checkpoint_state(
        device_id,
        session_counter,
    )

    if active_checkpoint is None:
        raise RuntimeError(
            "IV-E transaction has no active durable checkpoint"
        )

    if active_checkpoint != committed["checkpoint"]:
        raise ValueError(
            "IV-E transaction checkpoint is no longer active; "
            "refusing obsolete state restoration"
        )

    # Exact duplicates are response-only transactions.
    #
    # Even when the durable checkpoint remains at epoch zero,
    # the active runtime may already contain newer packet replay
    # information, policy decisions, or recovery context.
    #
    # Never reconstruct or replace runtime state for a duplicate.
    # Authenticated connection establishment is responsible for
    # restoring runtime state after a previous connection failure.
    if committed["duplicate"]:
        return (
            committed["response"],
            True,
            device_counter,
            committed["controller_counter"],
        )

    # Only a newly committed transaction may replace runtime state.

    # Reconstruct the newly committed operational state from its
    # authenticated durable checkpoint.
    restored = _open_iv_d_checkpoint(
        master_key=master_key,
        device_id=device_id,
        session_counter=session_counter,
        stored_record=committed["checkpoint"],
        expected_session_binding=t_sess,
        expected_bootstrap_seed=bootstrap["bootstrap_seed"],
        session_namespace=session_namespace,
    )

    candidate_generator = StateGenerator(
        shared_secret=restored["operational_seed"],
        context=generation_context,
        initial_epoch=0,
        checkpoint_key=checkpoint_key,
    )
    candidate_generator.restore_checkpoint(
        restored["generator_checkpoint"]
    )

    candidate_epoch_state = restored["epoch_state"]

    if (
        candidate_epoch_state.epoch != 0
        or candidate_generator.last_epoch !=
            candidate_epoch_state.epoch
    ):
        raise RuntimeError(
            "IV-E replacement generator and key-manager epoch mismatch"
        )

    candidate_key_manager = KeyManager(candidate_epoch_state)
    candidate_operational_keys = derive_hardware_epoch_keys(
        candidate_epoch_state.session_key,
        t_sess,
        device_id,
        candidate_epoch_state.epoch,
    )
    candidate_operational_keys["state_digest"] = candidate_epoch_state.state_digest

    # Prepare replacement runtime records before publishing them.
    candidate_iv_b_state = {
        "generator": candidate_generator,
        "operational_seed": restored["operational_seed"],
        "drbg_output": None,
    }

    candidate_iv_c_state = {
        "auxiliary_output": None,
        "conditioned_output": None,
        "whitening_applied": None,
        "whitened_output": None,
        "temporary_material": None,
    }

    candidate_iv_d_state = {
        "session_namespace": session_namespace,
        "key_manager": candidate_key_manager,
        "operational_keys": candidate_operational_keys,
        "state_digest": candidate_epoch_state.state_digest,
        "whitening_probability": probability,
        "key_lifetime": restored["key_lifetime"],
        "whitening_history": restored["whitening_history"],
        "whitening_history_complete": restored["whitening_history_complete"],
    }

    # The persistent checkpoint is already committed and authenticated.
    # Publish the complete replacement runtime state only now.
    record["iv_b_state"] = candidate_iv_b_state
    record["iv_c_state"] = candidate_iv_c_state
    record["iv_d_state"] = candidate_iv_d_state

    return committed["response"], committed["duplicate"], device_counter, committed["controller_counter"]


async def send_json(writer: asyncio.StreamWriter, msg: dict):
    writer.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
    await writer.drain()





def load_experimental_udp_configuration():
    """Load explicitly selected hardware experiment parameters."""

    import os

    enabled = os.environ.get(
        "IV_G_EXPERIMENTAL_UDP", "0"
    )

    if enabled not in ("0", "1"):
        raise ValueError(
            "IV_G_EXPERIMENTAL_UDP must be 0 or 1"
        )

    if enabled == "0":
        return None

    port = int(os.environ.get(
        "IV_G_EXPERIMENTAL_UDP_PORT", "8766"
    ))

    payload_bytes = int(os.environ.get(
        "IV_G_EXPERIMENTAL_PAYLOAD_BYTES", "128"
    ))

    loss_percent = int(os.environ.get(
        "IV_G_EXPERIMENTAL_LOSS_PERCENT", "0"
    ))

    seed = int(os.environ.get(
        "IV_G_EXPERIMENTAL_RANDOM_SEED", "1001"
    ))

    if not 1024 <= port <= 65535:
        raise ValueError("Invalid experimental UDP port")

    if payload_bytes not in (64, 128, 256, 512):
        raise ValueError("Invalid experimental payload size")

    if loss_percent not in (0, 10, 20, 30, 40, 50, 60):
        raise ValueError("Invalid experimental loss percentage")

    if not 1 <= seed <= 2147483647:
        raise ValueError("Invalid experimental random seed")

    return {
        "udp_port": port,
        "payload_bytes": payload_bytes,
        "loss_percent": loss_percent,
        "seed": seed,
    }


class ExperimentalPacketLoss:
    """Reproducible application-layer packet-loss decisions."""

    def __init__(self, loss_percent, seed):
        import random

        if type(loss_percent) is not int or loss_percent not in (
            0, 10, 20, 30, 40, 50, 60
        ):
            raise ValueError("Invalid experimental loss percentage")

        if type(seed) is not int or not 1 <= seed <= 2147483647:
            raise ValueError("Invalid experimental random seed")

        self.loss_percent = loss_percent
        self.seed = seed

        # Independent experimental streams for DATA and ACK.
        self._data_rng = random.Random(seed)
        self._ack_rng = random.Random(seed ^ 0x5A5A5A5A)

        self.data_attempts = 0
        self.data_drops = 0
        self.ack_attempts = 0
        self.ack_drops = 0

    def drop_data(self):
        self.data_attempts += 1

        dropped = (
            self._data_rng.randrange(100)
            < self.loss_percent
        )

        if dropped:
            self.data_drops += 1

        return dropped

    def drop_ack(self):
        self.ack_attempts += 1

        dropped = (
            self._ack_rng.randrange(100)
            < self.loss_percent
        )

        if dropped:
            self.ack_drops += 1

        return dropped

    def snapshot(self):
        return {
            "configured_loss_percent": self.loss_percent,
            "experimental_seed": self.seed,
            "data_attempts": self.data_attempts,
            "data_drops": self.data_drops,
            "ack_attempts": self.ack_attempts,
            "ack_drops": self.ack_drops,
        }


def decode_udp_binary_frame(datagram: bytes) -> bytes:
    """Decode exactly one complete UDP binary frame."""

    if not isinstance(datagram, bytes):
        raise ValueError("Invalid UDP datagram type")

    if not 5 <= len(datagram) <= IVRP_ENVELOPE_MAX_SIZE + 4:
        raise ValueError("Invalid UDP datagram size")

    frame_length = int.from_bytes(
        datagram[:4], "big"
    )

    if not 1 <= frame_length <= IVRP_ENVELOPE_MAX_SIZE:
        raise ValueError("Invalid UDP binary frame length")

    if frame_length != len(datagram) - 4:
        raise ValueError("UDP frame length mismatch")

    return datagram[4:]


def encode_udp_binary_frame(frame: bytes) -> bytes:
    """Encode one complete binary frame as a UDP datagram."""

    if (
        not isinstance(frame, bytes)
        or not 1 <= len(frame) <= IVRP_ENVELOPE_MAX_SIZE
    ):
        raise ValueError("Invalid outgoing UDP frame")

    return len(frame).to_bytes(4, "big") + frame




def extract_udp_routing_context(packet: bytes):
    """Extract untrusted routing metadata from a data packet.

    This function does not authenticate the packet.
    Existing AEAD validation remains mandatory.
    """

    from secure_transport import PACKET_MAGIC, PACKET_VERSION

    if not isinstance(packet, bytes):
        raise ValueError("Invalid UDP packet type")

    if not (
        PACKET_HEADER_SIZE + PACKET_TAG_SIZE
        < len(packet)
        <= PACKET_HEADER_SIZE
        + PACKET_MAX_PAYLOAD
        + PACKET_TAG_SIZE
    ):
        raise ValueError("Invalid UDP protected packet length")

    header = packet[:PACKET_HEADER_SIZE]

    if header[:4] != (
        PACKET_MAGIC + bytes((PACKET_VERSION, 0))
    ):
        raise ValueError(
            "Invalid UDP packet magic, version or direction"
        )

    identity_length = header[20]

    if not 1 <= identity_length <= 64:
        raise ValueError("Invalid UDP device identity length")

    identity_field = header[21:85]

    identity = identity_field[:identity_length]

    if identity_field[identity_length:] != (
        b"\x00" * (64 - identity_length)
    ):
        raise ValueError("Invalid UDP identity padding")

    device_id = identity.decode("utf-8")

    if device_id not in DEVICES:
        raise ValueError("Unknown UDP device identity")

    return {
        "device_id": device_id,
        "session_binding_token": bytes(header[85:117]),
        "epoch": int.from_bytes(header[4:12], "big"),
        "sequence": int.from_bytes(header[12:20], "big"),
        "payload_bytes": (
            len(packet)
            - PACKET_HEADER_SIZE
            - PACKET_TAG_SIZE
        ),
    }



class ExperimentalUDPSessionRegistry:
    """Connection-owned routing for experimental UDP traffic."""

    def __init__(self):
        self._sessions = {}

    def register(self, device_id, t_sess, writer):

        record = DEVICES.get(device_id)

        if record is None:
            raise ValueError("Unknown experimental device")

        if (
            not record["connection_lock"].locked()
            or record.get("writer") is not writer
            or not record.get("connected")
            or writer.is_closing()
        ):
            raise RuntimeError(
                "UDP registration requires an active session owner"
            )

        if not isinstance(t_sess, bytes) or len(t_sess) != 32:
            raise ValueError("Invalid session binding token")

        if device_id in self._sessions:
            raise RuntimeError("UDP session already registered")

        tcp_peer = writer.get_extra_info("peername")

        if (
            not isinstance(tcp_peer, tuple)
            or len(tcp_peer) < 2
            or not isinstance(tcp_peer[0], str)
        ):
            raise RuntimeError(
                "Cannot establish authenticated TCP peer identity"
            )

        session = {
            "device_id": device_id,
            "session_binding_token": bytes(t_sess),
            "writer": writer,
            "tcp_peer_ip": tcp_peer[0],
            "udp_peer": None,
            "queue": asyncio.Queue(maxsize=8),
        }

        self._sessions[device_id] = session

        return session

    def resolve(self, routing_context):

        import hmac

        device_id = routing_context["device_id"]

        session = self._sessions.get(device_id)

        if session is None:
            return None

        record = DEVICES.get(device_id)

        if (
            record is None
            or not record["connection_lock"].locked()
            or not record.get("connected")
            or record.get("writer") is not session["writer"]
            or session["writer"].is_closing()
        ):
            return None

        if not hmac.compare_digest(
            routing_context["session_binding_token"],
            session["session_binding_token"],
        ):
            return None

        return session

    def unregister(self, device_id, writer):

        session = self._sessions.get(device_id)

        if session is None:
            return False

        if session["writer"] is not writer:
            return False

        del self._sessions[device_id]

        while not session["queue"].empty():
            session["queue"].get_nowait()

        return True



def encode_udp_application_response(frames):
    """Package an existing authenticated application response."""

    if not isinstance(frames, tuple):
        raise ValueError("Invalid application response container")

    if len(frames) not in (1, 2):
        raise ValueError("Invalid application response frame count")

    # The first frame is always the existing authenticated ACK.
    if not isinstance(frames[0], bytes) or len(frames[0]) != 37:
        raise ValueError("Invalid application ACK frame")

    # A successful application transaction also carries the
    # existing authenticated configuration response.
    if len(frames) == 2:
        config_frame = frames[1]

        if not isinstance(config_frame, bytes):
            raise ValueError("Invalid configuration frame type")

        if not (
            PACKET_HEADER_SIZE + PACKET_TAG_SIZE
            < len(config_frame)
            <= PACKET_HEADER_SIZE
            + PACKET_MAX_PAYLOAD
            + PACKET_TAG_SIZE
        ):
            raise ValueError("Invalid configuration frame length")

    return b"".join(
        encode_udp_binary_frame(frame)
        for frame in frames
    )


class ExperimentalUDPProtocol(asyncio.DatagramProtocol):
    """Bounded UDP reception for experimental transactions."""

    def __init__(self):
        self.transport = None
        self.queue = asyncio.Queue(maxsize=64)

        self.received_datagrams = 0
        self.invalid_datagrams = 0
        self.queue_overflow_drops = 0
        self.sent_datagrams = 0
        self.transport_errors = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.received_datagrams += 1

        try:
            frame = decode_udp_binary_frame(data)
        except ValueError:
            self.invalid_datagrams += 1
            return

        try:
            self.queue.put_nowait((frame, address))
        except asyncio.QueueFull:
            self.queue_overflow_drops += 1

    def error_received(self, exc):
        self.transport_errors += 1
        log.warning("Experimental UDP transport error: %s", exc)

    def connection_lost(self, exc):
        self.transport = None

    async def receive_frame(self):
        return await self.queue.get()

    def send_frame(self, frame, address):
        if self.transport is None or self.transport.is_closing():
            raise ConnectionError(
                "Experimental UDP transport unavailable"
            )

        datagram = encode_udp_binary_frame(frame)

        self.transport.sendto(datagram, address)
        self.sent_datagrams += 1

    def send_application_response(self, frames, address):

        if self.transport is None or self.transport.is_closing():
            raise ConnectionError(
                "Experimental UDP transport unavailable"
            )

        datagram = encode_udp_application_response(frames)

        self.transport.sendto(datagram, address)
        self.sent_datagrams += 1

    def snapshot(self):
        return {
            "received_datagrams": self.received_datagrams,
            "invalid_datagrams": self.invalid_datagrams,
            "queue_overflow_drops": self.queue_overflow_drops,
            "sent_datagrams": self.sent_datagrams,
            "transport_errors": self.transport_errors,
        }



async def dispatch_experimental_udp_frames(
    protocol,
    registry,
    configuration,
):
    """Route experimental datagrams to existing session owners."""

    counters = {
        "received_frames": 0,
        "invalid_routing_frames": 0,
        "unmatched_sessions": 0,
        "payload_size_mismatches": 0,
        "session_queue_overflows": 0,
        "dispatched_frames": 0,
    }

    try:
        while True:

            packet, address = await protocol.receive_frame()

            counters["received_frames"] += 1

            try:
                routing = extract_udp_routing_context(packet)
            except ValueError:
                counters["invalid_routing_frames"] += 1
                continue

            session = registry.resolve(routing)

            if session is None:
                counters["unmatched_sessions"] += 1
                continue

            if (
                not isinstance(address, tuple)
                or len(address) < 2
                or address[0] != session["tcp_peer_ip"]
            ):
                counters["unmatched_sessions"] += 1
                continue

            if (
                session["udp_peer"] is not None
                and address != session["udp_peer"]
            ):
                counters["unmatched_sessions"] += 1
                continue

            if (
                routing["payload_bytes"]
                != configuration["payload_bytes"]
            ):
                counters["payload_size_mismatches"] += 1
                continue

            try:
                session["queue"].put_nowait(
                    (packet, address)
                )
            except asyncio.QueueFull:
                counters["session_queue_overflows"] += 1
                continue

            counters["dispatched_frames"] += 1

    finally:
        log.info(
            "Experimental UDP dispatcher counters: %s",
            counters,
        )


async def create_experimental_udp_endpoint(configuration):
    """Create the configured experimental UDP endpoint."""

    if configuration is None:
        return None, None

    loop = asyncio.get_running_loop()

    transport, protocol = await loop.create_datagram_endpoint(
        ExperimentalUDPProtocol,
        local_addr=(
            HOST,
            configuration["udp_port"],
        ),
    )

    return transport, protocol


async def receive_binary_frame(reader: asyncio.StreamReader) -> bytes:
    """Read one 4-byte big-endian length-prefixed binary frame."""
    prefix = await reader.readexactly(4)
    frame_length = int.from_bytes(prefix, "big")
    maximum = IVRP_ENVELOPE_MAX_SIZE
    if not 1 <= frame_length <= maximum:
        raise ValueError("Invalid binary frame length")
    return await reader.readexactly(frame_length)


async def send_binary_frame(writer: asyncio.StreamWriter, frame: bytes):
    """Send one 4-byte big-endian length-prefixed binary frame."""
    maximum = IVRP_ENVELOPE_MAX_SIZE
    if not isinstance(frame, bytes) or not 1 <= len(frame) <= maximum:
        raise ValueError("Invalid outgoing binary frame")
    writer.write(len(frame).to_bytes(4, "big") + frame)
    await writer.drain()


# Maximum elapsed server-side time between challenge
# issuance and acceptance of the corresponding observation.
IV_G_CHALLENGE_LIFETIME_NS = 1_000_000_000

# Never evict an authenticated request nonce while its
# connection remains active. Exhaustion fails closed.
IV_G_MAX_FRESHNESS_REQUESTS_PER_CONNECTION = 65_536

IV_G_MAX_ENERGY_AGE_US = 100_000
IV_G_TRAFFIC_WINDOW_US = 1_000_000

# Conservative end-to-end limits, distinct from the
# device-side measurement age limits.
IV_G_MAX_END_TO_END_ENERGY_AGE_NS = (
    IV_G_MAX_ENERGY_AGE_US * 1_000
    + IV_G_CHALLENGE_LIFETIME_NS
)

IV_G_MAX_END_TO_END_TRAFFIC_AGE_NS = (
    IV_G_TRAFFIC_WINDOW_US * 1_000
    + IV_G_CHALLENGE_LIFETIME_NS
)


IV_G_REFRESH_REQUIRED_BODY = b"status=REFRESH_REQUIRED"


class IVGObservationExpired(ValueError):
    """Authenticated CONTROL observation exceeded its age limit."""


def evaluate_iv_g_control_freshness(
    *,
    energy_age_us: int,
    traffic_age_us: int,
    challenge_issued_ns: int,
    evaluated_at_ns: int,
) -> dict:
    """Validate conservative CONTROL measurement age bounds.

    Device-reported ages are authenticated by operational AEAD.
    The challenge issuance and evaluation timestamps originate
    exclusively from the server's monotonic clock.

    No synchronization between device and server wall clocks
    is required.
    """

    for value in (
        energy_age_us,
        traffic_age_us,
        challenge_issued_ns,
        evaluated_at_ns,
    ):
        if type(value) is not int or value < 0:
            raise ValueError(
                "Invalid CONTROL freshness timing value"
            )

    if energy_age_us > IV_G_MAX_ENERGY_AGE_US:
        raise ValueError(
            "Energy measurement exceeds local age limit"
        )

    if traffic_age_us >= IV_G_TRAFFIC_WINDOW_US:
        raise ValueError(
            "Traffic measurement exceeds local age limit"
        )

    elapsed_ns = evaluated_at_ns - challenge_issued_ns

    if elapsed_ns < 0:
        raise ValueError(
            "Invalid CONTROL monotonic timestamp ordering"
        )

    if elapsed_ns >= IV_G_CHALLENGE_LIFETIME_NS:
        raise IVGObservationExpired(
            "CONTROL observation expired at freshness evaluation"
        )

    energy_upper_ns = (
        energy_age_us * 1_000 + elapsed_ns
    )

    traffic_upper_ns = (
        traffic_age_us * 1_000 + elapsed_ns
    )

    if (
        energy_upper_ns
        > IV_G_MAX_END_TO_END_ENERGY_AGE_NS
    ):
        raise IVGObservationExpired(
            "Energy measurement exceeds end-to-end age limit"
        )

    if (
        traffic_upper_ns
        >= IV_G_MAX_END_TO_END_TRAFFIC_AGE_NS
    ):
        raise IVGObservationExpired(
            "Traffic measurement exceeds end-to-end age limit"
        )

    return {
        "evaluated_at_monotonic_ns": evaluated_at_ns,
        "challenge_elapsed_ns": elapsed_ns,
        "energy_age_upper_ns": energy_upper_ns,
        "traffic_age_upper_ns": traffic_upper_ns,
    }


def parse_iv_g_measurement_age(
    value: str,
    *,
    field: str,
    maximum_us: int,
) -> int:
    """Parse a bounded canonical unsigned measurement age."""

    if (
        not isinstance(value, str)
        or not value
        or len(value) > len(str(maximum_us))
        or not value.isascii()
        or not value.isdecimal()
        or (len(value) > 1 and value[0] == "0")
    ):
        raise ValueError(
            f"Invalid authenticated measurement age: {field}"
        )

    age_us = int(value)

    if not 0 <= age_us <= maximum_us:
        raise ValueError(
            f"Authenticated measurement age exceeds bound: {field}"
        )

    return age_us



def decode_authenticated_report(plaintext: bytes) -> dict:
    """Decode standard or fixed-size experimental telemetry."""

    if not isinstance(plaintext, bytes) or not plaintext:
        raise ValueError("Invalid authenticated plaintext")

    if not plaintext.startswith(b"A1;"):
        report = parse_report(plaintext.decode("utf-8"))
        report["experimental_payload"] = False
        report["payload_bytes"] = len(plaintext)
        return report

    payload_bytes = len(plaintext)

    if payload_bytes not in (64, 128, 256, 512):
        raise ValueError(
            "Invalid experimental application payload size"
        )

    body = plaintext.decode("ascii").rstrip(" ")
    fields = body.split(";")

    if len(fields) != 6 or fields[0] != "A1":
        raise ValueError(
            "Invalid experimental application report format"
        )

    if any(
        not field
        or any(character.isspace() for character in field)
        or "=" in field
        for field in fields[1:]
    ):
        raise ValueError(
            "Malformed experimental application field"
        )

    _, energy, traffic, sync, energy_age, traffic_age = fields

    canonical_body = (
        "type=APPLICATION;"
        f"energy={energy};"
        f"traffic={traffic};"
        f"sync={sync};"
        f"energy_age_us={energy_age};"
        f"traffic_age_us={traffic_age}"
    )

    # Reuse all existing semantic and freshness validation.
    report = parse_report(canonical_body)

    report["experimental_payload"] = True
    report["payload_bytes"] = payload_bytes

    return report


def parse_report(body: str) -> dict:
    """Strictly validate the device telemetry report."""
    if not isinstance(body, str) or not body:
        raise ValueError("Report body must be a non-empty string")

    values = {}
    for item in body.split(";"):
        if not item or "=" not in item:
            raise ValueError("Malformed report field")

        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip()

        if key not in {
            "type", "energy", "traffic", "sync",
            "energy_age_us", "traffic_age_us",
            "challenge",
        }:
            raise ValueError(f"Unknown report field: {key}")

        if key in values:
            raise ValueError(f"Duplicate report field: {key}")

        if not value:
            raise ValueError(f"Empty report value: {key}")

        values[key] = value

    report_type = values.get("type")

    if report_type not in {"CONTROL", "APPLICATION"}:
        raise ValueError("Invalid authenticated report type")

    required_fields = {
        "type", "energy", "traffic", "sync",
        "energy_age_us", "traffic_age_us",
    }

    if report_type == "CONTROL":
        required_fields.add("challenge")

    if set(values) != required_fields:
        raise ValueError(
            "Invalid field set for authenticated "
            + report_type + " report"
        )

    challenge = None

    if report_type == "CONTROL":

        encoded_challenge = values["challenge"]

        if (
            len(encoded_challenge) != 2 * IV_G_CHALLENGE_SIZE
            or any(
                character not in "0123456789abcdef"
                for character in encoded_challenge
            )
        ):
            raise ValueError(
                "Invalid canonical observation challenge"
            )

        challenge = bytes.fromhex(encoded_challenge)

        if len(challenge) != IV_G_CHALLENGE_SIZE:
            raise ValueError(
                "Invalid observation challenge length"
            )

    try:
        energy = float(values["energy"])
        traffic = float(values["traffic"])
    except ValueError as exc:
        raise ValueError("Energy and traffic must be numeric") from exc

    if not math.isfinite(energy) or not 0.0 <= energy <= 1.0:
        raise ValueError("Energy must be finite and normalized to [0,1]")

    if not math.isfinite(traffic) or traffic < 0.0:
        raise ValueError("Traffic must be finite and nonnegative")

    sync = values["sync"]
    if sync not in {"SYNCED", "DEGRADED", "UNSYNC"}:
        raise ValueError("Invalid synchronization state")

    energy_age_us = parse_iv_g_measurement_age(
        values["energy_age_us"],
        field="energy_age_us",
        maximum_us=IV_G_MAX_ENERGY_AGE_US,
    )

    traffic_age_us = parse_iv_g_measurement_age(
        values["traffic_age_us"],
        field="traffic_age_us",
        maximum_us=IV_G_TRAFFIC_WINDOW_US - 1,
    )

    return {
        "type": report_type,
        "energy": energy,
        "traffic": traffic,
        "sync": sync,
        "energy_age_us": energy_age_us,
        "traffic_age_us": traffic_age_us,
        "challenge": challenge,
    }



async def handle_client(reader: asyncio.StreamReader,
                        writer: asyncio.StreamWriter,
                        experimental_udp_registry=None,
                        experimental_udp_protocol=None,
                        experimental_packet_loss=None):
    peer = writer.get_extra_info("peername")
    device_id = None
    record = None
    lock_acquired = False
    experimental_udp_session = None
    tcp_receive_task = None
    udp_receive_task = None

    async def send_application_transaction_response(
        frames,
        udp_peer,
    ):

        if udp_peer is None:
            for frame in frames:
                await send_binary_frame(writer, frame)
            return

        if (
            experimental_udp_protocol is None
            or experimental_packet_loss is None
        ):
            raise RuntimeError(
                "Experimental UDP response interface unavailable"
            )

        # Validate the complete response before making
        # an experimental packet-loss decision.
        encode_udp_application_response(frames)

        if experimental_packet_loss.drop_ack():
            return

        try:
            experimental_udp_protocol.send_application_response(
                frames,
                udp_peer,
            )
        except (ConnectionError, OSError) as exc:
            log.warning(
                "%s UDP response transmission failed: %s",
                device_id,
                exc,
            )

    async def receive_session_transaction():
        nonlocal tcp_receive_task
        nonlocal udp_receive_task

        if experimental_udp_session is None:
            packet = await receive_binary_frame(reader)
            return packet, None

        if tcp_receive_task is None:
            tcp_receive_task = asyncio.create_task(
                receive_binary_frame(reader)
            )

        if udp_receive_task is None:
            udp_receive_task = asyncio.create_task(
                experimental_udp_session["queue"].get()
            )

        await asyncio.wait(
            (tcp_receive_task, udp_receive_task),
            return_when=asyncio.FIRST_COMPLETED,
        )

        # Preserve TCP control priority when both are ready.
        if tcp_receive_task.done():
            task = tcp_receive_task
            tcp_receive_task = None
            return task.result(), None

        task = udp_receive_task
        udp_receive_task = None

        packet, address = task.result()

        return packet, address

    def set_controller_sync_state(state, reason):
        """Publish the controller's synchronization assessment.

        Only the owning connection may modify this state.
        This function does not authorize cryptographic recovery.
        """

        if not lock_acquired or record is None:
            raise RuntimeError(
                "Synchronization update without device ownership"
            )

        if state not in ("SYNCED", "DEGRADED", "UNSYNC"):
            raise ValueError(
                "Invalid controller synchronization state"
            )

        previous = record.get("runtime_sync_state")

        record["runtime_sync_state"] = state
        record["runtime_sync_reason"] = reason
        record["runtime_sync_updated_monotonic"] = (
            time.monotonic()
        )

        if previous != state:
            log.info(
                "%s controller synchronization: %s -> %s (%s)",
                device_id,
                previous,
                state,
                reason,
            )

            log_event({
                "event": "IV_G_CONTROLLER_SYNC_TRANSITION",
                "device_id": device_id,
                "previous_state": previous,
                "current_state": state,
                "reason": reason,
            })

    log.info("TCP connection from %s", peer)

    async def receive_json(timeout=None):
        if timeout is None:
            line = await reader.readline()
        else:
            line = await asyncio.wait_for(reader.readline(), timeout=timeout)

        if not line:
            raise ConnectionError("Peer closed the connection")
        if len(line) > 8192:
            raise ValueError("Message too large")

        message = json.loads(line.decode("utf-8"))
        if not isinstance(message, dict):
            raise ValueError("Message must be a JSON object")
        return message

    try:
        # Detect abandoned TCP connections without weakening
        # authenticated session ownership or replay protection.
        tcp_socket = writer.get_extra_info("socket")

        if tcp_socket is None:
            raise ConnectionError("TCP socket unavailable")

        tcp_socket.setsockopt(
            socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1
        )
        tcp_socket.setsockopt(
            socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 10
        )
        tcp_socket.setsockopt(
            socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 3
        )
        tcp_socket.setsockopt(
            socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3
        )

        # The first message may be M_reg or a retry/resumption M_req.
        first_message = await receive_json(timeout=10)
        first_type = first_message.get("type")

        if first_type not in ("M_reg", "M_req"):
            raise ValueError("Expected IV-A M_reg or M_req")

        device_id = first_message.get("device_id")
        if not isinstance(device_id, str) or device_id not in DEVICES:
            raise ValueError("Unknown IV-A device identity")

        record = DEVICES[device_id]

        # Serialize registration and session establishment per device.
        if record["connection_lock"].locked():
            raise ValueError("Device already has an active connection")

        await record["connection_lock"].acquire()
        lock_acquired = True

        set_controller_sync_state(
            "UNSYNC",
            "new connection requires authenticated reconciliation",
        )

        record["runtime_sync_confirmation_pending"] = True
        record["runtime_last_authenticated_report"] = None

        # A cached policy decision does not establish that
        # this connection has received its configuration.
        runtime_initial_config_sent = False

        # Controller decisions belong to the device and the
        # authoritative interval, not to the TCP connection
        # or cryptographic epoch.
        record.setdefault("runtime_controller_decision", None)

        cached_decision = record["runtime_controller_decision"]

        if (
            cached_decision is not None
            and not isinstance(
                cached_decision, ControllerDecision
            )
        ):
            raise RuntimeError(
                "Invalid per-device controller decision state"
            )

        master_key = record["key"]

        # Do not retain an old in-memory bootstrap result while processing
        # a new registration or session request.
        record["iv_a_bootstrap"] = None
        record["iv_b_state"] = None
        record["iv_c_state"] = None
        record["iv_d_state"] = None

        if first_type == "M_reg":
            registration = first_message

            # Authenticate M_reg and persist center state before M_ack.
            registration_ack = process_registration_request(
                registration,
                device_id,
                master_key,
            )

            record["writer"] = writer
            record["connected"] = True

            await send_json(writer, registration_ack)

            log.info("%s completed IV-A registration", device_id)
            log_event({
                "event": "IV_A_REGISTRATION_COMPLETE",
                "device_id": device_id,
                "device_init_counter": registration_ack["device_counter"],
                "center_init_counter": registration_ack["center_counter"],
            })

            # Normal registration path: receive M_req after M_ack.
            session_request = await receive_json(timeout=10)

        else:
            # Reconnection/retry path: the device already has a pending
            # authenticated M_req and must not be forced to re-register.
            session_request = first_message

        if session_request.get("type") != "M_req":
            raise ValueError("Expected IV-A M_req")

        if session_request.get("device_id") != device_id:
            raise ValueError("M_req device identity mismatch")

        session_result = process_session_request(
            session_request,
            device_id,
            master_key,
        )

        record["iv_a_bootstrap"] = {
            "transcript_hash": session_result["transcript_hash"],
            "bootstrap_seed": session_result["bootstrap_seed"],
            "session_binding_token": session_result["session_binding_token"],
            "center_session_counter": session_result["center_session_counter"],
        }

        # IV-B/IV-C: reproduce the device's epoch-zero state using
        # the shared implementation and the authenticated session values.
        # The session_id below is only a local checkpoint namespace;
        # it is not transmitted or used in IV-B/IV-C cryptographic inputs.
        local_session_namespace = (
            "{}:{}".format(
                CENTER_ID,
                session_result["center_session_counter"],
            )
        )

        generation_context = GenerationContext(
            device_id=device_id,
            session_id=local_session_namespace,
            transcript_hash=session_result["session_binding_token"],
            control_center_id=CENTER_ID,
        )

        _, checkpoint_key = _iv_d_persistence_keys(master_key, device_id)
        session_counter = session_result["center_session_counter"]
        cache_restored = session_result.get("session_cache_restored")
        if not isinstance(cache_restored, bool):
            raise ValueError("Session result lacks cache-origin metadata")

        if cache_restored:
            stored_checkpoint = get_iv_d_checkpoint_state(
                device_id, session_counter
            )
            if stored_checkpoint is None:
                raise RuntimeError(
                    "Cached M_req has no persisted IV-D checkpoint; "
                    "refusing unsafe epoch-zero reinitialization"
                )

            restored = _open_iv_d_checkpoint(
                master_key=master_key,
                device_id=device_id,
                session_counter=session_counter,
                stored_record=stored_checkpoint,
                expected_session_binding=session_result["session_binding_token"],
                expected_bootstrap_seed=session_result["bootstrap_seed"],
                session_namespace=local_session_namespace,
            )

            if (
                restored["session_namespace"] != local_session_namespace
                or restored["session_binding"] != session_result["session_binding_token"]
                or restored["bootstrap_seed"] != session_result["bootstrap_seed"]
            ):
                raise ValueError("Restored IV-D checkpoint session mismatch")

            operational_seed = restored["operational_seed"]
            generator = StateGenerator(
                shared_secret=operational_seed,
                context=generation_context,
                initial_epoch=0,
                checkpoint_key=checkpoint_key,
            )
            generator.restore_checkpoint(restored["generator_checkpoint"])
            epoch_state = restored["epoch_state"]

            if generator.last_epoch != epoch_state.epoch:
                raise ValueError("Restored generator and IV-D epochs disagree")

            key_manager = KeyManager(epoch_state)
            operational_keys = derive_hardware_epoch_keys(
                epoch_state.session_key,
                session_result["session_binding_token"],
                device_id,
                epoch_state.epoch,
            )
            operational_keys["state_digest"] = epoch_state.state_digest
            initial_state_digest = epoch_state.state_digest

            drbg_output = None
            auxiliary_output = None
            conditioned_output = None
            whitening_applied = None
            whitened_output = None
            temporary_material = None

            log.info(
                "%s restored IV-D checkpoint at epoch %d",
                device_id, epoch_state.epoch,
            )

        else:
            operational_seed = session_result["bootstrap_seed"]
            generator = StateGenerator(
                shared_secret=operational_seed,
                context=generation_context,
                initial_epoch=0,
                checkpoint_key=checkpoint_key,
            )
            generated = generator.generate(
                0,
                whitening_probability=0.0,
            )

            initial_session_key = derive_initial_session_key(
                shared_secret_z=session_result["shared_secret_z"],
                temporary_material_0=generated.temporary_material,
                session_binding=session_result["session_binding_token"],
                device_id=device_id,
                controller_id=CENTER_ID,
            )

            initial_state_digest = hashlib.sha256(
                generated.whitened_output
                + generated.temporary_material
            ).digest()

            epoch_state = EpochState(
                epoch=0,
                session_key=initial_session_key,
                state_digest=initial_state_digest,
            )
            key_manager = KeyManager(epoch_state)

            operational_keys = derive_hardware_epoch_keys(
                initial_session_key,
                session_result["session_binding_token"],
                device_id,
                epoch_state.epoch,
            )
            operational_keys["state_digest"] = epoch_state.state_digest

            initial_key_lifetime = _iv_g_new_key_lifetime()

            sealed_checkpoint = _seal_iv_d_checkpoint(
                master_key=master_key,
                device_id=device_id,
                session_counter=session_counter,
                session_namespace=local_session_namespace,
                session_binding=session_result["session_binding_token"],
                bootstrap_seed=session_result["bootstrap_seed"],
                epoch_state=epoch_state,
                generator_checkpoint=generator.export_checkpoint(),
                whitening_history=[],
                key_lifetime=initial_key_lifetime,
            )
            commit_session_and_iv_d_checkpoint(
                device_id=device_id,
                session_counter=session_counter,
                fingerprint=session_result["session_request_fingerprint"],
                cache_nonce=session_result["session_cache_nonce"],
                cache_ciphertext=session_result["session_cache_ciphertext"],
                checkpoint_epoch=sealed_checkpoint["epoch"],
                checkpoint_nonce=sealed_checkpoint["nonce"],
                checkpoint_ciphertext=sealed_checkpoint["ciphertext"],
            )

            drbg_output = generated.drbg_output
            auxiliary_output = generated.auxiliary_output
            conditioned_output = generated.conditioned_output
            whitening_applied = generated.whitening_applied
            whitened_output = generated.whitened_output
            temporary_material = generated.temporary_material

        record["iv_b_state"] = {
            "generator": generator,
            "operational_seed": operational_seed,
            "drbg_output": drbg_output,
        }
        record["iv_c_state"] = {
            "auxiliary_output": auxiliary_output,
            "conditioned_output": conditioned_output,
            "whitening_applied": whitening_applied,
            "whitened_output": whitened_output,
            "temporary_material": temporary_material,
        }
        if cache_restored:
            initial_key_lifetime = restored["key_lifetime"]
            whitening_history = restored["whitening_history"]
            whitening_history_complete = restored[
                "whitening_history_complete"
            ]
        else:
            whitening_history = []
            whitening_history_complete = True

        record["iv_d_state"] = {
            "session_namespace": local_session_namespace,
            "key_manager": key_manager,
            "operational_keys": operational_keys,
            "state_digest": initial_state_digest,
            "whitening_probability": 0.0,
            "key_lifetime": initial_key_lifetime,
            "whitening_history": whitening_history,
            "whitening_history_complete": whitening_history_complete,
        }

        # Send M_res only after the server has successfully constructed
        # the same epoch-zero cryptographic state as the device.
        await send_json(writer, session_result["message"])

        # Mark the connection active only after successful initialization
        # and response transmission.
        record["writer"] = writer
        record["connected"] = True

        log.info("%s completed IV-A M_req/M_res exchange", device_id)
        log_event({
            "event": "IV_A_SESSION_ESTABLISHMENT_COMPLETE",
            "device_id": device_id,
            "center_session_counter": session_result["center_session_counter"],
            "authenticated_device_session_counter": (
                session_result.get(
                    "authenticated_device_session_counter"
                )
            ),
            "session_cache_restored": cache_restored,
            "fresh_registration": first_type == "M_reg",
            "fresh_session_establishment": (
                first_type == "M_reg" and not cache_restored
            ),
            "initial_epoch": key_manager.committed_state.epoch,
        })

        # Continue on the same TCP connection with length-prefixed binary
        # application frames after the newline-delimited IV-A handshake.
        keys = record["iv_d_state"]["operational_keys"]
        key_manager = record["iv_d_state"]["key_manager"]
        t_sess = session_result["session_binding_token"]

        if experimental_udp_registry is not None:
            experimental_udp_session = (
                experimental_udp_registry.register(
                    device_id,
                    t_sess,
                    writer,
                )
            )

            log.info(
                "%s registered experimental UDP session",
                device_id,
            )

        # Stop-and-wait replay handling.
        # Cache exact authenticated responses for datagram migration.
        # Existing TCP duplicates remain suppressed until the
        # datagram transport and response matching are implemented.
        last_sequence = None
        last_request_digest = None

        # Retain only the latest authenticated response.
        last_authenticated_response = None

        session_key_lifetime = _iv_g_resolve_key_lifetime(
            record["iv_d_state"]["key_lifetime"],
            time.monotonic(),
        )

        log_event({
            "event": "IV_G_SESSION_KEY_LIFETIME_RESOLVED",
            "device_id": device_id,
            "epoch": key_manager.committed_state.epoch,
            "checkpoint_restored": cache_restored,
            "origin_known":
                session_key_lifetime["origin_known"],
            "origin_status":
                session_key_lifetime["origin_status"],
            "key_lifetime_origin_monotonic":
                session_key_lifetime["origin_monotonic"],
            "forced_expiration":
                not session_key_lifetime["origin_known"],
            "connection_local_timer_reset": False,
        })

        last_rekey_retry = get_iv_d_transition_replay(
            device_id, session_counter
        )
        iv_d_recovery_probe_expected = False
        iv_e_partial_rekey_expected = False
        iv_e_authorized_interval_id = None
        iv_d_recovery_sync_context = None
        last_ivsr_request_digest = None
        last_ivss_response = None

        # The cached IVSS response is valid only within
        # its original controller authorization interval.
        last_ivss_control_interval_id = None

        # IV-G freshness state is bound to this authenticated
        # connection, session and cryptographic epoch.
        pending_freshness_challenge = None

        # Authenticated reconciliation permits a subsequent
        # operational-key confirmation, not immediate admission.
        runtime_reconciliation_completed = False

        # Retain authenticated request nonces throughout this
        # connection to prevent challenge-lifetime renewal.
        # The set has a strict admission bound; no nonce eviction
        # or epoch-triggered reset is permitted.
        freshness_request_nonces = set()

        # IV-G recovery observations are connection-local,
        # single-use and independent of operational AEAD.
        pending_recovery_observation_challenge = None
        accepted_recovery_observation = None

        # Retain authenticated IVRQ nonces without eviction
        # for the lifetime of this connection.
        recovery_observation_nonces = set()

        # An authenticated IVFM indication requires a fresh
        # recovery observation before any other protocol work.
        #
        # Preserve the pre-mismatch operational provenance
        # independently of the suspended runtime state.
        pending_authenticated_epoch_mismatch = None

        if last_rekey_retry is not None:
            restored_epoch = key_manager.committed_state.epoch
            if (
                last_rekey_retry["next_epoch"] != restored_epoch
                or last_rekey_retry["previous_epoch"] + 1 != restored_epoch
            ):
                raise RuntimeError(
                    "Persisted IV-D replay record does not match restored epoch"
                )

        while True:
            packet, udp_peer = await receive_session_transaction()

            udp_authenticated_sequence = None
            udp_authenticated_plaintext = None
            udp_report = None

            if udp_peer is not None:

                if (
                    experimental_udp_session is None
                    or udp_peer[0]
                        != experimental_udp_session["tcp_peer_ip"]
                    or (
                        experimental_udp_session["udp_peer"]
                        is not None
                        and udp_peer
                            != experimental_udp_session["udp_peer"]
                    )
                ):
                    continue

                # Datagram traffic cannot interrupt an authenticated
                # control, synchronization or recovery transaction.
                if (
                    not runtime_reconciliation_completed
                    or not runtime_initial_config_sent
                    or pending_authenticated_epoch_mismatch is not None
                    or pending_recovery_observation_challenge is not None
                    or accepted_recovery_observation is not None
                    or pending_freshness_challenge is not None
                    or iv_d_recovery_probe_expected
                    or iv_e_partial_rekey_expected
                ):
                    continue

                try:
                    routing = extract_udp_routing_context(packet)

                    current_epoch = (
                        key_manager.committed_state.epoch
                    )

                    if (
                        routing["device_id"] != device_id
                        or routing["epoch"] != current_epoch
                        or not hmac.compare_digest(
                            routing["session_binding_token"],
                            t_sess,
                        )
                    ):
                        continue

                    (
                        udp_authenticated_sequence,
                        udp_authenticated_plaintext,
                    ) = decrypt_data_packet(
                        keys["k_aead"],
                        keys["k_enc_nonce"],
                        device_id,
                        t_sess,
                        current_epoch,
                        0,
                        packet,
                        state_digest=keys["state_digest"],
                    )

                    # Only authenticated experimental APPLICATION
                    # reports may use the UDP transport.
                    udp_report = decode_authenticated_report(
                        udp_authenticated_plaintext
                    )

                    if (
                        udp_report["type"] != "APPLICATION"
                        or not udp_report.get(
                            "experimental_payload", False
                        )
                        or udp_report["sync"] != "SYNCED"
                    ):
                        continue

                    if (
                        last_sequence is not None
                        and udp_authenticated_sequence < last_sequence
                    ):
                        continue

                    if (
                        last_sequence is not None
                        and udp_authenticated_sequence == last_sequence
                        and not hmac.compare_digest(
                            hashlib.sha256(packet).digest(),
                            last_request_digest,
                        )
                    ):
                        continue

                except (
                    InvalidTag,
                    ValueError,
                    TypeError,
                    KeyError,
                ):
                    # Invalid datagrams must not terminate the
                    # authenticated TCP session or trigger recovery.
                    continue

                if experimental_udp_session["udp_peer"] is None:
                    experimental_udp_session["udp_peer"] = udp_peer

                    log_event({
                        "event":
                            "IV_E_EXPERIMENTAL_UDP_PEER_BOUND",
                        "device_id": device_id,
                        "peer_ip": udp_peer[0],
                        "peer_port": udp_peer[1],
                    })

                elif (
                    experimental_udp_session["udp_peer"]
                    != udp_peer
                ):
                    continue

                if experimental_packet_loss is None:
                    raise RuntimeError(
                        "Experimental DATA loss interface unavailable"
                    )

                # Apply loss only to authenticated experimental
                # DATA attempts, including exact retransmissions.
                if experimental_packet_loss.drop_data():
                    continue

                if (
                    last_sequence is not None
                    and udp_authenticated_sequence == last_sequence
                ):
                    cached = last_authenticated_response

                    if cached is None:
                        continue

                    if (
                        cached.get("transport") != "udp"
                        or cached["epoch"] != current_epoch
                        or cached["sequence"]
                            != udp_authenticated_sequence
                        or not hmac.compare_digest(
                            cached["session_binding_token"],
                            t_sess,
                        )
                        or not hmac.compare_digest(
                            cached["request_digest"],
                            hashlib.sha256(packet).digest(),
                        )
                    ):
                        continue

                    await send_application_transaction_response(
                        cached["frames"],
                        udp_peer,
                    )

                    record["last_seen"] = time.time()

                    log_event({
                        "event":
                            "IV_E_EXPERIMENTAL_DUPLICATE_RESPONSE",
                        "device_id": device_id,
                        "epoch": current_epoch,
                        "sequence": udp_authenticated_sequence,
                    })

                    continue

                # Fresh authenticated UDP application packets
                # continue through the existing admission path.
                # Reuse the authenticated sequence and plaintext
                # without repeating AEAD decryption.

            request_digest = hashlib.sha256(packet).digest()

            # An authenticated epoch mismatch suspends all
            # ordinary and cached operational admission.
            #
            # Only a fresh authenticated recovery observation
            # request may advance this protocol state.
            if (
                pending_authenticated_epoch_mismatch
                is not None
                and packet[:4] != b"IVRQ"
            ):
                raise ValueError(
                    "Authenticated epoch mismatch must "
                    "be followed by IVRQ"
                )

            # A pending recovery challenge permits only its
            # observation or an exact authenticated IVRQ retry.
            if (
                pending_recovery_observation_challenge
                is not None
                and packet[:4] not in (b"IVRQ", b"IVRO")
            ):
                raise ValueError(
                    "Recovery observation exchange interrupted"
                )

            # An accepted observation is usable only by the
            # immediately following synchronization request.
            if (
                accepted_recovery_observation is not None
                and packet[:4] != b"IVSR"
            ):
                raise ValueError(
                    "Accepted recovery observation must "
                    "be followed by IVSR"
                )

            # IV-D authenticated synchronization request. This must be
            # dispatched before IV-E and ordinary encrypted data packets.
            # IV-G authenticated observation freshness request.
            # =============================================
            # IV-G recovery observation freshness request
            # =============================================

            if packet[:4] == b"IVRQ":

                # A new authenticated recovery transaction may
                # begin during an established operational session.
                #
                # Existing recovery and ordinary freshness
                # transactions must not be interrupted.
                if (
                    iv_d_recovery_probe_expected
                    or iv_e_partial_rekey_expected
                    or pending_freshness_challenge is not None
                ):
                    raise ValueError(
                        "Recovery observation not permitted "
                        "in the current protocol state"
                    )

                if accepted_recovery_observation is not None:
                    raise ValueError(
                        "Accepted recovery observation must "
                        "be consumed by IVSR"
                    )

                bootstrap = record.get("iv_a_bootstrap")

                if not isinstance(bootstrap, dict):
                    raise RuntimeError(
                        "Recovery observation bootstrap unavailable"
                    )

                recovery_server_epoch = (
                    key_manager.committed_state.epoch
                )

                recovery_observation_key = derive_iv_d_sync_key(
                    bootstrap["bootstrap_seed"],
                    t_sess,
                    device_id,
                )

                recovery_request = (
                    parse_recovery_observation_request(
                        packet,
                        k_sync=recovery_observation_key,
                        expected_device_id=device_id,
                        expected_t_sess=t_sess,
                        server_epoch=recovery_server_epoch,
                    )
                )

                recovery_now_ns = time.monotonic_ns()

                if (
                    pending_authenticated_epoch_mismatch
                    is not None
                ):

                    mismatch_context = (
                        pending_authenticated_epoch_mismatch
                    )

                    if (
                        mismatch_context["device_id"]
                        != device_id
                        or not hmac.compare_digest(
                            mismatch_context["t_sess"],
                            t_sess,
                        )
                        or mismatch_context["session_counter"]
                        != session_counter
                        or mismatch_context["device_epoch"]
                        != recovery_request.device_epoch
                        or mismatch_context["server_epoch"]
                        != recovery_server_epoch
                        or recovery_server_epoch
                        != key_manager.committed_state.epoch
                        or recovery_request.device_epoch
                        >= recovery_server_epoch
                    ):
                        raise ValueError(
                            "Recovery observation does not "
                            "match authenticated epoch mismatch"
                        )

                    if (
                        runtime_reconciliation_completed
                        or runtime_initial_config_sent
                        or record.get("runtime_sync_state")
                            != "UNSYNC"
                        or record.get(
                            "runtime_sync_confirmation_pending"
                        ) is not True
                        or pending_freshness_challenge
                            is not None
                        or pending_recovery_observation_challenge
                            is not None
                        or accepted_recovery_observation
                            is not None
                        or iv_d_recovery_probe_expected
                        or iv_e_partial_rekey_expected
                    ):
                        raise RuntimeError(
                            "Invalid pending epoch-mismatch "
                            "admission state"
                        )

                if (
                    pending_recovery_observation_challenge
                    is not None
                ):
                    previous = (
                        pending_recovery_observation_challenge
                    )

                    if recovery_now_ns < previous["expires_at_ns"]:

                        if hmac.compare_digest(
                            previous["request_digest"],
                            request_digest,
                        ):
                            # TCP already carries the original
                            # response. Do not renew its lifetime
                            # or enqueue another IVRS response.
                            log_event({
                                "event":
                                    "IV_G_RECOVERY_IVRQ_DUPLICATE_IGNORED",
                                "device_id": device_id,
                            })

                            continue

                        raise ValueError(
                            "An unconsumed recovery challenge "
                            "is already outstanding"
                        )

                    pending_recovery_observation_challenge = None

                if (
                    recovery_request.nonce
                    in recovery_observation_nonces
                ):
                    raise ValueError(
                        "Replayed recovery observation nonce"
                    )

                if (
                    len(recovery_observation_nonces)
                    >= IV_G_MAX_FRESHNESS_REQUESTS_PER_CONNECTION
                ):
                    raise ValueError(
                        "Recovery observation nonce history exhausted"
                    )

                recovery_challenge = os.urandom(
                    IV_G_RO_CHALLENGE_SIZE
                )

                recovery_response = (
                    build_recovery_observation_response(
                        k_sync=recovery_observation_key,
                        request=recovery_request,
                        challenge=recovery_challenge,
                        server_epoch=recovery_server_epoch,
                    )
                )

                # Capture the original operational admission
                # state, not the already suspended state following
                # an authenticated IVFM indication.
                if (
                    pending_authenticated_epoch_mismatch
                    is not None
                ):

                    mismatch_context = (
                        pending_authenticated_epoch_mismatch
                    )

                    recovery_started_from_reconciled_session = (
                        mismatch_context[
                            "started_from_reconciled_session"
                        ]
                    )

                    recovery_started_from_configured_session = (
                        mismatch_context[
                            "started_from_configured_session"
                        ]
                    )

                    previous_runtime_sync_state = (
                        mismatch_context[
                            "previous_runtime_sync_state"
                        ]
                    )

                    recovery_trigger = (
                        "AUTHENTICATED_EPOCH_MISMATCH"
                    )

                else:

                    recovery_started_from_reconciled_session = (
                        runtime_reconciliation_completed
                    )

                    recovery_started_from_configured_session = (
                        runtime_initial_config_sent
                    )

                    previous_runtime_sync_state = record.get(
                        "runtime_sync_state",
                        "UNSYNC",
                    )

                    recovery_trigger = (
                        "AUTHENTICATED_RECOVERY_REQUEST"
                    )

                # Authentication, nonce admission and response
                # construction have succeeded.
                #
                # Suspend ordinary operational admission before
                # publishing the new recovery challenge.
                runtime_reconciliation_completed = False
                runtime_initial_config_sent = False

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                record[
                    "runtime_last_authenticated_report"
                ] = None

                # An earlier IVSR response must never authorize
                # the new recovery transaction.
                last_ivsr_request_digest = None
                last_ivss_response = None
                last_ivss_control_interval_id = None

                # These contexts must not survive admission
                # of a new recovery transaction.
                iv_d_recovery_sync_context = None
                iv_e_authorized_interval_id = None

                # Preserve the ordinary controller decision.
                # Recovery-specific evaluation is transaction-local.
                #
                # Preserve last_sequence, last_request_digest
                # and last_rekey_retry. Their retirement remains
                # subject to authenticated operational confirmation.
                set_controller_sync_state(
                    "UNSYNC",
                    "authenticated recovery observation "
                    "transaction admitted",
                )

                recovery_observation_nonces.add(
                    recovery_request.nonce
                )

                recovery_issued_ns = time.monotonic_ns()

                pending_recovery_observation_challenge = {
                    "request": recovery_request,
                    "request_digest": request_digest,
                    "challenge": recovery_challenge,
                    "server_epoch": recovery_server_epoch,
                    "started_from_reconciled_session":
                        recovery_started_from_reconciled_session,
                    "started_from_configured_session":
                        recovery_started_from_configured_session,
                    "previous_runtime_sync_state":
                        previous_runtime_sync_state,
                    "recovery_trigger": recovery_trigger,
                    "issued_at_ns": recovery_issued_ns,
                    "expires_at_ns": (
                        recovery_issued_ns
                        + IV_G_CHALLENGE_LIFETIME_NS
                    ),
                }

                # The authenticated IVRQ has now established
                # its own single-use recovery challenge.
                #
                # Retire the preceding mismatch context.
                # Do not retain a second admission capability.
                pending_authenticated_epoch_mismatch = None

                await send_binary_frame(
                    writer,
                    recovery_response,
                )

                record["last_seen"] = time.time()

                log_event({
                    "event":
                        "IV_G_RECOVERY_CHALLENGE_ISSUED",
                    "device_id": device_id,
                    "device_epoch":
                        recovery_request.device_epoch,
                    "server_epoch":
                        recovery_server_epoch,
                    "started_from_reconciled_session":
                        recovery_started_from_reconciled_session,
                    "started_from_configured_session":
                        recovery_started_from_configured_session,
                    "previous_runtime_sync_state":
                        previous_runtime_sync_state,
                    "current_runtime_sync_state":
                        record["runtime_sync_state"],
                    "recovery_trigger": recovery_trigger,
                    "operational_admission_suspended": True,
                    "fresh_configuration_required": True,
                    "lifetime_ns":
                        IV_G_CHALLENGE_LIFETIME_NS,
                })

                continue

            # =============================================
            # IV-G authenticated recovery observation
            # =============================================

            if packet[:4] == b"IVRO":

                if (
                    runtime_reconciliation_completed
                    or runtime_initial_config_sent
                    or iv_d_recovery_probe_expected
                    or iv_e_partial_rekey_expected
                    or pending_freshness_challenge is not None
                    or not record.get(
                        "runtime_sync_confirmation_pending",
                        False,
                    )
                    or record.get("runtime_sync_state") != "UNSYNC"
                ):
                    raise ValueError(
                        "Recovery observation received "
                        "in an invalid protocol state"
                    )

                if accepted_recovery_observation is not None:
                    raise ValueError(
                        "Recovery observation already accepted"
                    )

                pending = (
                    pending_recovery_observation_challenge
                )

                if pending is None:
                    raise ValueError(
                        "IVRO has no outstanding challenge"
                    )

                bootstrap = record.get("iv_a_bootstrap")

                if not isinstance(bootstrap, dict):
                    raise RuntimeError(
                        "Recovery observation bootstrap unavailable"
                    )

                recovery_server_epoch = (
                    key_manager.committed_state.epoch
                )

                if (
                    pending["request"].device_id != device_id
                    or pending["request"].t_sess != t_sess
                    or pending["server_epoch"]
                        != recovery_server_epoch
                ):
                    raise ValueError(
                        "Recovery observation context changed"
                    )

                recovery_observation_key = derive_iv_d_sync_key(
                    bootstrap["bootstrap_seed"],
                    t_sess,
                    device_id,
                )

                recovery_observation = (
                    parse_recovery_observation(
                        packet,
                        k_sync=recovery_observation_key,
                        request=pending["request"],
                        expected_challenge=pending["challenge"],
                        expected_server_epoch=recovery_server_epoch,
                    )
                )

                # Consume the authenticated challenge exactly
                # once, including when its observation is stale.
                pending_recovery_observation_challenge = None

                recovery_accepted_ns = time.monotonic_ns()

                if (
                    recovery_accepted_ns
                    < pending["issued_at_ns"]
                ):
                    raise ValueError(
                        "Invalid recovery observation timestamp"
                    )

                if (
                    recovery_accepted_ns
                    >= pending["expires_at_ns"]
                ):
                    raise IVGObservationExpired(
                        "Authenticated recovery observation expired"
                    )

                recovery_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            pending["issued_at_ns"]
                        ),
                        evaluated_at_ns=recovery_accepted_ns,
                    )
                )

                accepted_recovery_observation = {
                    "observation": recovery_observation,
                    "issued_at_ns": pending["issued_at_ns"],
                    "expires_at_ns": pending["expires_at_ns"],
                    "accepted_at_ns": recovery_accepted_ns,
                    "freshness_at_acceptance": recovery_freshness,
                    "started_from_reconciled_session":
                        pending["started_from_reconciled_session"],
                    "started_from_configured_session":
                        pending["started_from_configured_session"],
                    "previous_runtime_sync_state":
                        pending["previous_runtime_sync_state"],
                    "recovery_trigger":
                        pending["recovery_trigger"],
                }

                record["last_seen"] = time.time()

                log_event({
                    "event":
                        "IV_G_RECOVERY_OBSERVATION_ACCEPTED",
                    "device_id": device_id,
                    "device_epoch":
                        recovery_observation.device_epoch,
                    "server_epoch":
                        recovery_observation.server_epoch,
                    "energy":
                        recovery_observation.energy,
                    "offered_traffic_pps":
                        recovery_observation.offered_traffic_pps,
                    "energy_age_us":
                        recovery_observation.energy_age_us,
                    "traffic_age_us":
                        recovery_observation.traffic_age_us,
                    "freshness": recovery_freshness,
                    "recovery_trigger":
                        pending["recovery_trigger"],
                    "started_from_reconciled_session":
                        pending["started_from_reconciled_session"],
                    "started_from_configured_session":
                        pending["started_from_configured_session"],
                    "previous_runtime_sync_state":
                        pending["previous_runtime_sync_state"],
                })

                # IVRO does not authorize recovery, application
                # admission, key evolution or policy publication.
                # The immediately following IVSR consumes it.
                continue

            if packet[:4] == b"IVFQ":

                if not runtime_reconciliation_completed:
                    raise ValueError(
                        "Freshness request requires authenticated "
                        "synchronization reconciliation"
                    )

                if (
                    iv_d_recovery_probe_expected
                    or iv_e_partial_rekey_expected
                ):
                    raise ValueError(
                        "Freshness request received during "
                        "pending synchronization recovery"
                    )

                bootstrap = record.get("iv_a_bootstrap")

                if not isinstance(bootstrap, dict):
                    raise RuntimeError(
                        "Freshness authentication bootstrap unavailable"
                    )

                freshness_epoch = (
                    key_manager.committed_state.epoch
                )

                freshness_key = derive_iv_d_sync_key(
                    bootstrap["bootstrap_seed"],
                    t_sess,
                    device_id,
                )

                freshness_request = parse_freshness_request(
                    packet,
                    k_sync=freshness_key,
                    expected_device_id=device_id,
                    expected_t_sess=t_sess,
                    expected_epoch=freshness_epoch,
                    allow_behind_epoch=True,
                )

                freshness_now_ns = time.monotonic_ns()

                freshness_epoch_mismatch = (
                    freshness_request.epoch < freshness_epoch
                )

                if (
                    freshness_epoch_mismatch
                    and pending_freshness_challenge is not None
                ):
                    raise ValueError(
                        "Authenticated epoch mismatch received "
                        "during an outstanding ordinary "
                        "freshness transaction"
                    )

                if pending_freshness_challenge is not None:

                    previous = pending_freshness_challenge

                    previous_is_active = (
                        previous["epoch"] == freshness_epoch
                        and previous["t_sess"] == t_sess
                        and freshness_now_ns <
                            previous["expires_at_ns"]
                    )

                    if previous_is_active:

                        if hmac.compare_digest(
                            previous["request_nonce"],
                            freshness_request.nonce,
                        ):
                            # The original authenticated IVFS
                            # response has already been written to
                            # this reliable, ordered TCP stream.
                            # Do not enqueue a second response.
                            # Do not renew the challenge lifetime.
                            record["last_seen"] = time.time()

                            log_event({
                                "event":
                                    "IV_G_FRESHNESS_DUPLICATE_IGNORED",
                                "device_id": device_id,
                                "epoch": freshness_epoch,
                            })

                            continue

                        raise ValueError(
                            "An unconsumed freshness challenge "
                            "is already outstanding"
                        )

                    pending_freshness_challenge = None

                if freshness_request.nonce in freshness_request_nonces:
                    raise ValueError(
                        "Replayed freshness request nonce"
                    )

                if (
                    len(freshness_request_nonces)
                    >= IV_G_MAX_FRESHNESS_REQUESTS_PER_CONNECTION
                ):
                    raise ValueError(
                        "Freshness request history exhausted; "
                        "authenticated reconnection required"
                    )

                # An authenticated behind-epoch request
                # receives an IVFM synchronization indication,
                # not an ordinary freshness challenge.
                if freshness_epoch_mismatch:

                    if (
                        not runtime_reconciliation_completed
                        or iv_d_recovery_probe_expected
                        or iv_e_partial_rekey_expected
                        or pending_freshness_challenge is not None
                        or pending_recovery_observation_challenge
                            is not None
                        or accepted_recovery_observation
                            is not None
                    ):
                        raise ValueError(
                            "Authenticated epoch mismatch "
                            "not permitted in current "
                            "protocol state"
                        )

                    # The device epoch has already been
                    # authenticated by parse_freshness_request.
                    #
                    # The server epoch is taken exclusively
                    # from the committed operational state.
                    if (
                        freshness_request.epoch >=
                            freshness_epoch
                        or key_manager.committed_state.epoch !=
                            freshness_epoch
                    ):
                        raise RuntimeError(
                            "Invalid authenticated epoch "
                            "mismatch context"
                        )

                    mismatch_response = (
                        build_freshness_mismatch_response(
                            k_sync=freshness_key,
                            request=freshness_request,
                            server_epoch=freshness_epoch,
                        )
                    )

                    # Consume the authenticated IVFQ nonce
                    # before transmitting its response.
                    #
                    # Never permit the same nonce to initiate
                    # a second freshness transaction.
                    freshness_request_nonces.add(
                        freshness_request.nonce
                    )

                    previous_runtime_sync_state = record.get(
                        "runtime_sync_state",
                        "UNSYNC",
                    )

                    previous_configuration_ready = (
                        runtime_initial_config_sent
                    )

                    if (
                        pending_authenticated_epoch_mismatch
                        is not None
                    ):
                        raise RuntimeError(
                            "Authenticated mismatch context "
                            "already outstanding"
                        )

                    # Preserve the authenticated session and
                    # epoch context before invalidating the
                    # ordinary operational admission state.
                    pending_authenticated_epoch_mismatch = {
                        "device_id": device_id,
                        "t_sess": bytes(t_sess),
                        "session_counter": session_counter,
                        "device_epoch":
                            freshness_request.epoch,
                        "server_epoch":
                            freshness_epoch,
                        "started_from_reconciled_session":
                            runtime_reconciliation_completed,
                        "started_from_configured_session":
                            previous_configuration_ready,
                        "previous_runtime_sync_state":
                            previous_runtime_sync_state,
                    }

                    # Suspend ordinary operational admission.
                    #
                    # A subsequent IVRQ / IVRS / IVRO and
                    # IVSR / IVSS exchange is mandatory.
                    runtime_reconciliation_completed = False
                    runtime_initial_config_sent = False

                    record[
                        "runtime_sync_confirmation_pending"
                    ] = True

                    record[
                        "runtime_last_authenticated_report"
                    ] = None

                    # Invalidate obsolete synchronization
                    # response caches.
                    last_ivsr_request_digest = None
                    last_ivss_response = None
                    last_ivss_control_interval_id = None

                    pending_freshness_challenge = None

                    pending_recovery_observation_challenge = None
                    accepted_recovery_observation = None

                    # No fresh recovery observation has yet
                    # been received. The energy-dependent
                    # bounded-replay decision remains pending.
                    set_controller_sync_state(
                        "UNSYNC",
                        "authenticated IVFQ epoch mismatch; "
                        "fresh recovery authorization required",
                    )

                    # Preserve:
                    #
                    # - committed operational keys
                    # - committed cryptographic epoch
                    # - persistent recovery budgets
                    # - ordinary sequence high-water
                    # - durable epoch-transition retry state
                    # - existing interval controller decision
                    #
                    # IVFM provides synchronization evidence
                    # only, not cryptographic authorization.

                    await send_binary_frame(
                        writer,
                        mismatch_response,
                    )

                    record["last_seen"] = time.time()

                    log_event({
                        "event":
                            "IV_G_AUTHENTICATED_EPOCH_MISMATCH",
                        "device_id": device_id,
                        "device_epoch":
                            freshness_request.epoch,
                        "server_epoch":
                            freshness_epoch,
                        "epoch_gap": (
                            freshness_epoch
                            - freshness_request.epoch
                        ),
                        "previous_sync_state":
                            previous_runtime_sync_state,
                        "previous_configuration_ready":
                            previous_configuration_ready,
                        "synchronization": "UNSYNC",
                        "freshness_challenge_issued": False,
                        "recovery_authorized": False,
                        "partial_rekey_authorized": False,
                        "key_update_authorized": False,
                        "ordinary_communication_suspended": True,
                        "pending_mismatch_context": True,
                        "next_permitted_frame": "IVRQ",
                        "next_required_exchange":
                            "AUTHENTICATED_RECOVERY_OBSERVATION",
                    })

                    continue

                # Ordinary freshness challenges require
                # exact authenticated epoch equality.
                if freshness_request.epoch != freshness_epoch:
                    raise RuntimeError(
                        "Ordinary freshness challenge "
                        "requires matching cryptographic epochs"
                    )

                freshness_challenge = os.urandom(
                    IV_G_CHALLENGE_SIZE
                )

                freshness_response = build_freshness_response(
                    k_sync=freshness_key,
                    request=freshness_request,
                    challenge=freshness_challenge,
                )

                issued_at_ns = time.monotonic_ns()

                freshness_request_nonces.add(
                    freshness_request.nonce
                )

                pending_freshness_challenge = {
                    "device_id": device_id,
                    "t_sess": t_sess,
                    "epoch": freshness_epoch,
                    "request_nonce": freshness_request.nonce,
                    "challenge": freshness_challenge,
                    "issued_at_ns": issued_at_ns,
                    "expires_at_ns": (
                        issued_at_ns
                        + IV_G_CHALLENGE_LIFETIME_NS
                    ),
                }

                await send_binary_frame(
                    writer,
                    freshness_response,
                )

                record["last_seen"] = time.time()

                log_event({
                    "event": "IV_G_FRESHNESS_CHALLENGE_ISSUED",
                    "device_id": device_id,
                    "epoch": freshness_epoch,
                    "lifetime_ns": IV_G_CHALLENGE_LIFETIME_NS,
                })

                continue

            if packet[:4] == b"IVSR":

                bootstrap = record.get("iv_a_bootstrap")
                if not isinstance(bootstrap, dict):
                    raise RuntimeError("IV-D synchronization bootstrap unavailable")

                k_sync = derive_iv_d_sync_key(
                    bootstrap["bootstrap_seed"],
                    t_sess,
                    device_id,
                )
                sync_request = parse_iv_d_sync_request(
                    packet,
                    k_sync,
                    device_id,
                    t_sess,
                )

                # An exact retransmission receives the exact previously
                # generated IVSS response. Do not alter pending probe state.
                if (
                    last_ivsr_request_digest is not None
                    and hmac.compare_digest(
                        request_digest,
                        last_ivsr_request_digest,
                    )
                ):

                    # A newly accepted observation requires a new
                    # synchronization decision, not a cached IVSS.
                    if (
                        accepted_recovery_observation is not None
                        or pending_recovery_observation_challenge
                            is not None
                    ):
                        pending_recovery_observation_challenge = None
                        accepted_recovery_observation = None

                        raise ValueError(
                            "Cached IVSR cannot consume a new "
                            "recovery observation"
                        )

                    if last_ivss_response is None:
                        raise RuntimeError(
                            "Cached IVSR response unavailable"
                        )

                    if (
                        pending_authenticated_epoch_mismatch
                            is not None
                        or pending_freshness_challenge
                            is not None
                        or runtime_initial_config_sent
                    ):
                        raise ValueError(
                            "Cached IVSS is not permitted "
                            "during the current protocol state"
                        )

                    cached_interval_id = (
                        last_ivss_control_interval_id
                    )

                    if (
                        type(cached_interval_id) is not int
                        or cached_interval_id < 1
                        or current_iv_e_control_interval()
                            != cached_interval_id
                    ):
                        raise ValueError(
                            "Cached IVSS authorization "
                            "interval expired"
                        )

                    if iv_d_recovery_probe_expected:

                        if (
                            iv_e_partial_rekey_expected
                            or iv_e_authorized_interval_id
                                is not None
                            or not isinstance(
                                iv_d_recovery_sync_context,
                                dict,
                            )
                            or iv_d_recovery_sync_context.get(
                                "control_interval_id"
                            ) != cached_interval_id
                            or runtime_reconciliation_completed
                        ):
                            raise RuntimeError(
                                "Invalid cached replay "
                                "authorization state"
                            )

                    elif iv_e_partial_rekey_expected:

                        if (
                            iv_e_authorized_interval_id
                                != cached_interval_id
                            or iv_d_recovery_sync_context
                                is not None
                            or runtime_reconciliation_completed
                        ):
                            raise RuntimeError(
                                "Invalid cached partial-rekey "
                                "authorization state"
                            )

                    else:

                        # Only epoch-equality reconciliation
                        # may retain a cache without an
                        # outstanding recovery operation.
                        if (
                            not runtime_reconciliation_completed
                            or iv_e_authorized_interval_id
                                is not None
                            or iv_d_recovery_sync_context
                                is not None
                            or sync_request["current_epoch"]
                                != key_manager.committed_state.epoch
                        ):
                            raise ValueError(
                                "Cached IVSS has no valid "
                                "reconciliation context"
                            )

                    await send_binary_frame(
                        writer,
                        last_ivss_response,
                    )

                    if (
                        current_iv_e_control_interval()
                        != cached_interval_id
                    ):
                        raise ValueError(
                            "Cached IVSS interval expired "
                            "during transmission"
                        )

                    record["last_seen"] = time.time()

                    log_event({
                        "event": "IV_D_SYNC_RESPONSE_REPLAYED",
                        "device_id": device_id,
                        "control_interval_id":
                            cached_interval_id,
                        "authorization_renewed": False,
                        "additional_budget_consumed": False,
                    })

                    continue

                # A different synchronization request cannot replace an
                # outstanding decision before its candidate proof succeeds.
                if iv_d_recovery_probe_expected:
                    raise ValueError(
                        "New IVSR request received while IVRP proof is pending"
                    )

                if iv_e_partial_rekey_expected:
                    raise ValueError(
                        "New IVSR request received while IV-E partial rekey is pending"
                    )

                # IVRQ admission must already have suspended
                # operational communication.
                #
                # IVSR cannot independently manufacture a new
                # recovery admission state or interrupt an
                # ordinary freshness transaction.
                if (
                    runtime_reconciliation_completed
                    or runtime_initial_config_sent
                    or pending_freshness_challenge is not None
                    or not record.get(
                        "runtime_sync_confirmation_pending",
                        False,
                    )
                    or record.get("runtime_sync_state") != "UNSYNC"
                ):
                    raise ValueError(
                        "IVSR requires an admitted authenticated "
                        "recovery transaction"
                    )

                device_epoch = sync_request["current_epoch"]

                if (
                    pending_recovery_observation_challenge
                    is not None
                ):
                    raise ValueError(
                        "IVSR cannot interrupt a pending "
                        "recovery observation challenge"
                    )

                # Consume the accepted observation only after
                # authentication of the synchronization request.
                recovery_observation_context = (
                    accepted_recovery_observation
                )

                accepted_recovery_observation = None

                if recovery_observation_context is None:
                    raise ValueError(
                        "New synchronization decision requires "
                        "a fresh authenticated recovery observation"
                    )

                recovery_observation = (
                    recovery_observation_context["observation"]
                )

                if (
                    recovery_observation.device_id != device_id
                    or not hmac.compare_digest(
                        recovery_observation.t_sess,
                        t_sess,
                    )
                    or not hmac.compare_digest(
                        recovery_observation.nonce,
                        sync_request["nonce"],
                    )
                    or recovery_observation.device_epoch
                        != device_epoch
                    or recovery_observation.server_epoch
                        != key_manager.committed_state.epoch
                ):
                    raise ValueError(
                        "IVSR recovery observation context "
                        "or transaction nonce mismatch"
                    )

                recovery_decision_now_ns = time.monotonic_ns()

                if (
                    recovery_decision_now_ns
                    < recovery_observation_context["accepted_at_ns"]
                    or recovery_observation_context["accepted_at_ns"]
                    < recovery_observation_context["issued_at_ns"]
                ):
                    raise ValueError(
                        "Invalid recovery observation timestamp ordering"
                    )

                if (
                    recovery_decision_now_ns
                    >= recovery_observation_context["expires_at_ns"]
                ):
                    raise IVGObservationExpired(
                        "Recovery observation expired before IVSR decision"
                    )

                recovery_observation_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            recovery_observation_context[
                                "issued_at_ns"
                            ]
                        ),
                        evaluated_at_ns=recovery_decision_now_ns,
                    )
                )

                log_event({
                    "event":
                        "IV_G_RECOVERY_OBSERVATION_CONSUMED",
                    "device_id": device_id,
                    "transaction_nonce_verified": True,
                    "device_epoch": device_epoch,
                    "server_epoch":
                        recovery_observation.server_epoch,
                    "energy":
                        recovery_observation.energy,
                    "offered_traffic_pps":
                        recovery_observation.offered_traffic_pps,
                    "freshness":
                        recovery_observation_freshness,
                })
                maximum_depth = sync_request["maximum_depth"]
                server_epoch = key_manager.committed_state.epoch

                control_interval_id = (
                    current_iv_e_control_interval()
                )

                # IV-G: distinguish the authenticated request
                # context from the controller-authorized
                # operational recovery ceiling.
                requested_recovery_depth = maximum_depth

                cached_operational_decision = record.get(
                    "runtime_controller_decision"
                )

                # Preserve the ordinary interval policy and
                # reject authoritative interval rollback.
                if cached_operational_decision is not None:

                    if not isinstance(
                        cached_operational_decision,
                        ControllerDecision,
                    ):
                        raise TypeError(
                            "Invalid cached operational policy"
                        )

                    if (
                        cached_operational_decision.interval_id
                        > control_interval_id
                    ):
                        raise ValueError(
                            "Recovery controller interval rollback"
                        )

                # Reject reverse epoch evolution before evaluating
                # the recovery-specific controller policy.
                if server_epoch < device_epoch:
                    raise ValueError(
                        "Control center epoch is behind the device"
                    )

                gap = server_epoch - device_epoch

                # Obtain the energy-dependent reconstruction
                # ceiling from the existing controller mapping.
                #
                # Recovery depth is independent of synchronization
                # state under the Section IV-G(a) policy.
                #
                # This preliminary configuration is not published
                # or used to authorize operational communication.
                preliminary_recovery_config = choose_config(
                    energy=recovery_observation.energy,
                    traffic=(
                        recovery_observation.offered_traffic_pps
                    ),
                    sync="UNSYNC",
                )

                preliminary_recovery_depth = (
                    preliminary_recovery_config.recovery_depth
                )

                if (
                    type(preliminary_recovery_depth) is not int
                    or preliminary_recovery_depth not in (3, 6, 10)
                ):
                    raise ValueError(
                        "Invalid preliminary recovery depth"
                    )

                preliminary_effective_depth = min(
                    requested_recovery_depth,
                    preliminary_recovery_depth,
                    IV_D_SYNC_MAX_DEPTH,
                )

                if not (
                    1 <= preliminary_effective_depth
                    <= IV_D_SYNC_MAX_DEPTH
                ):
                    raise ValueError(
                        "Invalid preliminary effective recovery depth"
                    )

                # Inspect only the transitions required to recover
                # the authenticated positive epoch gap.
                #
                # Never allocate or traverse an unbounded history
                # slice for a gap that already exceeds the ceiling.
                history_available = False
                probability_codes = []

                if 0 < gap <= preliminary_effective_depth:

                    history = record["iv_d_state"].get(
                        "whitening_history"
                    )

                    if (
                        isinstance(history, list)
                        and len(history) == server_epoch
                    ):
                        candidate_probability_codes = (
                            history[device_epoch:server_epoch]
                        )

                        history_available = (
                            len(candidate_probability_codes) == gap
                            and all(
                                type(code) is int
                                and code in (0, 1, 2)
                                for code in candidate_probability_codes
                            )
                        )

                        if history_available:
                            probability_codes = (
                                candidate_probability_codes
                            )

                # Classify the authenticated recovery condition.
                #
                # Epoch equality alone does not prove possession
                # of the active operational key.
                if gap == 0:

                    recovery_policy_sync = "UNSYNC"

                    recovery_policy_reason = (
                        "EPOCH_EQUALITY_PENDING_KEY_CONFIRMATION"
                    )

                elif gap > preliminary_effective_depth:

                    recovery_policy_sync = "UNSYNC"

                    recovery_policy_reason = (
                        "EPOCH_GAP_EXCEEDS_RECOVERY_CEILING"
                    )

                elif not history_available:

                    recovery_policy_sync = "UNSYNC"

                    recovery_policy_reason = (
                        "RECONSTRUCTION_HISTORY_UNAVAILABLE"
                    )

                else:

                    recovery_policy_sync = "DEGRADED"

                    recovery_policy_reason = (
                        "AUTHENTICATED_BOUNDED_EPOCH_MISMATCH"
                    )

                # Evaluate G(E, lambda_off, sigma) using the
                # classified authenticated synchronization state.
                #
                # This recovery configuration remains transaction-
                # local and does not replace the ordinary cached
                # runtime controller decision.
                recovery_config = choose_config(
                    energy=recovery_observation.energy,
                    traffic=(
                        recovery_observation.offered_traffic_pps
                    ),
                    sync=recovery_policy_sync,
                )

                # The current methodological mapping makes the
                # recovery ceiling independent of synchronization.
                # Reject inconsistent future policy modifications.
                if (
                    recovery_config.recovery_depth
                    != preliminary_recovery_depth
                ):
                    raise RuntimeError(
                        "Synchronization classification changed "
                        "the energy-dependent recovery ceiling"
                    )

                # Policy computation must not authorize work
                # from an observation that expired meanwhile.
                recovery_observation_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            recovery_observation_context[
                                "issued_at_ns"
                            ]
                        ),
                        evaluated_at_ns=time.monotonic_ns(),
                    )
                )

                controller_recovery_depth = (
                    recovery_config.recovery_depth
                )

                recovery_policy_source = (
                    "FRESH_AUTHENTICATED_RECOVERY_OBSERVATION"
                )

                if (
                    type(controller_recovery_depth) is not int
                    or controller_recovery_depth not in (3, 6, 10)
                ):
                    raise ValueError(
                        "Invalid controller-authorized recovery depth"
                    )

                effective_recovery_depth = min(
                    requested_recovery_depth,
                    controller_recovery_depth,
                    IV_D_SYNC_MAX_DEPTH,
                )

                if not 1 <= effective_recovery_depth <= IV_D_SYNC_MAX_DEPTH:
                    raise ValueError(
                        "Invalid effective recovery depth"
                    )

                if (
                    effective_recovery_depth
                    != preliminary_effective_depth
                ):
                    raise RuntimeError(
                        "Inconsistent effective recovery ceiling"
                    )

                if (
                    (recovery_policy_sync == "DEGRADED")
                    != (
                        0 < gap <= effective_recovery_depth
                        and history_available
                    )
                ):
                    raise RuntimeError(
                        "Recovery policy classification mismatch"
                    )

                # This event records policy evaluation only.
                # Budget admission and replay authorization
                # have not yet been completed.
                log_event({
                    "event": "IV_G_RECOVERY_POLICY_EVALUATED",
                    "device_id": device_id,
                    "control_interval_id": control_interval_id,
                    "device_epoch": device_epoch,
                    "server_epoch": server_epoch,
                    "requested_recovery_depth":
                        requested_recovery_depth,
                    "controller_recovery_depth":
                        controller_recovery_depth,
                    "effective_recovery_depth":
                        effective_recovery_depth,
                    "policy_source":
                        recovery_policy_source,
                    "energy":
                        recovery_observation.energy,
                    "offered_traffic_pps":
                        recovery_observation.offered_traffic_pps,
                    "policy_synchronization":
                        recovery_policy_sync,
                    "policy_synchronization_reason":
                        recovery_policy_reason,
                    "epoch_gap":
                        gap,
                    "reconstruction_history_available":
                        history_available,
                    "history_evaluation_performed":
                        0 < gap <= effective_recovery_depth,
                    "reconstruction_history_count":
                        len(probability_codes),
                    "recovery_work_authorized": False,
                    "mode":
                        recovery_config.mode,
                    "whitening_probability":
                        recovery_config.whitening_probability,
                    "key_update_interval_s":
                        recovery_config.key_update_interval_s,
                    "tx_limit_pps":
                        recovery_config.tx_limit_pps,
                    "measurement_freshness":
                        recovery_observation_freshness,
                    "operational_policy_published": False,
                    "application_authorized": False,
                    "forward_key_update_authorized": False,
                })

                control_budget = get_iv_e_control_budget(
                    device_id=device_id,
                    session_counter=session_counter,
                    control_interval_id=control_interval_id,
                )

                # Persistent budget access may introduce delay.
                # Do not authorize new recovery work using an
                # observation that expired during that access.
                recovery_observation_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            recovery_observation_context[
                                "issued_at_ns"
                            ]
                        ),
                        evaluated_at_ns=time.monotonic_ns(),
                    )
                )

                if (
                    current_iv_e_control_interval()
                    != control_interval_id
                ):
                    raise ValueError(
                        "Recovery authorization interval changed "
                        "before decision admission"
                    )

                if server_epoch == device_epoch:

                    set_controller_sync_state(
                        "UNSYNC",
                        "authenticated epoch equality; "
                        "awaiting operational-key confirmation",
                    )

                    record[
                        "runtime_sync_confirmation_pending"
                    ] = True

                    decision = IV_D_SYNC_ALREADY_SYNCHRONIZED
                    probability_codes = []
                    iv_d_recovery_probe_expected = False
                    iv_d_recovery_sync_context = None

                elif server_epoch > device_epoch:

                    # Reuse the exact bounded reconstruction
                    # history evaluated by the recovery policy.
                    #
                    # Do not recompute or expand the history
                    # after controller classification.
                    if recovery_policy_sync == "DEGRADED":

                        if (
                            gap <= 0
                            or gap > effective_recovery_depth
                            or not history_available
                            or len(probability_codes) != gap
                        ):
                            raise RuntimeError(
                                "Invalid DEGRADED recovery classification"
                            )

                        recovery_observation_freshness = (
                            evaluate_iv_g_control_freshness(
                                energy_age_us=(
                                    recovery_observation.energy_age_us
                                ),
                                traffic_age_us=(
                                    recovery_observation.traffic_age_us
                                ),
                                challenge_issued_ns=(
                                    recovery_observation_context[
                                        "issued_at_ns"
                                    ]
                                ),
                                evaluated_at_ns=time.monotonic_ns(),
                            )
                        )

                        if (
                            current_iv_e_control_interval()
                            != control_interval_id
                        ):
                            raise ValueError(
                                "Recovery interval expired "
                                "before replay reservation"
                            )

                        reservation = reserve_iv_e_recovery_attempt(
                            device_id=device_id,
                            session_counter=session_counter,
                            control_interval_id=control_interval_id,
                        )

                        if not reservation["authorized"]:
                            raise ValueError(
                                "IV-E recovery budget exhausted"
                            )

                        # Persistent reservation may have consumed
                        # the remaining observation lifetime.
                        #
                        # Never issue a replay authorization from
                        # an observation that expired during the
                        # reservation. The consumed allowance is
                        # deliberately not refunded.
                        recovery_observation_freshness = (
                            evaluate_iv_g_control_freshness(
                                energy_age_us=(
                                    recovery_observation.energy_age_us
                                ),
                                traffic_age_us=(
                                    recovery_observation.traffic_age_us
                                ),
                                challenge_issued_ns=(
                                    recovery_observation_context[
                                        "issued_at_ns"
                                    ]
                                ),
                                evaluated_at_ns=time.monotonic_ns(),
                            )
                        )

                        if (
                            current_iv_e_control_interval()
                            != control_interval_id
                        ):
                            raise ValueError(
                                "Recovery interval expired "
                                "during replay reservation"
                            )

                        control_budget = {
                            field: reservation[field]
                            for field in (
                                "control_interval_id",
                                "recovery_attempts_remaining",
                                "partial_rekeys_remaining",
                            )
                        }

                        set_controller_sync_state(
                            "DEGRADED",
                            "authenticated bounded epoch mismatch",
                        )

                        record[
                            "runtime_sync_confirmation_pending"
                        ] = True

                        decision = IV_D_SYNC_REPLAY_REQUIRED
                        iv_d_recovery_probe_expected = True

                        # Retain the exact authenticated IVSR context.
                        # It is needed only if the candidate IVRP packet
                        # fails AEAD authentication at the server.
                        iv_d_recovery_sync_context = {
                            "k_sync": k_sync,
                            "request": dict(sync_request),
                            "control_interval_id":
                                control_interval_id,
                            "device_id": device_id,
                            "t_sess": bytes(t_sess),
                            "session_counter": session_counter,
                            "target_epoch": server_epoch,
                            "request_digest": bytes(
                                request_digest
                            ),
                            "authorized_replay_depth":
                                len(probability_codes),
                            "recovery_trigger":
                                recovery_observation_context[
                                    "recovery_trigger"
                                ],
                            "started_from_reconciled_session":
                                recovery_observation_context[
                                    "started_from_reconciled_session"
                                ],
                            "started_from_configured_session":
                                recovery_observation_context[
                                    "started_from_configured_session"
                                ],
                            "previous_runtime_sync_state":
                                recovery_observation_context[
                                    "previous_runtime_sync_state"
                                ],
                        }
                    else:

                        if recovery_policy_sync != "UNSYNC":
                            raise RuntimeError(
                                "Invalid direct partial-rekey "
                                "policy classification"
                            )

                        recovery_observation_freshness = (
                            evaluate_iv_g_control_freshness(
                                energy_age_us=(
                                    recovery_observation.energy_age_us
                                ),
                                traffic_age_us=(
                                    recovery_observation.traffic_age_us
                                ),
                                challenge_issued_ns=(
                                    recovery_observation_context[
                                        "issued_at_ns"
                                    ]
                                ),
                                evaluated_at_ns=time.monotonic_ns(),
                            )
                        )

                        if (
                            current_iv_e_control_interval()
                            != control_interval_id
                        ):
                            raise ValueError(
                                "Recovery interval expired "
                                "before partial-rekey authorization"
                            )

                        if control_budget[
                            "partial_rekeys_remaining"
                        ] < 1:
                            raise ValueError(
                                "IV-E partial-rekey budget exhausted"
                            )

                        set_controller_sync_state(
                            "UNSYNC",
                            "authenticated partial rekey required",
                        )

                        record[
                            "runtime_sync_confirmation_pending"
                        ] = True

                        decision = IV_D_SYNC_PARTIAL_REKEY_REQUIRED
                        probability_codes = []
                        iv_d_recovery_probe_expected = False
                        iv_e_partial_rekey_expected = True
                        iv_d_recovery_sync_context = None

                else:
                    raise ValueError(
                        "Control center IV-D epoch is behind the device; "
                        "refusing unsafe synchronization"
                    )

                # Independent IV-G authorization invariant.
                # No authenticated replay response may authorize
                # work beyond the effective controller ceiling.
                if decision == IV_D_SYNC_REPLAY_REQUIRED:

                    missing_epochs = server_epoch - device_epoch

                    if (
                        recovery_policy_sync != "DEGRADED"
                        or not history_available
                        or missing_epochs <= 0
                        or missing_epochs > effective_recovery_depth
                        or len(probability_codes) != missing_epochs
                        or not all(
                            type(code) is int
                            and code in (0, 1, 2)
                            for code in probability_codes
                        )
                    ):
                        raise RuntimeError(
                            "Replay exceeds controller-authorized depth "
                            "or violates recovery classification"
                        )

                elif decision == IV_D_SYNC_PARTIAL_REKEY_REQUIRED:

                    if (
                        recovery_policy_sync != "UNSYNC"
                        or gap <= 0
                        or probability_codes
                    ):
                        raise RuntimeError(
                            "Invalid direct partial-rekey authorization"
                        )

                elif decision == IV_D_SYNC_ALREADY_SYNCHRONIZED:

                    if (
                        recovery_policy_sync != "UNSYNC"
                        or gap != 0
                        or probability_codes
                    ):
                        raise RuntimeError(
                            "Invalid epoch-equality reconciliation"
                        )

                else:
                    raise RuntimeError(
                        "Unknown recovery authorization decision"
                    )

                # Final admission check before constructing the
                # authenticated synchronization response.
                recovery_observation_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            recovery_observation_context[
                                "issued_at_ns"
                            ]
                        ),
                        evaluated_at_ns=time.monotonic_ns(),
                    )
                )

                if (
                    current_iv_e_control_interval()
                    != control_interval_id
                ):
                    raise ValueError(
                        "Recovery interval expired before "
                        "authenticated response construction"
                    )

                # The authenticated response must carry the
                # budget snapshot belonging to the exact
                # controller interval used for admission.
                if (
                    control_budget["control_interval_id"]
                    != control_interval_id
                ):
                    raise RuntimeError(
                        "Authenticated recovery budget "
                        "interval mismatch"
                    )

                response = build_iv_d_sync_response(
                    k_sync=k_sync,
                    device_id=device_id,
                    t_sess=t_sess,
                    nonce=sync_request["nonce"],
                    current_epoch=device_epoch,
                    maximum_depth=maximum_depth,
                    decision=decision,
                    target_epoch=server_epoch,
                    probability_codes=probability_codes,
                    **control_budget,
                )

                # Response construction must not extend the
                # authenticated observation lifetime.
                recovery_observation_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            recovery_observation_context[
                                "issued_at_ns"
                            ]
                        ),
                        evaluated_at_ns=time.monotonic_ns(),
                    )
                )

                if (
                    current_iv_e_control_interval()
                    != control_interval_id
                ):
                    raise ValueError(
                        "Recovery interval expired before "
                        "authenticated response transmission"
                    )

                # Do not publish a reusable response cache
                # or an active partial-rekey interval permit
                # before authenticated transmission completes.
                await send_binary_frame(writer, response)

                # Asynchronous transmission may cross the
                # observation freshness boundary.
                #
                # A transmitted response cannot be recalled.
                # If its admission context has expired, close
                # the connection through the existing failure
                # path without accepting subsequent work.
                #
                # Any previously reserved recovery allowance
                # remains consumed.
                recovery_observation_freshness = (
                    evaluate_iv_g_control_freshness(
                        energy_age_us=(
                            recovery_observation.energy_age_us
                        ),
                        traffic_age_us=(
                            recovery_observation.traffic_age_us
                        ),
                        challenge_issued_ns=(
                            recovery_observation_context[
                                "issued_at_ns"
                            ]
                        ),
                        evaluated_at_ns=time.monotonic_ns(),
                    )
                )

                # The controller interval must remain valid
                # through completion of the transmission.
                if (
                    current_iv_e_control_interval()
                    != control_interval_id
                ):
                    raise ValueError(
                        "Recovery interval expired during "
                        "authenticated IVSS transmission"
                    )

                # Publish the exact authenticated response
                # only after successful transmission and
                # final admission consistency checks.
                last_ivsr_request_digest = request_digest
                last_ivss_response = response
                last_ivss_control_interval_id = (
                    control_interval_id
                )

                iv_e_authorized_interval_id = (
                    control_interval_id
                    if decision == IV_D_SYNC_PARTIAL_REKEY_REQUIRED
                    else None
                )

                # The successfully transmitted response must
                # correspond to exactly one recovery state.
                if decision == IV_D_SYNC_REPLAY_REQUIRED:

                    if (
                        not iv_d_recovery_probe_expected
                        or iv_e_partial_rekey_expected
                        or iv_e_authorized_interval_id is not None
                        or iv_d_recovery_sync_context is None
                        or runtime_reconciliation_completed
                    ):
                        raise RuntimeError(
                            "Invalid published replay "
                            "authorization state"
                        )

                elif decision == IV_D_SYNC_PARTIAL_REKEY_REQUIRED:

                    if (
                        iv_d_recovery_probe_expected
                        or not iv_e_partial_rekey_expected
                        or iv_e_authorized_interval_id
                            != control_interval_id
                        or iv_d_recovery_sync_context is not None
                        or runtime_reconciliation_completed
                    ):
                        raise RuntimeError(
                            "Invalid published partial-rekey "
                            "authorization state"
                        )

                elif decision == IV_D_SYNC_ALREADY_SYNCHRONIZED:

                    if (
                        iv_d_recovery_probe_expected
                        or iv_e_partial_rekey_expected
                        or iv_e_authorized_interval_id is not None
                        or iv_d_recovery_sync_context is not None
                        or runtime_reconciliation_completed
                    ):
                        raise RuntimeError(
                            "Invalid published epoch-equality "
                            "reconciliation state"
                        )

                else:
                    raise RuntimeError(
                        "Unknown published recovery decision"
                    )

                if decision == IV_D_SYNC_REPLAY_REQUIRED:

                    log_event({
                        "event": "IV_G_RECOVERY_DEPTH_AUTHORIZED",
                        "device_id": device_id,
                        "control_interval_id":
                            control_interval_id,
                        "device_epoch": device_epoch,
                        "server_epoch": server_epoch,
                        "policy_synchronization":
                            recovery_policy_sync,
                        "controller_recovery_depth":
                            controller_recovery_depth,
                        "effective_recovery_depth":
                            effective_recovery_depth,
                        "authorized_replay_depth":
                            len(probability_codes),
                        "recovery_attempts_remaining":
                            control_budget[
                                "recovery_attempts_remaining"
                            ],
                        "partial_rekeys_remaining":
                            control_budget[
                                "partial_rekeys_remaining"
                            ],
                        "recovery_budget_reserved": True,
                        "operational_policy_published": False,
                        "application_authorized": False,
                        "forward_key_update_authorized": False,
                    })

                if decision == IV_D_SYNC_ALREADY_SYNCHRONIZED:
                    runtime_reconciliation_completed = True

                record["last_seen"] = time.time()

                log_event({
                    "event": "IV_D_SYNC_RESPONSE_SENT",
                    "device_id": device_id,
                    "device_epoch": device_epoch,
                    "server_epoch": server_epoch,
                    "started_from_reconciled_session":
                        recovery_observation_context[
                            "started_from_reconciled_session"
                        ],
                    "started_from_configured_session":
                        recovery_observation_context[
                            "started_from_configured_session"
                        ],
                    "previous_runtime_sync_state":
                        recovery_observation_context[
                            "previous_runtime_sync_state"
                        ],
                    "recovery_trigger":
                        recovery_observation_context[
                            "recovery_trigger"
                        ],
                    "fresh_configuration_required": True,
                    "decision": decision,
                    "probability_count": len(probability_codes),
                    "control_interval_id":
                        control_interval_id,
                    "recovery_policy_source":
                        recovery_policy_source,
                    "recovery_policy_sync":
                        recovery_policy_sync,
                    "recovery_policy_reason":
                        recovery_policy_reason,
                    "epoch_gap":
                        gap,
                    "reconstruction_history_available":
                        history_available,
                    "history_evaluation_performed":
                        0 < gap <= effective_recovery_depth,
                    "authorized_replay_depth":
                        (
                            len(probability_codes)
                            if decision == IV_D_SYNC_REPLAY_REQUIRED
                            else 0
                        ),
                    "partial_rekey_permitted":
                        decision == IV_D_SYNC_PARTIAL_REKEY_REQUIRED,
                    "recovery_mode":
                        recovery_config.mode,
                    "controller_recovery_depth":
                        controller_recovery_depth,
                    "effective_recovery_depth":
                        effective_recovery_depth,
                    "measurement_freshness":
                        recovery_observation_freshness,
                })
                continue

            # A rekey transition is durably committed before its response is
            # sent. If the device retransmits that exact old-epoch request,
            # replay the identical ACK/config frames instead of decrypting it
            # with the newly committed epoch keys.
            if (
                last_rekey_retry is not None
                and request_digest == last_rekey_retry["request_digest"]
                and (
                    iv_d_recovery_probe_expected
                    or iv_e_partial_rekey_expected
                    or not runtime_reconciliation_completed
                    or pending_recovery_observation_challenge
                        is not None
                    or accepted_recovery_observation
                        is not None
                )
            ):
                raise ValueError(
                    "Cached forward-transition response is not "
                    "allowed during incomplete recovery"
                )

            if (
                last_rekey_retry is not None
                and request_digest == last_rekey_retry["request_digest"]
            ):
                await send_binary_frame(
                    writer, last_rekey_retry["ack_frame"]
                )
                await send_binary_frame(
                    writer, last_rekey_retry["config_frame"]
                )
                record["last_seen"] = time.time()
                log.info(
                    "%s replayed committed rekey response for duplicate request",
                    device_id,
                )
                continue

            # A replay decision requires the candidate-state IVRP proof
            # before any IV-E transition can be accepted. IVSR retries are
            # handled above; do not let a PR frame bypass the pending probe.
            if iv_d_recovery_probe_expected and packet[:2] == b"PR":
                raise ValueError(
                    "IV-E partial rekey is not allowed before IV-D recovery probe"
                )

            # Once IVSS requires partial rekey, no ordinary telemetry
            # or unrelated packet may bypass the authenticated IV-E request.
            if iv_e_partial_rekey_expected and packet[:2] != b"PR":
                raise ValueError(
                    "Expected IV-E partial-rekey request after IVSS decision"
                )

            # IV-E partial-rekey frames use the authenticated PR wire
            # protocol, not the ordinary IV-D telemetry packet format.
            if packet[:2] == b"PR":
                (
                    partial_rekey_response,
                    duplicate_partial_rekey,
                    accepted_device_counter,
                    accepted_controller_counter,
                ) = _commit_server_partial_rekey(
                    device_id=device_id,
                    packet=packet,
                    request_digest=request_digest,
                    session_counter=session_counter,
                    t_sess=t_sess,
                    allow_duplicate_only=not iv_e_partial_rekey_expected,
                    control_interval_id=iv_e_authorized_interval_id,
                )

                # A duplicate must not reset packet replay tracking,
                # recovery context, epoch timing, or operational state.
                if duplicate_partial_rekey:
                    if (
                        key_manager.committed_state.epoch != 0
                        or last_sequence is not None
                        or last_request_digest is not None
                        or last_rekey_retry is not None
                        or iv_d_recovery_probe_expected
                        or iv_e_partial_rekey_expected
                        or last_ivsr_request_digest is not None
                    ):
                        raise ValueError(
                            "Stale IV-E duplicate outside the valid retry window"
                        )

                    await send_binary_frame(
                        writer, partial_rekey_response
                    )

                    # The exact authenticated durable transaction
                    # was accepted by the existing duplicate guards.
                    # Permit subsequent operational-key confirmation.
                    # This does not mark the device as SYNCED.
                    pending_freshness_challenge = None
                    pending_recovery_observation_challenge = None
                    accepted_recovery_observation = None

                    runtime_reconciliation_completed = True

                    record["last_seen"] = time.time()

                    log_event({
                        "event": "IV_E_PARTIAL_REKEY_RESPONSE_REPLAYED",
                        "device_id": device_id,
                        "device_counter": accepted_device_counter,
                        "controller_counter": accepted_controller_counter,
                    })
                    continue

                # Refresh local references after the durable epoch-zero
                # replacement has been activated.
                keys = record["iv_d_state"]["operational_keys"]
                key_manager = record["iv_d_state"]["key_manager"]

                # A partial rekey establishes a new epoch-zero state.
                last_sequence = None
                last_request_digest = None
                last_authenticated_response = None
                last_rekey_retry = None
                iv_d_recovery_probe_expected = False
                iv_e_partial_rekey_expected = False
                iv_e_authorized_interval_id = None
                iv_d_recovery_sync_context = None

                # Retire the previous session's IVSR retry cache.
                # Its authenticated decision refers to the old epoch lineage.
                last_ivsr_request_digest = None
                last_ivss_response = None
                last_ivss_control_interval_id = None

                partial_key_lifetime = _iv_g_resolve_key_lifetime(
                    record["iv_d_state"]["key_lifetime"],
                    time.monotonic(),
                )

                if not partial_key_lifetime["origin_known"]:
                    raise RuntimeError(
                        "New partial-rekey lifetime origin unavailable"
                    )

                log_event({
                    "event":
                        "IV_G_PARTIAL_REKEY_LIFETIME_ACTIVATED",
                    "device_id": device_id,
                    "epoch": key_manager.committed_state.epoch,
                    "origin_status":
                        partial_key_lifetime["origin_status"],
                    "key_lifetime_origin_monotonic":
                        partial_key_lifetime["origin_monotonic"],
                    "authenticated_new_key_lifetime": True,
                    "connection_local_timer_reset": False,
                })

                runtime_initial_config_sent = False

                pending_freshness_challenge = None
                pending_recovery_observation_challenge = None
                accepted_recovery_observation = None

                runtime_reconciliation_completed = False

                set_controller_sync_state(
                    "UNSYNC",
                    "server partial rekey committed; "
                    "awaiting device operational-key confirmation",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                await send_binary_frame(writer, partial_rekey_response)

                # The authenticated partial-rekey transaction
                # permits subsequent operational-key confirmation.
                runtime_reconciliation_completed = True

                record["last_seen"] = time.time()
                log_event({
                    "event": "IV_E_PARTIAL_REKEY_COMMITTED",
                    "device_id": device_id,
                    "device_counter": accepted_device_counter,
                    "controller_counter": accepted_controller_counter,
                    "duplicate": duplicate_partial_rekey,
                    "epoch": 0,
                })
                continue

            received_epoch = key_manager.committed_state.epoch

            # A pending IV-D replay decision accepts only an independently
            # authenticated IVRE envelope. Raw encrypted packets must not
            # reach AEAD verification while the probe is pending.
            decrypt_packet = packet
            envelope_sequence = None
            envelope_authenticated = False

            if iv_d_recovery_probe_expected:
                if packet[:4] != IVRP_ENVELOPE_MAGIC:
                    raise ValueError(
                        "Expected authenticated IVRP envelope"
                    )

                if not isinstance(
                    iv_d_recovery_sync_context,
                    dict,
                ):
                    raise ValueError(
                        "Missing authenticated IVSR context for IVRP"
                    )

                replay_context = (
                    iv_d_recovery_sync_context
                )

                replay_interval_id = replay_context.get(
                    "control_interval_id"
                )

                if (
                    type(replay_interval_id) is not int
                    or replay_interval_id < 1
                    or current_iv_e_control_interval()
                        != replay_interval_id
                    or last_ivss_control_interval_id
                        != replay_interval_id
                ):
                    raise ValueError(
                        "Candidate-proof authorization "
                        "interval expired"
                    )

                if (
                    replay_context["device_id"] != device_id
                    or not hmac.compare_digest(
                        replay_context["t_sess"],
                        t_sess,
                    )
                    or replay_context["session_counter"]
                        != session_counter
                    or replay_context["target_epoch"]
                        != received_epoch
                    or last_ivsr_request_digest is None
                    or last_ivss_response is None
                    or not hmac.compare_digest(
                        replay_context["request_digest"],
                        last_ivsr_request_digest,
                    )
                    or runtime_reconciliation_completed
                    or runtime_initial_config_sent
                    or iv_e_partial_rekey_expected
                    or iv_e_authorized_interval_id is not None
                ):
                    raise ValueError(
                        "Candidate-proof authorization "
                        "context mismatch"
                    )

                replay_request = replay_context["request"]

                authorized_replay_depth = (
                    replay_context["authorized_replay_depth"]
                )

                if (
                    type(authorized_replay_depth) is not int
                    or authorized_replay_depth <= 0
                    or authorized_replay_depth
                        > replay_request["maximum_depth"]
                    or authorized_replay_depth
                        != received_epoch
                            - replay_request["current_epoch"]
                ):
                    raise RuntimeError(
                        "Invalid retained candidate-proof "
                        "reconstruction depth"
                    )

                (
                    envelope_epoch,
                    envelope_sequence,
                    decrypt_packet,
                ) = verify_ivrp_envelope(
                    packet,
                    iv_d_recovery_sync_context,
                    device_id,
                    t_sess,
                    received_epoch,
                )
                envelope_authenticated = True

                if (
                    current_iv_e_control_interval()
                    != replay_interval_id
                ):
                    raise ValueError(
                        "Candidate-proof authorization expired "
                        "during envelope verification"
                    )

                if (
                    last_sequence is not None
                    and envelope_sequence <= last_sequence
                ):
                    raise ValueError(
                        "Stale authenticated candidate-proof "
                        "sequence"
                    )

                if envelope_epoch != received_epoch:
                    raise ValueError(
                        "IVRP envelope does not target the committed epoch"
                    )

            elif packet[:4] == IVRP_ENVELOPE_MAGIC:
                raise ValueError(
                    "Unexpected IVRP envelope without pending replay decision"
                )

            try:
                if udp_peer is not None:

                    if (
                        udp_authenticated_sequence is None
                        or udp_authenticated_plaintext is None
                        or udp_report is None
                        or received_epoch != current_epoch
                        or decrypt_packet != packet
                        or envelope_authenticated
                        or iv_d_recovery_probe_expected
                        or iv_e_partial_rekey_expected
                    ):
                        continue

                    sequence = udp_authenticated_sequence
                    plaintext = udp_authenticated_plaintext

                else:
                    sequence, plaintext = decrypt_data_packet(
                        keys["k_aead"],
                        keys["k_enc_nonce"],
                        device_id,
                        t_sess,
                        received_epoch,
                        0,
                        decrypt_packet,
                        state_digest=keys["state_digest"],
                    )

            except InvalidTag:
                # InvalidTag alone is never sufficient for IV-E fallback.
                # Fallback is permitted only after the independent IVRP
                # envelope HMAC and all of its bindings have been verified.
                if not envelope_authenticated:
                    raise ValueError(
                        "IV-D packet authentication failed; "
                        "refusing unauthenticated partial-rekey fallback"
                    )

                pending_recovery_observation_challenge = None
                accepted_recovery_observation = None

                set_controller_sync_state(
                    "UNSYNC",
                    "authenticated recovery candidate "
                    "failed operational-key verification",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                sync_context = iv_d_recovery_sync_context
                if not isinstance(sync_context, dict):
                    raise ValueError(
                        "Authenticated IVRP fallback context disappeared"
                    )

                sync_request = sync_context.get("request")
                k_sync = sync_context.get("k_sync")

                if not isinstance(sync_request, dict):
                    raise ValueError(
                        "Authenticated IVSR request context unavailable"
                    )

                # Construct the fallback from the exact retained IVSR
                # request. The response is authenticated with the original
                # K_sync, nonce, session token, and recovery-depth context.
                fallback_interval_id = (
                    sync_context["control_interval_id"]
                )

                if (
                    not iv_d_recovery_probe_expected
                    or iv_e_partial_rekey_expected
                    or iv_e_authorized_interval_id is not None
                    or runtime_reconciliation_completed
                    or runtime_initial_config_sent
                    or last_ivss_control_interval_id
                        != fallback_interval_id
                    or current_iv_e_control_interval()
                        != fallback_interval_id
                ):
                    raise ValueError(
                        "Authenticated fallback has no valid "
                        "replay authorization interval"
                    )

                fallback_budget = get_iv_e_control_budget(
                    device_id=device_id,
                    session_counter=session_counter,
                    control_interval_id=fallback_interval_id,
                )

                # Persistent budget access may cross a controller
                # interval boundary. Never issue a new authorization
                # using an obsolete interval or inconsistent snapshot.
                if (
                    fallback_budget["control_interval_id"]
                    != fallback_interval_id
                    or current_iv_e_control_interval()
                    != fallback_interval_id
                ):
                    raise ValueError(
                        "Fallback controller interval changed "
                        "during persistent budget access"
                    )

                if fallback_budget["partial_rekeys_remaining"] < 1:
                    raise ValueError(
                        "IV-E partial-rekey fallback budget exhausted"
                    )

                fallback_response = build_iv_d_sync_response(
                    k_sync=k_sync,
                    device_id=device_id,
                    t_sess=t_sess,
                    nonce=sync_request["nonce"],
                    current_epoch=sync_request["current_epoch"],
                    maximum_depth=sync_request["maximum_depth"],
                    decision=IV_D_SYNC_PARTIAL_REKEY_REQUIRED,
                    target_epoch=received_epoch,
                    probability_codes=[],
                    **fallback_budget,
                )

                # Response construction must not cause an expired
                # controller interval to authorize new partial rekeying.
                if (
                    current_iv_e_control_interval()
                    != fallback_interval_id
                ):
                    raise ValueError(
                        "Fallback controller interval changed "
                        "before authenticated response transmission"
                    )

                # Do not authorize IV-E until the authenticated response
                # has actually been transmitted successfully.
                await send_binary_frame(writer, fallback_response)

                # The asynchronous transmission itself may cross the
                # interval boundary. Do not publish an expired permit.
                #
                # A response already transmitted cannot be recalled.
                # Terminate this exchange through the existing failure
                # path rather than admitting new partial-rekey work.
                if (
                    current_iv_e_control_interval()
                    != fallback_interval_id
                ):
                    raise ValueError(
                        "Fallback controller interval expired "
                        "during authenticated response transmission"
                    )

                # Replace the connection-local IVSR retry response with
                # the authenticated fallback. An exact IVSR retransmission
                # now receives this same fallback decision.
                last_ivss_response = fallback_response
                last_ivss_control_interval_id = (
                    fallback_interval_id
                )

                iv_d_recovery_probe_expected = False
                iv_e_partial_rekey_expected = True

                iv_e_authorized_interval_id = (
                    fallback_interval_id
                )
                iv_d_recovery_sync_context = None

                if (
                    iv_d_recovery_probe_expected
                    or not iv_e_partial_rekey_expected
                    or iv_e_authorized_interval_id
                        != fallback_interval_id
                    or last_ivss_control_interval_id
                        != fallback_interval_id
                    or iv_d_recovery_sync_context is not None
                    or runtime_reconciliation_completed
                ):
                    raise RuntimeError(
                        "Invalid published authenticated "
                        "fallback state"
                    )

                record["last_seen"] = time.time()

                log_event({
                    "event": "IV_D_AUTHENTICATED_PROBE_AEAD_FAILURE",
                    "device_id": device_id,
                    "epoch": received_epoch,
                    "sequence": envelope_sequence,
                    "fallback": "AUTHENTICATED_IVSS_PARTIAL_REKEY_REQUIRED",
                    "control_interval_id":
                        fallback_interval_id,
                    "recovery_trigger":
                        sync_context["recovery_trigger"],
                    "authorized_replay_depth":
                        sync_context["authorized_replay_depth"],
                    "started_from_reconciled_session":
                        sync_context[
                            "started_from_reconciled_session"
                        ],
                    "started_from_configured_session":
                        sync_context[
                            "started_from_configured_session"
                        ],
                    "additional_recovery_attempt_reserved":
                        False,
                })
                continue

            if (
                envelope_authenticated
                and sequence != envelope_sequence
            ):
                raise ValueError(
                    "Decrypted IVRP sequence does not match envelope"
                )

            # After an IVSR replay response, the next authenticated
            # device packet must be the candidate-state IVRP proof.
            # Do not accept ordinary telemetry while this proof is pending.
            if (
                iv_d_recovery_probe_expected
                and plaintext[:4] != b"IVRP"
            ):
                raise ValueError(
                    "Expected IV-D recovery probe before ordinary telemetry"
                )



            if last_sequence is not None and sequence == last_sequence:
                if request_digest != last_request_digest:
                    raise ValueError("Conflicting duplicate telemetry sequence")

                # The original ACK/configuration pair was already written
                # to this TCP stream. TCP provides ordered reliable delivery.
                # Do not enqueue a second response pair: it could be mistaken
                # for the response to the next telemetry transaction.
                record["last_seen"] = time.time()
                log.info(
                    "%s ignored exact duplicate telemetry sequence=%d",
                    device_id, sequence
                )
                continue

            if last_sequence is not None and sequence < last_sequence:
                raise ValueError("Stale telemetry sequence")

            # IVRP is an encrypted candidate-state proof, not telemetry.
            # The server is already committed at this target epoch, so
            # authenticate the probe with its active keys without advancing
            # or replacing the server checkpoint.
            if plaintext[:4] == b"IVRP":
                if not iv_d_recovery_probe_expected:
                    raise ValueError(
                        "Unexpected IV-D recovery probe without replay decision"
                    )

                if len(plaintext) != 21 or plaintext[4] != 1:
                    raise ValueError("Malformed IV-D recovery probe")

                recovery_ack = create_ack(
                    keys["k_ack_aead"],
                    keys["k_ack_nonce"],
                    device_id,
                    t_sess,
                    received_epoch,
                    sequence,
                    0,
                    ACK_STATUS_OK,
                    state_digest=keys["state_digest"],
                )

                # Persist authenticated IVRP acceptance before ACK delivery.
                # A fresh higher sequence is allowed after reconnect; an exact
                # duplicate receives the original durable ACK.
                if (
                    not envelope_authenticated
                    or current_iv_e_control_interval()
                        != replay_interval_id
                    or iv_d_recovery_sync_context
                        is not replay_context
                    or runtime_reconciliation_completed
                    or iv_e_partial_rekey_expected
                ):
                    raise ValueError(
                        "Candidate-proof authorization expired "
                        "before durable acceptance"
                    )

                accepted_probe = commit_iv_d_recovery_probe(
                    device_id=device_id,
                    session_counter=session_counter,
                    epoch=received_epoch,
                    sequence=sequence,
                    request_digest=request_digest,
                    ack_frame=recovery_ack,
                )
                recovery_ack = accepted_probe["ack_frame"]

                # Retire the old IV-E replay window only after durable proof
                # acceptance has succeeded.
                if last_rekey_retry is not None:
                    clear_iv_d_transition_replay(
                        device_id=device_id,
                        session_counter=session_counter,
                        authenticated_epoch=received_epoch,
                    )
                    last_rekey_retry = None

                last_sequence = sequence
                last_request_digest = request_digest
                iv_d_recovery_probe_expected = False
                iv_d_recovery_sync_context = None

                set_controller_sync_state(
                    "DEGRADED",
                    "candidate proof authenticated; "
                    "awaiting device commit confirmation",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                await send_binary_frame(writer, recovery_ack)

                pending_freshness_challenge = None
                pending_recovery_observation_challenge = None
                accepted_recovery_observation = None

                runtime_reconciliation_completed = True

                # The synchronization exchange is complete. Retire its
                # connection-local retry cache so an old IVSR cannot replay
                # a stale decision after successful candidate authentication.
                last_ivsr_request_digest = None
                last_ivss_response = None
                last_ivss_control_interval_id = None

                record["last_seen"] = time.time()

                log_event({
                    "event": "IV_D_RECOVERY_PROBE_AUTHENTICATED",
                    "device_id": device_id,
                    "epoch": received_epoch,
                    "sequence": sequence,
                    "control_interval_id":
                        replay_interval_id,
                    "recovery_trigger":
                        replay_context["recovery_trigger"],
                    "authorized_replay_depth":
                        replay_context["authorized_replay_depth"],
                    "started_from_reconciled_session":
                        replay_context[
                            "started_from_reconciled_session"
                        ],
                    "started_from_configured_session":
                        replay_context[
                            "started_from_configured_session"
                        ],
                })
                continue

            if udp_peer is not None:
                report = udp_report
            else:
                report = decode_authenticated_report(plaintext)

            is_control_report = (
                report["type"] == "CONTROL"
            )

            initial_control_exchange = (
                not runtime_initial_config_sent
            )

            if (
                initial_control_exchange
                and not is_control_report
            ):
                raise ValueError(
                    "Initial authenticated control observation "
                    "required before application traffic"
                )

            # Ordinary application telemetry is permitted only
            # after device-side authenticated reconciliation.
            if report["sync"] != "SYNCED":
                set_controller_sync_state(
                    "UNSYNC",
                    "inconsistent authenticated application report",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                raise ValueError(
                    "Ordinary telemetry requires synchronized device state"
                )

            if not runtime_reconciliation_completed:
                raise ValueError(
                    "Telemetry requires authenticated "
                    "synchronization reconciliation"
                )

            try:

                observation_challenge_issued_ns = None
                observation_freshness_at_acceptance = None

                if is_control_report:

                    challenge_state = pending_freshness_challenge

                    if challenge_state is None:
                        raise ValueError(
                            "CONTROL report has no outstanding "
                            "freshness challenge"
                        )

                    if (
                        challenge_state["device_id"] != device_id
                        or challenge_state["t_sess"] != t_sess
                        or challenge_state["epoch"] != received_epoch
                    ):
                        raise ValueError(
                            "CONTROL challenge context mismatch"
                        )

                    if not hmac.compare_digest(
                        challenge_state["challenge"],
                        report["challenge"],
                    ):
                        raise ValueError(
                            "CONTROL observation challenge mismatch"
                        )

                    accepted_at_ns = time.monotonic_ns()

                    if (
                        accepted_at_ns <
                            challenge_state["issued_at_ns"]
                    ):
                        pending_freshness_challenge = None

                        raise ValueError(
                            "Invalid CONTROL challenge timestamp ordering"
                        )

                    if (
                        accepted_at_ns >=
                            challenge_state["expires_at_ns"]
                    ):
                        pending_freshness_challenge = None

                        raise IVGObservationExpired(
                            "CONTROL observation challenge expired"
                        )

                    observation_challenge_issued_ns = (
                        challenge_state["issued_at_ns"]
                    )

                    # Consume exactly once. A later duplicate cannot
                    # create another controller decision.
                    pending_freshness_challenge = None

                    observation_freshness_at_acceptance = (
                        evaluate_iv_g_control_freshness(
                            energy_age_us=report["energy_age_us"],
                            traffic_age_us=report["traffic_age_us"],
                            challenge_issued_ns=(
                                observation_challenge_issued_ns
                            ),
                            evaluated_at_ns=accepted_at_ns,
                        )
                    )

                elif pending_freshness_challenge is not None:
                    raise ValueError(
                        "APPLICATION report cannot bypass "
                        "an outstanding CONTROL challenge"
                    )

                observation_interval_id = (
                    current_iv_e_control_interval()
                )

                observation_received_monotonic = time.monotonic()

                observation = {
                    "type": report["type"],
                    "experimental_payload":
                        report["experimental_payload"],
                    "payload_bytes":
                        report["payload_bytes"],
                    "energy": report["energy"],
                    "traffic": report["traffic"],
                    "energy_age_us": report["energy_age_us"],
                    "traffic_age_us": report["traffic_age_us"],
                    "sync": report["sync"],
                    "epoch": received_epoch,
                    "sequence": sequence,
                    "interval_id": observation_interval_id,
                    "received_monotonic":
                        observation_received_monotonic,
                    "challenge_issued_monotonic_ns":
                        observation_challenge_issued_ns,
                    "freshness_at_acceptance":
                        observation_freshness_at_acceptance,
                    "freshness_at_decision": None,
                }

                # Attribute the decision to the authoritative
                # interval captured at authenticated observation
                # acceptance. Crossing a wall-clock boundary
                # during processing does not invalidate the
                # observation itself.
                decision_interval_id = observation["interval_id"]

                decision_freshness = None

                if is_control_report:

                    decision_freshness = (
                        evaluate_iv_g_control_freshness(
                            energy_age_us=observation["energy_age_us"],
                            traffic_age_us=observation["traffic_age_us"],
                            challenge_issued_ns=observation[
                                "challenge_issued_monotonic_ns"
                            ],
                            evaluated_at_ns=time.monotonic_ns(),
                        )
                    )

                if is_control_report:

                    # Only an authenticated CONTROL observation
                    # may create or publish a policy decision.
                    decision, decision_created = select_interval_config(
                        interval_id=decision_interval_id,
                        energy=observation["energy"],
                        traffic=observation["traffic"],
                        sync=observation["sync"],
                        observation_received_monotonic=observation[
                            "received_monotonic"
                        ],
                        now_monotonic=time.monotonic(),
                        maximum_observation_age_s=float(
                            _IV_E_CONTROL_INTERVAL_SECONDS
                        ),
                        previous=record[
                            "runtime_controller_decision"
                        ],
                    )

                    if is_control_report:

                        # Recheck after synchronous policy computation.
                        # Expiration prevents publication of the decision.
                        decision_freshness = (
                            evaluate_iv_g_control_freshness(
                                energy_age_us=observation["energy_age_us"],
                                traffic_age_us=observation["traffic_age_us"],
                                challenge_issued_ns=observation[
                                    "challenge_issued_monotonic_ns"
                                ],
                                evaluated_at_ns=time.monotonic_ns(),
                            )
                        )

                        observation["freshness_at_decision"] = (
                            decision_freshness
                        )

                    # Publish only after the final freshness gate.

                else:

                    # APPLICATION reports are authenticated data-plane
                    # observations, not controller decision inputs.
                    # They may reuse an existing policy but must never
                    # invoke the controller selection function.

                    decision = record.get(
                        "runtime_controller_decision"
                    )

                    if not isinstance(
                        decision, ControllerDecision
                    ):
                        raise ValueError(
                            "APPLICATION report has no authenticated "
                            "controller decision"
                        )

                    if decision.interval_id > decision_interval_id:
                        raise ValueError(
                            "APPLICATION observation interval is "
                            "behind the cached controller decision"
                        )

                    decision_created = False


                config = decision.config

                if decision_created and (
                    not is_control_report
                    or decision_freshness is None
                ):
                    raise RuntimeError(
                        "Controller decision lacks authenticated "
                        "CONTROL freshness evidence"
                    )

                control_interval_ms, valid_for_ms = (
                    runtime_config_timing(decision.interval_id)
                )

                if (
                    not is_control_report
                    and decision.interval_id != decision_interval_id
                ):
                    valid_for_ms = 0

                application_refresh_required = (
                    not is_control_report
                    and valid_for_ms == 0
                )

                if application_refresh_required:

                    log_event({
                        "event":
                            "IV_G_APPLICATION_CONTROL_REFRESH_REQUIRED",
                        "device_id": device_id,
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "observation_interval_id":
                            decision_interval_id,
                        "cached_decision_interval_id":
                            decision.interval_id,
                        "valid_for_ms": 0,
                    })
                # A CONTROL observation may have expired during
                # decision logging or configuration preparation.
                # Recheck before authorizing an epoch transition.
                if is_control_report:

                    evaluate_iv_g_control_freshness(
                        energy_age_us=observation["energy_age_us"],
                        traffic_age_us=observation["traffic_age_us"],
                        challenge_issued_ns=observation[
                            "challenge_issued_monotonic_ns"
                        ],
                        evaluated_at_ns=time.monotonic_ns(),
                    )

                # Independently evaluate the cryptographic key
                # lifetime using the currently selected policy.
                #
                # Neither a new controller interval nor an
                # ordinary configuration refresh restarts it.
                key_update_timing = runtime_key_update_timing(
                    config=config,
                    key_lifetime=record["iv_d_state"]["key_lifetime"],
                    evaluated_at_monotonic=time.monotonic(),
                )

                key_update_timer_due = (
                    key_update_timing["due"]
                )

                # IV-G: successful operational-key authentication
                # does not authorize new application acceptance
                # after the controller-authoritative key deadline.
                #
                # CONTROL exchanges remain available for
                # authenticated key-update coordination.

                if (
                    not is_control_report
                    and key_update_timer_due
                ):

                    rejection_ack_frame = create_ack(
                        keys["k_ack_aead"],
                        keys["k_ack_nonce"],
                        device_id,
                        t_sess,
                        received_epoch,
                        sequence,
                        0,
                        ACK_STATUS_KEY_EXPIRED,
                        state_digest=keys["state_digest"],
                    )

                    # Consume the authenticated request without
                    # publishing its application observation.

                    last_sequence = sequence
                    last_request_digest = request_digest

                    log_event({
                        "event":
                            "IV_G_APPLICATION_KEY_EXPIRED_REJECTED",
                        "device_id": device_id,
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "controller_interval_id":
                            decision.interval_id,
                        "key_update_interval_s":
                            config.key_update_interval_s,
                        "key_lifetime_origin_known":
                            key_update_timing["origin_known"],
                        "key_lifetime_origin_status":
                            key_update_timing["origin_status"],
                        "key_update_elapsed_s":
                            key_update_timing["elapsed_s"],
                        "key_update_deadline_monotonic":
                            key_update_timing[
                                "deadline_monotonic"
                            ],
                        "admission_evaluated_monotonic":
                            key_update_timing[
                                "evaluated_at_monotonic"
                            ],
                        "rejection_stage":
                            "INITIAL_APPLICATION_ADMISSION",
                        "key_remaining_ms": 0,
                        "application_accepted": False,
                        "controller_decision_published": False,
                        "key_epoch_advanced": False,
                        "key_update_timer_reset": False,
                        "ack_status": ACK_STATUS_KEY_EXPIRED,
                        "connection_termination_required": False,
                        "configuration_response_generated": False,
                        "control_coordination_required": True,
                    })

                    last_authenticated_response = {
                        "transport": "udp" if udp_peer is not None else "tcp",
                        "session_binding_token": bytes(t_sess),
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "request_digest": bytes(request_digest),
                        "frames": (
                            bytes(rejection_ack_frame),
                        ),
                    }

                    await send_application_transaction_response(
                        last_authenticated_response["frames"],
                        udp_peer,
                    )

                    # The authenticated KEY_EXPIRED ACK
                    # completes this rejected transaction.
                    #
                    # Do not send an ordinary configuration
                    # response, reset the key timer, or advance
                    # the operational epoch here.
                    #
                    # Preserve the transport connection for
                    # the next authenticated CONTROL exchange.

                    continue

                # Timer expiry is a scheduling condition,
                # not an independent cryptographic authorization.
                #
                # The transition remains coordinated by the
                # controller and protected under the active epoch.
                rekey_due = (
                    is_control_report
                    and decision_freshness is not None
                    and not initial_control_exchange
                    and valid_for_ms > 0
                    and key_update_timer_due
                )
                if rekey_due and received_epoch >= (1 << 64) - 2:

                    log_event({
                        "event": "IV_G_OPERATIONAL_EPOCH_EXHAUSTED",
                        "device_id": device_id,
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "authorization_stage": "preliminary",
                        "key_update_authorized": False,
                        "replacement_session_required": True,
                    })

                    raise OverflowError(
                        "Operational epoch space exhausted; "
                        "authenticated replacement session required"
                    )

                next_epoch = received_epoch + 1 if rekey_due else 0

                if rekey_due:

                    # This configuration authorizes a new key.

                    # Its lifetime refers to the replacement epoch.

                    key_remaining_ms = (
                        config.key_update_interval_s * 1000
                    )

                else:

                    # Re-evaluate the existing key lifetime

                    # without resetting its original timer.

                    response_key_update_timing = (
                        runtime_key_update_timing(
                            config=config,
                            key_lifetime=record["iv_d_state"]["key_lifetime"],
                            evaluated_at_monotonic=(
                                time.monotonic()
                            ),
                        )
                    )

                    key_remaining_ms = (
                        response_key_update_timing[
                            "remaining_ms"
                        ]
                    )

                wire_config = serialize_config(
                    config,
                    control_interval_id=decision.interval_id,
                    control_interval_ms=control_interval_ms,
                    valid_for_ms=valid_for_ms,
                    key_remaining_ms=key_remaining_ms,
                    rekey=rekey_due,
                    next_epoch=next_epoch,
                )
                if len(wire_config.encode("ascii")) > 256:
                    raise ValueError(
                        "Runtime configuration exceeds firmware capacity"
                    )


                if is_control_report:

                    decision_freshness = (
                        evaluate_iv_g_control_freshness(
                            energy_age_us=observation["energy_age_us"],
                            traffic_age_us=observation["traffic_age_us"],
                            challenge_issued_ns=observation[
                                "challenge_issued_monotonic_ns"
                            ],
                            evaluated_at_ns=time.monotonic_ns(),
                        )
                    )

                    observation["freshness_at_decision"] = (
                        decision_freshness
                    )


                # Authenticated operational telemetry confirms
                # the active epoch independently of measurement age.
                set_controller_sync_state(
                    "SYNCED",
                    "authenticated operational telemetry",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = False

                # For ordinary traffic, retire the old IV-E replay window
                # only after the authenticated telemetry report is parsed.
                if last_rekey_retry is not None:
                    clear_iv_d_transition_replay(
                        device_id=device_id,
                        session_counter=session_counter,
                        authenticated_epoch=received_epoch,
                    )
                    last_rekey_retry = None


                # Current-epoch authenticated telemetry supersedes
                # the connection-local synchronization response cache
                # and any obsolete recovery observation context.
                last_ivsr_request_digest = None
                last_ivss_response = None
                last_ivss_control_interval_id = None

                pending_recovery_observation_challenge = None
                accepted_recovery_observation = None


                # IV-G: final CONTROL authorization after
                # synchronization and persistence bookkeeping.
                if is_control_report:

                    if (
                        current_iv_e_control_interval()
                        != decision.interval_id
                        or decision.interval_id
                        != decision_interval_id
                    ):
                        raise IVGObservationExpired(
                            "Controller interval changed before "
                            "final CONTROL authorization"
                        )

                    (
                        final_control_interval_ms,
                        final_valid_for_ms,
                    ) = runtime_config_timing(
                        decision.interval_id
                    )

                    if (
                        final_control_interval_ms
                        != control_interval_ms
                        or final_valid_for_ms <= 0
                    ):
                        raise IVGObservationExpired(
                            "Controller profile expired before "
                            "final CONTROL authorization"
                        )

                    final_control_key_timing = (
                        runtime_key_update_timing(
                            config=config,
                            key_lifetime=record[
                                "iv_d_state"
                            ]["key_lifetime"],
                            evaluated_at_monotonic=(
                                time.monotonic()
                            ),
                        )
                    )

                    # Re-evaluate transition eligibility using
                    # the original operational-key lifetime.
                    rekey_due = (
                        not initial_control_exchange
                        and final_control_key_timing["due"]
                    )

                    if (
                        rekey_due
                        and received_epoch >= (1 << 64) - 2
                    ):

                        log_event({
                            "event":
                                "IV_G_OPERATIONAL_EPOCH_EXHAUSTED",
                            "device_id": device_id,
                            "epoch": received_epoch,
                            "sequence": sequence,
                            "authorization_stage": "final",
                            "key_update_authorized": False,
                            "replacement_session_required": True,
                        })

                        raise OverflowError(
                            "Operational epoch space exhausted; "
                            "authenticated replacement session required"
                        )

                    next_epoch = (
                        received_epoch + 1
                        if rekey_due
                        else 0
                    )

                    if rekey_due:

                        key_remaining_ms = (
                            config.key_update_interval_s
                            * 1000
                        )

                    else:

                        key_remaining_ms = (
                            final_control_key_timing[
                                "remaining_ms"
                            ]
                        )

                    # Never extend the validity estimate
                    # calculated earlier in this transaction.
                    valid_for_ms = min(
                        valid_for_ms,
                        final_valid_for_ms,
                    )

                    if valid_for_ms <= 0:
                        raise IVGObservationExpired(
                            "No remaining CONTROL profile validity"
                        )

                    # No configuration has been encrypted yet.
                    # Rebuild only the plaintext response.
                    wire_config = serialize_config(
                        config,
                        control_interval_id=decision.interval_id,
                        control_interval_ms=control_interval_ms,
                        valid_for_ms=valid_for_ms,
                        key_remaining_ms=key_remaining_ms,
                        rekey=rekey_due,
                        next_epoch=next_epoch,
                    )

                    if len(wire_config.encode("ascii")) > 256:
                        raise ValueError(
                            "Runtime configuration exceeds "
                            "firmware capacity"
                        )

                    # Final observation freshness evidence.
                    decision_freshness = (
                        evaluate_iv_g_control_freshness(
                            energy_age_us=observation[
                                "energy_age_us"
                            ],
                            traffic_age_us=observation[
                                "traffic_age_us"
                            ],
                            challenge_issued_ns=observation[
                                "challenge_issued_monotonic_ns"
                            ],
                            evaluated_at_ns=time.monotonic_ns(),
                        )
                    )

                    if (
                        current_iv_e_control_interval()
                        != decision.interval_id
                    ):
                        raise IVGObservationExpired(
                            "Controller interval changed during "
                            "final CONTROL authorization"
                        )

                    observation["freshness_at_decision"] = (
                        decision_freshness
                    )

            except IVGObservationExpired as exc:

                if not is_control_report:
                    raise

                pending_freshness_challenge = None

                # A stale measurement does not invalidate
                # successfully authenticated operational state.
                set_controller_sync_state(
                    "SYNCED",
                    "authenticated CONTROL observation expired",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = False

                # Retire an old transition response only after
                # current-epoch operational authentication.
                if last_rekey_retry is not None:

                    clear_iv_d_transition_replay(
                        device_id=device_id,
                        session_counter=session_counter,
                        authenticated_epoch=received_epoch,
                    )

                    last_rekey_retry = None

                # Retire obsolete synchronization response
                # and recovery observation state.
                last_ivsr_request_digest = None
                last_ivss_response = None
                last_ivss_control_interval_id = None

                pending_recovery_observation_challenge = None
                accepted_recovery_observation = None

                # Exactly one authenticated response pair.
                # No normal configuration has been encrypted.
                refresh_ack_frame = create_ack(
                    keys["k_ack_aead"],
                    keys["k_ack_nonce"],
                    device_id,
                    t_sess,
                    received_epoch,
                    sequence,
                    0,
                    ACK_STATUS_OK,
                    state_digest=keys["state_digest"],
                )

                refresh_config_frame = encrypt_data_packet(
                    keys["k_aead"],
                    keys["k_enc_nonce"],
                    device_id,
                    t_sess,
                    received_epoch,
                    sequence,
                    1,
                    IV_G_REFRESH_REQUIRED_BODY,
                    state_digest=keys["state_digest"],
                )

                # Consume the authenticated request before sending.
                last_sequence = sequence
                last_request_digest = request_digest

                last_authenticated_response = {
                    "transport": "udp" if udp_peer is not None else "tcp",
                    "session_binding_token": bytes(t_sess),
                    "epoch": received_epoch,
                    "sequence": sequence,
                    "request_digest": bytes(request_digest),
                    "frames": (
                        bytes(refresh_ack_frame),
                        bytes(refresh_config_frame),
                    ),
                }

                await send_application_transaction_response(
                    last_authenticated_response["frames"],
                    udp_peer,
                )

                record["last_seen"] = time.time()

                log_event({
                    "event":
                        "IV_G_CONTROL_REFRESH_REQUIRED",
                    "device_id": device_id,
                    "epoch": received_epoch,
                    "sequence": sequence,
                    "reason": str(exc),
                    "initial_control_exchange":
                        initial_control_exchange,
                    "energy_age_us":
                        report["energy_age_us"],
                    "traffic_age_us":
                        report["traffic_age_us"],
                    "controller_decision_published": False,
                    "key_update_authorized": False,
                })

                # Do not mark initial configuration completed.
                # Do not modify policy or recovery budgets.
                continue

            # IV-G: final application acceptance boundary.
            #
            # Configuration preparation may have consumed
            # the remaining operational-key lifetime.

            if not is_control_report:

                final_application_key_timing = (
                    runtime_key_update_timing(
                        config=config,
                        key_lifetime=record["iv_d_state"]["key_lifetime"],
                        evaluated_at_monotonic=(
                            time.monotonic()
                        ),
                    )
                )

                if final_application_key_timing["due"]:

                    rejection_ack_frame = create_ack(
                        keys["k_ack_aead"],
                        keys["k_ack_nonce"],
                        device_id,
                        t_sess,
                        received_epoch,
                        sequence,
                        0,
                        ACK_STATUS_KEY_EXPIRED,
                        state_digest=keys["state_digest"],
                    )

                    last_sequence = sequence
                    last_request_digest = request_digest

                    log_event({
                        "event":
                            "IV_G_APPLICATION_KEY_EXPIRED_REJECTED",
                        "device_id": device_id,
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "controller_interval_id":
                            decision.interval_id,
                        "key_update_interval_s":
                            config.key_update_interval_s,
                        "key_lifetime_origin_known":
                            final_application_key_timing[
                                "origin_known"
                            ],
                        "key_lifetime_origin_status":
                            final_application_key_timing[
                                "origin_status"
                            ],
                        "key_update_elapsed_s":
                            final_application_key_timing[
                                "elapsed_s"
                            ],
                        "key_update_deadline_monotonic":
                            final_application_key_timing[
                                "deadline_monotonic"
                            ],
                        "admission_evaluated_monotonic":
                            final_application_key_timing[
                                "evaluated_at_monotonic"
                            ],
                        "rejection_stage":
                            "FINAL_APPLICATION_ACCEPTANCE",
                        "key_remaining_ms": 0,
                        "application_accepted": False,
                        "controller_decision_published": False,
                        "key_epoch_advanced": False,
                        "key_update_timer_reset": False,
                        "ack_status": ACK_STATUS_KEY_EXPIRED,
                        "connection_termination_required": False,
                        "configuration_response_generated": False,
                        "control_coordination_required": True,
                    })

                    last_authenticated_response = {
                        "transport": "udp" if udp_peer is not None else "tcp",
                        "session_binding_token": bytes(t_sess),
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "request_digest": bytes(request_digest),
                        "frames": (
                            bytes(rejection_ack_frame),
                        ),
                    }

                    await send_application_transaction_response(
                        last_authenticated_response["frames"],
                        udp_peer,
                    )

                    # Complete the rejected transaction
                    # without accepting its application data.
                    #
                    # The next authenticated CONTROL exchange
                    # can coordinate the required key update.

                    continue

            # IV-G: independently enforce configuration validity
            # at the final application acceptance boundary.
            #
            # A valid operational key does not authorize application
            # traffic under an expired controller configuration.

            if not is_control_report:

                (
                    final_control_interval_ms,
                    final_configuration_valid_for_ms,
                ) = runtime_config_timing(
                    decision.interval_id
                )

                final_application_configuration_expired = (
                    application_refresh_required
                    or decision.interval_id != decision_interval_id
                    or final_configuration_valid_for_ms <= 0
                )

                if final_application_configuration_expired:

                    rejection_ack_frame = create_ack(
                        keys["k_ack_aead"],
                        keys["k_ack_nonce"],
                        device_id,
                        t_sess,
                        received_epoch,
                        sequence,
                        0,
                        ACK_STATUS_CONFIG_EXPIRED,
                        state_digest=keys["state_digest"],
                    )

                    # Retire the authenticated request sequence.
                    last_sequence = sequence
                    last_request_digest = request_digest

                    log_event({
                        "event":
                            "IV_G_APPLICATION_CONFIGURATION_EXPIRED_REJECTED",
                        "device_id": device_id,
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "observation_interval_id":
                            decision_interval_id,
                        "cached_decision_interval_id":
                            decision.interval_id,
                        "control_interval_ms":
                            final_control_interval_ms,
                        "configuration_valid_for_ms":
                            final_configuration_valid_for_ms,
                        "application_accepted": False,
                        "controller_decision_published": False,
                        "key_epoch_advanced": False,
                        "key_update_timer_reset": False,
                        "ack_status": ACK_STATUS_CONFIG_EXPIRED,
                        "configuration_response_generated": False,
                        "control_coordination_required": True,
                        "connection_termination_required": False,
                        "rejection_stage":
                            "FINAL_APPLICATION_CONFIGURATION_ACCEPTANCE",
                    })

                    last_authenticated_response = {
                        "transport": "udp" if udp_peer is not None else "tcp",
                        "session_binding_token": bytes(t_sess),
                        "epoch": received_epoch,
                        "sequence": sequence,
                        "request_digest": bytes(request_digest),
                        "frames": (
                            bytes(rejection_ack_frame),
                        ),
                    }

                    await send_application_transaction_response(
                        last_authenticated_response["frames"],
                        udp_peer,
                    )

                    # Complete the rejected transaction without
                    # publishing application observations.
                    #
                    # Preserve the authenticated session and
                    # operational-key lifetime. The next CONTROL
                    # exchange can refresh the runtime configuration.
                    continue

            # Prepare the authenticated response without
            # prematurely publishing controller policy.
            #
            # A forward transition must first complete its
            # durable cryptographic state commitment.

            ack_frame = create_ack(
                keys["k_ack_aead"],
                keys["k_ack_nonce"],
                device_id,
                t_sess,
                received_epoch,
                sequence,
                0,
                ACK_STATUS_OK,
                state_digest=keys["state_digest"],
            )

            config_frame = encrypt_data_packet(
                keys["k_aead"],
                keys["k_enc_nonce"],
                device_id,
                t_sess,
                received_epoch,
                sequence,
                1,
                wire_config.encode("ascii"),
                state_digest=keys["state_digest"],
            )

            if not rekey_due:

                # Ordinary transactions have passed their
                # independent authorization gates and their
                # authenticated response preparation.

                record["runtime_last_authenticated_report"] = (
                    observation
                )

                if is_control_report:

                    record["runtime_controller_decision"] = (
                        decision
                    )

                    record["iv_d_state"]["whitening_probability"] = (
                        config.whitening_probability
                    )

            if rekey_due:

                def authorize_runtime_forward_transition():
                    """Revalidate the active IV-G transition authority.

                    This callback may execute while both persistent
                    state locks are held. It must never initialize
                    controller metadata or acquire those locks.
                    """

                    if _IV_E_CONTROL_INTERVAL_SECONDS != 10:
                        raise RuntimeError(
                            "Runtime forward-transition controller "
                            "interval is not initialized"
                        )

                    if (
                        not is_control_report
                        or initial_control_exchange
                        or decision_freshness is None
                        or valid_for_ms <= 0
                        or not key_update_timer_due
                    ):
                        raise RuntimeError(
                            "Unauthorized runtime key evolution"
                        )

                    active_iv_d_state = record["iv_d_state"]

                    active_epoch = (
                        active_iv_d_state["key_manager"]
                        .committed_state.epoch
                    )

                    if (
                        active_epoch != received_epoch
                        or next_epoch != active_epoch + 1
                    ):
                        raise RuntimeError(
                            "Runtime forward-transition epoch changed"
                        )

                    if (
                        current_iv_e_control_interval()
                        != decision.interval_id
                    ):
                        raise RuntimeError(
                            "Runtime forward-transition interval expired"
                        )

                    (
                        final_control_interval_ms,
                        final_valid_for_ms,
                    ) = runtime_config_timing(
                        decision.interval_id
                    )

                    if (
                        final_control_interval_ms
                        != control_interval_ms
                        or final_valid_for_ms <= 0
                    ):
                        raise RuntimeError(
                            "Runtime forward-transition profile expired"
                        )

                    final_transition_freshness = (
                        evaluate_iv_g_control_freshness(
                            energy_age_us=observation[
                                "energy_age_us"
                            ],
                            traffic_age_us=observation[
                                "traffic_age_us"
                            ],
                            challenge_issued_ns=observation[
                                "challenge_issued_monotonic_ns"
                            ],
                            evaluated_at_ns=time.monotonic_ns(),
                        )
                    )

                    final_key_update_timing = (
                        runtime_key_update_timing(
                            config=config,
                            key_lifetime=active_iv_d_state[
                                "key_lifetime"
                            ],
                            evaluated_at_monotonic=time.monotonic(),
                        )
                    )

                    if not final_key_update_timing["due"]:
                        raise RuntimeError(
                            "Operational-key update is no longer due"
                        )

                    # Recheck interval membership after the
                    # freshness and key-lifetime calculations.
                    if (
                        current_iv_e_control_interval()
                        != decision.interval_id
                    ):
                        raise RuntimeError(
                            "Runtime transition interval changed "
                            "during authorization"
                        )

                    return {
                        "key_update_timing":
                            final_key_update_timing,
                        "measurement_freshness":
                            final_transition_freshness,
                        "configuration_valid_for_ms":
                            final_valid_for_ms,
                    }

                transition_authorization = (
                    authorize_runtime_forward_transition()
                )

                commit_key_update_timing = (
                    transition_authorization[
                        "key_update_timing"
                    ]
                )

                def revalidate_runtime_forward_transition():
                    nonlocal transition_authorization
                    nonlocal commit_key_update_timing

                    transition_authorization = (
                        authorize_runtime_forward_transition()
                    )

                    commit_key_update_timing = (
                        transition_authorization[
                            "key_update_timing"
                        ]
                    )

                committed_state = await _advance_server_key_epoch_locked(
                    device_id,
                    config,
                    request_digest=request_digest,
                    ack_frame=ack_frame,
                    config_frame=config_frame,
                    runtime_interval_id=decision.interval_id,
                    runtime_authorization=(
                        revalidate_runtime_forward_transition
                    ),
                )
                if committed_state.epoch != next_epoch:
                    raise RuntimeError("Server committed an unexpected IV-D epoch")

                # The response frames above are intentionally still encrypted
                # under received_epoch. Subsequent telemetry uses next_epoch.
                keys = record["iv_d_state"]["operational_keys"]
                key_manager = record["iv_d_state"]["key_manager"]
                key_update_commit_observed_monotonic = (
                    time.monotonic()
                )

                committed_key_lifetime = (
                    _iv_g_resolve_key_lifetime(
                        record["iv_d_state"]["key_lifetime"],
                        key_update_commit_observed_monotonic,
                    )
                )

                if not committed_key_lifetime["origin_known"]:
                    raise RuntimeError(
                        "Committed forward-key lifetime origin unavailable"
                    )

                # IV-G: publish the authorized controller
                # decision only after successful durable
                # forward-key commitment.
                #
                # The committed operational state now
                # corresponds to the replacement epoch.

                record["runtime_last_authenticated_report"] = (
                    observation
                )

                record["runtime_controller_decision"] = (
                    decision
                )

                record["iv_d_state"]["whitening_probability"] = (
                    config.whitening_probability
                )

                pending_freshness_challenge = None
                pending_recovery_observation_challenge = None
                accepted_recovery_observation = None

                # The authenticated forward transition preserves
                # reconciliation eligibility. The next packet must
                # still authenticate with the new operational key.
                set_controller_sync_state(
                    "UNSYNC",
                    "server epoch advanced; "
                    "awaiting new-epoch operational confirmation",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                log_event({
                    "event": "IV_D_EPOCH_ADVANCED",
                    "device_id": device_id,
                    "previous_epoch": received_epoch,
                    "next_epoch": committed_state.epoch,
                    "whitening_probability": config.whitening_probability,
                    "whitening_applied":
                        record["iv_c_state"]["whitening_applied"],
                    "whitening_decision": int(
                        record["iv_c_state"]["whitening_applied"]
                    ),
                    "whitening_control_interval_id":
                        decision.interval_id,
                    "key_transition_committed": True,
                    "key_update_interval_s":
                        config.key_update_interval_s,
                    "previous_key_lifetime_origin_known":
                        commit_key_update_timing["origin_known"],
                    "previous_key_lifetime_origin_status":
                        commit_key_update_timing["origin_status"],
                    "previous_key_lifetime_s": (
                        key_update_commit_observed_monotonic
                        - commit_key_update_timing[
                            "last_update_monotonic"
                        ]
                        if commit_key_update_timing["origin_known"]
                        else None
                    ),
                    "key_update_deadline_monotonic":
                        commit_key_update_timing[
                            "deadline_monotonic"
                        ],
                    "key_update_committed_monotonic":
                        key_update_commit_observed_monotonic,
                    "new_key_lifetime_origin_monotonic":
                        committed_key_lifetime["origin_monotonic"],
                    "new_key_lifetime_origin_status":
                        committed_key_lifetime["origin_status"],
                    "key_update_delay_s": (
                        max(
                            0.0,
                            key_update_commit_observed_monotonic
                            - commit_key_update_timing[
                                "deadline_monotonic"
                            ],
                        )
                        if commit_key_update_timing["origin_known"]
                        else None
                    ),
                    "key_update_timer_reset": True,
                    "authenticated_new_key_lifetime": True,
                    "connection_local_timer_reset": False,
                    "runtime_authorization_revalidated": True,
                    "precommit_measurement_freshness":
                        transition_authorization[
                            "measurement_freshness"
                        ],
                    "precommit_configuration_valid_for_ms":
                        transition_authorization[
                            "configuration_valid_for_ms"
                        ],
                })

                # Preserve the exact authenticated response pair for safe
                # retransmission of this old-epoch request.
                last_rekey_retry = {
                    "request_digest": request_digest,
                    "ack_frame": ack_frame,
                    "config_frame": config_frame,
                }

            # Record the processed request before sending its response.
            last_sequence = sequence
            last_request_digest = request_digest

            # IV-E experimental delivery accounting.
            # Record each newly accepted UDP application packet once,
            # independently of subsequent ACK transmission or loss.
            if udp_peer is not None and not is_control_report:

                log_event({
                    "event": "IV_E_APPLICATION_DELIVERED",
                    "device_id": device_id,
                    "session_id": t_sess.hex(),
                    "epoch": received_epoch,
                    "sequence": sequence,
                    "payload_bytes": len(plaintext),
                    "transport": "udp",
                    "unique_delivery": True,
                })

                log.info(
                    "IV_E_APPLICATION_DELIVERED "
                    "device_id=%s "
                    "session_id=%s "
                    "epoch=%d "
                    "sequence=%d "
                    "payload_bytes=%d",
                    device_id,
                    t_sess.hex(),
                    received_epoch,
                    sequence,
                    len(plaintext),
                )

            last_authenticated_response = {
                "transport": "udp" if udp_peer is not None else "tcp",
                "session_binding_token": bytes(t_sess),
                "epoch": received_epoch,
                "sequence": sequence,
                "request_digest": bytes(request_digest),
                "frames": (
                    bytes(ack_frame),
                    bytes(config_frame),
                ),
            }

            await send_application_transaction_response(
                last_authenticated_response["frames"],
                udp_peer,
            )

            if decision_created:
                log_event({
                    "event": "IV_G_CONTROLLER_DECISION",
                    "device_id": device_id,
                    "control_interval_id":
                        decision.interval_id,
                    "energy": decision.energy,
                    "offered_traffic_pps":
                        decision.offered_traffic_pps,
                    "synchronization":
                        decision.synchronization,
                    "mode": config.mode,
                    "whitening_probability":
                        config.whitening_probability,
                    "key_update_interval_s":
                        config.key_update_interval_s,
                    "tx_limit_pps":
                        config.tx_limit_pps,
                    "recovery_depth":
                        config.recovery_depth,
                    "effective_tx_rate_pps":
                        effective_transmission_rate(
                            decision.offered_traffic_pps,
                            config,
                        ),
                    "observation_age_s": (
                        decision.decision_monotonic
                        - decision.observation_received_monotonic
                    ),
                    "energy_age_us":
                        observation["energy_age_us"],
                    "traffic_age_us":
                        observation["traffic_age_us"],
                    "challenge_verified": is_control_report,
                    "measurement_freshness":
                        decision_freshness,
                })

            if (
                initial_control_exchange
                and valid_for_ms > 0
            ):

                runtime_initial_config_sent = True

                log_event({
                    "event": "IV_G_INITIAL_CONFIG_SENT",
                    "device_id": device_id,
                    "epoch": received_epoch,
                    "sequence": sequence,
                    "control_interval_id":
                        decision.interval_id,
                    "mode": config.mode,
                    "whitening_probability":
                        config.whitening_probability,
                    "key_update_interval_s":
                        config.key_update_interval_s,
                    "tx_limit_pps":
                        config.tx_limit_pps,
                    "recovery_depth":
                        config.recovery_depth,
                })

            record["last_seen"] = time.time()
            log_event({
                "event": (
                    "IV_G_CONTROL_REPORT_PROCESSED"
                    if is_control_report
                    else "APPLICATION_REPORT_PROCESSED"
                ),
                "report_type": report["type"],
                "energy_age_us": report["energy_age_us"],
                "traffic_age_us": report["traffic_age_us"],
                "challenge_verified": is_control_report,
                "freshness_at_acceptance":
                    observation_freshness_at_acceptance,
                "freshness_at_decision":
                    decision_freshness,
                "initial_control_exchange":
                    initial_control_exchange,
                "device_id": device_id,
                "epoch": received_epoch,
                "sequence": sequence,
                "energy": report["energy"],
                "traffic": report["traffic"],
                "sync": report["sync"],
                "controller_sync": record["runtime_sync_state"],
                "sync_confirmation_pending": record[
                    "runtime_sync_confirmation_pending"
                ],
                "control_interval_id":
                    decision.interval_id,
                "new_controller_decision":
                    decision_created,
                "observation_interval_id":
                    decision_interval_id,
                "configuration_valid_for_ms":
                    valid_for_ms,
                "application_refresh_required":
                    application_refresh_required,
                "controller_selection_permitted":
                    is_control_report,
                "key_update_authorized":
                    rekey_due,
                "key_update_timer_due":
                    key_update_timer_due,
                "evaluated_key_lifetime_origin_known":
                    key_update_timing["origin_known"],
                "evaluated_key_lifetime_origin_status":
                    key_update_timing["origin_status"],
                "evaluated_key_lifetime_origin_monotonic":
                    key_update_timing["last_update_monotonic"],
                "configured_key_remaining_ms":
                    key_remaining_ms,
                "configured_key_lifetime_epoch": (
                    next_epoch
                    if rekey_due
                    else received_epoch
                ),
                "key_update_timing_at_decision":
                    key_update_timing,
                "key_update_timer_reset":
                    rekey_due,
                "decision_sync":
                    decision.synchronization,
                "decision_energy":
                    decision.energy,
                "decision_offered_traffic_pps":
                    decision.offered_traffic_pps,
                "key_update_interval_s":
                    config.key_update_interval_s,
                "whitening_probability":
                    config.whitening_probability,
                "tx_limit_pps":
                    config.tx_limit_pps,
                "recovery_depth":
                    config.recovery_depth,
                "effective_tx_rate_pps":
                    effective_transmission_rate(
                        report["traffic"],
                        config,
                    ),
                "mode": config.mode,
            })


    except IVAPersistenceOutcomeUncertain:
        # A replaced but unconfirmed state file must not be
        # reused by another connection in this server process.

        if lock_acquired and record is not None:
            record["iv_a_bootstrap"] = None
            record["iv_b_state"] = None
            record["iv_c_state"] = None
            record["iv_d_state"] = None

        log.critical(
            "Fatal persistent-state durability uncertainty "
            "for connection %s; terminating control server",
            peer,
            exc_info=True,
        )

        # Stop all connections without permitting another
        # cryptographic transaction against uncertain state.
        #
        # Exit status 74 denotes an I/O-related failure.
        os._exit(74)

    except (ValueError, KeyError, TypeError, json.JSONDecodeError,
            asyncio.TimeoutError, ConnectionError) as exc:
        log.warning("Connection %s rejected/closed: %s", peer, exc)

    except Exception:
        log.exception("Unexpected connection error from %s", peer)

    finally:
        pending_receive_tasks = [
            task
            for task in (
                tcp_receive_task,
                udp_receive_task,
            )
            if task is not None
        ]

        for task in pending_receive_tasks:
            if not task.done():
                task.cancel()

        if pending_receive_tasks:
            await asyncio.gather(
                *pending_receive_tasks,
                return_exceptions=True,
            )

        tcp_receive_task = None
        udp_receive_task = None

        if experimental_udp_session is not None:
            experimental_udp_registry.unregister(
                device_id,
                writer,
            )

            experimental_udp_session = None

        # Release connection-local freshness state. These assignments
        # are safe even when session initialization failed.
        pending_freshness_challenge = None
        runtime_reconciliation_completed = False
        freshness_request_nonces = None

        pending_recovery_observation_challenge = None
        accepted_recovery_observation = None
        recovery_observation_nonces = None
        pending_authenticated_epoch_mismatch = None

        try:
            # Invalidate synchronization even if initialization
            # failed before the writer was installed in the record.
            if lock_acquired and record is not None:

                set_controller_sync_state(
                    "UNSYNC",
                    "owning connection terminated",
                )

                record[
                    "runtime_sync_confirmation_pending"
                ] = True

                record[
                    "runtime_last_authenticated_report"
                ] = None

            # Only the owning connection may modify connection state.
            if (
                lock_acquired
                and record is not None
                and record.get("writer") is writer
            ):
                record["connected"] = False
                record["writer"] = None

            writer.close()

            try:
                await writer.wait_closed()
            except Exception:
                pass

        finally:
            # Release the per-device lock even if transport cleanup
            # raises an exception or the connection task is cancelled.
            if lock_acquired:
                record["connection_lock"].release()
                lock_acquired = False

            log.info("Connection closed: %s", peer)


async def status_reporter():
    while True:
        connected = [d for d, v in DEVICES.items() if v["connected"]]
        log.info("Connected devices: %d/%d %s", len(connected), len(DEVICES), connected)
        await asyncio.sleep(10)


async def main():

    interval_seconds = configure_iv_e_control_interval()

    log.info(
        "Persistent IV-E controller interval: %d seconds",
        interval_seconds,
    )

    configuration = load_experimental_udp_configuration()

    configure_iv_g_energy_source(configuration)

    udp_transport = None
    udp_protocol = None
    udp_registry = None
    packet_loss = None
    server = None
    tasks = []

    try:
        if configuration is not None:

            udp_registry = ExperimentalUDPSessionRegistry()

            packet_loss = ExperimentalPacketLoss(
                configuration["loss_percent"],
                configuration["seed"],
            )

            udp_transport, udp_protocol = (
                await create_experimental_udp_endpoint(
                    configuration
                )
            )

            log.info(
                "Experimental UDP endpoint: %s:%d",
                HOST,
                configuration["udp_port"],
            )

            log.info(
                "Experimental UDP parameters: %s",
                configuration,
            )

        async def connection_handler(reader, writer):

            await handle_client(
                reader,
                writer,
                experimental_udp_registry=udp_registry,
                experimental_udp_protocol=udp_protocol,
                experimental_packet_loss=packet_loss,
            )

        server = await asyncio.start_server(
            connection_handler,
            HOST,
            PORT,
            limit=16 * 1024,
        )

        log.info(
            "Control server listening on %s:%d",
            HOST,
            PORT,
        )

        log.info(
            "Provisioned device IDs: %s",
            ", ".join(DEVICES),
        )

        async with server:

            tasks.append(
                asyncio.create_task(server.serve_forever())
            )

            tasks.append(
                asyncio.create_task(status_reporter())
            )

            if configuration is not None:
                tasks.append(
                    asyncio.create_task(
                        dispatch_experimental_udp_frames(
                            udp_protocol,
                            udp_registry,
                            configuration,
                        )
                    )
                )

            await asyncio.gather(*tasks)

    finally:

        for task in tasks:
            if not task.done():
                task.cancel()

        if tasks:
            await asyncio.gather(
                *tasks,
                return_exceptions=True,
            )

        if server is not None:
            server.close()
            await server.wait_closed()

        if udp_transport is not None:
            udp_transport.close()

        if packet_loss is not None:

            loss_statistics = packet_loss.snapshot()

            log_event({
                "event": "IV_E_EXPERIMENTAL_LOSS_SUMMARY",
                **loss_statistics,
            })

            log.info(
                "Experimental packet-loss counters: %s",
                loss_statistics,
            )

        if udp_protocol is not None:
            log.info(
                "Experimental UDP counters: %s",
                udp_protocol.snapshot(),
            )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nControl server stopped.")
