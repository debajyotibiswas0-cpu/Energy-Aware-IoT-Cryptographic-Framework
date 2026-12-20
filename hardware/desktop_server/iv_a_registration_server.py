"""IV-A Subsection A: trusted-center registration processing.

Wire-format convention:
  M_reg plaintext =
      uint8(device_id_length) || device_id ||
      uint64_be(device_init_counter) || Nd_init[12]

  M_ack plaintext =
      uint64_be(device_init_counter) || Nd_init[12] ||
      uint64_be(center_init_counter) || Ns_init[12]

Nonce domains:
  Device registration: b"INIT"
  Center acknowledgement: b"INIT-ACK"

The binary plaintext and AAD encodings are implementation conventions.
"""

import fcntl
import hashlib
import json
import os
import struct
import tempfile
import time
from contextlib import contextmanager
import threading
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from iv_a_registration import (
    derive_registration_nonce,
    build_registration_aad,
    registration_encrypt,
    registration_decrypt,
)

CENTER_ID = os.getenv("IV_A_CENTER_ID", "CENTER_01")
_STATE_FILE_CONFIG = Path(
    os.getenv("IV_A_INIT_STATE_FILE", "iv_a_init_counter_state.json")
)
STATE_FILE = (
    _STATE_FILE_CONFIG
    if _STATE_FILE_CONFIG.is_absolute()
    else Path(__file__).resolve().parent / _STATE_FILE_CONFIG
)

MAX_COUNTER = 9007199254740991
DEVICE_DIRECTION = 0
CENTER_DIRECTION = 1

_state_lock = threading.Lock()


class IVAPersistenceOutcomeUncertain(RuntimeError):
    """Persistent transaction outcome or lock integrity is uncertain.

    The server must not continue cryptographic transactions
    after this exception.
    """


def _discard_persistence_temporary_file(
    temporary_name,
) -> None:
    """Best-effort removal without masking transaction failure."""

    try:
        os.unlink(temporary_name)

    except FileNotFoundError:
        pass

    except OSError:
        # The temporary file is not authoritative persistent
        # state. Preserve the original transaction exception.
        pass


@contextmanager
def _state_file_lock():
    """Serialize state-file transactions across independent server processes."""
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    lock_path = str(STATE_FILE) + ".lock"
    lock_fd = os.open(
        lock_path,
        os.O_CREAT | os.O_RDWR,
        0o600,
    )
    lock_acquired = False

    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        lock_acquired = True

        yield

    finally:
        release_error = None

        if lock_acquired:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)

            except Exception as exc:
                release_error = exc

        try:
            os.close(lock_fd)

        except Exception as exc:
            if release_error is None:
                release_error = exc

        if release_error is not None:
            # The transaction may already have replaced and
            # synchronized its persistent checkpoint.
            #
            # Never expose this as an ordinary reversible
            # transaction failure.
            raise IVAPersistenceOutcomeUncertain(
                "Persistent transaction lock release failed"
            ) from release_error


def derive_master_subkeys(master_key: bytes, device_id: str) -> dict:
    """Derive independent K_MAC, K_AEAD and K_REKEY keys."""

    if not isinstance(master_key, bytes) or len(master_key) != 32:
        raise ValueError("Provisioned master key must be exactly 32 bytes")

    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")

    identity = device_id.encode("utf-8")
    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid device identity length")

    labels = {
        "K_MAC": b"MASTER-MAC",
        "K_AEAD": b"MASTER-AEAD",
        "K_REKEY": b"MASTER-REKEY",
    }

    encoded_identity = (
        len(identity).to_bytes(2, "big")
        + identity
    )

    digest = hashes.Hash(hashes.SHA256())
    digest.update(encoded_identity)
    salt = digest.finalize()

    result = {}
    for name, label in labels.items():
        result[name] = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"EA-IOT-v1/" + encoded_identity + label,
        ).derive(master_key)

    return result


IV_E_MAX_RECOVERY_ATTEMPTS = 5
IV_E_MAX_PARTIAL_REKEYS = 1

IV_E_CONTROLLER_METADATA_FILE = Path(
    str(STATE_FILE) + ".iv_e_controller.json"
)

IV_E_CONTROLLER_METADATA_VERSION = 1

IV_E_CONTROL_BUDGET_FIELDS = (
    "iv_e_control_interval_id",
    "iv_e_recovery_attempts_used",
    "iv_e_partial_rekeys_used",
)


def calculate_iv_e_control_interval(
    interval_seconds: int,
) -> int:
    """Calculate the authoritative absolute controller interval."""

    if (
        type(interval_seconds) is not int
        or not 1 <= interval_seconds <= MAX_COUNTER
    ):
        raise ValueError(
            "Invalid controller interval duration"
        )

    now_ns = time.time_ns()

    if now_ns < 0:
        raise RuntimeError(
            "Invalid controller clock"
        )

    interval_ns = (
        interval_seconds * 1_000_000_000
    )

    interval_id = 1 + now_ns // interval_ns

    if not 1 <= interval_id <= MAX_COUNTER:
        raise RuntimeError(
            "Controller interval identifier out of range"
        )

    return interval_id


def _current_iv_e_control_interval_locked() -> int:
    """Read the persisted interval authority.

    The caller must already hold both persistent state locks.

    This function must not acquire either lock recursively
    or initialize missing controller metadata.
    """

    try:
        raw = IV_E_CONTROLLER_METADATA_FILE.read_text(
            encoding="utf-8"
        )

    except FileNotFoundError as exc:
        raise RuntimeError(
            "Persistent controller interval metadata unavailable"
        ) from exc

    try:
        metadata = json.loads(raw)

    except (ValueError, TypeError) as exc:
        raise RuntimeError(
            "Invalid persistent controller metadata"
        ) from exc

    if (
        not isinstance(metadata, dict)
        or set(metadata) != {
            "version",
            "interval_seconds",
        }
    ):
        raise RuntimeError(
            "Invalid persistent controller metadata structure"
        )

    version = metadata["version"]

    if (
        type(version) is not int
        or version != IV_E_CONTROLLER_METADATA_VERSION
    ):
        raise RuntimeError(
            "Unsupported persistent controller metadata version"
        )

    seconds = metadata["interval_seconds"]

    if (
        type(seconds) is not int
        or not 1 <= seconds <= MAX_COUNTER
    ):
        raise RuntimeError(
            "Invalid persisted controller interval duration"
        )

    return calculate_iv_e_control_interval(seconds)


def _require_current_iv_e_interval_locked(
    control_interval_id: int,
) -> None:
    """Reject obsolete or future new-work authorization."""

    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= MAX_COUNTER
    ):
        raise ValueError(
            "Invalid authorized controller interval"
        )

    current_interval_id = (
        _current_iv_e_control_interval_locked()
    )

    if control_interval_id != current_interval_id:
        raise ValueError(
            "Controller admission interval mismatch: "
            "authorized={}, current={}".format(
                control_interval_id,
                current_interval_id,
            )
        )


def _validate_iv_e_control_budget(record: dict) -> None:
    """Validate the complete persistent controller-budget record."""

    present = [
        field in record
        for field in IV_E_CONTROL_BUDGET_FIELDS
    ]

    # Legacy registration records may not yet contain budget fields.
    if not any(present):
        return

    if not all(present):
        raise RuntimeError(
            "Incomplete persistent IV-E controller-budget record"
        )

    interval_id = record["iv_e_control_interval_id"]
    recovery_used = record["iv_e_recovery_attempts_used"]
    partial_used = record["iv_e_partial_rekeys_used"]

    if (
        type(interval_id) is not int
        or not 1 <= interval_id <= MAX_COUNTER
    ):
        raise RuntimeError(
            "Invalid persistent IV-E controller interval"
        )

    if (
        type(recovery_used) is not int
        or not 0 <= recovery_used
            <= IV_E_MAX_RECOVERY_ATTEMPTS
    ):
        raise RuntimeError(
            "Invalid persistent IV-E recovery budget"
        )

    if (
        type(partial_used) is not int
        or not 0 <= partial_used
            <= IV_E_MAX_PARTIAL_REKEYS
    ):
        raise RuntimeError(
            "Invalid persistent IV-E partial-rekey budget"
        )


def _iv_e_budget_snapshot(record: dict) -> dict:
    """Return the authoritative remaining controller allowances."""

    _validate_iv_e_control_budget(record)

    if "iv_e_control_interval_id" not in record:
        raise RuntimeError(
            "IV-E controller interval has not been initialized"
        )

    return {
        "control_interval_id":
            record["iv_e_control_interval_id"],

        "recovery_attempts_remaining":
            IV_E_MAX_RECOVERY_ATTEMPTS
            - record["iv_e_recovery_attempts_used"],

        "partial_rekeys_remaining":
            IV_E_MAX_PARTIAL_REKEYS
            - record["iv_e_partial_rekeys_used"],
    }


def _advance_iv_e_control_interval(
    record: dict,
    control_interval_id: int,
) -> bool:
    """Advance only to a newer authoritative controller interval."""

    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= MAX_COUNTER
    ):
        raise ValueError("Invalid IV-E controller interval")

    _validate_iv_e_control_budget(record)

    previous = record.get("iv_e_control_interval_id")

    if previous is not None:
        if control_interval_id < previous:
            raise ValueError(
                "Stale IV-E controller interval"
            )

        if control_interval_id == previous:
            return False

    record["iv_e_control_interval_id"] = control_interval_id
    record["iv_e_recovery_attempts_used"] = 0
    record["iv_e_partial_rekeys_used"] = 0

    return True


def get_iv_e_control_budget(
    device_id: str,
    session_counter: int,
    control_interval_id: int,
) -> dict:
    """Retrieve or advance the durable per-device controller budget."""

    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
        or not 1 <= len(device_id.encode("utf-8")) <= 64
    ):
        raise ValueError("Invalid device identity")

    if (
        type(session_counter) is not int
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)

        if record is None:
            raise ValueError(
                "No registration state for device"
            )

        if record.get("center_session_counter") != session_counter:
            raise ValueError(
                "Session counter is not current"
            )

        # Reject obsolete or future interval references
        # before modifying persistent controller accounting.
        _require_current_iv_e_interval_locked(
            control_interval_id
        )

        changed = _advance_iv_e_control_interval(
            record,
            control_interval_id,
        )

        if changed:

            _require_current_iv_e_interval_locked(
                control_interval_id
            )

            state[device_id] = record
            _persist_state(state)

        return _iv_e_budget_snapshot(record)



def reserve_iv_e_recovery_attempt(
    device_id: str,
    session_counter: int,
    control_interval_id: int,
) -> dict:
    """Durably reserve one new bounded recovery attempt.

    Call only after authentication and replay validation of a
    new synchronization request.

    Exact retransmissions must be handled by the caller before
    invoking this function.

    A reserved attempt is never refunded after reconstruction
    failure, authentication failure, or connection loss.
    """

    if (
        not isinstance(device_id, str)
        or not device_id
        or "\x00" in device_id
        or not 1 <= len(device_id.encode("utf-8")) <= 64
    ):
        raise ValueError("Invalid device identity")

    if (
        type(session_counter) is not int
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")

    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= MAX_COUNTER
    ):
        raise ValueError("Invalid IV-E controller interval")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)

        if record is None:
            raise ValueError(
                "No registration state for device"
            )

        if record.get("center_session_counter") != session_counter:
            raise ValueError(
                "Session counter is not current"
            )

        # Authentication and the caller's preliminary
        # interval check may precede persistent lock acquisition.
        #
        # Recheck the authoritative interval inside the
        # serialized persistent admission transaction.
        _require_current_iv_e_interval_locked(
            control_interval_id
        )

        interval_changed = _advance_iv_e_control_interval(
            record,
            control_interval_id,
        )

        used = record["iv_e_recovery_attempts_used"]

        if used >= IV_E_MAX_RECOVERY_ATTEMPTS:

            if interval_changed:

                _require_current_iv_e_interval_locked(
                    control_interval_id
                )

                state[device_id] = record
                _persist_state(state)

            result = _iv_e_budget_snapshot(record)
            result["authorized"] = False

            return result

        # Final authoritative interval check at the
        # new-work admission boundary.
        _require_current_iv_e_interval_locked(
            control_interval_id
        )

        # Consume the budget before allowing recovery work.
        record["iv_e_recovery_attempts_used"] = used + 1

        state[device_id] = record

        # Durable persistence precedes authorization.
        _persist_state(state)

        result = _iv_e_budget_snapshot(record)
        result["authorized"] = True

        return result


def _load_state() -> dict:
    if not STATE_FILE.exists():
        return {}

    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(
            f"Cannot safely load IV-A initialization state: {exc}"
        ) from exc

    if not isinstance(state, dict):
        raise RuntimeError("IV-A initialization state must be an object")

    for device_id, record in state.items():
        if isinstance(record, dict):
            _validate_iv_e_control_budget(record)
        if not isinstance(device_id, str) or not isinstance(record, dict):
            raise RuntimeError("Invalid IV-A initialization-state entry")

        # These are distinct logical counters. Each newly accepted
        # registration advances both exactly once; exact retransmissions
        # advance neither. Therefore, a legacy record without the session
        # counter can be migrated from its existing center initialization
        # counter without resetting the registration history.
        if "center_session_counter" not in record:
            legacy_center_counter = record.get("center_counter")
            if (
                not isinstance(legacy_center_counter, int)
                or isinstance(legacy_center_counter, bool)
                or not 0 <= legacy_center_counter <= MAX_COUNTER
            ):
                raise RuntimeError(
                    f"Cannot migrate session counter for device {device_id}"
                )
            record["center_session_counter"] = legacy_center_counter

        # IV-E partial-rekey counters survive new authenticated sessions.
        record.setdefault("iv_e_device_counter", 0)
        record.setdefault("iv_e_controller_counter", 0)

        for field in (
            "device_counter",
            "center_counter",
            "center_session_counter",
            "iv_e_device_counter",
            "iv_e_controller_counter",
        ):
            value = record.get(field)
            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value <= MAX_COUNTER
            ):
                raise RuntimeError(
                    f"Invalid {field} for device {device_id}"
                )

        nonce = record.get("last_device_nonce")
        if nonce is not None:
            if not isinstance(nonce, str):
                raise RuntimeError("Invalid stored registration nonce")
            try:
                if len(bytes.fromhex(nonce)) != 12:
                    raise ValueError
            except ValueError as exc:
                raise RuntimeError(
                    "Invalid stored registration nonce"
                ) from exc

        fingerprint = record.get("last_request_fingerprint")
        last_ack = record.get("last_ack")

        if (fingerprint is None) != (last_ack is None):
            raise RuntimeError("Incomplete persisted registration replay cache")

        if fingerprint is not None:
            try:
                if (
                    not isinstance(fingerprint, str)
                    or len(bytes.fromhex(fingerprint)) != 32
                    or not isinstance(last_ack, dict)
                    or last_ack.get("type") != "M_ack"
                    or last_ack.get("device_id") != device_id
                    or last_ack.get("device_counter") != record["device_counter"]
                    or last_ack.get("center_counter") != record["center_counter"]
                    or isinstance(last_ack.get("device_counter"), bool)
                    or isinstance(last_ack.get("center_counter"), bool)
                    or not isinstance(last_ack.get("device_counter"), int)
                    or not isinstance(last_ack.get("center_counter"), int)
                    or not 1 <= last_ack["device_counter"] <= MAX_COUNTER
                    or not 1 <= last_ack["center_counter"] <= MAX_COUNTER
                    or len(bytes.fromhex(last_ack.get("nonce", ""))) != 12
                    or len(bytes.fromhex(last_ack.get("ciphertext", ""))) != 56
                ):
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted registration replay cache"
                ) from exc

        pending_fields = (
            record.get("session_pending_fingerprint"),
            record.get("session_pending_nonce"),
            record.get("session_pending_ciphertext"),
        )
        if any(value is not None for value in pending_fields):
            try:
                pending_fingerprint, pending_nonce, pending_ciphertext = pending_fields
                if (
                    not all(isinstance(value, str) for value in pending_fields)
                    or len(bytes.fromhex(pending_fingerprint)) != 32
                    or len(bytes.fromhex(pending_nonce)) != 12
                    or len(bytes.fromhex(pending_ciphertext)) != 48
                ):
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted pending-session record"
                ) from exc

        cache_fields = (
            record.get("session_request_fingerprint"),
            record.get("session_cache_nonce"),
            record.get("session_cache_ciphertext"),
        )

        if any(value is not None for value in cache_fields):
            try:
                cache_fingerprint, cache_nonce, cache_ciphertext = cache_fields
                if (
                    not all(isinstance(value, str) for value in cache_fields)
                    or len(bytes.fromhex(cache_fingerprint)) != 32
                    or len(bytes.fromhex(cache_nonce)) != 12
                    or len(bytes.fromhex(cache_ciphertext)) <= 16
                ):
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted session replay cache"
                ) from exc

        if (
            any(value is not None for value in pending_fields + cache_fields)
            and record["center_session_counter"] < 1
        ):
            raise RuntimeError(
                "Persisted session records have no valid session counter"
            )

        if (
            pending_fields[0] is not None
            and cache_fields[0] is not None
            and pending_fields[0] != cache_fields[0]
        ):
            raise RuntimeError(
                "Pending session and completed cache fingerprints disagree"
            )

        ive_cache_fields = (
            record.get("iv_e_cache_session_counter"),
            record.get("iv_e_cache_fingerprint"),
            record.get("iv_e_cache_response"),
            record.get("iv_e_cache_device_counter"),
            record.get("iv_e_cache_controller_counter"),
            record.get("iv_e_cache_checkpoint_session_counter"),
            record.get("iv_e_cache_checkpoint_epoch"),
            record.get("iv_e_cache_checkpoint_nonce"),
            record.get("iv_e_cache_checkpoint_ciphertext"),
        )

        if any(value is not None for value in ive_cache_fields):
            try:
                (
                    cache_session,
                    cache_fingerprint,
                    cache_response,
                    cache_device_counter,
                    cache_controller_counter,
                    cache_checkpoint_session,
                    cache_checkpoint_epoch,
                    cache_checkpoint_nonce,
                    cache_checkpoint_ciphertext,
                ) = ive_cache_fields

                if (
                    not isinstance(cache_session, int)
                    or isinstance(cache_session, bool)
                    or not 1 <= cache_session <= record["center_session_counter"]
                    or not isinstance(cache_fingerprint, str)
                    or len(bytes.fromhex(cache_fingerprint)) != 32
                    or not isinstance(cache_response, str)
                    or not 1 <= len(bytes.fromhex(cache_response)) <= 224
                    or not isinstance(cache_device_counter, int)
                    or isinstance(cache_device_counter, bool)
                    or not 1 <= cache_device_counter <= record["iv_e_device_counter"]
                    or not isinstance(cache_controller_counter, int)
                    or isinstance(cache_controller_counter, bool)
                    or not 1 <= cache_controller_counter <= record["iv_e_controller_counter"]
                    or not isinstance(cache_checkpoint_session, int)
                    or isinstance(cache_checkpoint_session, bool)
                    or cache_checkpoint_session != cache_session
                    or not isinstance(cache_checkpoint_epoch, int)
                    or isinstance(cache_checkpoint_epoch, bool)
                    or cache_checkpoint_epoch != 0
                    or not isinstance(cache_checkpoint_nonce, str)
                    or len(bytes.fromhex(cache_checkpoint_nonce)) != 12
                    or not isinstance(cache_checkpoint_ciphertext, str)
                    or len(bytes.fromhex(cache_checkpoint_ciphertext)) <= 16
                ):
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted IV-E partial-rekey replay cache"
                ) from exc

        replay_fields = (
            record.get("iv_d_replay_session_counter"),
            record.get("iv_d_replay_previous_epoch"),
            record.get("iv_d_replay_next_epoch"),
            record.get("iv_d_replay_request_digest"),
            record.get("iv_d_replay_ack_frame"),
            record.get("iv_d_replay_config_frame"),
        )

        if any(value is not None for value in replay_fields):
            try:
                (
                    replay_session,
                    previous_epoch,
                    next_epoch,
                    request_digest,
                    ack_frame,
                    config_frame,
                ) = replay_fields
                max_frame_hex_length = 2 * (117 + 1024 + 16)
                if (
                    not isinstance(replay_session, int)
                    or isinstance(replay_session, bool)
                    or replay_session != record["center_session_counter"]
                    or not isinstance(previous_epoch, int)
                    or isinstance(previous_epoch, bool)
                    or not 0 <= previous_epoch < (1 << 64) - 2
                    or not isinstance(next_epoch, int)
                    or isinstance(next_epoch, bool)
                    or next_epoch != previous_epoch + 1
                    or record.get("iv_d_checkpoint_session_counter") != replay_session
                    or record.get("iv_d_checkpoint_epoch") != next_epoch
                    or not isinstance(request_digest, str)
                    or len(bytes.fromhex(request_digest)) != 32
                    or not isinstance(ack_frame, str)
                    or not 0 < len(ack_frame) <= max_frame_hex_length
                    or len(bytes.fromhex(ack_frame)) * 2 != len(ack_frame)
                    or not isinstance(config_frame, str)
                    or not 0 < len(config_frame) <= max_frame_hex_length
                    or len(bytes.fromhex(config_frame)) * 2 != len(config_frame)
                ):
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted IV-D transition replay record"
                ) from exc

        ivd_fields = (
            record.get("iv_d_checkpoint_session_counter"),
            record.get("iv_d_checkpoint_epoch"),
            record.get("iv_d_checkpoint_nonce"),
            record.get("iv_d_checkpoint_ciphertext"),
        )

        if any(value is not None for value in ivd_fields):
            try:
                ivd_session, ivd_epoch, ivd_nonce, ivd_ciphertext = ivd_fields
                if (
                    not isinstance(ivd_session, int)
                    or isinstance(ivd_session, bool)
                    or not 1 <= ivd_session <= record["center_session_counter"]
                    or not isinstance(ivd_epoch, int)
                    or isinstance(ivd_epoch, bool)
                    or not 0 <= ivd_epoch < (1 << 64) - 1
                    or not isinstance(ivd_nonce, str)
                    or len(bytes.fromhex(ivd_nonce)) != 12
                    or not isinstance(ivd_ciphertext, str)
                    or len(bytes.fromhex(ivd_ciphertext)) <= 16
                ):
                    raise ValueError("Invalid active IV-D checkpoint")

                recovery_fields = (
                    record.get("iv_d_recovery_session_counter"),
                    record.get("iv_d_recovery_previous_epoch"),
                    record.get("iv_d_recovery_target_epoch"),
                    record.get("iv_d_recovery_previous_nonce"),
                    record.get("iv_d_recovery_previous_ciphertext"),
                    record.get("iv_d_recovery_candidate_nonce"),
                    record.get("iv_d_recovery_candidate_ciphertext"),
                )
                if any(value is not None for value in recovery_fields):
                    (
                        recovery_session,
                        recovery_previous,
                        recovery_target,
                        previous_nonce,
                        previous_ciphertext,
                        candidate_nonce,
                        candidate_ciphertext,
                    ) = recovery_fields
                    if (
                        not isinstance(recovery_session, int)
                        or isinstance(recovery_session, bool)
                        or recovery_session != record["center_session_counter"]
                        or not isinstance(recovery_previous, int)
                        or isinstance(recovery_previous, bool)
                        or not 0 <= recovery_previous < (1 << 64)
                        or not isinstance(recovery_target, int)
                        or isinstance(recovery_target, bool)
                        or not recovery_previous < recovery_target < (1 << 64)
                        or recovery_target - recovery_previous > 10
                        or ivd_session != recovery_session
                        or ivd_epoch != recovery_previous
                        or not isinstance(previous_nonce, str)
                        or len(bytes.fromhex(previous_nonce)) != 12
                        or not isinstance(previous_ciphertext, str)
                        or len(bytes.fromhex(previous_ciphertext)) <= 16
                        or previous_nonce != ivd_nonce
                        or previous_ciphertext != ivd_ciphertext
                        or not isinstance(candidate_nonce, str)
                        or len(bytes.fromhex(candidate_nonce)) != 12
                        or not isinstance(candidate_ciphertext, str)
                        or len(bytes.fromhex(candidate_ciphertext)) <= 16
                    ):
                        raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted IV-D recovery transaction"
                ) from exc


        # Durable IVRP acceptance is optional for legacy state files.
        # When present, all fields must form one complete valid record.
        ivrp_fields = (
            record.get("iv_d_ivrp_session_counter"),
            record.get("iv_d_ivrp_epoch"),
            record.get("iv_d_ivrp_sequence"),
            record.get("iv_d_ivrp_request_digest"),
            record.get("iv_d_ivrp_ack_frame"),
        )

        if any(value is not None for value in ivrp_fields):
            try:
                (
                    ivrp_session,
                    ivrp_epoch,
                    ivrp_sequence,
                    ivrp_digest,
                    ivrp_ack,
                ) = ivrp_fields

                if (
                    not isinstance(ivrp_session, int)
                    or isinstance(ivrp_session, bool)
                    or not 1 <= ivrp_session <= record["center_session_counter"]
                    or not isinstance(ivrp_epoch, int)
                    or isinstance(ivrp_epoch, bool)
                    or not 0 <= ivrp_epoch < (1 << 64) - 1
                    or not isinstance(ivrp_sequence, int)
                    or isinstance(ivrp_sequence, bool)
                    or not 0 <= ivrp_sequence < (1 << 64)
                    or not isinstance(ivrp_digest, str)
                    or len(bytes.fromhex(ivrp_digest)) != 32
                    or not isinstance(ivrp_ack, str)
                    or not 0 < len(ivrp_ack) <= 8192
                    or len(bytes.fromhex(ivrp_ack)) * 2 != len(ivrp_ack)
                ):
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Invalid persisted IV-D recovery-probe acceptance record"
                ) from exc


    return state


def _persist_state(
    state: dict,
    *,
    before_replace=None,
) -> None:
    """Persist state atomically with an optional admission guard.

    The optional guard executes after temporary-file serialization
    and file synchronization, but before atomic replacement.

    The caller remains responsible for holding the state locks.
    The guard must not acquire either state lock recursively.
    """

    if before_replace is not None and not callable(before_replace):
        raise TypeError(
            "Persistent-state replacement guard must be callable"
        )

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=STATE_FILE.name + ".",
        suffix=".tmp",
        dir=str(STATE_FILE.parent),
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(
                state,
                handle,
                separators=(",", ":"),
                sort_keys=True,
            )
            handle.flush()
            os.fsync(handle.fileno())

        # Reject expired authorization before replacing
        # the authoritative persistent state.
        if before_replace is not None:
            before_replace()

        os.replace(temporary_name, STATE_FILE)
        try:

            directory_fd = os.open(STATE_FILE.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        except Exception as exc:
            raise IVAPersistenceOutcomeUncertain(
                "Persistent state replaced but directory "
                "durability could not be confirmed"
            ) from exc

    except BaseException:
        _discard_persistence_temporary_file(
            temporary_name
        )
        raise



def _persist_iv_e_controller_metadata(metadata: dict) -> None:
    """Atomically persist controller configuration.

    The caller must hold both existing state locks.
    """

    path = IV_E_CONTROLLER_METADATA_FILE

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    fd, temporary_name = tempfile.mkstemp(
        prefix=path.name + ".",
        suffix=".tmp",
        dir=str(path.parent),
    )

    try:
        with os.fdopen(
            fd,
            "w",
            encoding="utf-8",
        ) as handle:

            json.dump(
                metadata,
                handle,
                separators=(",", ":"),
                sort_keys=True,
            )

            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_name, path)

        try:
            directory_fd = os.open(
                path.parent,
                os.O_RDONLY,
            )

            try:
                os.fsync(directory_fd)

            finally:
                os.close(directory_fd)

        except Exception as exc:
            raise IVAPersistenceOutcomeUncertain(
                "Controller metadata replaced but directory "
                "durability could not be confirmed"
            ) from exc

    except BaseException:
        _discard_persistence_temporary_file(
            temporary_name
        )

        raise


def bind_iv_e_control_interval_duration(
    interval_seconds: int,
) -> int:
    """Bind hardware interval duration to persistent state.

    Reject configuration changes across process restarts.
    Never reset existing device budgets.
    """

    if (
        type(interval_seconds) is not int
        or not 1 <= interval_seconds <= MAX_COUNTER
    ):
        raise ValueError(
            "Invalid IV-E controller interval duration"
        )

    with _state_lock, _state_file_lock():

        state = _load_state()

        path = IV_E_CONTROLLER_METADATA_FILE

        try:
            raw = path.read_text(encoding="utf-8")

        except FileNotFoundError:

            # Existing budgets cannot safely be associated
            # with an unknown historical interval duration.
            if any(
                any(
                    field in record
                    for field in IV_E_CONTROL_BUDGET_FIELDS
                )
                for record in state.values()
            ):
                raise RuntimeError(
                    "IV-E controller metadata is missing while "
                    "persistent controller budgets already exist"
                )

            metadata = {
                "version":
                    IV_E_CONTROLLER_METADATA_VERSION,
                "interval_seconds":
                    interval_seconds,
            }

            _persist_iv_e_controller_metadata(metadata)

            return interval_seconds

        try:
            metadata = json.loads(raw)

        except (ValueError, TypeError) as exc:
            raise RuntimeError(
                "Invalid persistent IV-E controller metadata"
            ) from exc

        if not isinstance(metadata, dict):
            raise RuntimeError(
                "Invalid IV-E controller metadata structure"
            )

        if set(metadata) != {
            "version",
            "interval_seconds",
        }:
            raise RuntimeError(
                "Incomplete or unsupported controller metadata"
            )

        version = metadata["version"]

        if (
            type(version) is not int
            or version != IV_E_CONTROLLER_METADATA_VERSION
        ):
            raise RuntimeError(
                "Unsupported IV-E controller metadata version"
            )

        stored_seconds = metadata["interval_seconds"]

        if (
            type(stored_seconds) is not int
            or not 1 <= stored_seconds <= MAX_COUNTER
        ):
            raise RuntimeError(
                "Invalid persisted controller interval duration"
            )

        if stored_seconds != interval_seconds:
            raise RuntimeError(
                "IV-E controller interval duration mismatch: "
                "persisted={}, configured={}".format(
                    stored_seconds,
                    interval_seconds,
                )
            )

        return stored_seconds


def _decode_hex(value, name: str, expected_length=None) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be hexadecimal text")

    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"Invalid {name}") from exc

    if expected_length is not None and len(decoded) != expected_length:
        raise ValueError(f"Invalid {name} length")

    return decoded


def _encode_registration_plaintext(
    device_id: str,
    counter: int,
    device_nonce: bytes,
) -> bytes:
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid registration device identity")
    if (
        not isinstance(counter, int)
        or isinstance(counter, bool)
        or not 1 <= counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid registration counter")
    if not isinstance(device_nonce, bytes) or len(device_nonce) != 12:
        raise ValueError("Invalid registration nonce")

    identity = device_id.encode("utf-8")

    if not 1 <= len(identity) <= 64:
        raise ValueError("Invalid registration identity length")

    return (
        bytes((len(identity),))
        + identity
        + struct.pack(">Q", counter)
        + device_nonce
    )


def _decode_registration_plaintext(plaintext: bytes):
    if not isinstance(plaintext, bytes) or len(plaintext) < 1 + 1 + 8 + 12:
        raise ValueError("Malformed M_reg plaintext")

    identity_length = plaintext[0]
    expected_length = 1 + identity_length + 8 + 12

    if identity_length == 0 or identity_length > 64:
        raise ValueError("Invalid M_reg identity length")

    if len(plaintext) != expected_length:
        raise ValueError("Invalid M_reg plaintext length")

    offset = 1
    try:
        device_id = plaintext[offset:offset + identity_length].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid M_reg device identity") from exc

    if not device_id or "\x00" in device_id:
        raise ValueError("Invalid M_reg device identity")

    offset += identity_length
    counter = struct.unpack(">Q", plaintext[offset:offset + 8])[0]
    offset += 8
    device_nonce = plaintext[offset:offset + 12]

    return device_id, counter, device_nonce


def _encode_ack_plaintext(
    device_counter: int,
    device_nonce: bytes,
    center_counter: int,
    center_nonce: bytes,
) -> bytes:
    for value in (device_counter, center_counter):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 1 <= value <= MAX_COUNTER
        ):
            raise ValueError("Invalid acknowledgement counter")

    if (
        not isinstance(device_nonce, bytes)
        or len(device_nonce) != 12
        or not isinstance(center_nonce, bytes)
        or len(center_nonce) != 12
    ):
        raise ValueError("Invalid initialization nonce")

    return (
        struct.pack(">Q", device_counter)
        + device_nonce
        + struct.pack(">Q", center_counter)
        + center_nonce
    )


def process_registration_request(
    message: dict,
    device_id: str,
    master_key: bytes,
) -> dict:
    """Authenticate M_reg, persist counters, and construct M_ack.

    The caller must serialize registration processing per device.
    """

    if not isinstance(message, dict):
        raise ValueError("M_reg must be a JSON object")

    if message.get("type") != "M_reg":
        raise ValueError("Expected M_reg")

    if message.get("device_id") != device_id:
        raise ValueError("M_reg device identity mismatch")

    counter = message.get("counter")
    if (
        not isinstance(counter, int)
        or isinstance(counter, bool)
        or not 1 <= counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid device initialization counter")

    supplied_nonce = _decode_hex(
        message.get("nonce"), "M_reg nonce", 12
    )
    ciphertext = _decode_hex(message.get("ciphertext"), "M_reg ciphertext")

    keys = derive_master_subkeys(master_key, device_id)

    expected_nonce = derive_registration_nonce(
        keys["K_MAC"], b"INIT", counter
    )

    if supplied_nonce != expected_nonce:
        raise ValueError("M_reg initialization nonce mismatch")

    aad = build_registration_aad(
        device_id,
        CENTER_ID,
        "M_reg",
        counter,
        DEVICE_DIRECTION,
    )

    plaintext = registration_decrypt(
        keys["K_AEAD"],
        supplied_nonce,
        aad,
        ciphertext,
    )

    inner_id, inner_counter, inner_nonce = (
        _decode_registration_plaintext(plaintext)
    )

    if inner_id != device_id:
        raise ValueError("Authenticated M_reg identity mismatch")

    if inner_counter != counter:
        raise ValueError("Authenticated M_reg counter mismatch")

    if inner_nonce != supplied_nonce:
        raise ValueError("Authenticated M_reg nonce mismatch")

    request_fingerprint = hashlib.sha256(
        device_id.encode("utf-8")
        + b"\x00"
        + struct.pack(">Q", counter)
        + supplied_nonce
        + struct.pack(">I", len(ciphertext))
        + ciphertext
    ).hexdigest()

    with _state_lock, _state_file_lock():
        state = _load_state()
        previous = state.get(device_id, {
            "device_counter": 0,
            "center_counter": 0,
            "center_session_counter": 0,
            "last_device_nonce": None,
        })

        previous_device_counter = previous["device_counter"]

        # An exact retransmission receives the original ACK. It must not
        # advance either persistent counter or generate a new AEAD nonce.
        if counter == previous_device_counter:
            if (
                previous.get("last_request_fingerprint")
                == request_fingerprint
                and isinstance(previous.get("last_ack"), dict)
            ):
                return dict(previous["last_ack"])

            raise ValueError(
                "Repeated initialization counter with different request"
            )

        if counter < previous_device_counter:
            raise ValueError("Replayed or stale device initialization counter")

        if supplied_nonce.hex() == previous.get("last_device_nonce"):
            raise ValueError("Replayed device initialization nonce")

        if previous["center_counter"] >= MAX_COUNTER:
            raise ValueError("Center initialization counter exhausted")

        if previous["center_session_counter"] >= MAX_COUNTER:
            raise ValueError("Center session counter exhausted")

        center_counter = previous["center_counter"] + 1
        center_session_counter = previous["center_session_counter"] + 1

        center_nonce = derive_registration_nonce(
            keys["K_MAC"], b"INIT-ACK", center_counter
        )

        ack_plaintext = _encode_ack_plaintext(
            counter,
            supplied_nonce,
            center_counter,
            center_nonce,
        )

        ack_aad = build_registration_aad(
            device_id,
            CENTER_ID,
            "M_ack",
            center_counter,
            CENTER_DIRECTION,
        )

        ack_ciphertext = registration_encrypt(
            keys["K_AEAD"],
            center_nonce,
            ack_aad,
            ack_plaintext,
        )

        ack_message = {
            "type": "M_ack",
            "device_id": device_id,
            "device_counter": counter,
            "center_counter": center_counter,
            "nonce": center_nonce.hex(),
            "ciphertext": ack_ciphertext.hex(),
        }

        # Persist counters and the exact ACK atomically before returning it.
        state[device_id] = {
            "device_counter": counter,
            "center_counter": center_counter,
            "center_session_counter": center_session_counter,
            "last_device_nonce": supplied_nonce.hex(),
            "last_request_fingerprint": request_fingerprint,
            "last_ack": ack_message,

            # These counters are device-lifetime monotonic values.
            # A new IV-A session must never reset them.
            "iv_e_device_counter": previous.get("iv_e_device_counter", 0),
            "iv_e_controller_counter": previous.get("iv_e_controller_counter", 0),

            # Controller budgets are independent of cryptographic
            # session establishment and epoch numbering.
            **{
                field: previous[field]
                for field in IV_E_CONTROL_BUDGET_FIELDS
                if field in previous
            },

            # The ESP32 TX sequence is device-lifetime monotonic and
            # survives registration, reconnection, and partial rekey.
            # Preserve the durable IVRP replay high-water record when
            # replacing the registration/session record.
            **{
                field: previous[field]
                for field in (
                    "iv_d_ivrp_session_counter",
                    "iv_d_ivrp_epoch",
                    "iv_d_ivrp_sequence",
                    "iv_d_ivrp_request_digest",
                    "iv_d_ivrp_ack_frame",
                )
                if field in previous
            },
        }
        _persist_state(state)

    return ack_message

def get_center_session_counter(device_id: str) -> int:
    """Return the persisted center session counter for one device."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)

        if record is None:
            raise ValueError("No registration state for device")

        value = record["center_session_counter"]
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 0 <= value <= MAX_COUNTER
        ):
            raise RuntimeError("Invalid persisted center session counter")

        return value



def get_session_cache_state(device_id: str, session_counter: int):
    """Return the persisted cache for the current registered session."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")

        fingerprint = record.get("session_request_fingerprint")
        nonce = record.get("session_cache_nonce")
        ciphertext = record.get("session_cache_ciphertext")

        if fingerprint is None and nonce is None and ciphertext is None:
            return None
        if not all(isinstance(v, str) for v in (fingerprint, nonce, ciphertext)):
            raise RuntimeError("Incomplete persisted session cache")

        return {
            "fingerprint": fingerprint,
            "nonce": nonce,
            "ciphertext": ciphertext,
        }


def store_session_cache_state(
    device_id: str,
    session_counter: int,
    fingerprint: str,
    nonce: str,
    ciphertext: str,
) -> None:
    """Atomically persist an encrypted response cache for the current session."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")
    if not all(isinstance(v, str) and v for v in (fingerprint, nonce, ciphertext)):
        raise ValueError("Invalid session cache fields")

    try:
        if len(bytes.fromhex(fingerprint)) != 32:
            raise ValueError
        if len(bytes.fromhex(nonce)) != 12:
            raise ValueError
        if len(bytes.fromhex(ciphertext)) <= 16:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed session cache encoding") from exc

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")

        existing = record.get("session_request_fingerprint")
        if existing is not None:
            if (
                existing != fingerprint
                or record.get("session_cache_nonce") != nonce
                or record.get("session_cache_ciphertext") != ciphertext
            ):
                raise ValueError(
                    "Session cache is immutable for this session counter"
                )
            return

        record["session_request_fingerprint"] = fingerprint
        record["session_cache_nonce"] = nonce
        record["session_cache_ciphertext"] = ciphertext
        state[device_id] = record
        _persist_state(state)


def get_pending_session_state(device_id: str, session_counter: int):
    """Return the encrypted pending ephemeral-key record for this session."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")

        fields = (
            record.get("session_pending_fingerprint"),
            record.get("session_pending_nonce"),
            record.get("session_pending_ciphertext"),
        )
        if all(value is None for value in fields):
            return None
        if not all(isinstance(value, str) for value in fields):
            raise RuntimeError("Incomplete persisted pending-session record")

        return {
            "fingerprint": fields[0],
            "nonce": fields[1],
            "ciphertext": fields[2],
        }


def store_pending_session_state(
    device_id: str,
    session_counter: int,
    fingerprint: str,
    nonce: str,
    ciphertext: str,
) -> None:
    """Atomically persist an immutable encrypted pending ephemeral key."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")
    if not all(
        isinstance(value, str) and value
        for value in (fingerprint, nonce, ciphertext)
    ):
        raise ValueError("Invalid pending-session fields")

    try:
        if len(bytes.fromhex(fingerprint)) != 32:
            raise ValueError
        if len(bytes.fromhex(nonce)) != 12:
            raise ValueError
        if len(bytes.fromhex(ciphertext)) != 48:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed pending-session encoding") from exc

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")
        if record.get("session_request_fingerprint") is not None:
            raise ValueError("A completed session cache already exists")

        existing = (
            record.get("session_pending_fingerprint"),
            record.get("session_pending_nonce"),
            record.get("session_pending_ciphertext"),
        )
        proposed = (fingerprint, nonce, ciphertext)
        if any(value is not None for value in existing):
            if existing != proposed:
                raise ValueError(
                    "Pending session is immutable for this session counter"
                )
            return

        record["session_pending_fingerprint"] = fingerprint
        record["session_pending_nonce"] = nonce
        record["session_pending_ciphertext"] = ciphertext
        state[device_id] = record
        _persist_state(state)


def clear_pending_session_state(
    device_id: str,
    session_counter: int,
    fingerprint: str,
) -> None:
    """Clear pending state only after the matching response cache is committed."""
    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")
        if record.get("session_request_fingerprint") != fingerprint:
            raise ValueError("Completed cache does not match pending request")
        if (
            record.get("session_pending_fingerprint") not in (None, fingerprint)
        ):
            raise ValueError("Pending request fingerprint mismatch")

        record.pop("session_pending_fingerprint", None)
        record.pop("session_pending_nonce", None)
        record.pop("session_pending_ciphertext", None)
        state[device_id] = record
        _persist_state(state)


def get_iv_d_checkpoint_state(device_id: str, session_counter: int):
    """Retrieve the encrypted IV-D checkpoint for the requested session."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")

        stored_counter = record.get("iv_d_checkpoint_session_counter")
        if stored_counter is None or stored_counter < session_counter:
            return None
        if stored_counter > session_counter:
            raise ValueError("IV-D checkpoint belongs to a newer session")

        return {
            "session_counter": stored_counter,
            "epoch": record["iv_d_checkpoint_epoch"],
            "nonce": record["iv_d_checkpoint_nonce"],
            "ciphertext": record["iv_d_checkpoint_ciphertext"],
        }


def commit_iv_d_epoch_transition(
    device_id: str,
    session_counter: int,
    previous_epoch: int,
    checkpoint: dict,
    request_digest: bytes,
    ack_frame: bytes,
    config_frame: bytes,
    *,
    control_interval_id: int,
    runtime_authorization,
) -> None:
    """Persist an authorized IV-D transition and exact response."""

    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= MAX_COUNTER
    ):
        raise ValueError(
            "Invalid persistent forward-transition interval"
        )

    if not callable(runtime_authorization):
        raise TypeError(
            "Persistent forward-transition authorization is mandatory"
        )
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")
    if (
        not isinstance(previous_epoch, int)
        or isinstance(previous_epoch, bool)
        or not 0 <= previous_epoch < (1 << 64) - 2
    ):
        raise ValueError("Invalid previous IV-D epoch")
    if not isinstance(checkpoint, dict) or set(checkpoint) != {
        "session_counter", "epoch", "nonce", "ciphertext"
    }:
        raise ValueError("Invalid IV-D checkpoint")
    if (
        checkpoint["session_counter"] != session_counter
        or checkpoint["epoch"] != previous_epoch + 1
        or not isinstance(checkpoint["nonce"], str)
        or not isinstance(checkpoint["ciphertext"], str)
    ):
        raise ValueError("IV-D checkpoint transition mismatch")
    try:
        if len(bytes.fromhex(checkpoint["nonce"])) != 12:
            raise ValueError
        if len(bytes.fromhex(checkpoint["ciphertext"])) <= 16:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed IV-D checkpoint encoding") from exc

    if not isinstance(request_digest, bytes) or len(request_digest) != 32:
        raise ValueError("Invalid IV-D request digest")
    max_frame_size = 117 + 1024 + 16
    for name, frame in (("ACK", ack_frame), ("configuration", config_frame)):
        if not isinstance(frame, bytes) or not 1 <= len(frame) <= max_frame_size:
            raise ValueError("Invalid IV-D " + name + " replay frame")

    with _state_lock, _state_file_lock():

        def authorize_locked_transition():
            """Revalidate without recursively acquiring state locks."""

            _require_current_iv_e_interval_locked(
                control_interval_id
            )

            runtime_authorization()

            # Reject interval changes during authorization.
            _require_current_iv_e_interval_locked(
                control_interval_id
            )

        # Account for persistent lock-acquisition delays.
        authorize_locked_transition()

        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("IV-D transition belongs to a non-current session")

        previous_counter = record.get("iv_d_checkpoint_session_counter")
        stored_epoch = record.get("iv_d_checkpoint_epoch")
        if previous_counter != session_counter or stored_epoch != previous_epoch:
            raise ValueError("IV-D checkpoint is not at the expected previous epoch")

        if record.get("iv_d_replay_session_counter") is not None:
            raise ValueError("An IV-D transition replay is already pending")

        record["iv_d_checkpoint_session_counter"] = session_counter
        record["iv_d_checkpoint_epoch"] = checkpoint["epoch"]
        record["iv_d_checkpoint_nonce"] = checkpoint["nonce"]
        record["iv_d_checkpoint_ciphertext"] = checkpoint["ciphertext"]

        record["iv_d_replay_session_counter"] = session_counter
        record["iv_d_replay_previous_epoch"] = previous_epoch
        record["iv_d_replay_next_epoch"] = checkpoint["epoch"]
        record["iv_d_replay_request_digest"] = request_digest.hex()
        record["iv_d_replay_ack_frame"] = ack_frame.hex()
        record["iv_d_replay_config_frame"] = config_frame.hex()

        state[device_id] = record

        # The writer revalidates after serialization and fsync.
        # A rejected guard leaves the previous state file intact.
        _persist_state(
            state,
            before_replace=authorize_locked_transition,
        )



def commit_iv_d_recovery_checkpoint(
    device_id: str,
    session_counter: int,
    previous_epoch: int,
    maximum_depth: int,
    checkpoint: dict,
) -> bool:
    """Persist an authenticated candidate while retaining the active checkpoint.

    Returns True for an exact retry and False for a newly pending recovery.
    The caller must authenticate the candidate IVRP probe before invoking.
    """
    if not isinstance(device_id, str) or not device_id or "\\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")

    for name, value, minimum, maximum in (
        ("session counter", session_counter, 1, MAX_COUNTER),
        ("previous epoch", previous_epoch, 0, (1 << 64) - 3),
        ("maximum depth", maximum_depth, 1, 10),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not minimum <= value <= maximum
        ):
            raise ValueError("Invalid IV-D recovery " + name)

    if not isinstance(checkpoint, dict) or set(checkpoint) != {
        "session_counter", "epoch", "nonce", "ciphertext"
    }:
        raise ValueError("Invalid IV-D recovery checkpoint")

    target_epoch = checkpoint["epoch"]
    if (
        checkpoint["session_counter"] != session_counter
        or not isinstance(target_epoch, int)
        or isinstance(target_epoch, bool)
        or target_epoch <= previous_epoch
        or target_epoch >= (1 << 64) - 1
        or target_epoch - previous_epoch > maximum_depth
        or not isinstance(checkpoint["nonce"], str)
        or not isinstance(checkpoint["ciphertext"], str)
    ):
        raise ValueError("IV-D recovery checkpoint transition mismatch")

    try:
        if len(bytes.fromhex(checkpoint["nonce"])) != 12:
            raise ValueError
        if len(bytes.fromhex(checkpoint["ciphertext"])) <= 16:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed IV-D recovery checkpoint encoding") from exc

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("IV-D recovery belongs to a non-current session")
        if record.get("iv_d_replay_session_counter") is not None:
            raise ValueError("Cannot recover while an IV-D transition replay is pending")

        existing_session = record.get("iv_d_recovery_session_counter")
        if existing_session is not None:
            exact_retry = (
                existing_session == session_counter
                and record.get("iv_d_recovery_previous_epoch") == previous_epoch
                and record.get("iv_d_recovery_target_epoch") == target_epoch
                and record.get("iv_d_recovery_candidate_nonce") == checkpoint["nonce"]
                and record.get("iv_d_recovery_candidate_ciphertext") == checkpoint["ciphertext"]
            )
            if exact_retry:
                return True
            raise ValueError("A different IV-D recovery transaction is already pending")

        if (
            record.get("iv_d_checkpoint_session_counter") != session_counter
            or record.get("iv_d_checkpoint_epoch") != previous_epoch
        ):
            raise ValueError("IV-D recovery checkpoint is not at expected previous epoch")

        record["iv_d_recovery_session_counter"] = session_counter
        record["iv_d_recovery_previous_epoch"] = previous_epoch
        record["iv_d_recovery_target_epoch"] = target_epoch
        record["iv_d_recovery_previous_nonce"] = record["iv_d_checkpoint_nonce"]
        record["iv_d_recovery_previous_ciphertext"] = record["iv_d_checkpoint_ciphertext"]
        record["iv_d_recovery_candidate_nonce"] = checkpoint["nonce"]
        record["iv_d_recovery_candidate_ciphertext"] = checkpoint["ciphertext"]

        state[device_id] = record
        _persist_state(state)

    return False


def get_iv_d_pending_recovery(device_id: str, session_counter: int):
    """Return a pending recovery candidate for the current session, if any."""
    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None or record.get("center_session_counter") != session_counter:
            raise ValueError("Recovery lookup belongs to a non-current session")
        if record.get("iv_d_recovery_session_counter") is None:
            return None
        return {
            "session_counter": record["iv_d_recovery_session_counter"],
            "previous_epoch": record["iv_d_recovery_previous_epoch"],
            "target_epoch": record["iv_d_recovery_target_epoch"],
            "previous_checkpoint": {
                "session_counter": session_counter,
                "epoch": record["iv_d_recovery_previous_epoch"],
                "nonce": record["iv_d_recovery_previous_nonce"],
                "ciphertext": record["iv_d_recovery_previous_ciphertext"],
            },
            "candidate_checkpoint": {
                "session_counter": session_counter,
                "epoch": record["iv_d_recovery_target_epoch"],
                "nonce": record["iv_d_recovery_candidate_nonce"],
                "ciphertext": record["iv_d_recovery_candidate_ciphertext"],
            },
        }


def complete_iv_d_recovery(
    device_id: str,
    session_counter: int,
    authenticated_epoch: int,
) -> None:
    """Promote a pending candidate only after target-epoch packet authentication."""
    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None or record.get("center_session_counter") != session_counter:
            raise ValueError("Recovery completion belongs to a non-current session")
        if record.get("iv_d_recovery_session_counter") is None:
            return
        if (
            record["iv_d_recovery_session_counter"] != session_counter
            or record["iv_d_recovery_target_epoch"] != authenticated_epoch
            or record.get("iv_d_checkpoint_epoch") != record["iv_d_recovery_previous_epoch"]
        ):
            raise ValueError("Authenticated epoch does not complete pending recovery")

        record["iv_d_checkpoint_session_counter"] = session_counter
        record["iv_d_checkpoint_epoch"] = record["iv_d_recovery_target_epoch"]
        record["iv_d_checkpoint_nonce"] = record["iv_d_recovery_candidate_nonce"]
        record["iv_d_checkpoint_ciphertext"] = record["iv_d_recovery_candidate_ciphertext"]

        for field in (
            "iv_d_recovery_session_counter",
            "iv_d_recovery_previous_epoch",
            "iv_d_recovery_target_epoch",
            "iv_d_recovery_previous_nonce",
            "iv_d_recovery_previous_ciphertext",
            "iv_d_recovery_candidate_nonce",
            "iv_d_recovery_candidate_ciphertext",
        ):
            record.pop(field, None)

        state[device_id] = record
        _persist_state(state)



def get_iv_d_transition_replay(device_id: str, session_counter: int):
    """Return a pending exact old-epoch response for the current session."""
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Replay lookup belongs to a non-current session")
        if record.get("iv_d_replay_session_counter") is None:
            return None
        if record["iv_d_replay_session_counter"] != session_counter:
            raise ValueError("IV-D replay record belongs to another session")

        return {
            "session_counter": session_counter,
            "previous_epoch": record["iv_d_replay_previous_epoch"],
            "next_epoch": record["iv_d_replay_next_epoch"],
            "request_digest": bytes.fromhex(record["iv_d_replay_request_digest"]),
            "ack_frame": bytes.fromhex(record["iv_d_replay_ack_frame"]),
            "config_frame": bytes.fromhex(record["iv_d_replay_config_frame"]),
        }


def clear_iv_d_transition_replay(
    device_id: str,
    session_counter: int,
    authenticated_epoch: int,
) -> None:
    """Clear replay state only after a packet authenticates at the new epoch."""
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")
    if (
        not isinstance(authenticated_epoch, int)
        or isinstance(authenticated_epoch, bool)
        or not 0 <= authenticated_epoch < (1 << 64) - 1
    ):
        raise ValueError("Invalid authenticated IV-D epoch")

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None or record.get("center_session_counter") != session_counter:
            raise ValueError("Replay cleanup belongs to a non-current session")

        if record.get("iv_d_replay_session_counter") is None:
            return
        if (
            record["iv_d_replay_session_counter"] != session_counter
            or record["iv_d_replay_next_epoch"] != authenticated_epoch
            or record.get("iv_d_checkpoint_epoch") != authenticated_epoch
        ):
            raise ValueError("Authenticated epoch does not complete pending transition")

        for field in (
            "iv_d_replay_session_counter",
            "iv_d_replay_previous_epoch",
            "iv_d_replay_next_epoch",
            "iv_d_replay_request_digest",
            "iv_d_replay_ack_frame",
            "iv_d_replay_config_frame",
        ):
            record.pop(field, None)

        state[device_id] = record
        _persist_state(state)



def commit_iv_d_recovery_probe(
    device_id: str,
    session_counter: int,
    epoch: int,
    sequence: int,
    request_digest: bytes,
    ack_frame: bytes,
) -> dict:
    """Durably accept one authenticated IVRP probe before ACK delivery.

    The inbound sequence high-water mark is retained across sessions.
    An exact same-session/same-epoch duplicate returns its original ACK.
    A higher sequence may replace the record after a reconnect.
    """
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid IVRP device identity")

    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid IVRP device identity length")

    for name, value, minimum, maximum in (
        ("session counter", session_counter, 1, MAX_COUNTER),
        ("epoch", epoch, 0, (1 << 64) - 2),
        ("sequence", sequence, 0, (1 << 64) - 1),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not minimum <= value <= maximum
        ):
            raise ValueError("Invalid IVRP " + name)

    if not isinstance(request_digest, bytes) or len(request_digest) != 32:
        raise ValueError("IVRP request digest must be 32 bytes")

    if (
        not isinstance(ack_frame, bytes)
        or not 0 < len(ack_frame) <= 4096
    ):
        raise ValueError("Invalid IVRP acknowledgement frame")

    digest_hex = request_digest.hex()

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)

        if record is None:
            raise ValueError("No registration state for IVRP device")

        if record.get("center_session_counter") != session_counter:
            raise ValueError("IVRP belongs to a non-current session")

        if (
            record.get("iv_d_checkpoint_session_counter") != session_counter
            or record.get("iv_d_checkpoint_epoch") != epoch
        ):
            raise ValueError(
                "IVRP epoch does not match the active persisted server checkpoint"
            )

        previous_sequence = record.get("iv_d_ivrp_sequence")

        if previous_sequence is not None:
            if sequence < previous_sequence:
                raise ValueError("Stale IVRP sequence")

            if sequence == previous_sequence:
                exact_duplicate = (
                    record.get("iv_d_ivrp_session_counter") == session_counter
                    and record.get("iv_d_ivrp_epoch") == epoch
                    and record.get("iv_d_ivrp_request_digest") == digest_hex
                )

                if not exact_duplicate:
                    raise ValueError(
                        "Conflicting reuse of an accepted IVRP sequence"
                    )

                return {
                    "duplicate": True,
                    "ack_frame": bytes.fromhex(
                        record["iv_d_ivrp_ack_frame"]
                    ),
                }

        record["iv_d_ivrp_session_counter"] = session_counter
        record["iv_d_ivrp_epoch"] = epoch
        record["iv_d_ivrp_sequence"] = sequence
        record["iv_d_ivrp_request_digest"] = digest_hex
        record["iv_d_ivrp_ack_frame"] = ack_frame.hex()

        state[device_id] = record
        _persist_state(state)

    return {
        "duplicate": False,
        "ack_frame": ack_frame,
    }


def store_iv_d_checkpoint_state(
    device_id: str,
    session_counter: int,
    epoch: int,
    nonce: str,
    ciphertext: str,
) -> None:
    """Atomically store one encrypted IV-D epoch checkpoint.

    A new session must begin at epoch zero. Within the same session,
    each persisted update must advance exactly one epoch.
    """
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")
    if (
        not isinstance(epoch, int)
        or isinstance(epoch, bool)
        or not 0 <= epoch < (1 << 64) - 1
    ):
        raise ValueError("Invalid IV-D epoch")
    if not isinstance(nonce, str) or not isinstance(ciphertext, str):
        raise ValueError("Invalid IV-D ciphertext fields")

    try:
        if len(bytes.fromhex(nonce)) != 12:
            raise ValueError
        if len(bytes.fromhex(ciphertext)) <= 16:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed IV-D checkpoint encoding") from exc

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")

        previous_counter = record.get("iv_d_checkpoint_session_counter")
        previous_epoch = record.get("iv_d_checkpoint_epoch")

        if previous_counter is None or previous_counter < session_counter:
            if epoch != 0:
                raise ValueError(
                    "A new authenticated session must start at IV-D epoch zero"
                )
        elif previous_counter == session_counter:
            if epoch != previous_epoch + 1:
                raise ValueError(
                    "IV-D checkpoint must advance exactly one epoch"
                )
        else:
            raise ValueError("Cannot overwrite a checkpoint from a newer session")

        record["iv_d_checkpoint_session_counter"] = session_counter
        record["iv_d_checkpoint_epoch"] = epoch
        record["iv_d_checkpoint_nonce"] = nonce
        record["iv_d_checkpoint_ciphertext"] = ciphertext

        state[device_id] = record
        _persist_state(state)


def commit_session_and_iv_d_checkpoint(
    device_id: str,
    session_counter: int,
    fingerprint: str,
    cache_nonce: str,
    cache_ciphertext: str,
    checkpoint_epoch: int,
    checkpoint_nonce: str,
    checkpoint_ciphertext: str,
) -> None:
    """Atomically commit the completed M_res cache and IV-D epoch-zero state.

    The matching pending M_req record is removed in the same persistent
    transaction. No completed session cache can exist without its IV-D
    checkpoint after this operation succeeds.
    """
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")
    if (
        not isinstance(session_counter, int)
        or isinstance(session_counter, bool)
        or not 1 <= session_counter <= MAX_COUNTER
    ):
        raise ValueError("Invalid session counter")
    if (
        not isinstance(checkpoint_epoch, int)
        or isinstance(checkpoint_epoch, bool)
        or checkpoint_epoch != 0
    ):
        raise ValueError("A new session must commit IV-D epoch zero")

    if not all(
        isinstance(value, str) and value
        for value in (
            fingerprint,
            cache_nonce,
            cache_ciphertext,
            checkpoint_nonce,
            checkpoint_ciphertext,
        )
    ):
        raise ValueError("Invalid atomic session commit fields")

    try:
        if len(bytes.fromhex(fingerprint)) != 32:
            raise ValueError
        if len(bytes.fromhex(cache_nonce)) != 12:
            raise ValueError
        if len(bytes.fromhex(cache_ciphertext)) <= 16:
            raise ValueError
        if len(bytes.fromhex(checkpoint_nonce)) != 12:
            raise ValueError
        if len(bytes.fromhex(checkpoint_ciphertext)) <= 16:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed atomic session commit encoding") from exc

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")
        if record.get("center_session_counter") != session_counter:
            raise ValueError("Session counter is not current")

        pending_fingerprint = record.get("session_pending_fingerprint")
        if pending_fingerprint != fingerprint:
            raise ValueError("Pending M_req fingerprint mismatch")

        if (
            record.get("session_request_fingerprint") is not None
            or record.get("session_cache_nonce") is not None
            or record.get("session_cache_ciphertext") is not None
        ):
            raise ValueError("A completed session cache already exists")

        previous_checkpoint_counter = record.get(
            "iv_d_checkpoint_session_counter"
        )
        if (
            previous_checkpoint_counter is not None
            and previous_checkpoint_counter >= session_counter
        ):
            raise ValueError(
                "Cannot initialize over an existing or newer IV-D checkpoint"
            )

        record["session_request_fingerprint"] = fingerprint
        record["session_cache_nonce"] = cache_nonce
        record["session_cache_ciphertext"] = cache_ciphertext

        record["iv_d_checkpoint_session_counter"] = session_counter
        record["iv_d_checkpoint_epoch"] = 0
        record["iv_d_checkpoint_nonce"] = checkpoint_nonce
        record["iv_d_checkpoint_ciphertext"] = checkpoint_ciphertext

        record.pop("iv_d_replay_session_counter", None)
        record.pop("iv_d_replay_previous_epoch", None)
        record.pop("iv_d_replay_next_epoch", None)
        record.pop("iv_d_replay_request_digest", None)
        record.pop("iv_d_replay_ack_frame", None)
        record.pop("iv_d_replay_config_frame", None)

        record.pop("session_pending_fingerprint", None)
        record.pop("session_pending_nonce", None)
        record.pop("session_pending_ciphertext", None)

        state[device_id] = record
        _persist_state(state)


def process_iv_e_partial_rekey(
    device_id: str,
    session_counter: int,
    device_counter: int,
    request_fingerprint: str,
    build_transaction,
    allow_duplicate_only: bool = False,
    *,
    control_interval_id: int,
):
    """Atomically commit an IV-E response and replacement IV-D checkpoint.

    build_transaction(controller_counter) must return:
        {
            "response": bytes,
            "checkpoint": {
                "session_counter": int,
                "epoch": 0,
                "nonce": str,       # 12-byte hexadecimal AEAD nonce
                "ciphertext": str,  # authenticated encrypted checkpoint
            },
        }

    The response, both monotonic IV-E counters, exact-request replay cache,
    and epoch-zero replacement checkpoint are persisted in one state-file
    transaction. Exact duplicate requests return the original response and
    checkpoint without advancing either counter.
    """
    if not isinstance(device_id, str) or not device_id or "\x00" in device_id:
        raise ValueError("Invalid device identity")
    if not 1 <= len(device_id.encode("utf-8")) <= 64:
        raise ValueError("Invalid device identity length")

    for name, value in (
        ("session counter", session_counter),
        ("device partial-rekey counter", device_counter),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not 1 <= value <= MAX_COUNTER
        ):
            raise ValueError("Invalid " + name)

    if not isinstance(request_fingerprint, str):
        raise ValueError("Invalid IV-E request fingerprint")
    try:
        if len(bytes.fromhex(request_fingerprint)) != 32:
            raise ValueError
    except ValueError as exc:
        raise ValueError("Malformed IV-E request fingerprint") from exc

    if not callable(build_transaction):
        raise TypeError("build_transaction must be callable")
    if not isinstance(allow_duplicate_only, bool):
        raise TypeError("allow_duplicate_only must be Boolean")

    if (
        type(control_interval_id) is not int
        or not 1 <= control_interval_id <= MAX_COUNTER
    ):
        raise ValueError(
            "Invalid IV-E partial-rekey controller interval"
        )

    with _state_lock, _state_file_lock():
        state = _load_state()
        record = state.get(device_id)
        if record is None:
            raise ValueError("No registration state for device")

        if record.get("center_session_counter") != session_counter:
            raise ValueError("IV-E request belongs to a non-current session")

        # Exact retransmission returns the original durable transaction.
        if (
            record.get("iv_e_cache_session_counter") == session_counter
            and record.get("iv_e_cache_fingerprint") == request_fingerprint
        ):
            checkpoint = {
                "session_counter": record["iv_e_cache_checkpoint_session_counter"],
                "epoch": record["iv_e_cache_checkpoint_epoch"],
                "nonce": record["iv_e_cache_checkpoint_nonce"],
                "ciphertext": record["iv_e_cache_checkpoint_ciphertext"],
            }
            return {
                "response": bytes.fromhex(record["iv_e_cache_response"]),
                "checkpoint": checkpoint,
                "device_counter": record["iv_e_cache_device_counter"],
                "controller_counter": record["iv_e_cache_controller_counter"],
                "duplicate": True,
            }

        # A reconnect without a fresh authenticated IVSS decision may
        # retrieve only an exact previously committed transaction.
        if allow_duplicate_only:
            raise ValueError(
                "Unsolicited IV-E request: no matching committed duplicate"
            )

        # Only new transactions require a current
        # controller interval authorization.
        #
        # Exact committed duplicates have already returned
        # without consuming another allowance.
        _require_current_iv_e_interval_locked(
            control_interval_id
        )

        previous_device_counter = record.get("iv_e_device_counter", 0)
        previous_controller_counter = record.get("iv_e_controller_counter", 0)

        if device_counter <= previous_device_counter:
            raise ValueError("Replayed or stale IV-E device counter")
        if previous_controller_counter >= MAX_COUNTER:
            raise ValueError("IV-E controller counter exhausted")

        next_controller_counter = previous_controller_counter + 1

        # Construct both artifacts before modifying persistent state.
        # Enforce the controller-authorized interval.
        # Partial rekeying must not advance or replenish it.
        _validate_iv_e_control_budget(record)

        active_interval = record.get(
            "iv_e_control_interval_id"
        )

        if active_interval is None:
            raise ValueError(
                "IV-E controller budget is not initialized"
            )

        if active_interval != control_interval_id:
            raise ValueError(
                "Partial-rekey authorization interval is stale"
            )

        partial_used = record[
            "iv_e_partial_rekeys_used"
        ]

        if partial_used >= IV_E_MAX_PARTIAL_REKEYS:
            raise ValueError(
                "IV-E partial-rekey budget exhausted"
            )

        # Verify the interval again immediately before
        # admitting new partial-rekey work.
        #
        # The persistent interval must already match the
        # authorization. Partial rekeying cannot advance it.
        _require_current_iv_e_interval_locked(
            control_interval_id
        )

        # Reserve one new attempt durably before expensive
        # cryptographic transaction construction.
        record["iv_e_partial_rekeys_used"] = (
            partial_used + 1
        )

        state[device_id] = record

        _persist_state(state)

        # Existing transaction construction and commitment.
        transaction = build_transaction(next_controller_counter)
        if not isinstance(transaction, dict) or set(transaction) != {
            "response", "checkpoint"
        }:
            raise ValueError("Invalid IV-E transaction builder result")

        response = transaction["response"]
        checkpoint = transaction["checkpoint"]

        if not isinstance(response, bytes) or not 1 <= len(response) <= 224:
            raise ValueError("IV-E response builder returned an invalid frame")

        if not isinstance(checkpoint, dict) or set(checkpoint) != {
            "session_counter", "epoch", "nonce", "ciphertext"
        }:
            raise ValueError("Invalid IV-E replacement checkpoint")

        if (
            checkpoint["session_counter"] != session_counter
            or checkpoint["epoch"] != 0
            or not isinstance(checkpoint["nonce"], str)
            or not isinstance(checkpoint["ciphertext"], str)
        ):
            raise ValueError("IV-E checkpoint must belong to this session at epoch zero")

        try:
            if len(bytes.fromhex(checkpoint["nonce"])) != 12:
                raise ValueError
            if len(bytes.fromhex(checkpoint["ciphertext"])) <= 16:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Malformed IV-E checkpoint encoding") from exc

        # Persist the response, counters, replay cache, and replacement
        # checkpoint together. The generic IV-D monotonic epoch-store API
        # remains unchanged.
        record["iv_e_device_counter"] = device_counter
        record["iv_e_controller_counter"] = next_controller_counter
        record["iv_e_cache_session_counter"] = session_counter
        record["iv_e_cache_fingerprint"] = request_fingerprint
        record["iv_e_cache_response"] = response.hex()
        record["iv_e_cache_device_counter"] = device_counter
        record["iv_e_cache_controller_counter"] = next_controller_counter

        record["iv_e_cache_checkpoint_session_counter"] = session_counter
        record["iv_e_cache_checkpoint_epoch"] = 0
        record["iv_e_cache_checkpoint_nonce"] = checkpoint["nonce"]
        record["iv_e_cache_checkpoint_ciphertext"] = checkpoint["ciphertext"]

        record["iv_d_checkpoint_session_counter"] = session_counter
        record["iv_d_checkpoint_epoch"] = 0
        record["iv_d_checkpoint_nonce"] = checkpoint["nonce"]
        record["iv_d_checkpoint_ciphertext"] = checkpoint["ciphertext"]

        # The replacement seed establishes a new cryptographic
        # epoch sequence. Retire replay artifacts belonging to
        # the previous operational state in the same transaction.
        record.pop("iv_d_replay_session_counter", None)
        record.pop("iv_d_replay_previous_epoch", None)
        record.pop("iv_d_replay_next_epoch", None)
        record.pop("iv_d_replay_request_digest", None)
        record.pop("iv_d_replay_ack_frame", None)
        record.pop("iv_d_replay_config_frame", None)

        state[device_id] = record
        _persist_state(state)

        return {
            "response": response,
            "checkpoint": checkpoint,
            "device_counter": device_counter,
            "controller_counter": next_controller_counter,
            "duplicate": False,
        }
