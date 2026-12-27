"""Purpose-separated keys for authenticated IoT control messages."""

from __future__ import annotations

import hashlib
from typing import Dict

from energy_aware_iot_crypto.crypto.key_derivation import hkdf_sha256


def derive_control_keys(
    authentication_key: bytes,
    *,
    device_id: str,
    session_id: str,
) -> Dict[str, bytes]:
    """Derive independent runtime-report and configuration keys."""
    if not isinstance(authentication_key, bytes) or len(authentication_key) < 16:
        raise ValueError("authentication_key must contain at least 16 bytes")
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be non-empty")

    device = device_id.encode("utf-8")
    session = session_id.encode("utf-8")
    context = (
        len(device).to_bytes(4, "big") + device
        + len(session).to_bytes(4, "big") + session
    )

    salt = hashlib.sha256(
        b"EA-IOT-v1/KEY-DERIVATION/CONTROL-EXTRACT/" + context
    ).digest()

    prefix = b"EA-IOT-v1/KEY-DERIVATION/"

    return {
        "runtime_report_key": hkdf_sha256(
            authentication_key,
            salt=salt,
            info=prefix + b"RUNTIME-REPORT/" + context,
            length=32,
        ),
        "configuration_key": hkdf_sha256(
            authentication_key,
            salt=salt,
            info=prefix + b"CONTROL-CONFIG/" + context,
            length=32,
        ),
        "recovery_request_key": hkdf_sha256(
            authentication_key,
            salt=salt,
            info=prefix + b"RECOVERY-REQUEST/" + context,
            length=32,
        ),
    }
