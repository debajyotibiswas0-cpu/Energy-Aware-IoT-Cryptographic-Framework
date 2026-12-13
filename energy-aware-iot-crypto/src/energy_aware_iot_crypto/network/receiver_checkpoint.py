"""Authenticated persistence format for receiver replay-protection state."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Mapping

from energy_aware_iot_crypto.crypto.key_derivation import hkdf_sha256
from energy_aware_iot_crypto.device.control_client import ControllerConfiguration
from energy_aware_iot_crypto.device.device_checkpoint import (
    DeviceCheckpointCodec,
)
from energy_aware_iot_crypto.device.key_manager import EpochState


_SCHEMA_VERSION = 3
_LABEL = b"EA-IOT-v1/RECEIVER-CHECKPOINT/"
_HASH_LENGTH = 32
_UINT64_MAX = (1 << 64) - 1


def _b64encode(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise TypeError("checkpoint binary fields must be bytes")
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("{} must be a Base64 string".format(field))
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid Base64 field: {}".format(field)) from exc


def _integer(value: Any, field: str, minimum: int = 0) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < minimum
    ):
        raise ValueError("invalid integer field: {}".format(field))
    return value


def _uint64(value: Any, field: str) -> int:
    result = _integer(value, field)
    if result > _UINT64_MAX:
        raise ValueError("invalid uint64 field: {}".format(field))
    return result


class ReceiverCheckpointCodec:
    """Encode and authenticate persistent receiver state.

    The checkpoint key is derived from the shared secret and bound to the
    receiver identity, session, and transcript. The receiver uses a distinct
    authentication label from the sender's device checkpoint codec.
    """

    def __init__(
        self,
        *,
        device_id: str,
        session_id: str,
        shared_secret: bytes,
        transcript_hash: bytes,
        authentication_key: bytes = None,
    ) -> None:
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be a non-empty string")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(shared_secret, bytes) or len(shared_secret) < 16:
            raise ValueError("shared_secret must contain at least 16 bytes")
        if (
            not isinstance(transcript_hash, bytes)
            or len(transcript_hash) != _HASH_LENGTH
        ):
            raise ValueError("transcript_hash must be exactly 32 bytes")

        self.device_id = device_id
        self.session_id = session_id
        self._transcript_hash = transcript_hash

        device_bytes = device_id.encode("utf-8")
        session_bytes = session_id.encode("utf-8")
        context = (
            len(device_bytes).to_bytes(4, "big")
            + device_bytes
            + len(session_bytes).to_bytes(4, "big")
            + session_bytes
            + transcript_hash
        )

        if authentication_key is None:
            self._authentication_key = hkdf_sha256(
                shared_secret,
                salt=transcript_hash,
                info=_LABEL + context,
                length=_HASH_LENGTH,
            )
        else:
            if (
                not isinstance(authentication_key, bytes)
                or len(authentication_key) != _HASH_LENGTH
            ):
                raise ValueError(
                    "authentication_key must be exactly 32 bytes"
                )
            self._authentication_key = bytes(authentication_key)

    @staticmethod
    def _encode_configuration(item: ControllerConfiguration) -> dict:
        if not isinstance(item, ControllerConfiguration):
            raise ValueError("configuration history contains an invalid entry")

        return {
            "device_id": item.device_id,
            "session_id": item.session_id,
            "sequence": _uint64(item.sequence, "configuration.sequence"),
            "whitening_probability": item.whitening_probability,
            "max_recovery_depth": _integer(
                item.max_recovery_depth, "configuration.max_recovery_depth", 1
            ),
            "operating_mode": item.operating_mode,
            "key_update_interval_steps": _integer(
                item.key_update_interval_steps,
                "configuration.key_update_interval_steps", 1
            ),
            "transmission_frequency_packets_per_second": _integer(
                item.transmission_frequency_packets_per_second,
                "configuration.transmission_frequency_packets_per_second", 1
            ),
            "issued_epoch": _uint64(
                item.issued_epoch, "configuration.issued_epoch"
            ),
            "effective_epoch": _uint64(
                item.effective_epoch, "configuration.effective_epoch"
            ),
            "authenticator": _b64encode(item.authenticator),
        }

    def _decode_configuration(self, data: Any, index: int) -> ControllerConfiguration:
        fields = {
            "device_id", "session_id", "sequence",
            "whitening_probability", "max_recovery_depth",
            "operating_mode", "key_update_interval_steps",
            "transmission_frequency_packets_per_second",
            "issued_epoch", "effective_epoch", "authenticator",
        }
        if not isinstance(data, dict) or set(data) != fields:
            raise ValueError("invalid serialized controller configuration")

        probability = data["whitening_probability"]
        if (
            not isinstance(probability, (int, float))
            or isinstance(probability, bool)
        ):
            raise ValueError("invalid configuration whitening probability")

        if data["device_id"] != self.device_id:
            raise ValueError("configuration device identity mismatch")
        if data["session_id"] != self.session_id:
            raise ValueError("configuration session identity mismatch")
        if not isinstance(data["operating_mode"], str):
            raise ValueError("invalid configuration operating mode")

        return ControllerConfiguration(
            device_id=data["device_id"],
            session_id=data["session_id"],
            sequence=_uint64(data["sequence"], "configuration.sequence"),
            whitening_probability=float(probability),
            max_recovery_depth=_integer(
                data["max_recovery_depth"],
                "configuration.max_recovery_depth", 1
            ),
            operating_mode=data["operating_mode"],
            key_update_interval_steps=_integer(
                data["key_update_interval_steps"],
                "configuration.key_update_interval_steps", 1
            ),
            transmission_frequency_packets_per_second=_integer(
                data["transmission_frequency_packets_per_second"],
                "configuration.transmission_frequency_packets_per_second", 1
            ),
            issued_epoch=_uint64(
                data["issued_epoch"], "configuration.issued_epoch"
            ),
            effective_epoch=_uint64(
                data["effective_epoch"], "configuration.effective_epoch"
            ),
            authenticator=_b64decode(
                data["authenticator"],
                "configuration_history[{}].authenticator".format(index),
            ),
        )

    def encode(self, state: Mapping[str, Any]) -> bytes:
        """Serialize and authenticate receiver replay-protection state."""
        required = {
            "generator_checkpoint",
            "epoch_state",
            "packet_sequence",
            "last_packet_fingerprint",
            "control_last_sequence",
            "configuration_history",
            "policy_epoch_origin",
        }
        if not isinstance(state, Mapping) or set(state) != required:
            raise ValueError("invalid receiver checkpoint fields")

        epoch_state = state["epoch_state"]
        if not isinstance(epoch_state, EpochState):
            raise ValueError("epoch_state must be an EpochState")
        if len(epoch_state.session_key) != _HASH_LENGTH:
            raise ValueError("session_key must be 32 bytes")
        if len(epoch_state.state_digest) != _HASH_LENGTH:
            raise ValueError("state_digest must be 32 bytes")

        epoch = _uint64(epoch_state.epoch, "epoch")
        packet_sequence = _uint64(
            state["packet_sequence"], "packet_sequence"
        )
        fingerprint = state["last_packet_fingerprint"]
        if fingerprint is not None and (
            not isinstance(fingerprint, bytes)
            or len(fingerprint) != _HASH_LENGTH
        ):
            raise ValueError(
                "last_packet_fingerprint must be None or 32 bytes"
            )

        control_sequence = _uint64(
            state["control_last_sequence"], "control_last_sequence"
        )
        policy_epoch_origin = _uint64(
            state["policy_epoch_origin"], "policy_epoch_origin"
        )

        history = state["configuration_history"]
        if not isinstance(history, (tuple, list)):
            raise ValueError("configuration_history must be a tuple or list")

        encoded_history = [
            self._encode_configuration(item) for item in history
        ]

        for item in history:
            if item.device_id != self.device_id:
                raise ValueError("configuration device identity mismatch")
            if item.session_id != self.session_id:
                raise ValueError("configuration session identity mismatch")
            if item.effective_epoch <= item.issued_epoch:
                raise ValueError(
                    "configuration effective_epoch must be later than issued_epoch"
                )
            if item.sequence > control_sequence:
                raise ValueError(
                    "configuration sequence exceeds checkpoint control sequence"
                )

        sequences = [item.sequence for item in history]
        activations = [item.effective_epoch for item in history]
        if len(sequences) != len(set(sequences)):
            raise ValueError("duplicate controller configuration sequence")
        if len(activations) != len(set(activations)):
            raise ValueError("duplicate controller configuration activation epoch")

        generator_data = DeviceCheckpointCodec._encode_generator_checkpoint(
            state["generator_checkpoint"]
        )
        generator_context = state["generator_checkpoint"]["context"]
        if (
            generator_context.device_id != self.device_id
            or generator_context.session_id != self.session_id
            or not hmac.compare_digest(
                generator_context.transcript_hash, self._transcript_hash
            )
        ):
            raise ValueError("generator checkpoint context mismatch")
        if state["generator_checkpoint"]["last_epoch"] != epoch:
            raise ValueError("generator and receiver epochs do not match")

        body = {
            "schema_version": _SCHEMA_VERSION,
            "device_id": self.device_id,
            "session_id": self.session_id,
            "transcript_hash": _b64encode(self._transcript_hash),
            "generator_checkpoint": generator_data,
            "epoch_state": {
                "epoch": epoch,
                "session_key": _b64encode(epoch_state.session_key),
                "state_digest": _b64encode(epoch_state.state_digest),
            },
            "packet_sequence": packet_sequence,
            "last_packet_fingerprint": (
                _b64encode(fingerprint) if fingerprint is not None else None
            ),
            "control_last_sequence": control_sequence,
            "policy_epoch_origin": policy_epoch_origin,
            "configuration_history": encoded_history,
        }

        canonical = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        authenticator = hmac.new(
            self._authentication_key, _LABEL + canonical, hashlib.sha256
        ).digest()

        envelope = {
            "body": body,
            "authenticator": _b64encode(authenticator),
        }
        return json.dumps(
            envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")

    def decode(self, payload: bytes) -> dict:
        """Authenticate and reconstruct typed receiver checkpoint state."""
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("checkpoint payload must be non-empty bytes")

        try:
            envelope = json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("invalid receiver checkpoint JSON") from exc

        if not isinstance(envelope, dict) or set(envelope) != {
            "body", "authenticator"
        }:
            raise ValueError("invalid receiver checkpoint envelope")

        body = envelope["body"]
        expected_fields = {
            "schema_version", "device_id", "session_id", "transcript_hash",
            "generator_checkpoint", "epoch_state", "packet_sequence",
            "last_packet_fingerprint", "control_last_sequence",
            "configuration_history",
            "policy_epoch_origin",
        }
        if not isinstance(body, dict) or set(body) != expected_fields:
            raise ValueError("invalid receiver checkpoint body fields")
        if body["schema_version"] != _SCHEMA_VERSION:
            raise ValueError("unsupported receiver checkpoint schema version")
        if body["device_id"] != self.device_id:
            raise ValueError("receiver checkpoint device identity mismatch")
        if body["session_id"] != self.session_id:
            raise ValueError("receiver checkpoint session identity mismatch")

        transcript_hash = _b64decode(
            body["transcript_hash"], "transcript_hash"
        )
        if not hmac.compare_digest(transcript_hash, self._transcript_hash):
            raise ValueError("receiver checkpoint transcript mismatch")

        canonical = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        supplied_tag = _b64decode(
            envelope["authenticator"], "receiver.authenticator"
        )
        expected_tag = hmac.new(
            self._authentication_key, _LABEL + canonical, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected_tag, supplied_tag):
            raise ValueError("receiver checkpoint authentication failed")

        epoch_data = body["epoch_state"]
        if not isinstance(epoch_data, dict) or set(epoch_data) != {
            "epoch", "session_key", "state_digest"
        }:
            raise ValueError("invalid serialized receiver epoch state")

        epoch_state = EpochState(
            epoch=_uint64(epoch_data["epoch"], "epoch"),
            session_key=_b64decode(
                epoch_data["session_key"], "epoch.session_key"
            ),
            state_digest=_b64decode(
                epoch_data["state_digest"], "epoch.state_digest"
            ),
        )
        if len(epoch_state.session_key) != _HASH_LENGTH:
            raise ValueError("invalid receiver epoch session key")
        if len(epoch_state.state_digest) != _HASH_LENGTH:
            raise ValueError("invalid receiver epoch state digest")

        history_data = body["configuration_history"]
        if not isinstance(history_data, list):
            raise ValueError("configuration_history must be a list")
        history = tuple(
            self._decode_configuration(item, index)
            for index, item in enumerate(history_data)
        )

        sequences = [item.sequence for item in history]
        activations = [item.effective_epoch for item in history]
        if len(sequences) != len(set(sequences)):
            raise ValueError("duplicate controller configuration sequence")
        if len(activations) != len(set(activations)):
            raise ValueError("duplicate controller configuration activation epoch")

        fingerprint_data = body["last_packet_fingerprint"]
        fingerprint = (
            _b64decode(
                fingerprint_data, "last_packet_fingerprint"
            )
            if fingerprint_data is not None
            else None
        )
        if fingerprint is not None and len(fingerprint) != _HASH_LENGTH:
            raise ValueError("invalid last packet fingerprint length")

        control_sequence = _uint64(
            body["control_last_sequence"], "control_last_sequence"
        )
        if sequences and max(sequences) > control_sequence:
            raise ValueError(
                "configuration sequence exceeds checkpoint control sequence"
            )

        generator_checkpoint = DeviceCheckpointCodec._decode_generator_checkpoint(
            body["generator_checkpoint"]
        )
        context = generator_checkpoint["context"]
        if (
            context.device_id != self.device_id
            or context.session_id != self.session_id
            or not hmac.compare_digest(
                context.transcript_hash, self._transcript_hash
            )
        ):
            raise ValueError("generator checkpoint context mismatch")
        if generator_checkpoint["last_epoch"] != epoch_state.epoch:
            raise ValueError("generator and receiver epochs do not match")

        return {
            "generator_checkpoint": generator_checkpoint,
            "epoch_state": epoch_state,
            "packet_sequence": _uint64(
                body["packet_sequence"], "packet_sequence"
            ),
            "last_packet_fingerprint": fingerprint,
            "control_last_sequence": control_sequence,
            "configuration_history": history,
            "policy_epoch_origin": _uint64(
                body["policy_epoch_origin"], "policy_epoch_origin"
            ),
        }
