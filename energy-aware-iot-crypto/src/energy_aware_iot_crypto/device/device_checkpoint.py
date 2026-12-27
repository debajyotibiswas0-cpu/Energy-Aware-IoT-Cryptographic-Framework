"""Authenticated serialization of complete IoT device checkpoints."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Mapping

from energy_aware_iot_crypto.crypto.auxiliary_generator import AuxiliaryState
from energy_aware_iot_crypto.device.key_manager import EpochState
from energy_aware_iot_crypto.device.control_client import ControllerConfiguration
from energy_aware_iot_crypto.device.state_generator import GenerationContext


_SCHEMA_VERSION = 10
_LABEL = b"EA-IOT-v1/DEVICE-CHECKPOINT/"
_HASH_LENGTH = 32
_UINT64_MAX = (1 << 64) - 1


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    """Derive a 32-byte checkpoint authentication key using HKDF-SHA256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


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


class DeviceCheckpointCodec:
    """Encode and authenticate complete device-local checkpoint state.

    The shared secret is used only to derive the checkpoint authentication
    key. Neither the shared secret nor the controller authentication key is
    included in the serialized payload.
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
            self._authentication_key = _hkdf_sha256(
                shared_secret,
                transcript_hash,
                _LABEL + context,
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
    def _encode_generator_checkpoint(checkpoint: Mapping[str, Any]) -> dict:
        required = {
            "context",
            "seed",
            "condition_key",
            "last_epoch",
            "drbg_state",
            "auxiliary_state",
            "authenticator",
        }
        if not isinstance(checkpoint, Mapping) or set(checkpoint) != required:
            raise ValueError("invalid generator checkpoint fields")

        context = checkpoint["context"]
        if not isinstance(context, GenerationContext):
            raise ValueError("invalid generator context")

        drbg_state = checkpoint["drbg_state"]
        if not isinstance(drbg_state, tuple) or len(drbg_state) != 3:
            raise ValueError("invalid DRBG checkpoint state")

        auxiliary = checkpoint["auxiliary_state"]
        if not isinstance(auxiliary, AuxiliaryState):
            raise ValueError("invalid auxiliary checkpoint state")

        last_epoch = checkpoint["last_epoch"]
        if (
            not isinstance(last_epoch, int)
            or isinstance(last_epoch, bool)
            or last_epoch < -1
            or last_epoch >= (1 << 64)
        ):
            raise ValueError("invalid generator epoch")

        reseed_counter = _integer(drbg_state[2], "reseed_counter", 1)
        if reseed_counter > (1 << 48) + 1:
            raise ValueError("invalid DRBG reseed counter")

        return {
            "context": {
                "device_id": context.device_id,
                "session_id": context.session_id,
                "transcript_hash": _b64encode(context.transcript_hash),
            },
            "seed": _b64encode(checkpoint["seed"]),
            "condition_key": _b64encode(checkpoint["condition_key"]),
            "last_epoch": last_epoch,
            "drbg_state": {
                "key": _b64encode(drbg_state[0]),
                "value": _b64encode(drbg_state[1]),
                "reseed_counter": reseed_counter,
            },
            "auxiliary_state": {
                "version": _integer(auxiliary.version, "auxiliary.version", 1),
                "tinymt_state": list(auxiliary.tinymt_state),
                "xorshift_state": _integer(
                    auxiliary.xorshift_state,
                    "auxiliary.xorshift_state",
                    1,
                ),
                "generated_bytes": _integer(
                    auxiliary.generated_bytes,
                    "auxiliary.generated_bytes",
                ),
            },
            "authenticator": _b64encode(checkpoint["authenticator"]),
        }

    @staticmethod
    def _decode_generator_checkpoint(data: Any) -> dict:
        if not isinstance(data, dict):
            raise ValueError("generator checkpoint must be an object")

        required = {
            "context",
            "seed",
            "condition_key",
            "last_epoch",
            "drbg_state",
            "auxiliary_state",
            "authenticator",
        }
        if set(data) != required:
            raise ValueError("invalid serialized generator checkpoint fields")

        context_data = data["context"]
        if not isinstance(context_data, dict) or set(context_data) != {
            "device_id", "session_id", "transcript_hash"
        }:
            raise ValueError("invalid serialized generator context")

        context = GenerationContext(
            device_id=context_data["device_id"],
            session_id=context_data["session_id"],
            transcript_hash=_b64decode(
                context_data["transcript_hash"], "context.transcript_hash"
            ),
        )

        drbg_data = data["drbg_state"]
        if not isinstance(drbg_data, dict) or set(drbg_data) != {
            "key", "value", "reseed_counter"
        }:
            raise ValueError("invalid serialized DRBG state")

        auxiliary_data = data["auxiliary_state"]
        if not isinstance(auxiliary_data, dict) or set(auxiliary_data) != {
            "version", "tinymt_state", "xorshift_state", "generated_bytes"
        }:
            raise ValueError("invalid serialized auxiliary state")

        tiny_words = auxiliary_data["tinymt_state"]
        if not isinstance(tiny_words, list) or len(tiny_words) != 4:
            raise ValueError("TinyMT32 state must contain four integers")

        auxiliary = AuxiliaryState(
            version=_integer(auxiliary_data["version"], "auxiliary.version", 1),
            tinymt_state=tuple(
                _integer(word, "auxiliary.tinymt_word")
                for word in tiny_words
            ),
            xorshift_state=_integer(
                auxiliary_data["xorshift_state"],
                "auxiliary.xorshift_state",
                1,
            ),
            generated_bytes=_integer(
                auxiliary_data["generated_bytes"],
                "auxiliary.generated_bytes",
            ),
        )

        return {
            "context": context,
            "seed": _b64decode(data["seed"], "seed"),
            "condition_key": _b64decode(
                data["condition_key"], "condition_key"
            ),
            "last_epoch": _integer(
                data["last_epoch"], "last_epoch", -1
            ),
            "drbg_state": (
                _b64decode(drbg_data["key"], "drbg.key"),
                _b64decode(drbg_data["value"], "drbg.value"),
                _integer(drbg_data["reseed_counter"], "reseed_counter", 1),
            ),
            "auxiliary_state": auxiliary,
            "authenticator": _b64decode(
                data["authenticator"], "generator.authenticator"
            ),
        }

    def encode(self, state: Mapping[str, Any]) -> bytes:
        """Serialize and authenticate a complete device checkpoint."""
        required = {
            "generator_checkpoint",
            "epoch_state",
            "packet_sequence",
            "report_sequence",
            "last_generated_epoch",
            "last_key_update_step",
            "control_last_sequence",
            "configuration_history",
            "policy_epoch_origin",
            "pending_packet",
            "pending_application_payload",
            "pending_retransmissions",
            "pending_ack_recovery_attempts",
            "deferred_key_update_step",
            "pending_rekey_reason",
            "application_queue",
        }
        if not isinstance(state, Mapping) or set(state) != required:
            raise ValueError("invalid device checkpoint fields")

        epoch_state = state["epoch_state"]
        if not isinstance(epoch_state, EpochState):
            raise ValueError("epoch_state must be an EpochState")

        if len(epoch_state.session_key) != _HASH_LENGTH:
            raise ValueError("session_key must be 32 bytes")
        if len(epoch_state.state_digest) != _HASH_LENGTH:
            raise ValueError("state_digest must be 32 bytes")
        _uint64(epoch_state.epoch, "epoch")

        history = state["configuration_history"]
        if not isinstance(history, (tuple, list)):
            raise ValueError("configuration_history must be a tuple or list")
        if any(not isinstance(item, ControllerConfiguration) for item in history):
            raise ValueError("configuration_history contains an invalid entry")
        control_last_sequence = _uint64(
            state["control_last_sequence"], "control_last_sequence"
        )
        policy_epoch_origin = _uint64(
            state["policy_epoch_origin"], "policy_epoch_origin"
        )

        for item in history:
            if item.device_id != self.device_id:
                raise ValueError("configuration device identity mismatch")
            if item.session_id != self.session_id:
                raise ValueError("configuration session identity mismatch")

            sequence = _uint64(
                item.sequence, "configuration.sequence"
            )
            issued_epoch = _uint64(
                item.issued_epoch, "configuration.issued_epoch"
            )
            effective_epoch = _uint64(
                item.effective_epoch, "configuration.effective_epoch"
            )
            if effective_epoch <= issued_epoch:
                raise ValueError(
                    "configuration effective_epoch must be later than issued_epoch"
                )
            if sequence > control_last_sequence:
                raise ValueError(
                    "configuration sequence exceeds checkpoint control sequence"
                )

        sequences = [item.sequence for item in history]
        activations = [item.effective_epoch for item in history]
        if len(sequences) != len(set(sequences)):
            raise ValueError("duplicate controller configuration sequence")
        if len(activations) != len(set(activations)):
            raise ValueError("duplicate controller configuration activation epoch")

        last_generated_epoch = _integer(
            state["last_generated_epoch"], "last_generated_epoch"
        )
        if last_generated_epoch != epoch_state.epoch:
            raise ValueError("last generated epoch must match committed epoch")

        application_queue = state["application_queue"]
        if not isinstance(application_queue, (tuple, list)):
            raise ValueError("application_queue must be a tuple or list")
        if any(not isinstance(item, bytes) for item in application_queue):
            raise ValueError("application_queue entries must be bytes")
        application_queue_data = [
            _b64encode(item) for item in application_queue
        ]

        pending = state["pending_packet"]
        if pending is not None:
            if not isinstance(pending, Mapping) or set(pending) != {
                "device_id", "session_id", "epoch", "sequence",
                "payload", "state_digest", "authenticator",
            }:
                raise ValueError("invalid pending packet fields")
            if pending["device_id"] != self.device_id:
                raise ValueError("pending packet device identity mismatch")
            if pending["session_id"] != self.session_id:
                raise ValueError("pending packet session identity mismatch")
            if _uint64(pending["epoch"], "pending_packet.epoch") != epoch_state.epoch:
                raise ValueError("pending packet epoch mismatch")
            sequence = _uint64(pending["sequence"], "pending_packet.sequence")
            if sequence == 0 or sequence > _uint64(
                state["packet_sequence"], "packet_sequence"
            ):
                raise ValueError("invalid pending packet sequence")
            if not isinstance(pending["payload"], bytes):
                raise ValueError("pending packet payload must be bytes")
            if not isinstance(pending["state_digest"], bytes) or len(
                pending["state_digest"]
            ) != _HASH_LENGTH:
                raise ValueError("invalid pending packet state digest")
            if not hmac.compare_digest(
                pending["state_digest"], epoch_state.state_digest
            ):
                raise ValueError("pending packet state digest mismatch")
            if not isinstance(pending["authenticator"], bytes) or len(
                pending["authenticator"]
            ) != 16:
                raise ValueError("invalid pending packet authenticator")
            pending_data = {
                "device_id": pending["device_id"],
                "session_id": pending["session_id"],
                "epoch": pending["epoch"],
                "sequence": sequence,
                "payload": _b64encode(pending["payload"]),
                "state_digest": _b64encode(pending["state_digest"]),
                "authenticator": _b64encode(pending["authenticator"]),
            }
        else:
            pending_data = None

        application_payload = state["pending_application_payload"]
        if application_payload is not None and not isinstance(
            application_payload, bytes
        ):
            raise ValueError("pending application payload must be bytes")
        if pending_data is not None and application_payload is None:
            raise ValueError(
                "pending packet requires its original application payload"
            )

        pending_retransmissions = _uint64(
            state["pending_retransmissions"],
            "pending_retransmissions",
        )
        if pending_data is None and pending_retransmissions != 0:
            raise ValueError(
                "retransmission count must be zero without a pending packet"
            )

        pending_ack_recovery_attempts = _uint64(
            state["pending_ack_recovery_attempts"],
            "pending_ack_recovery_attempts",
        )
        if pending_data is None and pending_ack_recovery_attempts != 0:
            raise ValueError(
                "ACK recovery count must be zero without a pending packet"
            )

        pending_rekey_reason = state["pending_rekey_reason"]

        if pending_rekey_reason is not None:
            if pending_rekey_reason not in (
                "recovery_depth_exceeded",
                "authenticated_recovery_candidate_failed",
            ):
                raise ValueError("invalid pending partial-rekey reason")

            if pending_data is None:
                raise ValueError(
                    "pending partial rekey requires a pending packet"
                )

        deferred_step = state["deferred_key_update_step"]
        if deferred_step is not None:
            deferred_step = _integer(
                deferred_step, "deferred_key_update_step", 1
            )

        body = {
            "schema_version": _SCHEMA_VERSION,
            "device_id": self.device_id,
            "session_id": self.session_id,
            "transcript_hash": _b64encode(self._transcript_hash),
            "generator_checkpoint": self._encode_generator_checkpoint(
                state["generator_checkpoint"]
            ),
            "epoch_state": {
                "epoch": _uint64(epoch_state.epoch, "epoch"),
                "session_key": _b64encode(epoch_state.session_key),
                "state_digest": _b64encode(epoch_state.state_digest),
            },
            "packet_sequence": _uint64(
                state["packet_sequence"], "packet_sequence"
            ),
            "report_sequence": _uint64(
                state["report_sequence"], "report_sequence"
            ),
            "last_generated_epoch": last_generated_epoch,
            "last_key_update_step": _integer(
                state["last_key_update_step"], "last_key_update_step"
            ),
            "control_last_sequence": control_last_sequence,
            "policy_epoch_origin": policy_epoch_origin,
            "pending_packet": pending_data,
            "pending_application_payload": (
                None if application_payload is None
                else _b64encode(application_payload)
            ),
            "pending_retransmissions": pending_retransmissions,
            "pending_ack_recovery_attempts": (
                pending_ack_recovery_attempts
            ),
            "deferred_key_update_step": deferred_step,
            "pending_rekey_reason": pending_rekey_reason,
            "application_queue": application_queue_data,
            "configuration_history": [
                {
                    "device_id": item.device_id,
                    "session_id": item.session_id,
                    "sequence": _integer(item.sequence, "configuration.sequence"),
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
                    "issued_epoch": _integer(
                        item.issued_epoch, "configuration.issued_epoch"
                    ),
                    "effective_epoch": _integer(
                        item.effective_epoch, "configuration.effective_epoch"
                    ),
                    "authenticator": _b64encode(item.authenticator),
                }
                for item in history
            ],
        }

        canonical = json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

        authenticator = hmac.new(
            self._authentication_key,
            _LABEL + canonical,
            hashlib.sha256,
        ).digest()

        envelope = {
            "body": body,
            "authenticator": _b64encode(authenticator),
        }

        return json.dumps(
            envelope,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

    def decode(self, payload: bytes) -> dict:
        """Authenticate and reconstruct a typed device checkpoint."""
        if not isinstance(payload, bytes) or not payload:
            raise ValueError("checkpoint payload must be non-empty bytes")

        try:
            envelope = json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("invalid checkpoint JSON") from exc

        if not isinstance(envelope, dict) or set(envelope) != {
            "body", "authenticator"
        }:
            raise ValueError("invalid checkpoint envelope")

        body = envelope["body"]
        if not isinstance(body, dict):
            raise ValueError("checkpoint body must be an object")

        expected_fields = {
            "schema_version",
            "device_id",
            "session_id",
            "transcript_hash",
            "generator_checkpoint",
            "epoch_state",
            "packet_sequence",
            "report_sequence",
            "last_generated_epoch",
            "last_key_update_step",
            "control_last_sequence",
            "configuration_history",
            "policy_epoch_origin",
            "pending_packet",
            "pending_application_payload",
            "pending_retransmissions",
            "pending_ack_recovery_attempts",
            "deferred_key_update_step",
            "pending_rekey_reason",
            "application_queue",
        }
        v9_fields = expected_fields - {
            "pending_rekey_reason",
        }
        v7_fields = v9_fields - {
            "pending_retransmissions",
            "pending_ack_recovery_attempts",
        }
        v8_fields = v9_fields - {
            "pending_ack_recovery_attempts",
        }

        v7_checkpoint = (
            body.get("schema_version") == 7
            and set(body) == v7_fields
        )
        v8_checkpoint = (
            body.get("schema_version") == 8
            and set(body) == v8_fields
        )
        v9_checkpoint = (
            body.get("schema_version") == 9
            and set(body) == v9_fields
        )
        current_checkpoint = (
            body.get("schema_version") == _SCHEMA_VERSION
            and set(body) == expected_fields
        )

        if not (
            v7_checkpoint
            or v8_checkpoint
            or v9_checkpoint
            or current_checkpoint
        ):
            raise ValueError("invalid or unsupported device checkpoint schema")

        if body["device_id"] != self.device_id:
            raise ValueError("checkpoint device identity mismatch")

        if body["session_id"] != self.session_id:
            raise ValueError("checkpoint session identity mismatch")

        transcript_hash = _b64decode(
            body["transcript_hash"], "transcript_hash"
        )
        if not hmac.compare_digest(transcript_hash, self._transcript_hash):
            raise ValueError("checkpoint transcript mismatch")

        canonical = json.dumps(
            body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

        supplied_tag = _b64decode(
            envelope["authenticator"], "device.authenticator"
        )
        expected_tag = hmac.new(
            self._authentication_key,
            _LABEL + canonical,
            hashlib.sha256,
        ).digest()

        if not hmac.compare_digest(expected_tag, supplied_tag):
            raise ValueError("device checkpoint authentication failed")

        # Apply schema defaults only AFTER authenticating the untouched
        # legacy body. This preserves its original canonical HMAC input.
        if v7_checkpoint or v8_checkpoint or v9_checkpoint:
            body = dict(body)
            if v7_checkpoint:
                body["pending_retransmissions"] = 0
            if v7_checkpoint or v8_checkpoint:
                body["pending_ack_recovery_attempts"] = 0
            body["pending_rekey_reason"] = None

        history_data = body["configuration_history"]
        if not isinstance(history_data, list):
            raise ValueError("configuration_history must be a list")

        configuration_history = []
        configuration_fields = {
            "device_id", "session_id", "sequence",
            "whitening_probability", "max_recovery_depth",
            "operating_mode", "key_update_interval_steps",
            "transmission_frequency_packets_per_second",
            "issued_epoch", "effective_epoch", "authenticator",
        }
        for index, item in enumerate(history_data):
            if not isinstance(item, dict) or set(item) != configuration_fields:
                raise ValueError("invalid serialized controller configuration")

            probability = item["whitening_probability"]
            if (
                not isinstance(probability, (int, float))
                or isinstance(probability, bool)
            ):
                raise ValueError("invalid configuration whitening probability")

            if not isinstance(item["device_id"], str) or not item["device_id"]:
                raise ValueError("invalid configuration device identity")
            if not isinstance(item["session_id"], str) or not item["session_id"]:
                raise ValueError("invalid configuration session identity")
            if item["device_id"] != self.device_id:
                raise ValueError("configuration device identity mismatch")
            if item["session_id"] != self.session_id:
                raise ValueError("configuration session identity mismatch")
            if not isinstance(item["operating_mode"], str):
                raise ValueError("invalid configuration operating mode")

            configuration_history.append(
                ControllerConfiguration(
                    device_id=item["device_id"],
                    session_id=item["session_id"],
                    sequence=_integer(item["sequence"], "configuration.sequence"),
                    whitening_probability=float(probability),
                    max_recovery_depth=_integer(
                        item["max_recovery_depth"],
                        "configuration.max_recovery_depth", 1
                    ),
                    operating_mode=item["operating_mode"],
                    key_update_interval_steps=_integer(
                        item["key_update_interval_steps"],
                        "configuration.key_update_interval_steps", 1
                    ),
                    transmission_frequency_packets_per_second=_integer(
                        item["transmission_frequency_packets_per_second"],
                        "configuration.transmission_frequency_packets_per_second", 1
                    ),
                    issued_epoch=_integer(
                        item["issued_epoch"], "configuration.issued_epoch"
                    ),
                    effective_epoch=_integer(
                        item["effective_epoch"], "configuration.effective_epoch"
                    ),
                    authenticator=_b64decode(
                        item["authenticator"],
                        "configuration_history[{}].authenticator".format(index)
                    ),
                )
            )

        epoch_data = body["epoch_state"]
        if not isinstance(epoch_data, dict) or set(epoch_data) != {
            "epoch", "session_key", "state_digest"
        }:
            raise ValueError("invalid serialized epoch state")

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
            raise ValueError("invalid epoch session key")
        if len(epoch_state.state_digest) != _HASH_LENGTH:
            raise ValueError("invalid epoch state digest")

        last_generated_epoch = _uint64(
            body["last_generated_epoch"], "last_generated_epoch"
        )
        if last_generated_epoch != epoch_state.epoch:
            raise ValueError("checkpoint epoch fields are inconsistent")

        sequences = [item.sequence for item in configuration_history]
        activations = [item.effective_epoch for item in configuration_history]
        if len(sequences) != len(set(sequences)):
            raise ValueError("duplicate controller configuration sequence")
        if len(activations) != len(set(activations)):
            raise ValueError("duplicate controller configuration activation epoch")

        control_last_sequence = _uint64(
            body["control_last_sequence"], "control_last_sequence"
        )
        if sequences and max(sequences) > control_last_sequence:
            raise ValueError("configuration sequence exceeds checkpoint control sequence")

        pending_data = body["pending_packet"]
        pending_packet = None
        if pending_data is not None:
            pending_fields = {
                "device_id", "session_id", "epoch", "sequence",
                "payload", "state_digest", "authenticator",
            }
            if not isinstance(pending_data, dict) or set(pending_data) != pending_fields:
                raise ValueError("invalid serialized pending packet")
            if pending_data["device_id"] != self.device_id:
                raise ValueError("pending packet device identity mismatch")
            if pending_data["session_id"] != self.session_id:
                raise ValueError("pending packet session identity mismatch")

            pending_epoch = _uint64(
                pending_data["epoch"], "pending_packet.epoch"
            )
            pending_sequence = _uint64(
                pending_data["sequence"], "pending_packet.sequence"
            )
            if pending_sequence == 0 or pending_sequence > _uint64(
                body["packet_sequence"], "packet_sequence"
            ):
                raise ValueError("invalid pending packet sequence")

            pending_payload = _b64decode(
                pending_data["payload"], "pending_packet.payload"
            )
            pending_digest = _b64decode(
                pending_data["state_digest"], "pending_packet.state_digest"
            )
            pending_authenticator = _b64decode(
                pending_data["authenticator"],
                "pending_packet.authenticator",
            )
            if len(pending_digest) != _HASH_LENGTH:
                raise ValueError("invalid pending packet state digest")
            if len(pending_authenticator) != 16:
                raise ValueError("invalid pending packet authenticator")

            pending_packet = {
                "device_id": self.device_id,
                "session_id": self.session_id,
                "epoch": pending_epoch,
                "sequence": pending_sequence,
                "payload": pending_payload,
                "state_digest": pending_digest,
                "authenticator": pending_authenticator,
            }

        application_data = body["pending_application_payload"]
        pending_application_payload = (
            None if application_data is None
            else _b64decode(application_data, "pending_application_payload")
        )
        if pending_packet is not None and pending_application_payload is None:
            raise ValueError(
                "pending packet has no original application payload"
            )
        if pending_packet is None and pending_application_payload is not None:
            raise ValueError(
                "application payload exists without a pending packet"
            )

        pending_retransmissions = _uint64(
            body["pending_retransmissions"],
            "pending_retransmissions",
        )
        if pending_packet is None and pending_retransmissions != 0:
            raise ValueError(
                "retransmission count exists without a pending packet"
            )

        pending_ack_recovery_attempts = _uint64(
            body["pending_ack_recovery_attempts"],
            "pending_ack_recovery_attempts",
        )
        if pending_packet is None and pending_ack_recovery_attempts != 0:
            raise ValueError(
                "ACK recovery count exists without a pending packet"
            )

        pending_rekey_reason = body["pending_rekey_reason"]

        if pending_rekey_reason is not None:
            if pending_rekey_reason not in (
                "recovery_depth_exceeded",
                "authenticated_recovery_candidate_failed",
            ):
                raise ValueError("invalid pending partial-rekey reason")

            if pending_packet is None:
                raise ValueError(
                    "pending partial rekey has no pending packet"
                )

        deferred_step = body["deferred_key_update_step"]
        if deferred_step is not None:
            deferred_step = _integer(
                deferred_step, "deferred_key_update_step", 1
            )

        application_queue_data = body["application_queue"]
        if not isinstance(application_queue_data, list):
            raise ValueError("application_queue must be a list")
        application_queue = tuple(
            _b64decode(item, "application_queue")
            for item in application_queue_data
        )

        generator_checkpoint = self._decode_generator_checkpoint(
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

        if generator_checkpoint["last_epoch"] != last_generated_epoch:
            raise ValueError("generator and device epochs do not match")

        return {
            "generator_checkpoint": generator_checkpoint,
            "epoch_state": epoch_state,
            "packet_sequence": _uint64(
                body["packet_sequence"], "packet_sequence"
            ),
            "report_sequence": _uint64(
                body["report_sequence"], "report_sequence"
            ),
            "last_generated_epoch": last_generated_epoch,
            "last_key_update_step": _integer(
                body["last_key_update_step"], "last_key_update_step"
            ),
            "control_last_sequence": control_last_sequence,
            "configuration_history": tuple(configuration_history),
            "policy_epoch_origin": _uint64(
                body["policy_epoch_origin"], "policy_epoch_origin"
            ),
            "pending_packet": pending_packet,
            "pending_application_payload": pending_application_payload,
            "pending_retransmissions": pending_retransmissions,
            "pending_ack_recovery_attempts": (
                pending_ack_recovery_attempts
            ),
            "deferred_key_update_step": deferred_step,
            "pending_rekey_reason": pending_rekey_reason,
            "application_queue": application_queue,
        }
