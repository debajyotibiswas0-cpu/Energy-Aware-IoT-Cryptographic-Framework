"""Device-side runtime reporting and authenticated controller configuration."""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from typing import Optional

from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys


_ALLOWED_PROBABILITIES = (0.0, 0.5, 1.0)
_MAX_UINT64 = (1 << 64) - 1
_LABEL = b"EA-IOT-v1/CONTROL-CONFIG/"
_RUNTIME_REPORT_LABEL = b"EA-IOT-v1/RUNTIME-REPORT/"


@dataclass(frozen=True)
class RuntimeReport:
    device_id: str
    session_id: str
    epoch: int
    energy: float
    lambda_off: float
    sigma: str
    sequence: int
    authenticator: bytes


@dataclass(frozen=True)
class ControllerConfiguration:
    device_id: str
    session_id: str
    sequence: int
    whitening_probability: float
    max_recovery_depth: int
    operating_mode: str
    key_update_interval_steps: int
    transmission_frequency_packets_per_second: int
    issued_epoch: int
    effective_epoch: int
    authenticator: bytes


def _uint64(name: str, value: int) -> None:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or not 0 <= value <= _MAX_UINT64
    ):
        raise ValueError("{} must be a uint64".format(name))


def _finite_number(name: str, value: float) -> None:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
    ):
        raise TypeError("{} must be numeric".format(name))
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("{} must be finite".format(name))


def configuration_tag(
    authentication_key: bytes,
    *,
    device_id: str,
    session_id: str,
    sequence: int,
    whitening_probability: float,
    max_recovery_depth: int,
    operating_mode: str,
    key_update_interval_steps: int,
    transmission_frequency_packets_per_second: int,
    issued_epoch: int,
    effective_epoch: int,
) -> bytes:
    """Compute a canonical HMAC tag for a controller configuration."""
    if not isinstance(authentication_key, bytes) or not authentication_key:
        raise ValueError("authentication_key must be non-empty bytes")
    if not device_id or not session_id:
        raise ValueError("device_id and session_id must be non-empty")
    _uint64("sequence", sequence)
    _uint64("issued_epoch", issued_epoch)
    _uint64("effective_epoch", effective_epoch)
    if effective_epoch <= issued_epoch:
        raise ValueError("effective_epoch must be later than issued_epoch")

    if whitening_probability not in _ALLOWED_PROBABILITIES:
        raise ValueError("unsupported whitening probability")
    _uint64("max_recovery_depth", max_recovery_depth)
    if max_recovery_depth < 1:
        raise ValueError("max_recovery_depth must be positive")

    if operating_mode not in ("High", "Medium", "Low"):
        raise ValueError("invalid operating mode")
    for name, value in (
        ("key_update_interval_steps", key_update_interval_steps),
        ("transmission_frequency_packets_per_second",
         transmission_frequency_packets_per_second),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise ValueError("{} must be a positive integer".format(name))

    fields = (
        device_id.encode("utf-8"),
        session_id.encode("utf-8"),
        sequence.to_bytes(8, "big"),
        repr(float(whitening_probability)).encode("ascii"),
        max_recovery_depth.to_bytes(8, "big"),
        operating_mode.encode("ascii"),
        key_update_interval_steps.to_bytes(8, "big"),
        transmission_frequency_packets_per_second.to_bytes(8, "big"),
        issued_epoch.to_bytes(8, "big"),
        effective_epoch.to_bytes(8, "big"),
    )

    message = bytearray(_LABEL)
    for field in fields:
        message.extend(len(field).to_bytes(4, "big"))
        message.extend(field)

    return hmac.new(authentication_key, bytes(message), hashlib.sha256).digest()


def runtime_report_tag(
    authentication_key: bytes,
    *,
    device_id: str,
    session_id: str,
    epoch: int,
    energy: float,
    lambda_off: float,
    sigma: str,
    sequence: int,
) -> bytes:
    """Authenticate the complete runtime report using canonical encoding."""
    if not isinstance(authentication_key, bytes) or not authentication_key:
        raise ValueError("authentication_key must be non-empty bytes")
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be non-empty")

    _uint64("epoch", epoch)
    _uint64("sequence", sequence)

    for name, value in (("energy", energy), ("lambda_off", lambda_off)):
        _finite_number(name, value)

    if not 0.0 <= energy <= 1.0:
        raise ValueError("energy must be in [0, 1]")
    if not 0.5 <= lambda_off <= 5.0:
        raise ValueError("lambda_off must be in [0.5, 5.0] packets/s")
    if not isinstance(sigma, str) or sigma not in (
        "Synchronized", "Degraded", "Unsynchronized"
    ):
        raise ValueError("invalid synchronization state")

    fields = (
        device_id.encode("utf-8"),
        session_id.encode("utf-8"),
        epoch.to_bytes(8, "big"),
        struct.pack(">d", float(energy)),
        struct.pack(">d", float(lambda_off)),
        sigma.encode("ascii"),
        sequence.to_bytes(8, "big"),
    )

    message = bytearray(_RUNTIME_REPORT_LABEL)
    for field in fields:
        message.extend(len(field).to_bytes(4, "big"))
        message.extend(field)

    return hmac.new(authentication_key, bytes(message), hashlib.sha256).digest()


class ControlClient:
    """Validate controller messages before applying their parameters."""

    def __init__(
        self,
        *,
        device_id: str,
        session_id: str,
        authentication_key: bytes,
        initial_sequence: int = 0,
        policy_epoch_origin: int = 0,
    ) -> None:
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be non-empty")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be non-empty")
        if not isinstance(authentication_key, bytes) or not authentication_key:
            raise ValueError("authentication_key must be non-empty bytes")
        _uint64("initial_sequence", initial_sequence)
        _uint64("policy_epoch_origin", policy_epoch_origin)

        self._policy_epoch_origin = policy_epoch_origin
        self._device_id = device_id
        self._session_id = session_id
        self._authentication_key = authentication_key
        control_keys = derive_control_keys(
            authentication_key,
            device_id=device_id,
            session_id=session_id,
        )
        self._runtime_report_key = control_keys["runtime_report_key"]
        self._configuration_key = control_keys["configuration_key"]
        self._last_sequence = initial_sequence
        self._configuration: Optional[ControllerConfiguration] = None
        self._configuration_history: list[ControllerConfiguration] = []

    @property
    def configuration(self) -> Optional[ControllerConfiguration]:
        return self._configuration

    @property
    def configuration_history(self) -> tuple[ControllerConfiguration, ...]:
        """Return authenticated configurations ordered by activation epoch."""
        return tuple(self._configuration_history)

    @property
    def policy_epoch_origin(self) -> int:
        """Return the persistent policy-timeline origin."""
        return self._policy_epoch_origin

    def policy_epoch(self, cryptographic_epoch: int) -> int:
        """Map a session-local cryptographic epoch to the policy timeline."""
        _uint64("cryptographic_epoch", cryptographic_epoch)
        result = cryptographic_epoch + self._policy_epoch_origin
        if result > (1 << 64) - 1:
            raise ValueError("policy epoch exceeds uint64")
        return result

    def set_policy_epoch_origin(self, origin: int) -> None:
        """Set the origin after an authenticated session-local epoch reset."""
        _uint64("policy_epoch_origin", origin)
        if origin < self._policy_epoch_origin:
            raise ValueError("policy epoch origin cannot move backwards")
        self._policy_epoch_origin = origin

    def configuration_for_epoch(
        self, epoch: int
    ) -> Optional[ControllerConfiguration]:
        """Return policy effective at the mapped policy epoch."""
        policy_epoch = self.policy_epoch(epoch)
        applicable = [
            item for item in self._configuration_history
            if item.effective_epoch <= policy_epoch
        ]
        if not applicable:
            return None
        return max(applicable, key=lambda item: item.effective_epoch)

    def clone(self) -> "ControlClient":
        """Copy authenticated policy and freshness state transactionally."""
        candidate = ControlClient(
            device_id=self._device_id,
            session_id=self._session_id,
            authentication_key=self._authentication_key,
            initial_sequence=self._last_sequence,
            policy_epoch_origin=self._policy_epoch_origin,
        )
        candidate._configuration = self._configuration
        candidate._configuration_history = list(self._configuration_history)
        return candidate

    def rekey_configuration_history(
        self,
        new_authentication_key: bytes,
        *,
        current_epoch: int,
    ) -> "ControlClient":
        """Return a new client with retained policies re-signed under a new root.

        The original client is not modified. Configuration values, sequence
        numbers, issue epochs, activation epochs, and the last accepted
        configuration sequence are preserved.
        """
        _uint64("current_epoch", current_epoch)
        candidate = ControlClient(
            device_id=self._device_id,
            session_id=self._session_id,
            authentication_key=new_authentication_key,
            policy_epoch_origin=self._policy_epoch_origin,
        )

        for old in sorted(
            self._configuration_history,
            key=lambda item: item.sequence,
        ):
            values = {
                "device_id": old.device_id,
                "session_id": old.session_id,
                "sequence": old.sequence,
                "whitening_probability": old.whitening_probability,
                "max_recovery_depth": old.max_recovery_depth,
                "operating_mode": old.operating_mode,
                "key_update_interval_steps": old.key_update_interval_steps,
                "transmission_frequency_packets_per_second": (
                    old.transmission_frequency_packets_per_second
                ),
                "issued_epoch": old.issued_epoch,
                "effective_epoch": old.effective_epoch,
            }

            migrated = ControllerConfiguration(
                **values,
                authenticator=configuration_tag(
                    candidate._configuration_key,
                    **values,
                ),
            )

            candidate.apply_configuration(
                migrated,
                current_epoch=old.issued_epoch,
                allow_historical=True,
            )

        candidate._last_sequence = self._last_sequence
        candidate._configuration = candidate.configuration_for_epoch(
            current_epoch
        )
        return candidate

    def restore_history(
        self,
        configurations: tuple[ControllerConfiguration, ...],
        *,
        current_epoch: int,
    ) -> None:
        """Restore previously authenticated policies without activating one."""
        if not isinstance(configurations, tuple):
            raise TypeError("configurations must be a tuple")
        _uint64("current_epoch", current_epoch)

        candidate = ControlClient(
            device_id=self._device_id,
            session_id=self._session_id,
            authentication_key=self._authentication_key,
            policy_epoch_origin=self._policy_epoch_origin,
        )

        for configuration in sorted(
            configurations, key=lambda item: item.sequence
        ):
            candidate.apply_configuration(
                configuration,
                current_epoch=current_epoch,
                allow_historical=True,
            )

        if candidate.last_sequence > self._last_sequence:
            raise ValueError("restored configuration sequence exceeds checkpoint")

        self._configuration_history = list(
            candidate.configuration_history
        )
        self._configuration = None

    @property
    def last_sequence(self) -> int:
        return self._last_sequence

    def make_runtime_report(
        self,
        *,
        epoch: int,
        energy: float,
        lambda_off: float,
        sigma: str,
        sequence: int,
    ) -> RuntimeReport:
        _uint64("epoch", epoch)
        _uint64("sequence", sequence)
        for name, value in (("energy", energy), ("lambda_off", lambda_off)):
            _finite_number(name, value)

        if not 0.0 <= energy <= 1.0:
            raise ValueError("energy must be in [0, 1]")
        if not 0.5 <= lambda_off <= 5.0:
            raise ValueError("lambda_off must be in [0.5, 5.0] packets/s")
        if not isinstance(sigma, str) or sigma not in (
            "Synchronized", "Degraded", "Unsynchronized"
        ):
            raise ValueError("invalid synchronization state")

        report_values = {
            "device_id": self._device_id,
            "session_id": self._session_id,
            "epoch": epoch,
            "energy": float(energy),
            "lambda_off": float(lambda_off),
            "sigma": sigma,
            "sequence": sequence,
        }

        authenticator = runtime_report_tag(
            self._runtime_report_key,
            **report_values
        )

        return RuntimeReport(
            **report_values,
            authenticator=authenticator,
        )

    def apply_configuration(
        self,
        configuration: ControllerConfiguration,
        *,
        current_epoch: int,
        allow_historical: bool = False,
    ) -> None:
        """Authenticate and retain a policy with its activation epoch."""
        if not isinstance(configuration, ControllerConfiguration):
            raise TypeError("configuration must be a ControllerConfiguration")
        _uint64("current_epoch", current_epoch)

        if configuration.device_id != self._device_id:
            raise ValueError("configuration device mismatch")
        if configuration.session_id != self._session_id:
            raise ValueError("configuration session mismatch")
        if configuration.sequence <= self._last_sequence:
            raise ValueError("configuration sequence is stale")
        if configuration.issued_epoch > current_epoch and not allow_historical:
            raise ValueError("configuration is issued for a future epoch")
        _uint64("effective_epoch", configuration.effective_epoch)
        if not allow_historical and configuration.effective_epoch <= current_epoch:
            raise ValueError("configuration activation epoch has already passed")
        if configuration.effective_epoch <= configuration.issued_epoch:
            raise ValueError("effective_epoch must be later than issued_epoch")

        expected = configuration_tag(
            self._configuration_key,
            device_id=configuration.device_id,
            session_id=configuration.session_id,
            sequence=configuration.sequence,
            whitening_probability=configuration.whitening_probability,
            max_recovery_depth=configuration.max_recovery_depth,
            operating_mode=configuration.operating_mode,
            key_update_interval_steps=configuration.key_update_interval_steps,
            transmission_frequency_packets_per_second=(
                configuration.transmission_frequency_packets_per_second
            ),
            issued_epoch=configuration.issued_epoch,
            effective_epoch=configuration.effective_epoch,
        )

        if not isinstance(configuration.authenticator, bytes) or not hmac.compare_digest(
            expected, configuration.authenticator
        ):
            raise ValueError("configuration authentication failed")

        # Reject conflicting activation epochs before committing any state.
        for existing in self._configuration_history:
            if existing.effective_epoch == configuration.effective_epoch:
                raise ValueError("conflicting configuration activation epoch")

        # Commit only after identity, freshness, bounds, and HMAC checks.
        self._configuration_history.append(configuration)
        self._configuration_history.sort(key=lambda item: item.effective_epoch)
        self._configuration = configuration
        self._last_sequence = configuration.sequence
