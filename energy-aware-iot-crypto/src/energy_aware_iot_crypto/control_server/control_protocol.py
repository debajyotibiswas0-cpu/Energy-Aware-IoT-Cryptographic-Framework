"""Server-side controller configuration and runtime-report validation."""

from __future__ import annotations

import hmac
import math
from dataclasses import dataclass
from threading import RLock
from typing import Dict, Optional

from energy_aware_iot_crypto.controller.policy import EnergyAwareControllerPolicy
from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys
from energy_aware_iot_crypto.control_server.recovery_manager import ServerRecoveryManager
from energy_aware_iot_crypto.control_server.rekey_manager import ServerRekeyManager
from energy_aware_iot_crypto.device.control_client import (
    ControllerConfiguration,
    RuntimeReport,
    configuration_tag,
    runtime_report_tag,
)


@dataclass(frozen=True)
class DeviceRecord:
    device_id: str
    session_id: str
    runtime_report_key: bytes
    configuration_key: bytes
    recovery_request_key: bytes
    master_rekey_key: Optional[bytes] = None
    session_binding: Optional[bytes] = None
    last_report_sequence: int = -1
    last_configuration_sequence: int = 0
    last_report_epoch: int = 0
    receiver_committed_epoch: int = 0
    latest_report: Optional[RuntimeReport] = None


class ControlProtocol:
    """Create authenticated configurations and validate device reports."""

    def __init__(self, configuration=None, counter_store=None) -> None:
        self._devices: Dict[str, DeviceRecord] = {}
        self.counter_store = counter_store
        self._state_lock = RLock()
        self.recovery_manager = ServerRecoveryManager(
            persistent_store=counter_store
        )
        self.rekey_manager = ServerRekeyManager()
        self._recovery_registered_devices = set()
        self._policy = EnergyAwareControllerPolicy(
            configuration=configuration
        )

    def register_device(
        self,
        *,
        device_id: str,
        session_id: str,
        authentication_key: bytes,
        shared_secret: Optional[bytes] = None,
        transcript_hash: Optional[bytes] = None,
        master_rekey_key: Optional[bytes] = None,
        initial_epoch: int = 0,
        initial_receiver_epoch: Optional[int] = None,
        initial_configuration_sequence: int = 0,
    ) -> None:
        with self._state_lock:
            if not isinstance(device_id, str) or not device_id:
                raise ValueError("device_id must be non-empty")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("session_id must be non-empty")
            if not isinstance(authentication_key, bytes) or len(authentication_key) < 16:
                raise ValueError("authentication_key must contain at least 16 bytes")
            if device_id in self._devices:
                raise ValueError("device is already registered")

            if (shared_secret is None) != (transcript_hash is None):
                raise ValueError(
                    "shared_secret and transcript_hash must be supplied together"
                )

            if master_rekey_key is not None and (
                not isinstance(master_rekey_key, bytes)
                or len(master_rekey_key) != 32
            ):
                raise ValueError(
                    "master_rekey_key must be exactly 32 bytes"
                )

            receiver_epoch = (
                initial_epoch
                if initial_receiver_epoch is None
                else initial_receiver_epoch
            )
            if (
                not isinstance(receiver_epoch, int)
                or isinstance(receiver_epoch, bool)
                or not 0 <= receiver_epoch < (1 << 64)
            ):
                raise ValueError(
                    "initial_receiver_epoch must resolve to a uint64"
                )

            if shared_secret is not None:
                if not isinstance(shared_secret, bytes) or len(shared_secret) < 16:
                    raise ValueError("shared_secret must contain at least 16 bytes")
                if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
                    raise ValueError("transcript_hash must contain exactly 32 bytes")
                if (
                    not isinstance(initial_epoch, int)
                    or isinstance(initial_epoch, bool)
                    or not 0 <= initial_epoch < (1 << 64)
                ):
                    raise ValueError("initial_epoch must be a uint64")

                self.rekey_manager.register_device(
                    device_id=device_id,
                    session_id=session_id,
                    authentication_key=authentication_key,
                    bootstrap_seed=shared_secret,
                    transcript_hash=transcript_hash,
                    initial_epoch=initial_epoch,
                )

            if (
                not isinstance(initial_configuration_sequence, int)
                or isinstance(initial_configuration_sequence, bool)
                or not 0 <= initial_configuration_sequence < (1 << 64)
            ):
                raise ValueError(
                    "initial_configuration_sequence must be a uint64"
                )

            control_keys = derive_control_keys(
                authentication_key,
                device_id=device_id,
                session_id=session_id,
            )
            last_report_sequence = -1
            last_report_epoch = 0

            if self.counter_store is not None:
                (
                    last_report_sequence,
                    last_report_epoch,
                ) = self.counter_store.get_runtime_report_freshness(
                    device_id,
                    session_id,
                )

            self._devices[device_id] = DeviceRecord(
                device_id=device_id,
                session_id=session_id,
                runtime_report_key=control_keys["runtime_report_key"],
                configuration_key=control_keys["configuration_key"],
                recovery_request_key=control_keys["recovery_request_key"],
                master_rekey_key=master_rekey_key,
                session_binding=transcript_hash,
                last_report_sequence=last_report_sequence,
                last_report_epoch=last_report_epoch,
                last_configuration_sequence=initial_configuration_sequence,
                receiver_committed_epoch=receiver_epoch,
            )

    def validate_runtime_report(self, report: RuntimeReport) -> None:
        """Validate report identity, values, epoch, and sequence freshness."""
        with self._state_lock:
            if not isinstance(report, RuntimeReport):
                raise TypeError("report must be a RuntimeReport")

            record = self._devices.get(report.device_id)
            if record is None:
                raise ValueError("unregistered device")
            if report.device_id != record.device_id:
                raise ValueError("device identity mismatch")
            if report.session_id != record.session_id:
                raise ValueError("runtime report session mismatch")

            for name, value in (
                ("energy", report.energy),
                ("lambda_off", report.lambda_off),
            ):
                if (
                    not isinstance(value, (int, float))
                    or isinstance(value, bool)
                    or not math.isfinite(value)
                ):
                    raise ValueError("{} must be finite and numeric".format(name))

            if not 0.0 <= report.energy <= 1.0:
                raise ValueError("energy must be in [0, 1]")
            if not 0.5 <= report.lambda_off <= 5.0:
                raise ValueError("lambda_off must be in [0.5, 5.0] packets/s")
            if not isinstance(report.sigma, str) or report.sigma not in (
                "Synchronized", "Degraded", "Unsynchronized"
            ):
                raise ValueError("invalid synchronization state")

            if (
                not isinstance(report.sequence, int)
                or isinstance(report.sequence, bool)
                or not 0 <= report.sequence < (1 << 64)
            ):
                raise ValueError("invalid report sequence")
            if (
                not isinstance(report.epoch, int)
                or isinstance(report.epoch, bool)
                or not 0 <= report.epoch < (1 << 64)
            ):
                raise ValueError("invalid report epoch")
            if report.sequence <= record.last_report_sequence:
                raise ValueError("stale runtime report")
            if report.epoch < record.last_report_epoch:
                raise ValueError("runtime report epoch moved backwards")

            expected_tag = runtime_report_tag(
                record.runtime_report_key,
                device_id=report.device_id,
                session_id=report.session_id,
                epoch=report.epoch,
                energy=report.energy,
                lambda_off=report.lambda_off,
                sigma=report.sigma,
                sequence=report.sequence,
            )

            if (
                not isinstance(report.authenticator, bytes)
                or not hmac.compare_digest(expected_tag, report.authenticator)
            ):
                raise ValueError("runtime report authentication failed")

            # Commit durable freshness before publishing accepted state.
            if self.counter_store is not None:
                self.counter_store.accept_runtime_report_freshness(
                    device_id=report.device_id,
                    session_id=report.session_id,
                    sequence=report.sequence,
                    epoch=report.epoch,
                )

            # Update freshness state only after successful authentication.
            self._devices[report.device_id] = DeviceRecord(
                device_id=record.device_id,
                session_id=record.session_id,
                runtime_report_key=record.runtime_report_key,
                configuration_key=record.configuration_key,
                recovery_request_key=record.recovery_request_key,
                master_rekey_key=record.master_rekey_key,
                session_binding=record.session_binding,
                last_report_sequence=report.sequence,
                last_configuration_sequence=record.last_configuration_sequence,
                last_report_epoch=report.epoch,
                receiver_committed_epoch=record.receiver_committed_epoch,
                latest_report=report,
            )

    def restore_recovery_registration(
        self,
        *,
        device_id: str,
        policy_history: tuple,
    ) -> None:
        """Restore server recovery state from the durable authenticated policy history."""
        with self._state_lock:
            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("unregistered device")
            if device_id in self._recovery_registered_devices:
                raise ValueError("recovery device is already registered")
            if self.counter_store is None:
                raise RuntimeError(
                    "persistent store is required to restore recovery registration"
                )
            if not isinstance(policy_history, tuple) or not policy_history:
                raise ValueError("authenticated policy history is required")

            expected_history = tuple(
                (item.effective_epoch, item.max_recovery_depth)
                for item in sorted(
                    policy_history,
                    key=lambda item: item.effective_epoch,
                )
            )
            durable_history = self.counter_store.get_recovery_policy_history(
                record.device_id,
                record.session_id,
            )

            if durable_history != expected_history:
                raise RuntimeError(
                    "durable server recovery policy history disagrees "
                    "with authenticated endpoint configuration history"
                )

            latest_effective_epoch, latest_depth = durable_history[-1]

            self.recovery_manager.register_device_with_recovery_key(
                device_id=record.device_id,
                session_id=record.session_id,
                recovery_request_key=record.recovery_request_key,
                max_recovery_depth=latest_depth,
                committed_epoch=record.receiver_committed_epoch,
                effective_epoch=latest_effective_epoch,
            )
            self._recovery_registered_devices.add(device_id)

    def create_configuration(
        self,
        *,
        device_id: str,
        sequence: int,
        whitening_probability: float,
        max_recovery_depth: int,
        operating_mode: str,
        key_update_interval_steps: int,
        transmission_frequency_packets_per_second: int,
        issued_epoch: int,
        effective_epoch: int,
    ) -> ControllerConfiguration:
        """Create a configuration authenticated with the registered device key."""
        with self._state_lock:
            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("unregistered device")

            if (
                not isinstance(sequence, int)
                or isinstance(sequence, bool)
                or sequence <= record.last_configuration_sequence
            ):
                raise ValueError("configuration sequence must increase")

            tag = configuration_tag(
                record.configuration_key,
                device_id=record.device_id,
                session_id=record.session_id,
                sequence=sequence,
                whitening_probability=whitening_probability,
                max_recovery_depth=max_recovery_depth,
                operating_mode=operating_mode,
                key_update_interval_steps=key_update_interval_steps,
                transmission_frequency_packets_per_second=(
                    transmission_frequency_packets_per_second
                ),
                issued_epoch=issued_epoch,
                effective_epoch=effective_epoch,
            )

            configuration = ControllerConfiguration(
                device_id=record.device_id,
                session_id=record.session_id,
                sequence=sequence,
                whitening_probability=whitening_probability,
                max_recovery_depth=max_recovery_depth,
                operating_mode=operating_mode,
                key_update_interval_steps=key_update_interval_steps,
                transmission_frequency_packets_per_second=(
                    transmission_frequency_packets_per_second
                ),
                issued_epoch=issued_epoch,
                effective_epoch=effective_epoch,
                authenticator=tag,
            )

            if device_id not in self._recovery_registered_devices:
                self.recovery_manager.register_device_with_recovery_key(
                    device_id=record.device_id,
                    session_id=record.session_id,
                    recovery_request_key=record.recovery_request_key,
                    max_recovery_depth=max_recovery_depth,
                    committed_epoch=record.receiver_committed_epoch,
                    effective_epoch=effective_epoch,
                )
                self._recovery_registered_devices.add(device_id)
            else:
                self.recovery_manager.update_recovery_limit(
                    device_id=record.device_id,
                    session_id=record.session_id,
                    max_recovery_depth=max_recovery_depth,
                    effective_epoch=effective_epoch,
                )

            self._devices[device_id] = DeviceRecord(
                device_id=record.device_id,
                session_id=record.session_id,
                runtime_report_key=record.runtime_report_key,
                configuration_key=record.configuration_key,
                recovery_request_key=record.recovery_request_key,
                master_rekey_key=record.master_rekey_key,
                session_binding=record.session_binding,
                last_report_sequence=record.last_report_sequence,
                last_configuration_sequence=sequence,
                last_report_epoch=record.last_report_epoch,
                receiver_committed_epoch=record.receiver_committed_epoch,
                latest_report=record.latest_report,
            )
            return configuration


    def create_configuration_from_latest_report(
        self, *, device_id: str, sequence: int, issued_epoch: int,
        effective_epoch: int
    ) -> ControllerConfiguration:
        """Select and authenticate policy from the latest verified device report."""
        with self._state_lock:
            record = self._devices.get(device_id)
            if record is None:
                raise ValueError("unregistered device")
            if record.latest_report is None:
                raise ValueError("no authenticated runtime report available")

            decision = self._policy.select(record.latest_report)
            return self.create_configuration(
                device_id=device_id,
                sequence=sequence,
                whitening_probability=decision.whitening_probability,
                max_recovery_depth=decision.max_recovery_depth,
                operating_mode=decision.mode,
                key_update_interval_steps=decision.key_update_interval_steps,
                transmission_frequency_packets_per_second=(
                    decision.transmission_frequency_packets_per_second
                ),
                issued_epoch=issued_epoch,
                effective_epoch=effective_epoch,
            )


    def create_partial_rekey_response(self, request):
        """Authenticate M_d3 and issue a journaled, replay-safe M_s3.

        The controller uses a separate persistent namespace because the
        simulation device and controller share one SQLite counter store.
        """
        import base64
        import json

        from energy_aware_iot_crypto.crypto.partial_rekey import (
            PartialRekeyRequest,
            PartialRekeyResponse,
            accept_partial_rekey_request,
            authenticate_partial_rekey_request,
        )

        if not isinstance(request, PartialRekeyRequest):
            raise TypeError("request must be a PartialRekeyRequest")

        def encode_bytes(value):
            return base64.b64encode(value).decode("ascii")

        def decode_bytes(value):
            return base64.b64decode(value.encode("ascii"), validate=True)

        def request_record(item):
            return {
                "device_id": item.device_id,
                "session_id": item.session_id,
                "device_counter": item.device_counter,
                "nonce": encode_bytes(item.nonce),
                "ciphertext": encode_bytes(item.ciphertext),
            }

        def response_record(item):
            return {
                "device_id": item.device_id,
                "session_id": item.session_id,
                "device_counter": item.device_counter,
                "controller_counter": item.controller_counter,
                "device_nonce": encode_bytes(item.device_nonce),
                "controller_nonce": encode_bytes(item.controller_nonce),
                "ciphertext": encode_bytes(item.ciphertext),
            }

        def restore_response(item):
            return PartialRekeyResponse(
                device_id=item["device_id"],
                session_id=item["session_id"],
                device_counter=item["device_counter"],
                controller_counter=item["controller_counter"],
                device_nonce=decode_bytes(item["device_nonce"]),
                controller_nonce=decode_bytes(item["controller_nonce"]),
                ciphertext=decode_bytes(item["ciphertext"]),
            )

        def canonical_json(value):
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")

        with self._state_lock:
            record = self._devices.get(request.device_id)
            if record is None:
                raise ValueError("unregistered device")
            if request.session_id != record.session_id:
                raise ValueError("partial-rekey session mismatch")
            if record.master_rekey_key is None:
                raise ValueError("device master rekey key is unavailable")
            if record.session_binding is None:
                raise ValueError("device session binding is unavailable")
            if self.counter_store is None:
                raise RuntimeError(
                    "persistent counter store is required for partial rekeying"
                )

            # Authenticate before accepting or allocating any controller counter.
            authenticate_partial_rekey_request(
                request=request,
                master_rekey_key=record.master_rekey_key,
                session_binding=record.session_binding,
                expected_device_id=record.device_id,
                expected_session_id=record.session_id,
            )

            namespace = "controller::" + record.device_id
            journal = self.counter_store.get_rekey_transaction(
                namespace,
                record.session_id,
            )

            incoming_record = request_record(request)
            incoming_payload = canonical_json(incoming_record)
            active = journal["active"]

            if active is not None:
                if not hmac.compare_digest(active["nonce"], request.nonce):
                    raise ValueError(
                        "another partial-rekey transaction is already active"
                    )

                if active["phase"] == "RESPONSE_ISSUED":
                    stored = json.loads(active["payload"].decode("utf-8"))
                    if stored.get("request") != incoming_record:
                        raise ValueError(
                            "active partial-rekey transaction does not match request"
                        )
                    return restore_response(stored["response"])

                if active["phase"] != "REQUEST_AUTHENTICATED":
                    raise ValueError(
                        "unsupported active partial-rekey journal phase"
                    )

                stored_request = json.loads(
                    active["payload"].decode("utf-8")
                )
                if stored_request != incoming_record:
                    raise ValueError(
                        "active partial-rekey transaction does not match request"
                    )

                controller_counter = active["counter"]

            else:
                controller_counter = (
                    self.counter_store
                    .accept_counter_allocate_and_begin_rekey_transaction(
                        namespace,
                        record.session_id,
                        received_device_counter=request.device_counter,
                        device_counter_name="partial_rekey_device",
                        controller_counter_name="partial_rekey_controller",
                        nonce=request.nonce,
                        phase="REQUEST_AUTHENTICATED",
                        payload=incoming_payload,
                    )
                )

            response = accept_partial_rekey_request(
                request=request,
                master_rekey_key=record.master_rekey_key,
                session_binding=record.session_binding,
                expected_device_id=record.device_id,
                expected_session_id=record.session_id,
                controller_counter=controller_counter,
            )

            journal_payload = canonical_json({
                "request": incoming_record,
                "response": response_record(response),
            })

            self.counter_store.update_rekey_transaction(
                namespace,
                record.session_id,
                expected_counter=controller_counter,
                expected_phase="REQUEST_AUTHENTICATED",
                new_phase="RESPONSE_ISSUED",
                payload=journal_payload,
            )

            return response


    def finalize_partial_rekey_transaction(self, *, request, response):
        """Clear the controller journal after the matching rekey commits.

        The stored request, response, nonce, and controller counter must
        all match. Persistent counter high-water marks are retained.
        """
        import base64
        import json

        from energy_aware_iot_crypto.crypto.partial_rekey import (
            PartialRekeyRequest,
            PartialRekeyResponse,
        )

        if not isinstance(request, PartialRekeyRequest):
            raise TypeError("request must be a PartialRekeyRequest")
        if not isinstance(response, PartialRekeyResponse):
            raise TypeError("response must be a PartialRekeyResponse")

        if (
            request.device_id != response.device_id
            or request.session_id != response.session_id
            or request.device_counter != response.device_counter
            or request.nonce != response.device_nonce
        ):
            raise ValueError("partial-rekey request/response identity mismatch")

        def encode_bytes(value):
            return base64.b64encode(value).decode("ascii")

        expected_request = {
            "device_id": request.device_id,
            "session_id": request.session_id,
            "device_counter": request.device_counter,
            "nonce": encode_bytes(request.nonce),
            "ciphertext": encode_bytes(request.ciphertext),
        }

        expected_response = {
            "device_id": response.device_id,
            "session_id": response.session_id,
            "device_counter": response.device_counter,
            "controller_counter": response.controller_counter,
            "device_nonce": encode_bytes(response.device_nonce),
            "controller_nonce": encode_bytes(response.controller_nonce),
            "ciphertext": encode_bytes(response.ciphertext),
        }

        with self._state_lock:
            record = self._devices.get(request.device_id)
            if record is None:
                raise ValueError("unregistered device")
            if record.session_id != request.session_id:
                raise ValueError("partial-rekey session mismatch")
            if self.counter_store is None:
                raise RuntimeError("persistent counter store is unavailable")

            namespace = "controller::" + request.device_id
            journal = self.counter_store.get_rekey_transaction(
                namespace,
                request.session_id,
            )
            active = journal["active"]

            if active is None:
                raise ValueError("no active controller partial-rekey transaction")

            if (
                active["phase"] != "RESPONSE_ISSUED"
                or active["counter"] != response.controller_counter
                or active["nonce"] != request.nonce
            ):
                raise ValueError("controller partial-rekey journal identity mismatch")

            try:
                stored = json.loads(active["payload"].decode("utf-8"))
            except Exception as exc:
                raise ValueError("controller partial-rekey journal is invalid") from exc

            if (
                stored.get("request") != expected_request
                or stored.get("response") != expected_response
            ):
                raise ValueError("controller journal does not match completed transaction")

            self.counter_store.clear_rekey_transaction(
                namespace,
                request.session_id,
                expected_counter=response.controller_counter,
                expected_phase="RESPONSE_ISSUED",
            )

