"""Integrated fleet simulation with IV-A authenticated bootstrap."""

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Dict, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from energy_aware_iot_crypto.control_server.control_protocol import ControlProtocol
from energy_aware_iot_crypto.controller.policy import PolicyDecision
from energy_aware_iot_crypto.crypto.session_resumption import (
    resume_or_establish_bootstrap_session,
)
from energy_aware_iot_crypto.device.checkpoint_store import CheckpointVersionStore
from energy_aware_iot_crypto.device.control_client import ControlClient
from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.network.receiver import IoTReceiver
from energy_aware_iot_crypto.network.transport import ReliablePacketTransport
from energy_aware_iot_crypto.simulation.energy_accounting import (
    DeviceEnergyStepResult,
    FleetEnergyAccountant,
)
from energy_aware_iot_crypto.simulation.fleet import DeviceFleetScheduler
from energy_aware_iot_crypto.simulation.scheduler import SimulationStepResult
from energy_aware_iot_crypto.simulation.configuration import SimulationConfiguration


@dataclass(frozen=True)
class DeviceTransportStepMetrics:
    """Observed data-channel and authenticated ACK outcomes for one device."""

    data_transmissions: int
    data_receipts: int
    acknowledged_packets: int
    ack_transmissions: int
    data_drops: int
    ack_drops: int
    retransmissions: int
    duplicate_suppressions: int
    recovery_attempts: int = 0
    recovery_work: int = 0
    failure_reason: str = None
    ack_recovery_attempts: int = 0
    data_decryption_attempts: int = 0
    ack_receipts: int = 0
    ack_decryption_attempts: int = 0
    recovery_successes: int = 0
    recovery_failures: int = 0


@dataclass(frozen=True)
class FleetSimulationStepResult:
    step: int
    traffic: Mapping[str, SimulationStepResult]
    energy: Mapping[str, DeviceEnergyStepResult]
    configurations: Mapping[str, object]
    transport_metrics: Mapping[str, DeviceTransportStepMetrics]
    partial_rekey_events: Mapping[str, int]
    key_update_events: Mapping[str, bool]


def derive_session_authentication_key(seed_i: bytes, session_binding: bytes) -> bytes:
    """Derive a session-specific control authentication key."""
    if len(seed_i) != 32 or len(session_binding) != 32:
        raise ValueError("invalid bootstrap seed or session binding")

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_binding,
        info=b"EA-IOT-v1/CONTROL-AUTHENTICATION",
    ).derive(seed_i)


def derive_simulation_master_key(device_id: str) -> bytes:
    """Deterministic simulation-only device provisioning credential.

    This is NOT a production key-provisioning mechanism.
    """
    if not isinstance(device_id, str) or not device_id:
        raise ValueError("device_id must be non-empty")

    return hashlib.sha256(
        b"EA-IOT-SIMULATION-PROVISIONING-ROOT-v1/"
        + device_id.encode("utf-8")
    ).digest()


class FleetSimulationEngine:
    """Coordinate bootstrapped devices, receivers, transport, energy and control."""

    def __init__(
        self,
        *,
        offered_loads: Mapping[str, float],
        seed: int,
        packet_loss_probability: float,
        payload_bytes: int,
        controller_interval_steps: int = 10,
        maximum_retransmissions_per_packet: int = None,
        maximum_ack_recovery_attempts: int = None,
        initial_energy: float = 1.0,
        energy_model=None,
        ack_loss_probability: float = 0.0,
        configuration=None,
        counter_store=None,
        session_namespace=None,
        state_lost_session_namespace=None,
    ):
        if session_namespace is not None:
            if not isinstance(session_namespace, str) or not session_namespace:
                raise ValueError(
                    "session_namespace must be a non-empty string or None"
                )

        if state_lost_session_namespace is not None:
            if (
                not isinstance(state_lost_session_namespace, str)
                or not state_lost_session_namespace
            ):
                raise ValueError(
                    "state_lost_session_namespace must be a non-empty "
                    "string or None; use '__default__' for the default session"
                )
            if session_namespace is None:
                raise ValueError(
                    "a fresh session_namespace is required after DRBG state loss"
                )
            if (
                state_lost_session_namespace != "__default__"
                and session_namespace == state_lost_session_namespace
            ):
                raise ValueError(
                    "new session namespace must differ from invalidated namespace"
                )
            if session_namespace == "__default__":
                raise ValueError(
                    "'__default__' is reserved for the old default session"
                )

        if not offered_loads:
            raise ValueError("at least one device is required")

        if configuration is None:
            simulation_configuration = SimulationConfiguration()
        elif not isinstance(configuration, SimulationConfiguration):
            raise TypeError(
                "configuration must be a SimulationConfiguration"
            )
        else:
            simulation_configuration = configuration

        self.configuration = simulation_configuration

        if maximum_retransmissions_per_packet is None:
            maximum_retransmissions_per_packet = (
                simulation_configuration.maximum_retransmissions
            )

        if maximum_ack_recovery_attempts is None:
            maximum_ack_recovery_attempts = (
                simulation_configuration.maximum_ack_recovery_attempts
            )

        if (
            not isinstance(controller_interval_steps, int)
            or isinstance(controller_interval_steps, bool)
            or controller_interval_steps <= 0
        ):
            raise ValueError("controller interval must be a positive integer")

        if (
            not isinstance(payload_bytes, int)
            or isinstance(payload_bytes, bool)
            or payload_bytes <= 0
        ):
            raise ValueError("payload_bytes must be a positive integer")

        self.device_ids = tuple(sorted(offered_loads))
        self.controller_interval_steps = controller_interval_steps
        self.payload_bytes = payload_bytes

        # IV-G: independent per-device budgets, replenished at each
        # controller interval.
        self.maximum_recovery_attempts = (
            simulation_configuration.maximum_recovery_attempts
        )
        self.maximum_partial_rekeys_per_interval = (
            simulation_configuration.maximum_partial_rekeys_per_control_interval
        )
        self._budget_interval_index = {}
        self._recovery_attempts_in_interval = {}
        self._recovery_work_in_interval = {}
        self._maximum_recovery_work_in_interval = {}
        self._partial_rekeys_in_interval = {}

        for device_id in self.device_ids:
            self._budget_interval_index[device_id] = 0
            self._recovery_attempts_in_interval[device_id] = 0
            self._recovery_work_in_interval[device_id] = 0
            self._maximum_recovery_work_in_interval[device_id] = None
            self._partial_rekeys_in_interval[device_id] = 0

        # A caller may share one store across Monte Carlo trials.
        # The default path is persistent across engine instances.
        if counter_store is None:
            project_root = simulation_configuration.path.resolve().parents[1]
            database_path = (
                project_root / "state" / "bootstrap_counters.sqlite3"
            )
            counter_store = CheckpointVersionStore(str(database_path))

        self.counter_store = counter_store

        self.server = ControlProtocol(
            configuration=simulation_configuration,
            counter_store=self.counter_store,
        )

        self.clients: Dict[str, ControlClient] = {}
        self.devices: Dict[str, IoTDevice] = {}
        self.receivers: Dict[str, IoTReceiver] = {}
        self.transports: Dict[str, ReliablePacketTransport] = {}

        self.bootstrap_sessions = {}
        self.session_authentication_keys = {}

        self.report_sequences = {}
        self.configuration_sequences = {}
        self.configuration_effective_epochs = {}
        self.simulation_epochs = {}

        policies = {}

        control_center_id = simulation_configuration.identities[
            "control_center_id"
        ]

        if state_lost_session_namespace is not None:
            if state_lost_session_namespace == "__default__":
                old_session_ids = {
                    device_id: "simulation-session-{}".format(device_id)
                    for device_id in self.device_ids
                }
            else:
                old_session_ids = {
                    device_id: "simulation-session-{}-{}".format(
                        device_id, state_lost_session_namespace
                    )
                    for device_id in self.device_ids
                }

            new_session_ids = {
                device_id: "simulation-session-{}-{}".format(
                    device_id, session_namespace
                )
                for device_id in self.device_ids
            }

            self.counter_store.invalidate_sessions(
                tuple(
                    (device_id, old_session_ids[device_id])
                    for device_id in self.device_ids
                ),
                "explicit_drbg_state_loss",
                new_sessions=tuple(
                    (device_id, new_session_ids[device_id])
                    for device_id in self.device_ids
                ),
            )

        for index, device_id in enumerate(self.device_ids):
            if session_namespace is None:
                session_id = "simulation-session-{}".format(device_id)
            else:
                session_id = "simulation-session-{}-{}".format(
                    device_id, session_namespace
                )

            # -------------------------------------------------------
            # IV-A: deterministic simulation provisioning
            # -------------------------------------------------------
            master_key = derive_simulation_master_key(device_id)

            # Distinguish a genuinely new bootstrap session from a restart.
            # A persisted bootstrap session must never silently recreate a
            # missing endpoint checkpoint at epoch zero.
            bootstrap_was_persisted = (
                self.counter_store.get_bootstrap_session(
                    device_id, session_id
                ) is not None
            )

            bootstrap = resume_or_establish_bootstrap_session(
                store=self.counter_store,
                device_id=device_id,
                controller_id=control_center_id,
                session_id=session_id,
                master_key=master_key,
                counter_store=self.counter_store,
            )

            device_checkpoint = self.counter_store.get_checkpoint(
                device_id, session_id
            )
            receiver_checkpoint = self.counter_store.get_checkpoint(
                "receiver::" + device_id, session_id
            )

            if (device_checkpoint is None) != (receiver_checkpoint is None):
                raise RuntimeError(
                    "only one endpoint checkpoint exists for {}; "
                    "refusing unsafe session restoration".format(device_id)
                )

            if bootstrap_was_persisted and (
                device_checkpoint is None or receiver_checkpoint is None
            ):
                raise RuntimeError(
                    "persisted bootstrap session has no complete pair of "
                    "endpoint checkpoints for {}; refusing epoch-zero "
                    "reinitialization".format(device_id)
                )

            self.bootstrap_sessions[device_id] = bootstrap

            # Keep the three bootstrap outputs distinct:
            # Z = X25519 shared secret
            # Seed_i = bootstrap seed
            # T_sess = session binding derived from the transcript hash
            shared_secret_z = bootstrap.shared_secret_z
            seed_i = bootstrap.seed_i
            session_binding = bootstrap.session_binding

            authentication_key = derive_session_authentication_key(
                seed_i,
                session_binding,
            )

            self.session_authentication_keys[device_id] = authentication_key

            # -------------------------------------------------------
            # Device and receiver use the same bootstrap outputs.
            # -------------------------------------------------------
            device = IoTDevice(
                device_id=device_id,
                session_id=session_id,
                shared_secret=seed_i,
                shared_secret_z=shared_secret_z,
                authentication_key=authentication_key,
                transcript_hash=session_binding,
                master_rekey_key=bootstrap.master_rekey_key,
                control_center_id=control_center_id,
                checkpoint_store=self.counter_store,
                counter_store=self.counter_store,
                whitening_decision_truncation_bits=(
                    simulation_configuration.whitening_decision_truncation_bits
                ),
                whitening_half_probability_threshold=(
                    simulation_configuration.whitening_half_probability_threshold
                ),
            )

            receiver = IoTReceiver(
                device_id=device_id,
                session_id=session_id,
                shared_secret=seed_i,
                shared_secret_z=shared_secret_z,
                authentication_key=authentication_key,
                transcript_hash=session_binding,
                master_rekey_key=bootstrap.master_rekey_key,
                control_center_id=control_center_id,
                server_recovery_manager=self.server.recovery_manager,
                checkpoint_store=self.counter_store,
                counter_store=self.counter_store,
                whitening_decision_truncation_bits=(
                    simulation_configuration.whitening_decision_truncation_bits
                ),
                whitening_half_probability_threshold=(
                    simulation_configuration.whitening_half_probability_threshold
                ),
            )

            device_configuration_sequence = device.configuration_sequence
            receiver_configuration_sequence = receiver.configuration_sequence

            if device_configuration_sequence != receiver_configuration_sequence:
                raise RuntimeError(
                    "device and receiver configuration sequences disagree "
                    "for {}".format(device_id)
                )

            device_policy_epoch_origin = device.policy_epoch_origin
            receiver_policy_epoch_origin = receiver.policy_epoch_origin

            if device_policy_epoch_origin != receiver_policy_epoch_origin:
                raise RuntimeError(
                    "device and receiver policy epoch origins disagree "
                    "for {}".format(device_id)
                )

            device_configuration_history = device.configuration_history
            receiver_configuration_history = receiver.configuration_history

            if device_configuration_history != receiver_configuration_history:
                raise RuntimeError(
                    "device and receiver authenticated configuration histories "
                    "disagree for {}".format(device_id)
                )

            if (
                len(device_configuration_history) != device_configuration_sequence
                or any(
                    item.sequence != index
                    for index, item in enumerate(
                        sorted(
                            device_configuration_history,
                            key=lambda item: item.sequence,
                        ),
                        start=1,
                    )
                )
            ):
                raise RuntimeError(
                    "restored configuration history is incomplete or "
                    "non-contiguous for {}".format(device_id)
                )

            if device_configuration_sequence >= (1 << 64) - 1:
                raise RuntimeError(
                    "configuration sequence space exhausted for {}".format(
                        device_id
                    )
                )

            next_configuration_sequence = device_configuration_sequence + 1

            client = ControlClient(
                device_id=device_id,
                session_id=session_id,
                authentication_key=authentication_key,
                initial_sequence=device_configuration_sequence,
                policy_epoch_origin=device_policy_epoch_origin,
            )
            client.restore_history(
                device_configuration_history,
                current_epoch=device.policy_epoch,
            )

            # A resumed session must retain the durable server recovery
            # epoch committed with the receiver checkpoint. Never recreate
            # a missing recovery-epoch record from endpoint state.
            if bootstrap_was_persisted:
                try:
                    durable_recovery_epoch = (
                        self.counter_store.get_recovery_epoch(
                            device_id, session_id
                        )
                    )
                except ValueError as exc:
                    raise RuntimeError(
                        "persisted session has no durable server recovery "
                        "epoch for {}; refusing unsafe restoration".format(
                            device_id
                        )
                    ) from exc

                if durable_recovery_epoch != receiver.current_epoch:
                    raise RuntimeError(
                        "durable server recovery epoch disagrees with "
                        "receiver checkpoint for {}: durable={}, receiver={}"
                        .format(
                            device_id,
                            durable_recovery_epoch,
                            receiver.current_epoch,
                        )
                    )

            self.server.register_device(
                device_id=device_id,
                session_id=session_id,
                authentication_key=authentication_key,
                shared_secret=seed_i,
                transcript_hash=session_binding,
                master_rekey_key=bootstrap.master_rekey_key,
                initial_epoch=device.current_epoch,
                initial_receiver_epoch=receiver.current_epoch,
                initial_configuration_sequence=device_configuration_sequence,
            )

            self.devices[device_id] = device
            self.receivers[device_id] = receiver
            self.clients[device_id] = client

            self.transports[device_id] = ReliablePacketTransport(
                data_loss_probability=packet_loss_probability,
                ack_loss_probability=ack_loss_probability,
                maximum_retransmissions=maximum_retransmissions_per_packet,
                maximum_ack_recovery_attempts=maximum_ack_recovery_attempts,
                seed=seed + 1000003 * (index + 1),
            )

            self.report_sequences[device_id] = 0
            self.configuration_sequences[device_id] = 0
            self.simulation_epochs[device_id] = 0

            report = device.make_runtime_report(
                energy=initial_energy,
                lambda_off=offered_loads[device_id],
                sigma=self._synchronization_state(device_id),
            )
            self.server.validate_runtime_report(report)

            if device_configuration_history:
                # A restart must reuse the authenticated policy timeline.
                # Do not issue a conflicting configuration at an existing
                # activation epoch.
                self.server.restore_recovery_registration(
                    device_id=device_id,
                    policy_history=device_configuration_history,
                )

                configuration = client.configuration_for_epoch(
                    device.current_epoch
                )

                if configuration is None:
                    configuration = client.configuration_for_epoch(
                        device.current_epoch + 1
                    )
                if configuration is None:
                    raise RuntimeError(
                        "no restored authenticated configuration is effective "
                        "for the next cryptographic epoch of {}".format(device_id)
                    )
            else:
                # Fresh device: issue the first authenticated configuration.
                configuration = self.server.create_configuration_from_latest_report(
                    device_id=device_id,
                    sequence=next_configuration_sequence,
                    issued_epoch=device.policy_epoch,
                    effective_epoch=device.policy_epoch + 1,
                )

                device.apply_configuration(configuration)
                receiver.apply_configuration(configuration)

                client.apply_configuration(
                    configuration,
                    current_epoch=device.policy_epoch,
                )

            self.report_sequences[device_id] = 1
            self.configuration_sequences[device_id] = (
                device_configuration_sequence
                if device_configuration_history
                else next_configuration_sequence
            )
            self.configuration_effective_epochs[device_id] = max(
                item.effective_epoch
                for item in device_configuration_history
            ) if device_configuration_history else configuration.effective_epoch

            policies[device_id] = self._policy_from_configuration(configuration)

        self.fleet = DeviceFleetScheduler(
            offered_loads=offered_loads,
            policies=policies,
            seed=seed,
            packet_loss_probability=packet_loss_probability,
            maximum_retransmissions_per_packet=(
                maximum_retransmissions_per_packet
            ),
            simulate_channel_loss=False,
        )

        self.energy = FleetEnergyAccountant(
            device_ids=self.device_ids,
            policies=policies,
            payload_bytes=payload_bytes,
            energy_model=energy_model,
            initial_energy=initial_energy,
            configuration=(
                simulation_configuration if energy_model is None else None
            ),
        )

        # Recover any interrupted paired partial-rekey transaction only
        # after both endpoints, the server, fleet scheduler and energy
        # accountant have been initialized.
        self._startup_partial_rekey_events = set()

        for device_id in self.device_ids:
            device = self.devices[device_id]
            device_journal = self.counter_store.get_rekey_transaction(
                device_id, device.session_id
            )
            controller_journal = self.counter_store.get_rekey_transaction(
                "controller::" + device_id, device.session_id
            )

            device_active = device_journal["active"]
            controller_active = controller_journal["active"]

            if device_active is None:
                if controller_active is not None:
                    raise RuntimeError(
                        "controller has an active partial-rekey journal "
                        "without a matching device journal; refusing startup"
                    )
                continue

            if device_active["phase"] != "REQUEST_CREATED":
                raise RuntimeError(
                    "unsupported device partial-rekey journal phase; "
                    "refusing unsafe startup recovery"
                )

            if controller_active is not None:
                if controller_active["phase"] not in (
                    "REQUEST_AUTHENTICATED",
                    "RESPONSE_ISSUED",
                ):
                    raise RuntimeError(
                        "unsupported controller partial-rekey journal phase; "
                        "refusing unsafe startup recovery"
                    )

                if controller_active["nonce"] != device_active["nonce"]:
                    raise RuntimeError(
                        "device/controller partial-rekey journal nonce mismatch"
                    )

            # _run_partial_rekey reconstructs the exact authenticated request,
            # resumes the server response if journaled, independently derives
            # both candidates and performs the existing atomic paired commit.
            self._run_partial_rekey(device_id)

            self._activate_effective_runtime_policy(
                device_id, step=0
            )

            self._startup_partial_rekey_events.add(device_id)

        self._last_step = 0

    @staticmethod
    def _policy_from_configuration(configuration) -> PolicyDecision:
        return PolicyDecision(
            mode=configuration.operating_mode,
            whitening_probability=configuration.whitening_probability,
            key_update_interval_steps=(
                configuration.key_update_interval_steps
            ),
            transmission_frequency_packets_per_second=(
                configuration.transmission_frequency_packets_per_second
            ),
            max_recovery_depth=configuration.max_recovery_depth,
        )

    def _make_payload(
        self,
        device_id: str,
        step: int,
        packet_index: int,
    ) -> bytes:
        """Create deterministic application bytes of the configured length."""
        material = "{}:{}:{}".format(
            device_id, step, packet_index
        ).encode("utf-8")

        block = hashlib.sha256(material).digest()
        repetitions = (self.payload_bytes + len(block) - 1) // len(block)
        return (block * repetitions)[:self.payload_bytes]

    def _synchronization_state(self, device_id: str) -> str:
        """Classify synchronization from the endpoint epoch relationship."""
        device = self.devices[device_id]
        receiver = self.receivers[device_id]

        device_epoch = device.current_epoch
        receiver_epoch = receiver.current_epoch
        gap = device_epoch - receiver_epoch

        if gap == 0:
            return "Synchronized"

        if gap < 0:
            return "Unsynchronized"

        # Use the authenticated policy effective at the device's
        # current cryptographic epoch, not merely the latest received policy.
        maximum_depth = receiver.recovery_depth_for_epoch(device_epoch)

        if maximum_depth <= 0:
            return "Unsynchronized"

        if gap <= maximum_depth:
            return "Degraded"

        return "Unsynchronized"

    def _run_authenticated_controller_update(self, device_id: str) -> object:
        """Report actual device state and apply the authenticated policy."""
        device = self.devices[device_id]
        receiver = self.receivers[device_id]

        energy = self.energy.residual_energy[device_id]
        epoch = device.policy_epoch

        report = device.make_runtime_report(
            energy=energy,
            lambda_off=self.fleet.offered_loads[device_id],
            sigma=self._synchronization_state(device_id),
        )

        self.report_sequences[device_id] += 1
        self.server.validate_runtime_report(report)

        # Do not accumulate configurations for future epochs.
        # Runtime reports are still authenticated every control interval.
        if self.configuration_effective_epochs[device_id] > epoch:
            return None

        self.configuration_sequences[device_id] += 1
        effective_epoch = epoch + 1

        configuration = self.server.create_configuration_from_latest_report(
            device_id=device_id,
            sequence=self.configuration_sequences[device_id],
            issued_epoch=epoch,
            effective_epoch=effective_epoch,
        )

        device.apply_configuration(configuration)
        receiver.apply_configuration(configuration)

        self.clients[device_id].apply_configuration(
            configuration,
            current_epoch=device.policy_epoch,
        )

        self.configuration_effective_epochs[device_id] = effective_epoch

        # Configuration is authenticated and retained, but its
        # runtime policy becomes active only at the effective epoch.
        return configuration


    def _activate_effective_runtime_policy(
        self, device_id: str, step: int
    ) -> None:
        """Reconcile runtime policy after an actual epoch transition."""
        device = self.devices[device_id]
        client = self.clients[device_id]

        # Preserve the common policy timeline after partial rekeying.
        origin = device.policy_epoch - device.current_epoch
        client.set_policy_epoch_origin(origin)

        configuration = client.configuration_for_epoch(
            device.current_epoch
        )

        if configuration is None and device.policy_epoch == 0:
            configuration = client.configuration_for_epoch(
                device.current_epoch + 1
            )

        if configuration is None:
            raise RuntimeError(
                "no authenticated runtime policy is effective for {}"
                .format(device_id)
            )

        policy = self._policy_from_configuration(configuration)

        self.fleet.update_policy(
            device_id,
            policy,
            effective_step=step,
        )

        self.energy.update_policy(device_id, policy)

    @staticmethod
    def _partial_rekey_journal_payloads(request, response):
        """Reconstruct the exact canonical payloads stored in both journals."""
        def encode(value):
            return base64.b64encode(value).decode("ascii")

        request_record = {
            "device_id": request.device_id,
            "session_id": request.session_id,
            "device_counter": request.device_counter,
            "nonce": encode(request.nonce),
            "ciphertext": encode(request.ciphertext),
        }

        response_record = {
            "device_id": response.device_id,
            "session_id": response.session_id,
            "device_counter": response.device_counter,
            "controller_counter": response.controller_counter,
            "device_nonce": encode(response.device_nonce),
            "controller_nonce": encode(response.controller_nonce),
            "ciphertext": encode(response.ciphertext),
        }

        def canonical_json(value):
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")

        return (
            canonical_json(request_record),
            canonical_json({
                "request": request_record,
                "response": response_record,
            }),
        )

    def _run_partial_rekey(self, device_id: str):
        """Execute one authenticated, coordinated IV-F partial rekey."""
        device = self.devices[device_id]
        receiver = self.receivers[device_id]

        with device.partial_rekey_transaction():
            with receiver._state_lock:
                with self.server.recovery_manager.synchronization_recovery_guard():
                    # The device may be ahead of the receiver when bounded recovery
                    # has failed. The receiver epoch is the server's last committed epoch.
                    device_epoch = device.current_epoch
                    receiver_epoch = receiver.current_epoch
                    if device_epoch < receiver_epoch:
                        raise RuntimeError(
                            "device epoch cannot be behind the receiver's committed epoch"
                        )

                    request = device.create_partial_rekey_request()
                    response = self.server.create_partial_rekey_response(request)

                    # Each endpoint independently authenticates M_s3 and derives Seed_i_new.
                    device_result = device.derive_partial_rekey_result(
                        response=response,
                        request=request,
                    )
                    receiver_result = receiver.derive_partial_rekey_result(
                        response=response,
                        request=request,
                    )

                    if (
                        device_result.device_counter != receiver_result.device_counter
                        or device_result.controller_counter != receiver_result.controller_counter
                        or device_result.device_nonce != receiver_result.device_nonce
                        or device_result.controller_nonce != receiver_result.controller_nonce
                        or not hmac.compare_digest(
                            device_result.new_seed,
                            receiver_result.new_seed,
                        )
                    ):
                        raise RuntimeError(
                            "device and receiver derived inconsistent partial-rekey results"
                        )

                    if (
                        request.device_counter != response.device_counter
                        or request.nonce != response.device_nonce
                        or response.device_counter != device_result.device_counter
                        or response.controller_counter != device_result.controller_counter
                    ):
                        raise RuntimeError("partial-rekey transaction metadata mismatch")

                    # Prepare both epoch-zero states without changing either endpoint.
                    device_candidate = device.prepare_partial_rekey_candidate(
                        device_result.new_seed
                    )
                    receiver_candidate = receiver.prepare_partial_rekey_candidate(
                        receiver_result.new_seed
                    )

                    # IV-F: preserve a common monotonic policy timeline
                    # when both cryptographic epochs reset to zero.
                    device_candidate_control = device_candidate["candidate_control"]
                    receiver_candidate_control = receiver_candidate["candidate_control"]

                    common_policy_origin = max(
                        device_candidate_control.policy_epoch_origin,
                        receiver_candidate_control.policy_epoch_origin,
                    )

                    device_candidate_control.set_policy_epoch_origin(
                        common_policy_origin
                    )
                    receiver_candidate_control.set_policy_epoch_origin(
                        common_policy_origin
                    )

                    device_candidate["new_policy_origin"] = (
                        common_policy_origin
                    )
                    receiver_candidate["new_policy_origin"] = (
                        common_policy_origin
                    )

                    device_state = device_candidate["candidate_state"]
                    receiver_state = receiver_candidate["candidate_state"]

                    if (
                        device_state.epoch != 0
                        or receiver_state.epoch != 0
                        or device_candidate["expected_current"].epoch != device_epoch
                        or receiver_candidate["expected_current"].epoch != receiver_epoch
                        or device_state.epoch != receiver_state.epoch
                        or not hmac.compare_digest(
                            device_state.session_key,
                            receiver_state.session_key,
                        )
                        or not hmac.compare_digest(
                            device_state.state_digest,
                            receiver_state.state_digest,
                        )
                    ):
                        raise RuntimeError(
                            "device and receiver candidate states do not match"
                        )

                    # Encode both authenticated candidate checkpoints before changing
                    # either endpoint or committing anything to persistent storage.
                    device_checkpoint = device.prepare_partial_rekey_checkpoint(
                        device_candidate
                    )
                    receiver_checkpoint = receiver.prepare_partial_rekey_checkpoint(
                        receiver_candidate
                    )

                    device_payload, controller_payload = (
                        self._partial_rekey_journal_payloads(request, response)
                    )

                    # One SQLite transaction writes both endpoint checkpoints and clears
                    # both active rekey journals. Counter high-water marks are retained.
                    device_version, receiver_version = (
                        self.counter_store.commit_paired_rekey_checkpoints(
                            device_id,
                            receiver._checkpoint_namespace,
                            "controller::" + device_id,
                            device.session_id,
                            device_expected_version=device_checkpoint["expected_version"],
                            receiver_expected_version=receiver_checkpoint["expected_version"],
                            device_counter=device_result.device_counter,
                            controller_counter=device_result.controller_counter,
                            device_nonce=device_result.device_nonce,
                            device_payload=device_checkpoint["payload"],
                            receiver_payload=receiver_checkpoint["payload"],
                            expected_device_payload=device_payload,
                            expected_controller_payload=controller_payload,
                            expected_recovery_epoch=receiver_epoch,
                        )
                    )

                    # The durable paired commit is now authoritative. Install the
                    # already-prepared states without issuing independent checkpoint writes.
                    try:
                        receiver.commit_partial_rekey_candidate(
                            receiver_candidate,
                            persist=False,
                            checkpoint_version=receiver_version,
                        )
                        device.commit_partial_rekey_candidate(
                            device_candidate,
                            persist=False,
                            checkpoint_version=device_version,
                        )

                        self.server.recovery_manager.record_partial_rekey_commit(
                            device_id=device_id,
                            session_id=device.session_id,
                            expected_current_epoch=receiver_epoch,
                            device_counter=device_result.device_counter,
                            controller_counter=device_result.controller_counter,
                            device_nonce=device_result.device_nonce,
                            candidate_valid=True,
                        )
                    except Exception as exc:
                        raise RuntimeError(
                            "paired partial-rekey checkpoints are durable, but in-memory "
                            "or server state installation failed; stop the simulation "
                            "and restart from the authenticated checkpoints"
                        ) from exc

                    self.simulation_epochs[device_id] = 0
                    return device_result

    def advance(self, step: int) -> FleetSimulationStepResult:
        """Advance durable traffic, protected transport and energy accounting."""
        if (
            not isinstance(step, int)
            or isinstance(step, bool)
            or step != self._last_step + 1
        ):
            raise ValueError("simulation steps must increase consecutively")

        # Replenish independent recovery and partial-rekey budgets at
        # the beginning of each controller interval.
        interval_index = (step - 1) // self.controller_interval_steps

        for device_id in self.device_ids:
            if (
                self._budget_interval_index[device_id] != interval_index
                or self._maximum_recovery_work_in_interval[device_id] is None
            ):
                self._budget_interval_index[device_id] = interval_index
                self._recovery_attempts_in_interval[device_id] = 0
                self._recovery_work_in_interval[device_id] = 0
                self._partial_rekeys_in_interval[device_id] = (
                    1 if device_id in self._startup_partial_rekey_events else 0
                )

                receiver = self.receivers[device_id]
                device = self.devices[device_id]
                interval_maximum_depth = (
                    receiver.maximum_recovery_depth_for_interval(
                        device.current_epoch
                    )
                )
                self._maximum_recovery_work_in_interval[device_id] = (
                    self.maximum_recovery_attempts * interval_maximum_depth
                )

        # The device checkpoint is authoritative. Reconcile the scheduler
        # mirror before it calculates this step's transmission quota.
        for device_id in self.device_ids:
            self.fleet.reconcile_queue_length(
                device_id,
                self.devices[device_id].application_queue_length,
            )

        scheduled_results = self.fleet.advance(step)
        traffic_results = {}
        transport_metrics = {}
        # A startup-resumed partial rekey is charged in this first
        # simulation step. Keep it pending until energy accounting succeeds.
        partial_rekey_events = {}
        key_update_events = {}
        whitening_events = {}

        for device_id, scheduled in scheduled_results.items():
            delivered = 0
            application_drops = 0
            newly_encrypted_packets = 0
            transmission_attempts = 0
            acknowledged_packets = 0
            ack_transmissions = 0
            ack_recovery_attempts = 0
            data_drops = 0
            ack_drops = 0
            retransmissions = 0
            duplicate_suppressions = 0
            data_receipts = 0
            data_decryption_attempts = 0
            ack_receipts = 0
            ack_decryption_attempts = 0
            recovery_attempts = 0
            recovery_work = 0
            recovery_successes = 0
            recovery_failures = 0

            device = self.devices[device_id]
            receiver = self.receivers[device_id]
            transport = self.transports[device_id]

            key_update_events[device_id] = False
            whitening_events[device_id] = False

            # Persist all newly arrived application payloads in one
            # durable FIFO checkpoint before packet protection or transport.
            arrival_payloads = [
                self._make_payload(
                    device_id,
                    step,
                    arrival_index,
                )
                for arrival_index in range(scheduled.arrivals)
            ]
            device.enqueue_application_payloads(arrival_payloads)

            self.fleet.reconcile_queue_length(
                device_id,
                device.application_queue_length,
            )

            partial_rekey_performed = False
            failure_reason = None

            # IV-F: resolve previously authenticated recovery failures
            # before any ordinary data or ACK-only transmission.
            if device.pending_rekey_reason is not None:
                if (
                    self._partial_rekeys_in_interval[device_id]
                    < self.maximum_partial_rekeys_per_interval
                ):
                    self._run_partial_rekey(device_id)
                    self._partial_rekeys_in_interval[device_id] += 1
                    partial_rekey_performed = True
                    self._activate_effective_runtime_policy(
                        device_id, step
                    )
                    self.fleet.complete_key_update(device_id, step)
                else:
                    failure_reason = "partial_rekey_budget_exhausted"

            transmission_quota = (
                0
                if (
                    partial_rekey_performed
                    or device.pending_rekey_reason is not None
                )
                else scheduled.transmitted
            )

            for _ in range(transmission_quota):
                payload = device.peek_application_payload()
                if payload is None:
                    break

                had_pending_packet = device.pending_packet is not None
                packet_sequence_before = device.packet_sequence

                remaining_recovery_attempts = max(
                    0,
                    self.maximum_recovery_attempts
                    - self._recovery_attempts_in_interval[device_id],
                )

                maximum_recovery_work = (
                    self._maximum_recovery_work_in_interval[device_id]
                )
                remaining_recovery_work = max(
                    0,
                    maximum_recovery_work
                    - self._recovery_work_in_interval[device_id],
                )

                result = transport.transmit(
                    device,
                    receiver,
                    payload,
                    remaining_recovery_attempts=remaining_recovery_attempts,
                    remaining_recovery_work=remaining_recovery_work,
                )

                if result.failure_reason is not None:
                    failure_reason = result.failure_reason

                if (
                    not had_pending_packet
                    and device.packet_sequence > packet_sequence_before
                ):
                    newly_encrypted_packets += 1

                self._recovery_attempts_in_interval[device_id] += (
                    result.recovery_attempts
                )
                self._recovery_work_in_interval[device_id] += (
                    result.recovery_work
                )
                recovery_attempts += result.recovery_attempts
                recovery_work += result.recovery_work
                recovery_successes += result.recovery_successes
                recovery_failures += result.recovery_failures
                data_receipts += result.data_receipts
                data_decryption_attempts += result.data_decryption_attempts
                ack_receipts += result.ack_receipts
                ack_decryption_attempts += result.ack_decryption_attempts

                transmission_attempts += result.data_transmissions
                ack_transmissions += result.ack_transmissions
                ack_recovery_attempts += result.ack_recovery_attempts
                data_drops += result.data_drops
                ack_drops += result.ack_drops
                retransmissions += result.retransmissions
                duplicate_suppressions += result.duplicate_suppressions

                if result.delivered:
                    delivered += 1

                if result.acknowledged:
                    acknowledged_packets += 1

                # A partial rekey invalidates the old ciphertext but retains
                # its application payload at the head of the durable FIFO.
                if result.failure_reason in {
                    "recovery_depth_exceeded",
                    "authenticated_recovery_candidate_failed",
                }:
                    device.defer_partial_rekey(result.failure_reason)

                    if (
                        self._partial_rekeys_in_interval[device_id]
                        < self.maximum_partial_rekeys_per_interval
                    ):
                        self._run_partial_rekey(device_id)
                        self._partial_rekeys_in_interval[device_id] += 1
                        partial_rekey_performed = True

                        self._activate_effective_runtime_policy(
                            device_id, step
                        )
                        self.fleet.complete_key_update(device_id, step)
                    else:
                        failure_reason = "partial_rekey_budget_exhausted"

                    # Preserve the FIFO payload and prevent ordinary
                    # transmission or retirement of the old ciphertext.
                    break

                terminally_retired = False

                if result.failure_reason in {
                    "ack_recovery_exhausted",
                    "receiver_ack_record_unavailable",
                }:
                    pending = device.pending_packet

                    if pending is None:
                        raise RuntimeError(
                            "terminal transport failure has no pending packet"
                        )

                    # Receiver acceptance is simulation ground truth
                    # used exclusively for delivery statistics.
                    # It must not authorize successful ACK completion.
                    receiver_accepted = (
                        receiver.has_accepted_packet(pending)
                    )

                    device.retire_pending_packet(
                        pending,
                        reason=result.failure_reason,
                    )

                    terminally_retired = True

                    if not receiver_accepted and not result.delivered:
                        application_drops += 1

                transaction_resolved = (
                    result.acknowledged or terminally_retired
                )

                # A due key update has priority over the next FIFO item
                # once the current transaction has been resolved.
                if scheduled.key_update_due and transaction_resolved:
                    break

                # Preserve stop-and-wait for all nonterminal outcomes.
                if not transaction_resolved:
                    break

            # The device's authenticated checkpoint remains authoritative.
            self.fleet.reconcile_queue_length(
                device_id,
                device.application_queue_length,
            )

            if recovery_attempts != (
                recovery_successes + recovery_failures
            ):
                raise RuntimeError(
                    "inconsistent device-step recovery outcomes: "
                    + str(device_id)
                )

            transport_metrics[device_id] = DeviceTransportStepMetrics(
                data_transmissions=transmission_attempts,
                data_receipts=data_receipts,
                data_decryption_attempts=data_decryption_attempts,
                ack_receipts=ack_receipts,
                ack_decryption_attempts=ack_decryption_attempts,
                acknowledged_packets=acknowledged_packets,
                ack_transmissions=ack_transmissions,
                data_drops=data_drops,
                ack_drops=ack_drops,
                retransmissions=retransmissions,
                duplicate_suppressions=duplicate_suppressions,
                recovery_attempts=recovery_attempts,
                recovery_work=recovery_work,
                recovery_successes=recovery_successes,
                recovery_failures=recovery_failures,
                failure_reason=failure_reason,
                ack_recovery_attempts=ack_recovery_attempts,
            )

            # Encryption, attempts, receipts and application deliveries are
            # independent step-local quantities under durable retransmission.
            traffic_results[device_id] = SimulationStepResult(
                step=step,
                arrivals=scheduled.arrivals,
                transmitted=newly_encrypted_packets,
                transmission_attempts=transmission_attempts,
                delivered=delivered,
                dropped=application_drops,
                queue_length=device.application_queue_length,
                key_update_due=scheduled.key_update_due,
            )

            # A due key update waits until the pending transaction
            # is acknowledged or terminally retired.
            # Its deadline remains due in the scheduler until completion.
            if (
                scheduled.key_update_due
                and not partial_rekey_performed
            ):
                if device.pending_packet is not None:
                    device.defer_key_update(step)
                else:
                    device.advance_key_epoch(step=step)

                    self._activate_effective_runtime_policy(
                        device_id, step
                    )

                    self.fleet.complete_key_update(device_id, step)
                    self.simulation_epochs[device_id] = device.current_epoch
                    key_update_events[device_id] = True
                    whitening_events[device_id] = (
                        device.last_whitening_applied
                    )

        controller_due = step % self.controller_interval_steps == 0

        # Read all uncharged rekey transactions. This includes rekeys
        # committed in this step and transactions recovered during startup.
        pending_rekey_energy_events = {}
        for device_id in self.device_ids:
            pending = self.counter_store.get_pending_partial_rekey_energy_events(
                device_id, self.devices[device_id].session_id
            )
            pending_rekey_energy_events[device_id] = pending
            if pending:
                partial_rekey_events[device_id] = len(pending)

        energy_results = self.energy.account_step(
            step=step,
            scheduler_results=traffic_results,
            controller_update_due=controller_due,
            transport_metrics=transport_metrics,
            key_update_events=key_update_events,
            whitening_events=whitening_events,
            partial_rekey_events=partial_rekey_events,
        )

        # Acknowledge exactly the transactions whose energy cost was charged.
        # If accounting fails, the durable events remain pending.
        for device_id, events in pending_rekey_energy_events.items():
            if events:
                self.counter_store.consume_partial_rekey_energy_events(
                    device_id,
                    self.devices[device_id].session_id,
                    events,
                )

        self._startup_partial_rekey_events.clear()

        self._last_step = step
        configurations = {}

        if controller_due:
            for device_id in self.device_ids:
                configuration = (
                    self._run_authenticated_controller_update(device_id)
                )

                if configuration is not None:
                    configurations[device_id] = configuration

        return FleetSimulationStepResult(
            step=step,
            traffic=traffic_results,
            energy=energy_results,
            configurations=configurations,
            transport_metrics=transport_metrics,
            partial_rekey_events=partial_rekey_events,
            key_update_events=key_update_events,
        )
