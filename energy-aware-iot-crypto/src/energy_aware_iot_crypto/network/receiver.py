"""Independent receiver-side authentication and replay protection."""

from __future__ import annotations

from energy_aware_iot_crypto.crypto.key_evolution import (
    derive_initial_session_key,
    derive_partial_rekey_session_key,
    evolve_session_key,
)

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Callable, Optional
from threading import RLock

from energy_aware_iot_crypto.device.iot_device import ProtectedPacket
from energy_aware_iot_crypto.device.control_client import ControlClient, ControllerConfiguration
from energy_aware_iot_crypto.device.key_manager import EpochState, KeyManager
from energy_aware_iot_crypto.device.recovery import RecoveryManager
from energy_aware_iot_crypto.crypto.aead import decrypt_packet
from energy_aware_iot_crypto.crypto.key_derivation import derive_operational_keys
from energy_aware_iot_crypto.crypto.control_keys import derive_control_keys
from energy_aware_iot_crypto.control_server.recovery_manager import (
    ServerRecoveryManager,
    ServerRecoveryRequest,
    recovery_request_tag,
)
from energy_aware_iot_crypto.crypto.synchronization import (
    SynchronizationMessage,
    SynchronizationError,
    authenticate_synchronization_envelope,
    protected_packet_fingerprint,
    verify_synchronization_candidate,
)
from energy_aware_iot_crypto.crypto.ack import encrypt_ack
from energy_aware_iot_crypto.protocol.messages import AckMessage
from energy_aware_iot_crypto.device.state_generator import (
    GenerationContext,
    StateGenerator,
)
from energy_aware_iot_crypto.device.checkpoint_store import CheckpointVersionStore
from energy_aware_iot_crypto.network.receiver_checkpoint import ReceiverCheckpointCodec


def _packet_fingerprint(packet: ProtectedPacket) -> bytes:
    """Canonical fingerprint shared by both endpoints."""
    if not isinstance(packet, ProtectedPacket):
        raise ValueError("invalid packet type")
    return protected_packet_fingerprint(packet)


@dataclass(frozen=True)
class ReceiveResult:
    accepted: bool
    reason: str
    epoch: int
    sequence: int
    payload: Optional[bytes] = None
    recovery_work: int = 0
    recovery_started: bool = False
    data_decryption_attempts: int = 0
    recovery_succeeded: bool = False


class IoTReceiver:
    """Independently reconstruct sender state and authenticate packets."""

    def __init__(
        self,
        *,
        device_id: str,
        session_id: str,
        shared_secret: bytes,
        shared_secret_z: bytes,
        authentication_key: bytes,
        transcript_hash: bytes,
        master_rekey_key: Optional[bytes] = None,
        control_center_id: str = "CONTROL_CENTER_01",
        initial_epoch: int = 0,
        checkpoint_store: Optional[CheckpointVersionStore] = None,
        server_recovery_manager: Optional[ServerRecoveryManager] = None,
        counter_store: Optional[CheckpointVersionStore] = None,
        whitening_decision_truncation_bits: int = 32,
        whitening_half_probability_threshold: int = 2147483648,
    ) -> None:
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("invalid device_id")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("invalid session_id")
        if not isinstance(shared_secret, bytes) or len(shared_secret) < 16:
            raise ValueError("shared_secret must contain at least 16 bytes")
        if not isinstance(authentication_key, bytes) or len(authentication_key) < 16:
            raise ValueError("authentication_key must contain at least 16 bytes")
        if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
            raise ValueError("transcript_hash must be 32 bytes")
        if (
            not isinstance(initial_epoch, int)
            or isinstance(initial_epoch, bool)
            or initial_epoch < 0
        ):
            raise ValueError("invalid initial_epoch")

        self.device_id = device_id
        self.session_id = session_id
        if not isinstance(shared_secret_z, bytes) or len(shared_secret_z) < 16:
            raise ValueError("shared_secret_z must contain at least 16 bytes")

        self._shared_secret_z = shared_secret_z
        self._transcript_hash = transcript_hash
        self._control_center_id = control_center_id
        self._whitening_decision_truncation_bits = whitening_decision_truncation_bits
        self._whitening_half_probability_threshold = whitening_half_probability_threshold

        from energy_aware_iot_crypto.crypto.persistence_keys import (
            derive_persistence_key_set,
        )

        if master_rekey_key is None:
            self._persistence_keys = None
        else:
            self._persistence_keys = derive_persistence_key_set(
                master_rekey_key,
                device_id=device_id,
                session_id=session_id,
                session_binding=transcript_hash,
            )
        if master_rekey_key is not None and (
            not isinstance(master_rekey_key, bytes)
            or len(master_rekey_key) != 32
        ):
            raise ValueError("master_rekey_key must be exactly 32 bytes")
        self._master_rekey_key = (
            bytes(master_rekey_key)
            if master_rekey_key is not None
            else None
        )
        self._shared_secret = bytes(shared_secret)
        if server_recovery_manager is not None and not isinstance(
            server_recovery_manager, ServerRecoveryManager
        ):
            raise TypeError(
                "server_recovery_manager must be a ServerRecoveryManager"
            )
        self._server_recovery_manager = server_recovery_manager

        if counter_store is not None and not isinstance(
            counter_store, CheckpointVersionStore
        ):
            raise TypeError("counter_store must be a CheckpointVersionStore")
        self._counter_store = counter_store

        self._recovery_request_key = None
        if server_recovery_manager is not None:
            self._recovery_request_key = derive_control_keys(
                authentication_key,
                device_id=device_id,
                session_id=session_id,
            )["recovery_request_key"]
        self._control = ControlClient(
            device_id=device_id,
            session_id=session_id,
            authentication_key=authentication_key,
        )
        self._last_sequence = 0
        self._last_accepted_packet = None
        self._last_packet_fingerprint = None
        self._state_lock = RLock()

        if initial_epoch != 0:
            raise ValueError(
                "New bootstrap initialization must start at epoch 0"
            )

        # IV-B/IV-C: independently reproduce the initial epoch state.
        # Bootstrap whitening policy: p_0 = 0.
        self._generator = StateGenerator(
            shared_secret=shared_secret,
            context=GenerationContext(
                device_id=device_id,
                session_id=session_id,
                transcript_hash=transcript_hash,
                control_center_id=control_center_id,
            ),
            initial_epoch=0,
            decision_truncation_bits=self._whitening_decision_truncation_bits,
            half_probability_threshold=self._whitening_half_probability_threshold,
            checkpoint_key=(
                self._persistence_keys["generator_checkpoint"]
                if self._persistence_keys is not None
                else None
            ),
        )

        initial_generated = self._generator.generate(
            0,
            whitening_probability=0.0,
        )

        # IV-D: independently derive the same initial session key.
        initial_key = derive_initial_session_key(
            shared_secret_z=self._shared_secret_z,
            temporary_material_0=initial_generated.temporary_material,
            session_binding=self._transcript_hash,
            device_id=device_id,
            controller_id=control_center_id,
        )

        initial_digest = hashlib.sha256(
            initial_generated.whitened_output
            + initial_generated.temporary_material
        ).digest()

        self._key_manager = KeyManager(
            EpochState(
                epoch=0,
                session_key=initial_key,
                state_digest=initial_digest,
            )
        )

        if checkpoint_store is not None and not isinstance(
            checkpoint_store, CheckpointVersionStore
        ):
            raise TypeError("checkpoint_store must be a CheckpointVersionStore")

        self._checkpoint_store = checkpoint_store
        self._checkpoint_namespace = "receiver::" + device_id
        self._checkpoint_version = 0
        self._checkpoint_codec = None

        if self._checkpoint_store is not None:
            self._checkpoint_codec = ReceiverCheckpointCodec(
                device_id=device_id,
                session_id=session_id,
                shared_secret=shared_secret,
                transcript_hash=transcript_hash,
                authentication_key=(
                    self._persistence_keys["receiver_checkpoint"]
                    if self._persistence_keys is not None
                    else None
                ),
            )
            stored = self._checkpoint_store.get_checkpoint(
                self._checkpoint_namespace, session_id
            )

            if stored is None:
                self._save_receiver_checkpoint(
                    generator_checkpoint=self._generator.export_checkpoint(),
                    epoch_state=self._key_manager.committed_state,
                    packet_sequence=self._last_sequence,
                    control=self._control,
                    last_packet_fingerprint=None,
                )
            else:
                stored_version, stored_payload = stored
                if stored_payload is None:
                    raise ValueError(
                        "receiver checkpoint row has no authenticated payload"
                    )

                restored = self._checkpoint_codec.decode(stored_payload)

                # The outer checkpoint has already been authenticated
                # by the endpoint checkpoint codec.
                generator_checkpoint = restored["generator_checkpoint"]
                restored_seed = generator_checkpoint["seed"]

                if (
                    not isinstance(restored_seed, bytes)
                    or len(restored_seed) != 32
                ):
                    raise ValueError(
                        "invalid authenticated checkpoint seed"
                    )

                # Partial rekey may have replaced the bootstrap seed.
                # Reconstruct all seed-dependent generator components
                # before authenticating and restoring their saved state.
                restored_generator = StateGenerator(
                    shared_secret=restored_seed,
                    context=GenerationContext(
                        device_id=self.device_id,
                        session_id=self.session_id,
                        transcript_hash=self._transcript_hash,
                        control_center_id=self._control_center_id,
                    ),
                    initial_epoch=0,
                    decision_truncation_bits=(
                        self._whitening_decision_truncation_bits
                    ),
                    half_probability_threshold=(
                        self._whitening_half_probability_threshold
                    ),
                    checkpoint_key=(
                        self._persistence_keys["generator_checkpoint"]
                        if self._persistence_keys is not None
                        else None
                    ),
                )

                # Preserve inner checkpoint authentication, context,
                # seed, conditioning-key and state consistency checks.
                restored_generator.restore_checkpoint(
                    generator_checkpoint
                )

                # Publish restored state only after successful validation.
                self._generator = restored_generator
                self._shared_secret = bytes(restored_seed)
                self._key_manager = KeyManager(restored["epoch_state"])
                self._last_sequence = restored["packet_sequence"]
                self._last_packet_fingerprint = restored[
                    "last_packet_fingerprint"
                ]

                restored_control = ControlClient(
                    device_id=device_id,
                    session_id=session_id,
                    authentication_key=authentication_key,
                    initial_sequence=restored["control_last_sequence"],
                    policy_epoch_origin=restored["policy_epoch_origin"],
                )
                restored_control.restore_history(
                    restored["configuration_history"],
                    current_epoch=restored_control.policy_epoch(
                        restored["epoch_state"].epoch
                    ),
                )
                self._control = restored_control
                self._checkpoint_version = stored_version

    def _save_receiver_checkpoint(
        self,
        *,
        generator_checkpoint,
        epoch_state,
        packet_sequence: int,
        control: ControlClient,
        last_packet_fingerprint: Optional[bytes],
    ) -> None:
        """Durably save receiver state before accepting a packet or policy."""
        if self._checkpoint_store is None:
            return

        state = {
            "generator_checkpoint": generator_checkpoint,
            "epoch_state": epoch_state,
            "packet_sequence": packet_sequence,
            "last_packet_fingerprint": last_packet_fingerprint,
            "control_last_sequence": control.last_sequence,
            "configuration_history": control.configuration_history,
            "policy_epoch_origin": control.policy_epoch_origin,
        }

        try:
            payload = self._checkpoint_codec.encode(state)
            next_version = self._checkpoint_version + 1
            self._checkpoint_store.save_checkpoint(
                self._checkpoint_namespace,
                self.session_id,
                expected_version=self._checkpoint_version,
                new_version=next_version,
                payload=payload,
            )
        except Exception as exc:
            raise RuntimeError(
                "receiver checkpoint persistence failed; state was not accepted"
            ) from exc

        self._checkpoint_version = next_version

    @property
    def configuration(self) -> Optional[ControllerConfiguration]:
        return self._control.configuration

    @property
    def configuration_sequence(self) -> int:
        """Return the last authenticated controller configuration sequence."""
        return self._control.last_sequence

    @property
    def configuration_history(self) -> tuple:
        """Return the restored authenticated controller policy history."""
        return self._control.configuration_history

    @property
    def policy_epoch_origin(self) -> int:
        """Return the persistent policy-timeline origin."""
        return self._control.policy_epoch_origin

    def recovery_depth_for_epoch(self, epoch: int) -> int:
        """Return the authenticated recovery depth effective for an epoch."""
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        configuration = self._control.configuration_for_epoch(epoch)
        if configuration is None:
            return 0
        return configuration.max_recovery_depth

    def maximum_recovery_depth_for_interval(self, epoch: int) -> int:
        """Return a fixed conservative depth bound for a controller interval."""
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            raise ValueError("epoch must be a non-negative integer")

        policy_epoch = self._control.policy_epoch(epoch)
        history = self._control.configuration_history

        active = [
            item for item in history
            if item.effective_epoch <= policy_epoch
        ]
        future = [
            item for item in history
            if item.effective_epoch > policy_epoch
        ]

        # Include the currently active policy and only the nearest
        # authenticated future policy. Later policies belong to subsequent
        # activation periods and must not inflate this interval's budget.
        candidates = future[:1]
        if active:
            candidates.append(
                max(active, key=lambda item: item.effective_epoch)
            )

        if not candidates:
            return 0

        return max(item.max_recovery_depth for item in candidates)

    @property
    def policy_epoch(self) -> int:
        """Return the monotonic policy epoch across cryptographic resets."""
        return self._control.policy_epoch(self.current_epoch)

    def apply_configuration(
        self, configuration: ControllerConfiguration
    ) -> None:
        """Authenticate and apply the controller policy for this receiver."""
        with self._state_lock:
            candidate_control = self._control.clone()
            candidate_control.apply_configuration(
                configuration,
                current_epoch=self.policy_epoch,
                allow_historical=True,
            )

            self._save_receiver_checkpoint(
                generator_checkpoint=self._generator.export_checkpoint(),
                epoch_state=self._key_manager.committed_state,
                packet_sequence=self._last_sequence,
                control=candidate_control,
                last_packet_fingerprint=self._last_packet_fingerprint,
            )
            self._control = candidate_control

    @property
    def current_epoch(self) -> int:
        return self._key_manager.committed_state.epoch

    @property
    def last_sequence(self) -> int:
        return self._last_sequence

    def derive_partial_rekey_result(self, *, response, request):
        """Authenticate M_s3 and derive a candidate seed without committing it."""
        from energy_aware_iot_crypto.crypto.partial_rekey import (
            complete_partial_rekey,
        )

        with self._state_lock:
            if self._master_rekey_key is None:
                raise RuntimeError("master rekey key is unavailable")

            return complete_partial_rekey(
                response=response,
                request=request,
                master_rekey_key=self._master_rekey_key,
                session_binding=self._transcript_hash,
            )

    def complete_partial_rekey(self, *, response, request):
        """Authenticate M_s3, derive the new seed, and reset receiver state."""
        from energy_aware_iot_crypto.crypto.partial_rekey import (
            complete_partial_rekey,
        )

        with self._state_lock:
            if self._master_rekey_key is None:
                raise RuntimeError("master rekey key is unavailable")

            result = complete_partial_rekey(
                response=response,
                request=request,
                master_rekey_key=self._master_rekey_key,
                session_binding=self._transcript_hash,
            )

            previous_epoch = self.current_epoch

            candidate_state = self.apply_partial_rekey_seed(
                result.new_seed,
                validate=lambda seed, candidate, previous: (
                    seed == result.new_seed
                    and candidate.epoch == 0
                    and previous.epoch == previous_epoch
                ),
            )

            return result, candidate_state

    def prepare_partial_rekey_candidate(
        self,
        new_seed: bytes,
        *,
        validate: Optional[
            Callable[[bytes, EpochState, EpochState], bool]
        ] = None,
    ) -> dict:
        """Prepare an epoch-zero replacement without committing receiver state."""
        if not isinstance(new_seed, bytes) or len(new_seed) != 32:
            raise ValueError("new_seed must be exactly 32 bytes")
        if validate is not None and not callable(validate):
            raise TypeError("validate must be callable")

        with self._state_lock:
            previous_epoch_state = self._key_manager.committed_state
            previous_control = self._control

            new_policy_origin = previous_control.policy_epoch(
                previous_epoch_state.epoch
            )
            candidate_control = previous_control.clone()
            candidate_control.set_policy_epoch_origin(new_policy_origin)

            candidate_generator = StateGenerator(
                shared_secret=new_seed,
                context=GenerationContext(
                    device_id=self.device_id,
                    session_id=self.session_id,
                    transcript_hash=self._transcript_hash,
                    control_center_id=self._control_center_id,
                ),
                initial_epoch=0,
                decision_truncation_bits=self._whitening_decision_truncation_bits,
                half_probability_threshold=self._whitening_half_probability_threshold,
                checkpoint_key=(
                    self._persistence_keys["generator_checkpoint"]
                    if self._persistence_keys is not None
                    else None
                ),
            )

            generated = candidate_generator.generate(
                0,
                whitening_probability=0.0,
            )

            candidate_key = derive_partial_rekey_session_key(
                new_seed=new_seed,
                temporary_material_0=generated.temporary_material,
                session_binding=self._transcript_hash,
                device_id=self.device_id,
                controller_id=self._control_center_id,
            )

            candidate_state = EpochState(
                epoch=0,
                session_key=candidate_key,
                state_digest=hashlib.sha256(
                    generated.whitened_output
                    + generated.temporary_material
                ).digest(),
            )

            if validate is not None and validate(
                new_seed,
                candidate_state,
                previous_epoch_state,
            ) is not True:
                raise ValueError(
                    "partial-rekey transaction authorization failed"
                )

            return {
                "endpoint": "receiver",
                "new_seed": bytes(new_seed),
                "candidate_generator": candidate_generator,
                "candidate_control": candidate_control,
                "candidate_state": candidate_state,
                "expected_current": previous_epoch_state,
                "new_policy_origin": new_policy_origin,
            }

    def prepare_partial_rekey_checkpoint(self, candidate: dict) -> dict:
        """Encode a candidate receiver checkpoint without changing live state."""
        if not isinstance(candidate, dict) or candidate.get("endpoint") != "receiver":
            raise ValueError("invalid receiver partial-rekey candidate")
        if self._checkpoint_store is None or self._checkpoint_codec is None:
            raise RuntimeError("durable receiver checkpointing is required")

        with self._state_lock:
            if self._key_manager.committed_state != candidate["expected_current"]:
                raise ValueError("receiver state changed after candidate preparation")

            control = candidate["candidate_control"]
            state = {
                "generator_checkpoint": candidate["candidate_generator"].export_checkpoint(),
                "epoch_state": candidate["candidate_state"],
                "packet_sequence": self._last_sequence,
                "last_packet_fingerprint": None,
                "control_last_sequence": control.last_sequence,
                "configuration_history": control.configuration_history,
                "policy_epoch_origin": control.policy_epoch_origin,
            }
            payload = self._checkpoint_codec.encode(state)
            expected_version = self._checkpoint_version
            return {
                "payload": payload,
                "expected_version": expected_version,
                "new_version": expected_version + 1,
            }

    def commit_partial_rekey_candidate(
        self, candidate: dict, *, persist: bool = True, checkpoint_version=None
    ) -> EpochState:
        """Commit a previously prepared candidate and persist its checkpoint."""
        if (
            not isinstance(candidate, dict)
            or candidate.get("endpoint") != "receiver"
        ):
            raise ValueError("invalid receiver partial-rekey candidate")

        with self._state_lock:
            expected_current = candidate["expected_current"]
            candidate_state = candidate["candidate_state"]

            if self._key_manager.committed_state != expected_current:
                raise ValueError(
                    "receiver state changed after partial-rekey preparation"
                )

            previous = {
                "seed": self._shared_secret,
                "generator": self._generator,
                "key_manager": self._key_manager,
                "control": self._control,
                "last_accepted_packet": self._last_accepted_packet,
                "last_packet_fingerprint": self._last_packet_fingerprint,
            }
            candidate["_previous"] = previous

            candidate_key_manager = KeyManager(expected_current)
            candidate_key_manager.commit_partial_rekey_reset(
                candidate_state,
                expected_current=expected_current,
                validate=lambda new, old: (
                    new == candidate_state and old == expected_current
                ),
            )

            self._shared_secret = candidate["new_seed"]
            self._generator = candidate["candidate_generator"]
            self._key_manager = candidate_key_manager
            self._control = candidate["candidate_control"]
            self._last_accepted_packet = None
            self._last_packet_fingerprint = None

            if persist:
                try:
                    self._save_receiver_checkpoint(
                        generator_checkpoint=self._generator.export_checkpoint(),
                        epoch_state=candidate_state,
                        packet_sequence=self._last_sequence,
                        control=self._control,
                        last_packet_fingerprint=None,
                    )
                except Exception:
                    self._shared_secret = previous["seed"]
                    self._generator = previous["generator"]
                    self._key_manager = previous["key_manager"]
                    self._control = previous["control"]
                    self._last_accepted_packet = previous["last_accepted_packet"]
                    self._last_packet_fingerprint = previous[
                        "last_packet_fingerprint"
                    ]
                    raise
            else:
                if (
                    not isinstance(checkpoint_version, int)
                    or isinstance(checkpoint_version, bool)
                    or checkpoint_version != self._checkpoint_version + 1
                ):
                    self._shared_secret = previous["seed"]
                    self._generator = previous["generator"]
                    self._key_manager = previous["key_manager"]
                    self._control = previous["control"]
                    self._last_accepted_packet = previous["last_accepted_packet"]
                    self._last_packet_fingerprint = previous[
                        "last_packet_fingerprint"
                    ]
                    raise ValueError("invalid atomically committed receiver checkpoint version")
                self._checkpoint_version = checkpoint_version

            candidate["_committed"] = True

            return candidate_state

    def rollback_partial_rekey_candidate(self, candidate: dict) -> None:
        """Restore the pre-commit receiver state after a coordinated failure."""
        if (
            not isinstance(candidate, dict)
            or candidate.get("endpoint") != "receiver"
        ):
            raise ValueError("invalid receiver partial-rekey candidate")

        with self._state_lock:
            if not candidate.get("_committed"):
                return

            if self._key_manager.committed_state != candidate["candidate_state"]:
                raise ValueError("receiver state changed after partial-rekey commit")

            previous = candidate.get("_previous")
            if not isinstance(previous, dict):
                raise RuntimeError("receiver rollback snapshot is unavailable")

            self._shared_secret = previous["seed"]
            self._generator = previous["generator"]
            self._key_manager = previous["key_manager"]
            self._control = previous["control"]
            self._last_accepted_packet = previous["last_accepted_packet"]
            self._last_packet_fingerprint = previous[
                "last_packet_fingerprint"
            ]

            self._save_receiver_checkpoint(
                generator_checkpoint=self._generator.export_checkpoint(),
                epoch_state=self._key_manager.committed_state,
                packet_sequence=self._last_sequence,
                control=self._control,
                last_packet_fingerprint=self._last_packet_fingerprint,
            )
            candidate["_committed"] = False

    def apply_partial_rekey_seed(
        self,
        new_seed: bytes,
        *,
        validate: Callable[[bytes, EpochState, EpochState], bool],
    ) -> EpochState:
        """Compatibility wrapper: prepare and then commit one endpoint."""
        candidate = self.prepare_partial_rekey_candidate(
            new_seed,
            validate=validate,
        )
        return self.commit_partial_rekey_candidate(candidate)



    def receive(
        self,
        packet: ProtectedPacket,
        synchronization_message: Optional[SynchronizationMessage] = None,
    ) -> ReceiveResult:
        """Authenticate a packet, replay bounded missing epochs, and commit."""
        with self._state_lock:
            if (
                self._checkpoint_store is None
                or self._checkpoint_codec is None
            ):
                raise RuntimeError(
                    "durable receiver checkpointing is required "
                    "before packet processing"
                )

            current = self._key_manager.committed_state
            recovery_work = 0
            recovery_started = False
            data_decryption_attempts = 0

            def reject(reason: str) -> ReceiveResult:
                return ReceiveResult(
                    accepted=False,
                    reason=reason,
                    epoch=self._key_manager.committed_state.epoch,
                    sequence=self._last_sequence,
                    recovery_work=recovery_work,
                    recovery_started=recovery_started,
                    data_decryption_attempts=data_decryption_attempts,
                )

            if not isinstance(packet, ProtectedPacket):
                return reject("invalid_packet_type")
            if packet.device_id != self.device_id:
                return reject("device_identity_mismatch")
            if packet.session_id != self.session_id:
                return reject("session_identity_mismatch")

            if (
                not isinstance(packet.epoch, int)
                or isinstance(packet.epoch, bool)
                or not 0 <= packet.epoch <= (1 << 64) - 1
                or packet.epoch < current.epoch
            ):
                return reject("unexpected_epoch")

            if (
                not isinstance(packet.sequence, int)
                or isinstance(packet.sequence, bool)
                or not 1 <= packet.sequence <= (1 << 64) - 1
            ):
                return reject("replayed_or_invalid_sequence")

            if not isinstance(packet.payload, bytes):
                return reject("invalid_payload")
            if (
                not isinstance(packet.state_digest, bytes)
                or len(packet.state_digest) != 32
            ):
                return reject("invalid_state_digest")
            if (
                not isinstance(packet.authenticator, bytes)
                or len(packet.authenticator) != 16
            ):
                return reject("invalid_authenticator")

            # Permit ACK regeneration only for the exact latest packet
            # already accepted and durably checkpointed by this receiver.
            if packet.sequence <= self._last_sequence:
                exact_duplicate = (
                    packet.sequence == self._last_sequence
                    and packet.epoch == current.epoch
                    and self._last_packet_fingerprint is not None
                    and hmac.compare_digest(
                        _packet_fingerprint(packet),
                        self._last_packet_fingerprint,
                    )
                )
                if exact_duplicate:
                    return ReceiveResult(
                        accepted=False,
                        reason="duplicate_ack_eligible",
                        epoch=current.epoch,
                        sequence=self._last_sequence,
                        payload=None,
                    )
                return reject("replayed_or_invalid_sequence")

            # Multiple packets may use one committed epoch. Authenticate them
            # directly without regenerating or committing epoch state.
            if packet.epoch == current.epoch:
                if not hmac.compare_digest(
                    packet.state_digest, current.state_digest
                ):
                    return reject("state_digest_mismatch")

                operational_keys = derive_operational_keys(
                    current.session_key,
                    device_id=self.device_id,
                    session_id=self.session_id,
                    epoch=current.epoch,
                    transcript_hash=self._transcript_hash,
                )

                try:
                    data_decryption_attempts += 1
                    plaintext = decrypt_packet(
                        packet.payload,
                        packet.authenticator,
                        operational_keys["aead_key"],
                        operational_keys["enc_nonce_key"],
                        device_id=packet.device_id,
                        session_id=packet.session_id,
                        transcript_hash=self._transcript_hash,
                        epoch=packet.epoch,
                        sequence=packet.sequence,
                        state_digest=current.state_digest,
                    )
                except Exception:
                    return reject("authentication_failed")

                packet_fingerprint = _packet_fingerprint(packet)
                self._save_receiver_checkpoint(
                    generator_checkpoint=self._generator.export_checkpoint(),
                    epoch_state=current,
                    packet_sequence=packet.sequence,
                    control=self._control,
                    last_packet_fingerprint=packet_fingerprint,
                )
                self._last_sequence = packet.sequence
                self._last_accepted_packet = packet
                self._last_packet_fingerprint = packet_fingerprint

                return ReceiveResult(
                    accepted=True,
                    reason="accepted",
                    epoch=current.epoch,
                    sequence=self._last_sequence,
                    payload=plaintext,
                    data_decryption_attempts=data_decryption_attempts,
                )

            target_config = self._control.configuration_for_epoch(packet.epoch)
            if target_config is None:
                return reject(
                    "no_authenticated_controller_configuration_for_packet_epoch"
                )

            gap = packet.epoch - current.epoch

            if not isinstance(
                synchronization_message, SynchronizationMessage
            ):
                return reject("synchronization_message_required")

            if synchronization_message.target_epoch != packet.epoch:
                return reject("synchronization_target_epoch_mismatch")

            if self._counter_store is None:
                return reject("synchronization_counter_store_unavailable")

            # IV-F: authenticate the synchronization envelope before
            # reconstruction or authorization of partial rekeying.
            recovery_started = True
            try:
                authenticated_sync_payload = (
                    authenticate_synchronization_envelope(
                        message=synchronization_message,
                        seed_i=self._shared_secret,
                        session_binding=self._transcript_hash,
                        expected_device_id=self.device_id,
                        expected_session_id=self.session_id,
                        expected_direction="DEVICE_TO_CONTROLLER",
                    )
                )
            except (SynchronizationError, ValueError, TypeError):
                return reject("synchronization_authentication_failed")

            # Require the synchronization proof to authenticate
            # the exact protected packet, not merely its target epoch.
            packet_fingerprint = _packet_fingerprint(packet)

            if not hmac.compare_digest(
                authenticated_sync_payload.packet_fingerprint,
                packet_fingerprint,
            ):
                return reject("synchronization_packet_mismatch")

            # Successful recovery consumes the counter atomically
            # with the reconstructed receiver checkpoint.
            last_accepted_sync_counter = (
                self._counter_store.get_persistent_counter(
                    "controller::" + self.device_id,
                    "synchronization_device",
                )
            )

            if (
                authenticated_sync_payload.synchronization_counter
                <= last_accepted_sync_counter
            ):
                return reject("synchronization_counter_replayed")

            def reject_authenticated_recovery(reason: str) -> ReceiveResult:
                # Failed recovery must not commit reconstructed key state.
                # Consume only the authenticated synchronization counter
                # before returning a partial-rekey authorization reason.
                try:
                    self._counter_store.accept_monotonic_counter(
                        "controller::" + self.device_id,
                        "synchronization_device",
                        authenticated_sync_payload.synchronization_counter,
                    )
                except ValueError:
                    return reject("synchronization_counter_replayed")

                return reject(reason)

            # Excessive gaps authorize partial rekeying only after
            # envelope authentication, packet binding and counter consumption.
            if gap > target_config.max_recovery_depth:
                return reject_authenticated_recovery(
                    "recovery_depth_exceeded"
                )

            # Replay on an independent generator. The live generator is not
            # changed until the final packet has passed AEAD authentication.
            live_checkpoint = self._generator.export_checkpoint()
            replay_generator = StateGenerator(
                shared_secret=self._shared_secret,
                context=GenerationContext(
                    device_id=self.device_id,
                    session_id=self.session_id,
                    transcript_hash=self._transcript_hash,
                    control_center_id=self._control_center_id,
                ),
                initial_epoch=current.epoch + 1,
                decision_truncation_bits=self._whitening_decision_truncation_bits,
                half_probability_threshold=self._whitening_half_probability_threshold,
                checkpoint_key=(
                    self._persistence_keys["generator_checkpoint"]
                    if self._persistence_keys is not None
                    else None
                ),
            )
            replay_generator.restore_checkpoint(live_checkpoint)

            recovered_plaintext = None
            recovered_digest = None
            digest_verified = False

            def replay_epoch(epoch: int, previous: EpochState) -> EpochState:
                config = self._control.configuration_for_epoch(epoch)
                if config is None:
                    raise ValueError(
                        "missing authenticated configuration for replay epoch"
                    )

                nonlocal recovery_work
                recovery_work += 1

                generated = replay_generator.generate(
                    epoch,
                    whitening_probability=config.whitening_probability,
                )
                digest = hashlib.sha256(
                    generated.whitened_output + generated.temporary_material
                ).digest()

                epoch_key = evolve_session_key(
                    previous_session_key=previous.session_key,
                    temporary_material=generated.temporary_material,
                    session_binding=self._transcript_hash,
                    next_epoch=epoch,
                )

                return EpochState(
                    epoch=epoch,
                    session_key=epoch_key,
                    state_digest=digest,
                )

            def validate_candidate(
                request, candidate: EpochState
            ) -> bool:
                nonlocal recovered_plaintext, recovered_digest, digest_verified
                nonlocal data_decryption_attempts

                if candidate.epoch != packet.epoch:
                    return False
                if not hmac.compare_digest(
                    candidate.state_digest, packet.state_digest
                ):
                    return False

                digest_verified = True
                operational_keys = derive_operational_keys(
                    candidate.session_key,
                    device_id=self.device_id,
                    session_id=self.session_id,
                    epoch=packet.epoch,
                    transcript_hash=self._transcript_hash,
                )

                try:
                    data_decryption_attempts += 1
                    recovered_plaintext = decrypt_packet(
                        packet.payload,
                        packet.authenticator,
                        operational_keys["aead_key"],
                        operational_keys["enc_nonce_key"],
                        device_id=packet.device_id,
                        session_id=packet.session_id,
                        transcript_hash=self._transcript_hash,
                        epoch=packet.epoch,
                        sequence=packet.sequence,
                        state_digest=candidate.state_digest,
                    )
                except Exception:
                    return False

                recovered_digest = candidate.state_digest

                try:
                    verify_synchronization_candidate(
                        message=synchronization_message,
                        authenticated_payload=authenticated_sync_payload,
                        candidate_session_key=candidate.session_key,
                        session_binding=self._transcript_hash,
                    )
                except (SynchronizationError, ValueError, TypeError):
                    return False

                return True

            recovery = RecoveryManager(
                key_manager=self._key_manager,
                max_recovery_depth=target_config.max_recovery_depth,
            )
            # Local RecoveryRequest coordinates deterministic replay only.
            # Authorization is supplied by the authenticated IV-F
            # synchronization envelope and reconstructed candidate key.
            recovery_nonce = secrets.token_bytes(16)
            request = recovery.build_request(
                device_id=self.device_id,
                session_id=self.session_id,
                target_epoch=packet.epoch,
                nonce=recovery_nonce,
            )

            def persist_recovered_candidate(
                _request, candidate: EpochState
            ) -> None:
                if (
                    candidate.epoch != packet.epoch
                    or not digest_verified
                    or recovered_plaintext is None
                    or recovered_digest is None
                    or not hmac.compare_digest(
                        recovered_digest, candidate.state_digest
                    )
                ):
                    raise ValueError(
                        "recovered candidate was not fully authenticated"
                    )

                if (
                    self._counter_store is None
                    or self._checkpoint_store is None
                    or self._counter_store is not self._checkpoint_store
                ):
                    raise RuntimeError(
                        "atomic synchronization recovery requires the same "
                        "persistent store for counters and checkpoints"
                    )

                checkpoint_state = {
                    "generator_checkpoint": replay_generator.export_checkpoint(),
                    "epoch_state": candidate,
                    "packet_sequence": packet.sequence,
                    "last_packet_fingerprint": packet_fingerprint,
                    "control_last_sequence": self._control.last_sequence,
                    "configuration_history": self._control.configuration_history,
                    "policy_epoch_origin": self._control.policy_epoch_origin,
                }
                checkpoint_payload = self._checkpoint_codec.encode(
                    checkpoint_state
                )
                expected_version = self._checkpoint_version
                new_version = expected_version + 1

                def persist_receiver_checkpoint():
                    # Counter consumption and receiver checkpoint replacement
                    # remain one SQLite transaction.
                    self._counter_store.accept_counter_and_save_checkpoint(
                        "controller::" + self.device_id,
                        "synchronization_device",
                        synchronization_message.synchronization_counter,
                        self._checkpoint_namespace,
                        self.session_id,
                        expected_version=expected_version,
                        new_version=new_version,
                        payload=checkpoint_payload,
                        recovery_epoch_device_id=self.device_id,
                        expected_recovery_epoch=current.epoch,
                        new_recovery_epoch=candidate.epoch,
                    )
                    self._checkpoint_version = new_version

                if self._server_recovery_manager is None:
                    persist_receiver_checkpoint()
                else:
                    # Hold the manager lock across prevalidation, durable
                    # checkpoint/counter persistence, and manager epoch update.
                    # The manager methods use RLock, so nested acquisition is safe.
                    with self._server_recovery_manager.synchronization_recovery_guard():
                        self._server_recovery_manager.validate_synchronization_recovery(
                            device_id=self.device_id,
                            session_id=self.session_id,
                            expected_current_epoch=current.epoch,
                            target_epoch=candidate.epoch,
                            candidate_valid=True,
                            target_policy_epoch=self._control.policy_epoch(
                                candidate.epoch
                            ),
                        )

                        persist_receiver_checkpoint()

                        self._server_recovery_manager.record_synchronization_recovery(
                            device_id=self.device_id,
                            session_id=self.session_id,
                            expected_current_epoch=current.epoch,
                            target_epoch=candidate.epoch,
                            candidate_valid=True,
                            target_policy_epoch=self._control.policy_epoch(
                                candidate.epoch
                            ),
                        )

            try:
                recovery.recover(
                    request,
                    replay_epoch=replay_epoch,
                    validate_candidate=validate_candidate,
                    before_commit=persist_recovered_candidate,
                )
            except ValueError as exc:
                message = str(exc)
                if "missing authenticated configuration" in message:
                    return reject(
                        "no_authenticated_controller_configuration_for_replay_epoch"
                    )
                if "recovered candidate validation failed" in message:
                    # The stable synchronization channel authenticated
                    # this exact packet. Candidate reconstruction failed.
                    return reject_authenticated_recovery(
                        "authenticated_recovery_candidate_failed"
                    )
                if "replayed or stale persistent counter" in message:
                    return reject("synchronization_counter_replayed")
                if "recovery gap exceeds configured maximum" in message:
                    return reject_authenticated_recovery(
                        "recovery_depth_exceeded"
                    )
                raise

            # The recovered state is already durable before KeyManager commits.
            # Install the matching generator checkpoint; fail closed if this
            # unexpectedly fails rather than reverting to an older in-memory epoch.
            try:
                self._generator.restore_checkpoint(
                    replay_generator.export_checkpoint()
                )
            except Exception as exc:
                raise RuntimeError(
                    "durable receiver recovery succeeded but generator installation failed"
                ) from exc

            self._last_sequence = packet.sequence
            self._last_accepted_packet = packet
            self._last_packet_fingerprint = packet_fingerprint

            return ReceiveResult(
                accepted=True,
                reason="accepted" if gap == 1 else "recovered",
                epoch=self.current_epoch,
                sequence=self._last_sequence,
                payload=recovered_plaintext,
                recovery_work=recovery_work,
                recovery_started=True,
                data_decryption_attempts=data_decryption_attempts,
                recovery_succeeded=True,
            )

    def has_accepted_packet(
        self,
        packet: ProtectedPacket,
    ) -> bool:
        """Inspect the latest receiver acceptance record.

        This method is exclusively for simulation statistics.
        It does not generate an ACK, derive operational keys,
        deliver application data or modify receiver state.
        """

        with self._state_lock:
            if not isinstance(packet, ProtectedPacket):
                return False

            if (
                packet.device_id != self.device_id
                or packet.session_id != self.session_id
                or packet.sequence != self._last_sequence
                or self._last_packet_fingerprint is None
            ):
                return False

            return hmac.compare_digest(
                _packet_fingerprint(packet),
                self._last_packet_fingerprint,
            )

    def create_ack(self, packet: ProtectedPacket) -> AckMessage:
        """Create an authenticated ACK for the latest accepted packet.

        The authenticated checkpoint retains the latest packet fingerprint,
        allowing the receiver to regenerate its ACK after ACK loss or restart
        without delivering the application payload a second time.
        """
        with self._state_lock:
            if not isinstance(packet, ProtectedPacket):
                raise ValueError("invalid packet type")

            supplied_fingerprint = _packet_fingerprint(packet)
            if (
                self._last_packet_fingerprint is None
                or not hmac.compare_digest(
                    supplied_fingerprint,
                    self._last_packet_fingerprint,
                )
            ):
                raise ValueError("packet has not been accepted by this receiver")

            current = self._key_manager.committed_state

            if (
                packet.device_id != self.device_id
                or packet.session_id != self.session_id
                or packet.epoch != current.epoch
                or packet.sequence != self._last_sequence
                or packet.state_digest != current.state_digest
            ):
                raise ValueError("packet does not match latest receiver state")

            operational_keys = derive_operational_keys(
                current.session_key,
                device_id=self.device_id,
                session_id=self.session_id,
                epoch=packet.epoch,
                transcript_hash=self._transcript_hash,
            )

            ciphertext, tag = encrypt_ack(
                "accepted",
                operational_keys["ack_aead_key"],
                operational_keys["ack_nonce_key"],
                device_id=packet.device_id,
                session_id=packet.session_id,
                transcript_hash=self._transcript_hash,
                epoch=packet.epoch,
                sequence=packet.sequence,
                state_digest=packet.state_digest,
            )

            return AckMessage(
                device_id=packet.device_id,
                session_id=packet.session_id,
                epoch=packet.epoch,
                sequence=packet.sequence,
                state_digest=packet.state_digest,
                payload=ciphertext,
                authenticator=tag,
            )

