"""Integrated IoT device prototype.

Controller policy is supplied by the authenticated control server.
This module does not independently select whitening or recovery policy.
"""

from __future__ import annotations

from contextlib import contextmanager

from energy_aware_iot_crypto.crypto.key_evolution import (derive_initial_session_key, derive_partial_rekey_session_key, evolve_session_key)

import hashlib
import hmac
from dataclasses import dataclass
from typing import Callable, Optional
from threading import RLock

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)
from energy_aware_iot_crypto.device.device_checkpoint import (
    DeviceCheckpointCodec,
)
from energy_aware_iot_crypto.device.control_client import (
    ControlClient,
    ControllerConfiguration,
    RuntimeReport,
)
from energy_aware_iot_crypto.device.key_manager import EpochState, KeyManager
from energy_aware_iot_crypto.device.state_generator import (
    GenerationContext,
    StateGenerator,
)
from energy_aware_iot_crypto.crypto.aead import encrypt_packet, decrypt_packet
from energy_aware_iot_crypto.crypto.key_derivation import derive_operational_keys
from energy_aware_iot_crypto.crypto.ack import decrypt_ack
from energy_aware_iot_crypto.protocol.messages import AckMessage


@dataclass(frozen=True)
class ProtectedPacket:
    device_id: str
    session_id: str
    epoch: int
    sequence: int
    payload: bytes
    state_digest: bytes
    authenticator: bytes


class IoTDevice:
    """Coordinate local state generation, configuration, and packet protection."""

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
        counter_store: Optional[CheckpointVersionStore] = None,
        whitening_decision_truncation_bits: int = 32,
        whitening_half_probability_threshold: int = 2147483648,
    ) -> None:
        if not device_id or not session_id:
            raise ValueError("device_id and session_id must be non-empty")
        if not isinstance(shared_secret, bytes) or len(shared_secret) < 16:
            raise ValueError("shared_secret must contain at least 16 bytes")
        if not isinstance(authentication_key, bytes) or len(authentication_key) < 16:
            raise ValueError("authentication_key must contain at least 16 bytes")
        if not isinstance(transcript_hash, bytes) or len(transcript_hash) != 32:
            raise ValueError("transcript_hash must be exactly 32 bytes")
        if (
            not isinstance(initial_epoch, int)
            or isinstance(initial_epoch, bool)
            or not 0 <= initial_epoch < (1 << 64) - 1
        ):
            raise ValueError(
                "initial_epoch must be an unsigned 64-bit value "
                "with room for the next epoch"
            )

        self.device_id = device_id
        self.session_id = session_id
        if not isinstance(shared_secret_z, bytes) or len(shared_secret_z) < 16:
            raise ValueError("shared_secret_z must contain at least 16 bytes")

        self._shared_secret = bytes(shared_secret)
        self._shared_secret_z = shared_secret_z
        self._authentication_key = authentication_key
        self._transcript_hash = transcript_hash

        if master_rekey_key is not None and (
            not isinstance(master_rekey_key, bytes)
            or len(master_rekey_key) != 32
        ):
            raise ValueError("master_rekey_key must be exactly 32 bytes")

        if counter_store is not None and not isinstance(
            counter_store, CheckpointVersionStore
        ):
            raise TypeError("counter_store must be a CheckpointVersionStore")

        self._master_rekey_key = (
            bytes(master_rekey_key)
            if master_rekey_key is not None
            else None
        )
        self._counter_store = counter_store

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
        self._control_center_id = control_center_id
        self._whitening_decision_truncation_bits = whitening_decision_truncation_bits
        self._whitening_half_probability_threshold = whitening_half_probability_threshold
        self._state_lock = RLock()
        if initial_epoch != 0:
            raise ValueError(
                "New bootstrap initialization must start at epoch 0"
            )

        # IV-B/IV-C: generate the initial epoch state.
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

        # IV-D: derive the initial operational session key.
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
        self._control = ControlClient(
            device_id=device_id,
            session_id=session_id,
            authentication_key=authentication_key,
        )
        self._packet_sequence = 0
        self._pending_packet = None
        self._pending_application_payload = None
        self._pending_retransmissions = 0
        self._pending_ack_recovery_attempts = 0
        self._deferred_key_update_step = None
        self._pending_rekey_reason = None
        self._application_queue = []
        self._application_queue_revision = 0
        self._queue_persistence_uncertain = False
        self._report_sequence = 0
        self._last_generated_epoch = initial_epoch
        self._last_key_update_step = 0
        self._last_whitening_applied = False

        self._checkpoint_store = checkpoint_store
        self._checkpoint_codec = None
        self._checkpoint_version = 0

        if checkpoint_store is not None:
            self._checkpoint_codec = DeviceCheckpointCodec(
                device_id=device_id,
                session_id=session_id,
                shared_secret=shared_secret,
                transcript_hash=transcript_hash,
                authentication_key=(
                    self._persistence_keys["device_checkpoint"]
                    if self._persistence_keys is not None
                    else None
                ),
            )

            stored = checkpoint_store.get_checkpoint(
                device_id, session_id
            )

            if stored is None:
                # A genuinely new session receives its first durable state.
                self._persist_checkpoint()
            else:
                version, payload = stored

                if payload is None:
                    raise RuntimeError(
                        "existing checkpoint record has no payload; "
                        "refusing unsafe device reinitialization"
                    )

                restored = self._checkpoint_codec.decode(payload)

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
                self._key_manager = KeyManager(
                    restored["epoch_state"]
                )
                self._packet_sequence = restored["packet_sequence"]
                pending = restored["pending_packet"]
                self._pending_packet = (
                    None if pending is None
                    else ProtectedPacket(**pending)
                )
                self._pending_application_payload = restored[
                    "pending_application_payload"
                ]
                self._pending_retransmissions = restored[
                    "pending_retransmissions"
                ]
                self._pending_ack_recovery_attempts = restored[
                    "pending_ack_recovery_attempts"
                ]
                self._deferred_key_update_step = restored[
                    "deferred_key_update_step"
                ]
                self._pending_rekey_reason = restored[
                    "pending_rekey_reason"
                ]
                self._application_queue = list(
                    restored["application_queue"]
                )
                self._application_queue_revision = 0
                self._queue_persistence_uncertain = False
                self._report_sequence = restored["report_sequence"]
                self._last_generated_epoch = restored[
                    "last_generated_epoch"
                ]
                self._last_key_update_step = restored[
                    "last_key_update_step"
                ]

                # Restore freshness state, but require a new authenticated
                # controller configuration after every restart.
                self._control = ControlClient(
                    device_id=device_id,
                    session_id=session_id,
                    authentication_key=authentication_key,
                    initial_sequence=restored["control_last_sequence"],
                    policy_epoch_origin=restored["policy_epoch_origin"],
                )
                self._control.restore_history(
                    restored["configuration_history"],
                    current_epoch=self._control.policy_epoch(
                        self.current_epoch
                    ),
                )
                self._checkpoint_version = version

    def _checkpoint_state(self) -> dict:
        return {
            "generator_checkpoint": self._generator.export_checkpoint(),
            "epoch_state": self._key_manager.committed_state,
            "packet_sequence": self._packet_sequence,
            "report_sequence": self._report_sequence,
            "last_generated_epoch": self._last_generated_epoch,
            "last_key_update_step": self._last_key_update_step,
            "control_last_sequence": self._control.last_sequence,
            "configuration_history": self._control.configuration_history,
            "policy_epoch_origin": self._control.policy_epoch_origin,
            "pending_packet": (
                None if self._pending_packet is None else {
                    "device_id": self._pending_packet.device_id,
                    "session_id": self._pending_packet.session_id,
                    "epoch": self._pending_packet.epoch,
                    "sequence": self._pending_packet.sequence,
                    "payload": self._pending_packet.payload,
                    "state_digest": self._pending_packet.state_digest,
                    "authenticator": self._pending_packet.authenticator,
                }
            ),
            "pending_application_payload": self._pending_application_payload,
            "pending_retransmissions": self._pending_retransmissions,
            "pending_ack_recovery_attempts": (
                self._pending_ack_recovery_attempts
            ),
            "deferred_key_update_step": self._deferred_key_update_step,
            "pending_rekey_reason": self._pending_rekey_reason,
            "application_queue": tuple(self._application_queue),
        }

    def _persist_checkpoint(self) -> None:
        if self._checkpoint_store is None:
            return

        payload = self._checkpoint_codec.encode(
            self._checkpoint_state()
        )
        expected_version = self._checkpoint_version
        new_version = expected_version + 1

        try:
            self._checkpoint_store.save_checkpoint(
                self.device_id,
                self.session_id,
                expected_version=expected_version,
                new_version=new_version,
                payload=payload,
            )
        except Exception as save_error:
            # A failed COMMIT can leave the caller uncertain whether
            # SQLite committed. Reconcile using both version and bytes.
            try:
                stored = self._checkpoint_store.get_checkpoint(
                    self.device_id,
                    self.session_id,
                )
            except Exception as read_error:
                raise RuntimeError(
                    "checkpoint save outcome is uncertain; "
                    "in-memory state has been retained"
                ) from read_error

            if (
                stored is not None
                and stored[0] == new_version
                and stored[1] is not None
                and bytes(stored[1]) == payload
            ):
                self._checkpoint_version = new_version
                return

            stored_version = 0 if stored is None else stored[0]
            if stored_version == expected_version:
                raise save_error

            raise RuntimeError(
                "checkpoint save outcome conflicts with the expected "
                "version; refusing to overwrite or roll back state"
            ) from save_error

        self._checkpoint_version = new_version

    @contextmanager
    def partial_rekey_transaction(self):
        """Hold device state stable throughout a paired partial-rekey transaction."""
        with self._state_lock:
            yield

    @property
    def current_epoch(self) -> int:
        return self._key_manager.committed_state.epoch

    @property
    def application_queue_length(self):
        with self._state_lock:
            return len(self._application_queue)

    @property
    def application_queue_revision(self):
        with self._state_lock:
            return self._application_queue_revision

    def enqueue_application_payload(self, payload: bytes) -> int:
        """Append one application payload and durably checkpoint the FIFO."""
        return self.enqueue_application_payloads((payload,))

    def enqueue_application_payloads(self, payloads) -> int:
        """Append a batch of application payloads in one durable checkpoint."""
        try:
            batch = tuple(payloads)
        except TypeError:
            raise TypeError(
                "payloads must be an iterable of bytes"
            )

        if any(not isinstance(payload, bytes) for payload in batch):
            raise TypeError("every application payload must be bytes")

        with self._state_lock:
            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "application queue persistence is uncertain; "
                    "restart and restore the device before enqueueing"
                )

            if not batch:
                return len(self._application_queue)

            self._application_queue.extend(
                bytes(payload) for payload in batch
            )
            self._application_queue_revision += len(batch)

            try:
                self._persist_checkpoint()
            except Exception:
                # Do not guess whether SQLite committed the checkpoint.
                # Retain the entire batch and prevent further queue mutations.
                self._queue_persistence_uncertain = True
                raise

            return len(self._application_queue)

    def peek_application_payload(self):
        """Return the FIFO head without removing it."""
        with self._state_lock:
            if not self._application_queue:
                return None
            return self._application_queue[0]

    @property
    def pending_packet(self):
        """Return the currently persisted packet awaiting its ACK."""
        with self._state_lock:
            return self._pending_packet

    @property
    def pending_application_payload(self):
        """Return the original application payload for the pending packet."""
        with self._state_lock:
            return self._pending_application_payload

    @property
    def pending_retransmissions(self):
        """Return the durable retry count for the pending packet."""
        with self._state_lock:
            return self._pending_retransmissions

    @property
    def pending_ack_recovery_attempts(self):
        """Return the durable ACK-only recovery count for the pending packet."""
        with self._state_lock:
            return self._pending_ack_recovery_attempts

    def record_pending_ack_recovery_attempt(self, packet) -> int:
        """Persist an ACK-only recovery attempt before emitting its ACK frame."""
        with self._state_lock:
            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "checkpoint persistence is uncertain; "
                    "restart and restore before ACK recovery"
                )

            if self._pending_packet is None or self._pending_packet != packet:
                raise RuntimeError(
                    "ACK recovery does not match the pending packet"
                )

            if self._pending_application_payload is None:
                raise RuntimeError(
                    "pending packet has no recoverable application payload"
                )

            if (
                not self._application_queue
                or self._application_queue[0]
                != self._pending_application_payload
            ):
                raise RuntimeError(
                    "pending application payload is not the durable FIFO head"
                )

            if self._pending_ack_recovery_attempts >= (1 << 64) - 1:
                raise OverflowError("pending ACK recovery counter exhausted")

            self._pending_ack_recovery_attempts += 1
            try:
                self._persist_checkpoint()
            except Exception:
                self._queue_persistence_uncertain = True
                raise

            return self._pending_ack_recovery_attempts

    def record_pending_retransmission(self, packet) -> int:
        """Persist a retry before transmitting the retained ciphertext."""
        with self._state_lock:
            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "checkpoint persistence is uncertain; "
                    "restart and restore before retransmission"
                )

            if self._pending_packet is None or self._pending_packet != packet:
                raise RuntimeError(
                    "retransmission does not match the pending packet"
                )

            if self._pending_application_payload is None:
                raise RuntimeError(
                    "pending packet has no recoverable application payload"
                )

            if self._pending_retransmissions >= (1 << 64) - 1:
                raise OverflowError("pending retransmission counter exhausted")

            self._pending_retransmissions += 1

            try:
                self._persist_checkpoint()
            except Exception:
                # Do not transmit after an uncertain checkpoint outcome.
                # Restart will restore the authoritative persisted counter.
                self._queue_persistence_uncertain = True
                raise

            return self._pending_retransmissions

    @property
    def deferred_key_update_step(self):
        """Return a scheduled key update deferred by pending traffic."""
        with self._state_lock:
            return self._deferred_key_update_step

    @property
    def packet_sequence(self):
        """Return the last allocated data-packet sequence number."""
        with self._state_lock:
            return self._packet_sequence

    @property
    def pending_rekey_reason(self):
        with self._state_lock:
            return self._pending_rekey_reason

    def defer_partial_rekey(self, reason: str) -> None:
        """Persist an authenticated recovery failure for the pending packet."""
        if reason not in (
            "recovery_depth_exceeded",
            "authenticated_recovery_candidate_failed",
        ):
            raise ValueError("invalid partial-rekey trigger")

        with self._state_lock:
            if self._checkpoint_store is None:
                raise RuntimeError(
                    "durable checkpointing required for partial-rekey deferral"
                )

            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "restore durable state before partial-rekey deferral"
                )

            if (
                self._pending_packet is None
                or self._pending_application_payload is None
                or not self._application_queue
                or self._application_queue[0]
                != self._pending_application_payload
            ):
                raise RuntimeError(
                    "partial-rekey deferral requires a durable pending packet"
                )

            if self._pending_rekey_reason is not None:
                return

            self._pending_rekey_reason = reason

            try:
                self._persist_checkpoint()
            except Exception:
                self._queue_persistence_uncertain = True
                raise

    def defer_key_update(self, step: int) -> None:
        """Persist an overdue key update while a packet awaits its ACK."""
        if (
            not isinstance(step, int)
            or isinstance(step, bool)
            or step < 1
        ):
            raise ValueError("step must be a positive integer")

        with self._state_lock:
            if step <= self._last_key_update_step:
                raise ValueError("deferred key-update step is not monotonic")
            if self._pending_packet is None:
                raise RuntimeError(
                    "a key update can only be deferred for a pending packet"
                )
            if self._pending_application_payload is None:
                raise RuntimeError(
                    "pending packet has no recoverable application payload"
                )
            if self._deferred_key_update_step is not None:
                # Preserve the first step at which the update became overdue.
                return

            previous = self._deferred_key_update_step
            self._deferred_key_update_step = step
            try:
                self._persist_checkpoint()
            except Exception as error:
                uncertain = (
                    isinstance(error, RuntimeError)
                    and (
                        "checkpoint save outcome is uncertain" in str(error)
                        or "checkpoint save outcome conflicts" in str(error)
                    )
                )
                if uncertain:
                    # The durable outcome cannot safely be rolled back.
                    self._queue_persistence_uncertain = True
                else:
                    self._deferred_key_update_step = previous
                raise

    def create_synchronization_message(
        self,
        *,
        candidate_session_key: bytes,
        target_epoch: int,
        direction: str = "DEVICE_TO_CONTROLLER",
        packet_fingerprint: bytes = b"",
    ):
        """Create an IV-F synchronization message using a persistent counter."""
        with self._state_lock:
            if self._counter_store is None:
                raise RuntimeError(
                    "persistent counter store is required for synchronization"
                )
            counter = self._counter_store.allocate_persistent_counter(
                self.device_id,
                "synchronization_device",
            )

            from energy_aware_iot_crypto.crypto.synchronization import (
                create_synchronization_message,
            )

            return create_synchronization_message(
                seed_i=self._shared_secret,
                session_binding=self._transcript_hash,
                device_id=self.device_id,
                session_id=self.session_id,
                candidate_session_key=candidate_session_key,
                target_epoch=target_epoch,
                synchronization_counter=counter,
                direction=direction,
                packet_fingerprint=packet_fingerprint,
            )

    def create_current_synchronization_message(self):
        """Authenticate the exact pending packet and committed epoch."""
        from energy_aware_iot_crypto.crypto.synchronization import (
            protected_packet_fingerprint,
        )

        with self._state_lock:
            current = self._key_manager.committed_state
            packet = self._pending_packet

            if packet is None:
                raise RuntimeError(
                    "synchronization requires a pending protected packet"
                )

            if (
                packet.device_id != self.device_id
                or packet.session_id != self.session_id
                or packet.epoch != current.epoch
                or packet.sequence != self._packet_sequence
                or packet.state_digest != current.state_digest
            ):
                raise RuntimeError(
                    "pending packet does not match committed device state"
                )

            return self.create_synchronization_message(
                candidate_session_key=current.session_key,
                target_epoch=current.epoch,
                direction="DEVICE_TO_CONTROLLER",
                packet_fingerprint=protected_packet_fingerprint(packet),
            )

    def create_partial_rekey_request(self):
        """Create or resume the exact journaled IV-F M_d3 request."""
        import base64
        import json

        from energy_aware_iot_crypto.crypto.partial_rekey import (
            PartialRekeyRequest,
            create_partial_rekey_request,
        )

        with self._state_lock:
            if self._master_rekey_key is None:
                raise RuntimeError(
                    "master rekey key is unavailable for partial rekeying"
                )
            if self._counter_store is None:
                raise RuntimeError(
                    "persistent counter store is required for partial rekeying"
                )

            journal = self._counter_store.get_rekey_transaction(
                self.device_id,
                self.session_id,
            )
            active = journal["active"]

            if active is not None:
                if active["phase"] != "REQUEST_CREATED":
                    raise RuntimeError(
                        "an active partial-rekey transaction must be resumed "
                        "by its current protocol phase"
                    )

                try:
                    record = json.loads(active["payload"].decode("utf-8"))
                    request = PartialRekeyRequest(
                        device_id=record["device_id"],
                        session_id=record["session_id"],
                        device_counter=record["device_counter"],
                        nonce=base64.b64decode(
                            record["nonce"].encode("ascii"),
                            validate=True,
                        ),
                        ciphertext=base64.b64decode(
                            record["ciphertext"].encode("ascii"),
                            validate=True,
                        ),
                    )
                except Exception as exc:
                    raise RuntimeError(
                        "the active partial-rekey request journal is invalid"
                    ) from exc

                if (
                    request.device_id != self.device_id
                    or request.session_id != self.session_id
                    or request.device_counter != active["counter"]
                    or request.nonce != active["nonce"]
                ):
                    raise RuntimeError(
                        "the active partial-rekey request journal is inconsistent"
                    )

                return request

            def request_factory(counter):
                return create_partial_rekey_request(
                    master_rekey_key=self._master_rekey_key,
                    session_binding=self._transcript_hash,
                    device_id=self.device_id,
                    session_id=self.session_id,
                    device_counter=counter,
                )

            def request_encoder(request):
                record = {
                    "device_id": request.device_id,
                    "session_id": request.session_id,
                    "device_counter": request.device_counter,
                    "nonce": base64.b64encode(request.nonce).decode("ascii"),
                    "ciphertext": base64.b64encode(
                        request.ciphertext
                    ).decode("ascii"),
                }
                return json.dumps(
                    record,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")

            return self._counter_store.create_counter_and_begin_rekey_transaction(
                self.device_id,
                self.session_id,
                counter_name="partial_rekey_device",
                phase="REQUEST_CREATED",
                request_factory=request_factory,
                request_encoder=request_encoder,
            )

    def finalize_partial_rekey_transaction(self, *, request, response):
        """Clear the device request journal after coordinated rekey commit."""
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
            request.device_id != self.device_id
            or request.session_id != self.session_id
            or response.device_id != self.device_id
            or response.session_id != self.session_id
            or response.device_counter != request.device_counter
            or response.device_nonce != request.nonce
        ):
            raise ValueError("partial-rekey transaction identity mismatch")

        if self._counter_store is None:
            raise RuntimeError("persistent counter store is unavailable")

        expected_record = {
            "device_id": request.device_id,
            "session_id": request.session_id,
            "device_counter": request.device_counter,
            "nonce": base64.b64encode(request.nonce).decode("ascii"),
            "ciphertext": base64.b64encode(request.ciphertext).decode("ascii"),
        }

        with self._state_lock:
            journal = self._counter_store.get_rekey_transaction(
                self.device_id,
                self.session_id,
            )
            active = journal["active"]

            if active is None:
                raise ValueError("no active device partial-rekey transaction")

            if (
                active["phase"] != "REQUEST_CREATED"
                or active["counter"] != request.device_counter
                or active["nonce"] != request.nonce
            ):
                raise ValueError("device partial-rekey journal identity mismatch")

            try:
                stored = json.loads(active["payload"].decode("utf-8"))
            except Exception as exc:
                raise ValueError("device partial-rekey journal is invalid") from exc

            if stored != expected_record:
                raise ValueError("device journal does not match partial-rekey request")

            self._counter_store.clear_rekey_transaction(
                self.device_id,
                self.session_id,
                expected_counter=request.device_counter,
                expected_phase="REQUEST_CREATED",
            )

    @property
    def configuration(self) -> ControllerConfiguration | None:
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

    @property
    def policy_epoch(self) -> int:
        """Return the monotonic policy epoch across cryptographic resets."""
        return self._control.policy_epoch(self.current_epoch)

    def apply_configuration(
        self, configuration: ControllerConfiguration
    ) -> None:
        """Authenticate and durably commit a controller configuration."""
        with self._state_lock:
            candidate_control = self._control.clone()

            candidate_control.apply_configuration(
                configuration, current_epoch=self.policy_epoch
            )

            previous_control = self._control
            self._control = candidate_control

            try:
                self._persist_checkpoint()
            except Exception:
                self._control = previous_control
                raise

    def make_runtime_report(
        self, *, energy: float, lambda_off: float, sigma: str
    ) -> RuntimeReport:
        """Create and durably commit a runtime report sequence."""
        with self._state_lock:
            previous_sequence = self._report_sequence
            next_sequence = previous_sequence + 1

            # Report validation and authentication happen before sequence commit.
            report = self._control.make_runtime_report(
                epoch=self.policy_epoch,
                energy=energy,
                lambda_off=lambda_off,
                sigma=sigma,
                sequence=next_sequence,
            )

            self._report_sequence = next_sequence

            try:
                self._persist_checkpoint()
            except Exception:
                self._report_sequence = previous_sequence
                raise

            return report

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
        """Authenticate M_s3, derive the new seed, and reset device state."""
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
        """Prepare an epoch-zero replacement without committing endpoint state."""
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
                "endpoint": "device",
                "new_seed": bytes(new_seed),
                "candidate_generator": candidate_generator,
                "candidate_control": candidate_control,
                "candidate_state": candidate_state,
                "expected_current": previous_epoch_state,
                "new_policy_origin": new_policy_origin,
                "application_queue_snapshot": tuple(self._application_queue),
                "application_queue_revision": self._application_queue_revision,
                "pending_packet_snapshot": self._pending_packet,
                "pending_rekey_reason_snapshot": self._pending_rekey_reason,
                "pending_application_payload_snapshot": (
                    self._pending_application_payload
                ),
                "pending_retransmissions_snapshot": (
                    self._pending_retransmissions
                ),
                "pending_ack_recovery_attempts_snapshot": (
                    self._pending_ack_recovery_attempts
                ),
                "deferred_key_update_step_snapshot": (
                    self._deferred_key_update_step
                ),
            }

    def prepare_partial_rekey_checkpoint(self, candidate: dict) -> dict:
        """Encode a candidate device checkpoint without changing live state."""
        if not isinstance(candidate, dict) or candidate.get("endpoint") != "device":
            raise ValueError("invalid device partial-rekey candidate")
        if self._checkpoint_store is None or self._checkpoint_codec is None:
            raise RuntimeError("durable device checkpointing is required")

        with self._state_lock:
            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "application queue persistence is uncertain; "
                    "restart and restore before partial rekey"
                )

            if (
                self._application_queue_revision
                != candidate.get("application_queue_revision")
                or tuple(self._application_queue)
                != candidate.get("application_queue_snapshot")
            ):
                raise RuntimeError(
                    "application queue changed during partial-rekey preparation"
                )

            if (
                self._pending_packet != candidate.get("pending_packet_snapshot")
                or self._pending_application_payload
                != candidate.get("pending_application_payload_snapshot")
            ):
                raise RuntimeError(
                    "pending packet changed during partial-rekey preparation"
                )

            if self._pending_rekey_reason != candidate.get(
                "pending_rekey_reason_snapshot"
            ):
                raise RuntimeError(
                    "pending partial-rekey requirement changed"
                )

            if self._pending_retransmissions != candidate.get(
                "pending_retransmissions_snapshot"
            ):
                raise RuntimeError(
                    "pending retry count changed during partial rekey"
                )

            if self._pending_ack_recovery_attempts != candidate.get(
                "pending_ack_recovery_attempts_snapshot"
            ):
                raise RuntimeError(
                    "pending ACK recovery count changed during partial rekey"
                )

            if self._deferred_key_update_step != candidate.get(
                "deferred_key_update_step_snapshot"
            ):
                raise RuntimeError(
                    "deferred key-update state changed during partial rekey"
                )

            if (self._pending_packet is None) != (
                self._pending_application_payload is None
            ):
                raise RuntimeError(
                    "pending packet and application payload are inconsistent"
                )

            if self._pending_packet is not None and (
                not self._application_queue
                or self._application_queue[0]
                != self._pending_application_payload
            ):
                raise RuntimeError(
                    "pending application payload is not the durable FIFO head"
                )

            if self._key_manager.committed_state != candidate["expected_current"]:
                raise ValueError("device state changed after candidate preparation")

            control = candidate["candidate_control"]
            state = {
                "generator_checkpoint": candidate["candidate_generator"].export_checkpoint(),
                "epoch_state": candidate["candidate_state"],
                "packet_sequence": self._packet_sequence,
                "report_sequence": self._report_sequence,
                "last_generated_epoch": 0,
                "last_key_update_step": 0,
                "control_last_sequence": control.last_sequence,
                "configuration_history": control.configuration_history,
                "policy_epoch_origin": control.policy_epoch_origin,
                "pending_packet": None,
                "pending_application_payload": None,
                "pending_retransmissions": 0,
                "pending_ack_recovery_attempts": 0,
                "deferred_key_update_step": None,
                "pending_rekey_reason": None,
                "application_queue": tuple(self._application_queue),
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
        if not isinstance(candidate, dict) or candidate.get("endpoint") != "device":
            raise ValueError("invalid device partial-rekey candidate")

        with self._state_lock:
            expected_current = candidate["expected_current"]
            candidate_state = candidate["candidate_state"]

            if self._key_manager.committed_state != expected_current:
                raise ValueError(
                    "device state changed after partial-rekey preparation"
                )

            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "application queue persistence is uncertain; "
                    "restart and restore before partial rekey"
                )

            if (
                self._application_queue_revision
                != candidate.get("application_queue_revision")
                or tuple(self._application_queue)
                != candidate.get("application_queue_snapshot")
            ):
                raise RuntimeError(
                    "application queue changed before partial-rekey commit"
                )

            if (
                self._pending_packet != candidate.get("pending_packet_snapshot")
                or self._pending_application_payload
                != candidate.get("pending_application_payload_snapshot")
            ):
                raise RuntimeError(
                    "pending packet changed before partial-rekey commit"
                )

            if self._pending_rekey_reason != candidate.get(
                "pending_rekey_reason_snapshot"
            ):
                raise RuntimeError(
                    "pending partial-rekey requirement changed"
                )

            if self._pending_retransmissions != candidate.get(
                "pending_retransmissions_snapshot"
            ):
                raise RuntimeError(
                    "pending retry count changed before partial rekey"
                )

            if self._pending_ack_recovery_attempts != candidate.get(
                "pending_ack_recovery_attempts_snapshot"
            ):
                raise RuntimeError(
                    "pending ACK recovery count changed before partial rekey"
                )

            if self._deferred_key_update_step != candidate.get(
                "deferred_key_update_step_snapshot"
            ):
                raise RuntimeError(
                    "deferred key-update state changed before partial rekey"
                )

            previous = {
                "seed": self._shared_secret,
                "generator": self._generator,
                "key_manager": self._key_manager,
                "control": self._control,
                "last_generated_epoch": self._last_generated_epoch,
                "last_key_update_step": self._last_key_update_step,
                "last_whitening_applied": self._last_whitening_applied,
                "pending_packet": self._pending_packet,
                "pending_rekey_reason": self._pending_rekey_reason,
                "pending_application_payload": self._pending_application_payload,
                "pending_retransmissions": self._pending_retransmissions,
                "pending_ack_recovery_attempts": (
                    self._pending_ack_recovery_attempts
                ),
                "deferred_key_update_step": self._deferred_key_update_step,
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
            self._last_generated_epoch = 0
            self._last_key_update_step = 0
            self._last_whitening_applied = False
            self._deferred_key_update_step = None
            self._pending_retransmissions = 0
            self._pending_ack_recovery_attempts = 0

            # The old ciphertext belongs to the previous epoch. Retain its
            # plaintext in the FIFO, but require fresh encryption after rekey.
            self._pending_packet = None
            self._pending_rekey_reason = None
            self._pending_application_payload = None

            if persist:
                try:
                    self._persist_checkpoint()
                except Exception:
                    self._shared_secret = previous["seed"]
                    self._generator = previous["generator"]
                    self._key_manager = previous["key_manager"]
                    self._control = previous["control"]
                    self._last_generated_epoch = previous["last_generated_epoch"]
                    self._last_key_update_step = previous["last_key_update_step"]
                    self._last_whitening_applied = previous["last_whitening_applied"]
                    self._pending_packet = previous["pending_packet"]
                    self._pending_rekey_reason = previous["pending_rekey_reason"]
                    self._pending_application_payload = previous[
                        "pending_application_payload"
                    ]
                    self._pending_retransmissions = previous[
                        "pending_retransmissions"
                    ]
                    self._pending_ack_recovery_attempts = previous[
                        "pending_ack_recovery_attempts"
                    ]
                    self._deferred_key_update_step = previous[
                        "deferred_key_update_step"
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
                    self._last_generated_epoch = previous["last_generated_epoch"]
                    self._last_key_update_step = previous["last_key_update_step"]
                    self._last_whitening_applied = previous["last_whitening_applied"]
                    self._pending_packet = previous["pending_packet"]
                    self._pending_rekey_reason = previous["pending_rekey_reason"]
                    self._pending_application_payload = previous[
                        "pending_application_payload"
                    ]
                    self._pending_retransmissions = previous[
                        "pending_retransmissions"
                    ]
                    self._pending_ack_recovery_attempts = previous[
                        "pending_ack_recovery_attempts"
                    ]
                    self._deferred_key_update_step = previous[
                        "deferred_key_update_step"
                    ]
                    raise ValueError("invalid atomically committed device checkpoint version")
                self._checkpoint_version = checkpoint_version

            candidate["_committed"] = True

            return candidate_state

    def rollback_partial_rekey_candidate(self, candidate: dict) -> None:
        """Restore the pre-commit device state after a coordinated failure."""
        if not isinstance(candidate, dict) or candidate.get("endpoint") != "device":
            raise ValueError("invalid device partial-rekey candidate")

        with self._state_lock:
            if not candidate.get("_committed"):
                return

            if self._key_manager.committed_state != candidate["candidate_state"]:
                raise ValueError("device state changed after partial-rekey commit")

            previous = candidate.get("_previous")
            if not isinstance(previous, dict):
                raise RuntimeError("device rollback snapshot is unavailable")

            self._shared_secret = previous["seed"]
            self._generator = previous["generator"]
            self._key_manager = previous["key_manager"]
            self._control = previous["control"]
            self._last_generated_epoch = previous["last_generated_epoch"]
            self._last_key_update_step = previous["last_key_update_step"]
            self._last_whitening_applied = previous["last_whitening_applied"]
            self._pending_packet = previous["pending_packet"]
            self._pending_rekey_reason = previous["pending_rekey_reason"]
            self._pending_application_payload = previous[
                "pending_application_payload"
            ]
            self._pending_retransmissions = previous[
                "pending_retransmissions"
            ]
            self._pending_ack_recovery_attempts = previous[
                "pending_ack_recovery_attempts"
            ]
            self._deferred_key_update_step = previous[
                "deferred_key_update_step"
            ]

            self._persist_checkpoint()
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



    @property
    def last_whitening_applied(self) -> bool:
        """Actual whitening event from the most recent key update."""
        return self._last_whitening_applied

    def advance_key_epoch(self, step: int) -> EpochState:
        """Advance cryptographic state at an explicitly scheduled time step."""
        with self._state_lock:
            if (
                not isinstance(step, int)
                or isinstance(step, bool)
                or step < 1
            ):
                raise ValueError("step must be a positive integer")

            if step <= self._last_key_update_step:
                raise ValueError("key-update step must increase monotonically")

            if self._pending_packet is not None:
                raise RuntimeError(
                    "cannot advance key epoch while a packet awaits its ACK"
                )
            if self._pending_application_payload is not None:
                raise RuntimeError(
                    "cannot advance key epoch while an application payload is pending"
                )

            next_epoch = self.current_epoch + 1
            config = self._control.configuration_for_epoch(next_epoch)
            if config is None:
                raise RuntimeError(
                    "no authenticated controller configuration is effective "
                    "for the next key epoch"
                )

            previous_generator_checkpoint = (
                self._generator.export_checkpoint()
            )
            previous_epoch_state = self._key_manager.committed_state
            previous_generated_epoch = self._last_generated_epoch
            previous_update_step = self._last_key_update_step
            previous_whitening_applied = self._last_whitening_applied
            previous_deferred_step = self._deferred_key_update_step

            try:
                generated = self._generator.generate(
                    next_epoch,
                    whitening_probability=config.whitening_probability,
                )

                candidate_key = evolve_session_key(
                    previous_session_key=previous_epoch_state.session_key,
                    temporary_material=generated.temporary_material,
                    session_binding=self._transcript_hash,
                    next_epoch=next_epoch,
                )

                candidate = EpochState(
                    epoch=next_epoch,
                    session_key=candidate_key,
                    state_digest=hashlib.sha256(
                        generated.whitened_output
                        + generated.temporary_material
                    ).digest(),
                )

                self._key_manager.commit_candidate(
                    candidate,
                    validate=lambda state, previous: (
                        state.epoch == previous.epoch + 1
                        and state.epoch == next_epoch
                        and len(state.session_key) == 32
                        and len(state.state_digest) == 32
                    ),
                )

                self._last_generated_epoch = next_epoch
                self._last_key_update_step = step
                self._last_whitening_applied = generated.whitening_applied
                self._deferred_key_update_step = None
                self._persist_checkpoint()
                return candidate

            except Exception as error:
                uncertain = (
                    isinstance(error, RuntimeError)
                    and (
                        "checkpoint save outcome is uncertain" in str(error)
                        or "checkpoint save outcome conflicts" in str(error)
                    )
                )
                if uncertain:
                    # Retain the candidate key state because SQLite may
                    # already contain this exact checkpoint transition.
                    self._queue_persistence_uncertain = True
                    raise

                self._generator.restore_checkpoint(
                    previous_generator_checkpoint
                )
                self._key_manager = KeyManager(previous_epoch_state)
                self._last_generated_epoch = previous_generated_epoch
                self._last_key_update_step = previous_update_step
                self._last_whitening_applied = previous_whitening_applied
                self._deferred_key_update_step = previous_deferred_step
                raise

    def protect_packet(self, payload: bytes) -> ProtectedPacket:
        """Protect a packet using the currently committed cryptographic epoch."""
        with self._state_lock:
            if (
                self._checkpoint_store is None
                or self._checkpoint_codec is None
            ):
                raise RuntimeError(
                    "durable device checkpointing is required "
                    "before packet protection"
                )

            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "device checkpoint persistence is uncertain; "
                    "restart and restore before packet protection"
                )

            if not isinstance(payload, bytes):
                raise TypeError("payload must be bytes")

            # Every protected packet must correspond to the durable
            # application FIFO head. Direct callers may submit a payload
            # without explicitly enqueueing it first; in that case,
            # persist it before packet protection.
            if not self._application_queue:
                self._application_queue.append(bytes(payload))
                self._application_queue_revision += 1

                try:
                    self._persist_checkpoint()
                except Exception:
                    # The durable outcome may be ambiguous. Retain the
                    # candidate FIFO state and block further mutations.
                    self._queue_persistence_uncertain = True
                    raise

            elif self._application_queue[0] != payload:
                raise ValueError(
                    "packet payload must match the durable "
                    "application FIFO head"
                )

            if self._pending_packet is not None:
                raise RuntimeError(
                    "a protected packet is already pending; "
                    "resolve it before creating another packet"
                )

            current = self._key_manager.committed_state

            if self._control.configuration_for_epoch(current.epoch + 1) is None:
                raise RuntimeError(
                    "no authenticated controller configuration is available"
                )

            if self._last_generated_epoch != current.epoch:
                raise RuntimeError(
                    "generated and committed cryptographic epochs disagree"
                )

            previous_packet_sequence = self._packet_sequence

            try:
                if self._packet_sequence >= (1 << 64) - 1:
                    raise OverflowError("packet sequence space exhausted")

                self._packet_sequence += 1

                operational_keys = derive_operational_keys(
                    current.session_key,
                    device_id=self.device_id,
                    session_id=self.session_id,
                    epoch=current.epoch,
                    transcript_hash=self._transcript_hash,
                )

                ciphertext, tag = encrypt_packet(
                    payload,
                    operational_keys["aead_key"],
                    operational_keys["enc_nonce_key"],
                    device_id=self.device_id,
                    session_id=self.session_id,
                    transcript_hash=self._transcript_hash,
                    epoch=current.epoch,
                    sequence=self._packet_sequence,
                    state_digest=current.state_digest,
                )

                packet = ProtectedPacket(
                    device_id=self.device_id,
                    session_id=self.session_id,
                    epoch=current.epoch,
                    sequence=self._packet_sequence,
                    payload=ciphertext,
                    state_digest=current.state_digest,
                    authenticator=tag,
                )

                self._pending_packet = packet
                self._pending_application_payload = bytes(payload)
                self._pending_retransmissions = 0
                self._pending_ack_recovery_attempts = 0
                self._persist_checkpoint()
                return packet

            except Exception:
                # Encryption failures before packet construction can
                # safely restore the sequence. Once a packet exists,
                # retain it unless durable storage confirms that the
                # pending packet was not committed.
                if self._pending_packet is None:
                    self._packet_sequence = previous_packet_sequence
                    raise

                try:
                    stored = self._checkpoint_store.get_checkpoint(
                        self.device_id,
                        self.session_id,
                    )
                except Exception:
                    # The durable outcome cannot be established.
                    # Keep the packet and sequence in memory.
                    raise

                if stored is None:
                    durable_pending = None
                elif stored[1] is None:
                    durable_pending = None
                else:
                    try:
                        durable_state = self._checkpoint_codec.decode(
                            bytes(stored[1])
                        )
                        durable_pending = durable_state["pending_packet"]
                    except Exception:
                        # Do not discard a packet when the stored state
                        # cannot be interpreted safely.
                        raise

                if durable_pending is None:
                    self._packet_sequence = previous_packet_sequence
                    self._pending_packet = None
                    self._pending_application_payload = None
                    self._pending_retransmissions = 0
                    self._pending_ack_recovery_attempts = 0

                raise

    def verify_packet(self, packet: ProtectedPacket) -> bool:
        """Verify and authenticate an AEAD-protected packet."""

        if not isinstance(packet, ProtectedPacket):
            return False

        if packet.device_id != self.device_id:
            return False

        if packet.session_id != self.session_id:
            return False

        current = self._key_manager.committed_state

        if (
            not isinstance(packet.epoch, int)
            or isinstance(packet.epoch, bool)
            or packet.epoch != current.epoch
            or not 0 <= packet.epoch < (1 << 64)
        ):
            return False

        if packet.state_digest != current.state_digest:
            return False

        if (
            not isinstance(packet.sequence, int)
            or isinstance(packet.sequence, bool)
            or not 1 <= packet.sequence < (1 << 64)
        ):
            return False

        if not isinstance(packet.payload, bytes):
            return False

        if not isinstance(packet.authenticator, bytes) or len(packet.authenticator) != 16:
            return False

        try:
            operational_keys = derive_operational_keys(
                current.session_key,
                device_id=self.device_id,
                session_id=self.session_id,
                epoch=packet.epoch,
                transcript_hash=self._transcript_hash,
            )

            decrypt_packet(
                packet.payload,
                packet.authenticator,
                operational_keys["aead_key"],
                operational_keys["enc_nonce_key"],
                device_id=packet.device_id,
                session_id=packet.session_id,
                transcript_hash=self._transcript_hash,
                epoch=packet.epoch,
                sequence=packet.sequence,
                state_digest=packet.state_digest,
            )
            return True

        except Exception:
            return False

    def retire_pending_packet(
        self,
        packet: ProtectedPacket,
        *,
        reason: str,
    ) -> None:
        """Durably retire a terminally unsuccessful transaction.

        Retirement is not authenticated acknowledgement.
        The allocated sequence remains consumed and the original
        application payload must not be encrypted again automatically.
        """

        terminal_reasons = {
            "ack_recovery_exhausted",
            "receiver_ack_record_unavailable",
        }

        if reason not in terminal_reasons:
            raise ValueError(
                "packet retirement requires a terminal transport outcome"
            )

        with self._state_lock:
            if self._pending_rekey_reason is not None:
                raise RuntimeError(
                    "partial rekey must complete before packet retirement"
                )
            if (
                self._checkpoint_store is None
                or self._checkpoint_codec is None
            ):
                raise RuntimeError(
                    "durable checkpointing is required for packet retirement"
                )

            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "checkpoint persistence is uncertain; "
                    "restart and restore before packet retirement"
                )

            if not isinstance(packet, ProtectedPacket):
                raise TypeError("invalid pending packet type")

            if (
                self._pending_packet is None
                or self._pending_packet != packet
                or self._pending_application_payload is None
            ):
                raise RuntimeError(
                    "terminal retirement does not match the pending packet"
                )

            current = self._key_manager.committed_state

            if (
                packet.device_id != self.device_id
                or packet.session_id != self.session_id
                or packet.epoch != current.epoch
                or packet.sequence != self._packet_sequence
                or packet.state_digest != current.state_digest
            ):
                raise RuntimeError(
                    "pending packet does not match committed endpoint state"
                )

            previous_packet = self._pending_packet
            previous_payload = self._pending_application_payload
            previous_retransmissions = self._pending_retransmissions
            previous_ack_recovery_attempts = (
                self._pending_ack_recovery_attempts
            )
            previous_queue = list(self._application_queue)
            previous_queue_revision = self._application_queue_revision

            if (
                not self._application_queue
                or self._application_queue[0] != previous_payload
            ):
                raise RuntimeError(
                    "terminal packet does not match the durable FIFO head"
                )

            # Retire exactly one application transaction.
            self._application_queue.pop(0)
            self._application_queue_revision += 1

            self._pending_packet = None
            self._pending_application_payload = None
            self._pending_retransmissions = 0
            self._pending_ack_recovery_attempts = 0

            # Do not reset the packet sequence, cryptographic epoch,
            # session key or deferred key-update deadline.

            try:
                self._persist_checkpoint()

            except Exception:
                self._pending_packet = previous_packet
                self._pending_application_payload = previous_payload
                self._pending_retransmissions = previous_retransmissions
                self._pending_ack_recovery_attempts = (
                    previous_ack_recovery_attempts
                )
                self._application_queue = previous_queue
                self._application_queue_revision = previous_queue_revision

                # An ambiguous durable outcome requires restoration
                # before any further packet or queue mutation.
                self._queue_persistence_uncertain = True
                raise

    def verify_ack(
        self,
        ack: AckMessage,
        packet: ProtectedPacket,
        *,
        on_decryption_attempt=None,
    ):
        """Authenticate an ACK and durably complete an accepted packet.

        Returns:
            "accepted" or "rejected" for an authenticated ACK.
            None when validation or authentication fails.
        """
        with self._state_lock:
            if not isinstance(ack, AckMessage):
                return None

            if not isinstance(packet, ProtectedPacket):
                return None

            current = self._key_manager.committed_state

            if (
                packet.device_id != self.device_id
                or packet.session_id != self.session_id
                or packet.epoch != current.epoch
                or packet.sequence != self._packet_sequence
                or packet.state_digest != current.state_digest
            ):
                return None

            # ACK completion is permitted only for the exact packet
            # currently retained in the authenticated device checkpoint.
            if (
                self._pending_packet != packet
                or self._pending_application_payload is None
            ):
                return None

            if (
                ack.device_id != packet.device_id
                or ack.session_id != packet.session_id
                or ack.epoch != packet.epoch
                or ack.sequence != packet.sequence
                or ack.state_digest != packet.state_digest
            ):
                return None

            try:
                operational_keys = derive_operational_keys(
                    current.session_key,
                    device_id=self.device_id,
                    session_id=self.session_id,
                    epoch=packet.epoch,
                    transcript_hash=self._transcript_hash,
                )

                if on_decryption_attempt is not None:
                    on_decryption_attempt()

                status = decrypt_ack(
                    ack.payload,
                    ack.authenticator,
                    operational_keys["ack_aead_key"],
                    operational_keys["ack_nonce_key"],
                    device_id=ack.device_id,
                    session_id=ack.session_id,
                    transcript_hash=self._transcript_hash,
                    epoch=ack.epoch,
                    sequence=ack.sequence,
                    state_digest=ack.state_digest,
                )
            except Exception:
                return None

            if status != "accepted":
                return status

            # IV-F: preserve the pending transaction until
            # the authenticated partial-rekey requirement is resolved.
            if self._pending_rekey_reason is not None:
                return None

            if self._queue_persistence_uncertain:
                raise RuntimeError(
                    "application queue persistence is uncertain; "
                    "restart and restore the device before ACK completion"
                )

            previous_packet = self._pending_packet
            previous_payload = self._pending_application_payload
            previous_retransmissions = self._pending_retransmissions
            previous_ack_recovery_attempts = (
                self._pending_ack_recovery_attempts
            )
            previous_queue = list(self._application_queue)
            previous_queue_revision = self._application_queue_revision

            # The acknowledged packet must correspond to the durable FIFO
            # head. Never remove a different application payload.
            if (
                not self._application_queue
                or self._application_queue[0] != previous_payload
            ):
                raise RuntimeError(
                    "pending application payload does not match "
                    "the durable application FIFO head"
                )

            self._application_queue.pop(0)
            self._application_queue_revision += 1
            self._pending_packet = None
            self._pending_application_payload = None
            self._pending_retransmissions = 0
            self._pending_ack_recovery_attempts = 0

            try:
                # One authenticated checkpoint commits FIFO removal,
                # pending-state clearing and retry-counter reset:
                # FIFO removal, pending-packet clearing and plaintext clearing.
                self._persist_checkpoint()
            except Exception:
                # The SQLite outcome may be ambiguous. Restore the complete
                # in-memory pre-ACK state and block further queue mutations.
                self._pending_packet = previous_packet
                self._pending_application_payload = previous_payload
                self._pending_retransmissions = previous_retransmissions
                self._pending_ack_recovery_attempts = (
                    previous_ack_recovery_attempts
                )
                self._application_queue = previous_queue
                self._application_queue_revision = previous_queue_revision
                self._queue_persistence_uncertain = True
                raise

            return "accepted"

