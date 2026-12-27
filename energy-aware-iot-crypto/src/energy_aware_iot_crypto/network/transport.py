"""Reliable stop-and-wait transport for protected IoT packets."""

import random
from dataclasses import dataclass
from typing import Optional

from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.network.receiver import IoTReceiver


@dataclass(frozen=True)
class TransmissionResult:
    delivered: bool
    acknowledged: bool
    payload: object
    data_transmissions: int
    ack_transmissions: int
    data_drops: int
    ack_drops: int
    duplicate_suppressions: int
    retransmissions: int
    final_ack_status: object
    failure_reason: Optional[str] = None
    recovery_attempts: int = 0
    recovery_work: int = 0
    data_receipts: int = 0
    data_decryption_attempts: int = 0
    ack_receipts: int = 0
    ack_decryption_attempts: int = 0
    ack_recovery_attempts: int = 0
    recovery_successes: int = 0
    recovery_failures: int = 0


class ReliablePacketTransport:
    """Simulate independent data and ACK channels using stop-and-wait."""

    def __init__(
        self,
        *,
        data_loss_probability=0.0,
        ack_loss_probability=0.0,
        maximum_retransmissions=3,
        maximum_ack_recovery_attempts=3,
        seed=1001,
    ):
        for name, probability in (
            ("data_loss_probability", data_loss_probability),
            ("ack_loss_probability", ack_loss_probability),
        ):
            if (
                not isinstance(probability, (int, float))
                or isinstance(probability, bool)
                or not 0.0 <= probability <= 1.0
            ):
                raise ValueError("{} must be in [0, 1]".format(name))

        if (
            not isinstance(maximum_retransmissions, int)
            or isinstance(maximum_retransmissions, bool)
            or maximum_retransmissions < 0
        ):
            raise ValueError("maximum_retransmissions must be non-negative")

        if (
            not isinstance(maximum_ack_recovery_attempts, int)
            or isinstance(maximum_ack_recovery_attempts, bool)
            or maximum_ack_recovery_attempts < 0
        ):
            raise ValueError(
                "maximum_ack_recovery_attempts must be non-negative"
            )

        if not isinstance(seed, int) or isinstance(seed, bool):
            raise ValueError("seed must be an integer")

        self.data_loss_probability = float(data_loss_probability)
        self.ack_loss_probability = float(ack_loss_probability)
        self.maximum_retransmissions = maximum_retransmissions
        self.maximum_ack_recovery_attempts = maximum_ack_recovery_attempts

        self._data_rng = random.Random(seed)
        self._ack_rng = random.Random(seed + 1)

        # ACK-only recovery attempts are persisted by the device alongside
        # the exact pending packet, so process restarts cannot reset the cap.

    def transmit(
        self,
        device: IoTDevice,
        receiver: IoTReceiver,
        payload: bytes,
        *,
        remaining_recovery_attempts: Optional[int] = None,
        remaining_recovery_work: Optional[int] = None,
    ) -> TransmissionResult:
        """Transmit one packet subject to the remaining recovery budget."""

        if not isinstance(device, IoTDevice):
            raise TypeError("device must be an IoTDevice")
        if not isinstance(receiver, IoTReceiver):
            raise TypeError("receiver must be an IoTReceiver")
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")

        if remaining_recovery_attempts is not None and (
            not isinstance(remaining_recovery_attempts, int)
            or isinstance(remaining_recovery_attempts, bool)
            or remaining_recovery_attempts < 0
        ):
            raise ValueError("remaining recovery attempts must be non-negative")

        if remaining_recovery_work is not None and (
            not isinstance(remaining_recovery_work, int)
            or isinstance(remaining_recovery_work, bool)
            or remaining_recovery_work < 0
        ):
            raise ValueError("remaining recovery work must be non-negative")

        # IV-F: a deferred authenticated recovery failure
        # must be resolved through partial rekey before transport.
        if device.pending_rekey_reason is not None:
            return TransmissionResult(
                delivered=False,
                acknowledged=False,
                payload=None,
                data_transmissions=0,
                ack_transmissions=0,
                data_drops=0,
                ack_drops=0,
                duplicate_suppressions=0,
                retransmissions=0,
                final_ack_status=None,
                failure_reason="partial_rekey_required",
                recovery_attempts=0,
                recovery_work=0,
                data_receipts=0,
                ack_recovery_attempts=0,
            )

        pending_packet = device.pending_packet
        new_packet = pending_packet is None

        if pending_packet is not None:
            pending_payload = device.pending_application_payload

            if pending_payload is None:
                raise RuntimeError(
                    "pending packet has no recoverable application payload"
                )

            if payload != pending_payload:
                raise ValueError(
                    "a different application payload cannot replace "
                    "the currently pending packet"
                )

            # Reuse the exact persisted ciphertext, epoch and sequence.
            packet = pending_packet
        else:
            # IV-F: defer before encryption when the recovery
            # budget cannot accommodate the initial transmission.
            if device.current_epoch > receiver.current_epoch:
                gap = device.current_epoch - receiver.current_epoch
                permitted_depth = receiver.recovery_depth_for_epoch(
                    device.current_epoch
                )

                attempts_exhausted = (
                    remaining_recovery_attempts is not None
                    and remaining_recovery_attempts == 0
                )

                work_exhausted = (
                    gap <= permitted_depth
                    and remaining_recovery_work is not None
                    and gap > remaining_recovery_work
                )

                if attempts_exhausted or work_exhausted:
                    return TransmissionResult(
                        delivered=False,
                        acknowledged=False,
                        payload=None,
                        data_transmissions=0,
                        ack_transmissions=0,
                        data_drops=0,
                        ack_drops=0,
                        duplicate_suppressions=0,
                        retransmissions=0,
                        final_ack_status=None,
                        failure_reason="recovery_budget_exhausted",
                        recovery_attempts=0,
                        recovery_work=0,
                        data_receipts=0,
                        ack_recovery_attempts=0,
                    )

            packet = device.protect_packet(payload)

        persisted_retries = device.pending_retransmissions
        if persisted_retries > self.maximum_retransmissions:
            raise RuntimeError(
                "persisted retry count exceeds configured maximum"
            )

        remaining_retries = (
            self.maximum_retransmissions - persisted_retries
        )

        # A pending packet with an exhausted data retry budget may still
        # have been accepted by the receiver while all ACK frames were lost.
        # In that case, regenerate an ACK for the exact persisted ciphertext.
        # This path never retransmits data or changes the retry counter.
        if not new_packet and remaining_retries == 0:
            attempts_used = device.pending_ack_recovery_attempts

            if attempts_used >= self.maximum_ack_recovery_attempts:
                return TransmissionResult(
                    delivered=False,
                    acknowledged=False,
                    payload=None,
                    data_transmissions=0,
                    ack_transmissions=0,
                    data_drops=0,
                    ack_drops=0,
                    duplicate_suppressions=0,
                    retransmissions=0,
                    final_ack_status=None,
                    failure_reason="ack_recovery_exhausted",
                    recovery_attempts=0,
                    recovery_work=0,
                    data_receipts=0,
                )

            # The receiver can regenerate an ACK only while its authenticated
            # checkpoint retains this exact packet's acceptance fingerprint.
            try:
                ack = receiver.create_ack(packet)
            except ValueError:
                return TransmissionResult(
                    delivered=False,
                    acknowledged=False,
                    payload=None,
                    data_transmissions=0,
                    ack_transmissions=0,
                    data_drops=0,
                    ack_drops=0,
                    duplicate_suppressions=0,
                    retransmissions=0,
                    final_ack_status=None,
                    failure_reason="receiver_ack_record_unavailable",
                    recovery_attempts=0,
                    recovery_work=0,
                    data_receipts=0,
                )

            # Persist the attempt before emitting an ACK-only frame. If
            # persistence is uncertain, no ACK frame is sent.
            device.record_pending_ack_recovery_attempt(packet)

            if self._ack_rng.random() < self.ack_loss_probability:
                return TransmissionResult(
                    delivered=False,
                    acknowledged=False,
                    payload=None,
                    data_transmissions=0,
                    ack_transmissions=1,
                    ack_recovery_attempts=1,
                    data_drops=0,
                    ack_drops=1,
                    duplicate_suppressions=0,
                    retransmissions=0,
                    final_ack_status=None,
                    failure_reason="ack_timeout",
                    recovery_attempts=0,
                    recovery_work=0,
                    data_receipts=0,
                )

            ack_decryption_attempts = 0

            def record_ack_decryption():
                nonlocal ack_decryption_attempts
                ack_decryption_attempts += 1

            final_ack_status = device.verify_ack(
                ack,
                packet,
                on_decryption_attempt=record_ack_decryption,
            )

            if final_ack_status is None:
                raise RuntimeError(
                    "sender rejected the regenerated receiver ACK"
                )

            if final_ack_status == "accepted":
                return TransmissionResult(
                    delivered=False,
                    acknowledged=True,
                    payload=None,
                    data_transmissions=0,
                    ack_transmissions=1,
                    ack_recovery_attempts=1,
                    data_drops=0,
                    ack_drops=0,
                    duplicate_suppressions=0,
                    retransmissions=0,
                    final_ack_status=final_ack_status,
                    ack_receipts=1,
                    ack_decryption_attempts=ack_decryption_attempts,
                    failure_reason=None,
                    recovery_attempts=0,
                    recovery_work=0,
                    data_receipts=0,
                )

            return TransmissionResult(
                delivered=False,
                acknowledged=False,
                payload=None,
                data_transmissions=0,
                ack_transmissions=1,
                ack_recovery_attempts=1,
                data_drops=0,
                ack_drops=0,
                duplicate_suppressions=0,
                retransmissions=0,
                final_ack_status=final_ack_status,
                failure_reason="ack_rejected",
                ack_receipts=1,
                ack_decryption_attempts=ack_decryption_attempts,
                recovery_attempts=0,
                recovery_work=0,
                data_receipts=0,
            )

        delivered = False
        acknowledgement_eligible = False
        acknowledged = False
        recovery_attempts = 0
        recovery_successes = 0
        recovery_failures = 0
        recovery_work = 0
        data_receipts = 0
        data_decryption_attempts = 0
        ack_receipts = 0
        ack_decryption_attempts = 0
        retry_attempts_this_call = 0

        def record_ack_decryption():
            nonlocal ack_decryption_attempts
            ack_decryption_attempts += 1

        data_transmissions = 0
        ack_transmissions = 0
        data_drops = 0
        ack_drops = 0
        duplicate_suppressions = 0
        final_ack_status = None
        received_payload = None
        failure_reason = None

        # A new packet gets one initial attempt plus Rmax retries.
        # A previously pending packet gets only its remaining retries.
        attempt_limit = remaining_retries + (1 if new_packet else 0)

        for attempt_index in range(attempt_limit):
            # Budget exhaustion must not consume a data retry.
            if packet.epoch > receiver.current_epoch:
                gap = packet.epoch - receiver.current_epoch
                permitted_depth = receiver.recovery_depth_for_epoch(
                    packet.epoch
                )

                # Excessive gaps still require authentication.
                if (
                    remaining_recovery_attempts is not None
                    and recovery_attempts >= remaining_recovery_attempts
                ):
                    failure_reason = "recovery_budget_exhausted"
                    break

                # Reconstruction work is needed only for bounded gaps.
                if (
                    gap <= permitted_depth
                    and remaining_recovery_work is not None
                    and recovery_work + gap > remaining_recovery_work
                ):
                    failure_reason = "recovery_budget_exhausted"
                    break

            is_retransmission = (not new_packet) or attempt_index > 0

            if is_retransmission:
                # Persist the retry before putting the packet on the channel.
                device.record_pending_retransmission(packet)
                retry_attempts_this_call += 1

            data_transmissions += 1

            if self._data_rng.random() < self.data_loss_probability:
                data_drops += 1
                continue

            data_receipts += 1

            synchronization_message = None

            if packet.epoch > receiver.current_epoch:
                synchronization_message = (
                    device.create_current_synchronization_message()
                )

            receive_result = receiver.receive(
                packet,
                synchronization_message=synchronization_message,
            )

            if (
                receive_result.recovery_succeeded
                and not receive_result.recovery_started
            ):
                raise RuntimeError(
                    "recovery success without a recovery attempt"
                )

            if (
                receive_result.recovery_succeeded
                and not receive_result.accepted
            ):
                raise RuntimeError(
                    "successful recovery without receiver acceptance"
                )

            if receive_result.recovery_started:
                recovery_attempts += 1

                if receive_result.recovery_succeeded:
                    recovery_successes += 1
                else:
                    recovery_failures += 1

            recovery_work += receive_result.recovery_work
            data_decryption_attempts += (
                receive_result.data_decryption_attempts
            )

            if receive_result.accepted:
                if delivered:
                    raise RuntimeError(
                        "receiver accepted the same application packet twice"
                    )
                delivered = True
                acknowledgement_eligible = True
                received_payload = receive_result.payload

            elif (
                receive_result.reason == "duplicate_ack_eligible"
                or (
                    delivered
                    and receive_result.reason in (
                        "unexpected_epoch",
                        "replayed_or_invalid_sequence",
                    )
                )
            ):
                # An exact previously accepted packet is not delivered again.
                # It remains eligible for authenticated ACK regeneration.
                acknowledgement_eligible = True
                duplicate_suppressions += 1
            else:
                failure_reason = receive_result.reason
                break

            ack = receiver.create_ack(packet)
            ack_transmissions += 1

            if self._ack_rng.random() < self.ack_loss_probability:
                ack_drops += 1
                continue

            ack_receipts += 1
            final_ack_status = device.verify_ack(
                ack,
                packet,
                on_decryption_attempt=record_ack_decryption,
            )

            if final_ack_status is None:
                raise RuntimeError("sender rejected the receiver ACK")

            if final_ack_status == "accepted":
                acknowledged = True
                break

        if not acknowledged and failure_reason is None:
            if (
                device.pending_packet == packet
                and device.pending_retransmissions
                >= self.maximum_retransmissions
            ):
                failure_reason = "retry_limit_exceeded"
            else:
                failure_reason = (
                    "ack_timeout"
                    if acknowledgement_eligible
                    else "data_delivery_timeout"
                )

        if recovery_attempts != (
            recovery_successes + recovery_failures
        ):
            raise RuntimeError(
                "inconsistent transport recovery outcome accounting"
            )

        return TransmissionResult(
            delivered=delivered,
            acknowledged=acknowledged,
            payload=received_payload,
            data_transmissions=data_transmissions,
            ack_transmissions=ack_transmissions,
            data_drops=data_drops,
            ack_drops=ack_drops,
            duplicate_suppressions=duplicate_suppressions,
            retransmissions=retry_attempts_this_call,
            final_ack_status=final_ack_status,
            failure_reason=failure_reason,
            recovery_attempts=recovery_attempts,
            recovery_work=recovery_work,
            recovery_successes=recovery_successes,
            recovery_failures=recovery_failures,
            data_receipts=data_receipts,
            data_decryption_attempts=data_decryption_attempts,
            ack_receipts=ack_receipts,
            ack_decryption_attempts=ack_decryption_attempts,
        )
