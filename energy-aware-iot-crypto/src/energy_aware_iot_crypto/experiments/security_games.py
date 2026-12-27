"""Empirical security games for the EA-IoT framework.

These are implementation-level experiments, not formal cryptographic proofs.
"""
import argparse
import csv
import hashlib
import hmac
import json
import math
import platform
import random
import statistics
import sys
import tempfile
from datetime import datetime
from importlib import metadata as importlib_metadata
from dataclasses import replace
from pathlib import Path

from cryptography.exceptions import InvalidTag

from energy_aware_iot_crypto.crypto.aead import (
    decrypt_packet,
    encrypt_packet,
)
from energy_aware_iot_crypto.crypto.key_derivation import (
    derive_operational_keys,
)
from energy_aware_iot_crypto.crypto.key_evolution import (
    derive_initial_session_key,
    evolve_session_key,
)
from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)
from energy_aware_iot_crypto.device.iot_device import IoTDevice
from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)
from energy_aware_iot_crypto.control_server.control_protocol import ControlProtocol

def _confidence_interval(successes, observations, significance_level):
    """Return a two-sided Wilson score interval for a proportion."""
    if observations < 1:
        raise ValueError("confidence interval requires observations")
    if not 0 <= successes <= observations:
        raise ValueError("successes must be between zero and observations")
    if not 0.0 < significance_level < 1.0:
        raise ValueError("significance_level must be strictly between 0 and 1")

    z = statistics.NormalDist().inv_cdf(
        1.0 - significance_level / 2.0
    )
    proportion = successes / float(observations)
    denominator = 1.0 + z * z / observations
    center = (
        proportion + z * z / (2.0 * observations)
    ) / denominator
    margin = (
        z * math.sqrt(
            proportion * (1.0 - proportion) / observations
            + z * z / (4.0 * observations * observations)
        ) / denominator
    )
    return proportion, max(0.0, center - margin), min(1.0, center + margin)


def _packet_context(index):
    return {
        "device_id": "SECURITY_DEVICE_{:02d}".format(index % 25 + 1),
        "session_id": "SECURITY_SESSION_{:02d}".format(index % 25 + 1),
        "transcript_hash": hashlib.sha256(
            b"EA-IOT-SECURITY-TRANSCRIPT/"
            + str(index).encode("ascii")
        ).digest(),
        "epoch": 1,
        "sequence": index + 1,
        "state_digest": hashlib.sha256(
            b"EA-IOT-SECURITY-STATE/" + str(index).encode("ascii")
        ).digest(),
    }


def _operational_key(seed, index):
    material = hashlib.sha256(
        b"EA-IOT-SECURITY-MATERIAL/"
        + seed.to_bytes(8, "big")
        + index.to_bytes(8, "big")
    ).digest()
    context = _packet_context(index)
    return derive_operational_keys(
        material,
        device_id=context["device_id"],
        session_id=context["session_id"],
        epoch=context["epoch"],
        transcript_hash=context["transcript_hash"],
    )


def game_confidentiality(seed, trials):
    """Run an equal-length AEAD ciphertext first-byte diagnostic.

    This is a predefined statistical distinguisher, not a formal IND-CPA
    security experiment.
    """
    rng = random.Random(seed)
    correct = 0

    for index in range(trials):
        keys = _operational_key(seed, index)
        context = _packet_context(index)
        bit = rng.randint(0, 1)

        # Equal-length challenge messages with different first-byte values.
        plaintext = (
            b"\\x00" + (b"A" * 127)
            if bit == 0
            else b"\\xff" + (b"A" * 127)
        )

        ciphertext, _ = encrypt_packet(
            plaintext, keys["aead_key"], keys["enc_nonce_key"], **context
        )

        # Predefined distinguisher: classify using the first ciphertext byte.
        guess = 0 if ciphertext[0] < 128 else 1
        correct += int(guess == bit)

    return correct, (
        "equal-length ChaCha20-Poly1305 challenge; "
        "first-ciphertext-byte threshold distinguisher; "
        "chance baseline 0.5; empirical diagnostic only"
    )


def game_key_indistinguishability(seed, trials):
    """Compare actual device-derived operational keys with random challenges.

    This is a first-byte statistical diagnostic, not a formal PRF proof.
    """
    rng = random.Random(seed)
    correct = 0
    completed_trials = 0

    for index in range(trials):
        (
            device, receiver, server, shared, transcript,
            device_id, session_id,
        ) = _device_receiver(seed, index, "KEY-IND")

        configuration = _configuration(
            server, device_id, sequence=1,
            effective_epoch=1, depth=3,
        )
        device.apply_configuration(configuration)

        # Advance the actual device generator and session-key state.
        epoch_state = device.advance_key_epoch(step=1)

        derived = derive_operational_keys(
            epoch_state.session_key,
            device_id=device_id,
            session_id=session_id,
            epoch=epoch_state.epoch,
            transcript_hash=transcript,
        )["aead_key"]

        random_key = rng.getrandbits(256).to_bytes(32, "big")
        bit = rng.randint(0, 1)
        challenge = derived if bit == 0 else random_key

        # Predefined first-byte threshold distinguisher.
        guess = 0 if challenge[0] < 128 else 1
        correct += int(guess == bit)
        completed_trials += 1

    return (
        correct,
        "actual IoTDevice epoch transition and HKDF operational key; "
        "first-byte threshold diagnostic; chance baseline 0.5; "
        "completed trials={}".format(completed_trials),
    )


def game_authentication_forgery(seed, trials):
    """Test receiver-side rejection, state preservation, and AEAD AAD binding."""
    violations = 0

    for index in range(trials):
        trial_violation = False

        # Exercise the actual receiver for ciphertext, tag, and nonce attacks.
        for attack in ("ciphertext", "tag", "sequence"):
            (
                device, receiver, server, shared, transcript,
                device_id, session_id,
            ) = _device_receiver(
                seed, index * 3 + ("ciphertext", "tag", "sequence").index(attack),
                "FORGERY",
            )

            configuration = _configuration(
                server, device_id, sequence=1,
                effective_epoch=1, depth=3,
            )
            device.apply_configuration(configuration)
            receiver.apply_configuration(configuration)

            packet = device.protect_packet(
                b"authentication-forgery-test-" + str(index).encode("ascii")
            )

            if attack == "ciphertext":
                changed = bytearray(packet.payload)
                changed[0] ^= 1
                forged = replace(packet, payload=bytes(changed))
            elif attack == "tag":
                changed = bytearray(packet.authenticator)
                changed[0] ^= 1
                forged = replace(packet, authenticator=bytes(changed))
            else:
                forged = replace(packet, sequence=packet.sequence + 1)

            epoch_before = receiver.current_epoch
            sequence_before = receiver.last_sequence
            checkpoint_before = receiver._generator.export_checkpoint()
            last_packet_before = receiver._last_accepted_packet

            result = receiver.receive(forged)

            state_unchanged = (
                receiver.current_epoch == epoch_before
                and receiver.last_sequence == sequence_before
                and receiver._generator.export_checkpoint() == checkpoint_before
                and receiver._last_accepted_packet is last_packet_before
            )

            if result.accepted or not state_unchanged:
                trial_violation = True

        # Test AEAD associated-data binding independently of receiver identity checks.
        context = _packet_context(index)
        keys = _operational_key(seed, index)
        plaintext = b"associated-data-authentication-test"
        ciphertext, tag = encrypt_packet(
            plaintext, keys["aead_key"], keys["enc_nonce_key"], **context
        )
        altered_context = dict(context)
        altered_context["device_id"] = "ATTACKER_DEVICE"

        try:
            decrypt_packet(
                ciphertext,
                tag,
                keys["aead_key"],
                keys["enc_nonce_key"],
                **altered_context
            )
            trial_violation = True
        except (InvalidTag, ValueError):
            pass

        violations += int(trial_violation)

    return violations, (
        "four forgery checks per trial; a trial is counted as a violation "
        "if any forged input is accepted or receiver state changes: "
        "ciphertext, tag, and sequence-metadata tampering with receiver "
        "state-preservation checks, plus direct AEAD associated-data tampering"
    )


def _device_receiver(seed, index, prefix):
    from energy_aware_iot_crypto.control_server.control_protocol import (
        ControlProtocol,
    )
    from energy_aware_iot_crypto.device.iot_device import IoTDevice
    from energy_aware_iot_crypto.network.receiver import IoTReceiver

    device_id = "{}_DEVICE_{:04d}".format(prefix, index)
    session_id = "{}_SESSION_{:04d}".format(prefix, index)

    shared = hashlib.sha256(
        (prefix + "/SHARED/").encode("ascii")
        + seed.to_bytes(8, "big")
        + index.to_bytes(8, "big")
    ).digest()

    auth = hashlib.sha256(b"AUTH/" + shared).digest()
    transcript = hashlib.sha256(b"TRANSCRIPT/" + shared).digest()

    shared_z = hashlib.sha256(
        b"EA-IOT-SECURITY-SHARED-Z/" + shared
    ).digest()

    master_rekey_key = hashlib.sha256(
        b"EA-IOT-SECURITY-MASTER-REKEY/" + shared
    ).digest()

    checkpoint_directory = tempfile.TemporaryDirectory(
        prefix="ea_iot_security_"
    )
    checkpoint_store = CheckpointVersionStore(
        str(Path(checkpoint_directory.name) / "checkpoints.sqlite3")
    )

    server = ControlProtocol()

    server.register_device(
        device_id=device_id,
        session_id=session_id,
        authentication_key=auth,
        shared_secret=shared,
        transcript_hash=transcript,
        master_rekey_key=master_rekey_key,
    )

    device = IoTDevice(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared,
        shared_secret_z=shared_z,
        authentication_key=auth,
        transcript_hash=transcript,
        master_rekey_key=master_rekey_key,
        checkpoint_store=checkpoint_store,
        counter_store=checkpoint_store,
    )

    receiver = IoTReceiver(
        device_id=device_id,
        session_id=session_id,
        shared_secret=shared,
        shared_secret_z=shared_z,
        authentication_key=auth,
        transcript_hash=transcript,
        master_rekey_key=master_rekey_key,
        server_recovery_manager=server.recovery_manager,
        checkpoint_store=checkpoint_store,
        counter_store=checkpoint_store,
    )

    # Initialize the durable recovery epoch for this fresh session.
    if device.current_epoch != 0 or receiver.current_epoch != 0:
        raise RuntimeError(
            "Fresh security game endpoints must start at epoch zero"
        )

    durable_recovery_epoch = checkpoint_store.initialize_recovery_epoch(
        device_id,
        session_id,
        receiver.current_epoch,
    )

    if (
        durable_recovery_epoch != receiver.current_epoch
        or checkpoint_store.get_recovery_epoch(
            device_id, session_id
        ) != receiver.current_epoch
    ):
        raise RuntimeError(
            "Security game durable recovery epoch mismatch"
        )

    # Retain the temporary database while the endpoints are in use.
    device._security_checkpoint_directory = checkpoint_directory
    receiver._security_checkpoint_directory = checkpoint_directory

    return (
        device,
        receiver,
        server,
        shared,
        transcript,
        device_id,
        session_id,
    )

def _configuration(server, device_id, sequence, effective_epoch, depth):
    return server.create_configuration(
        device_id=device_id,
        sequence=sequence,
        whitening_probability=0.5,
        max_recovery_depth=depth,
        operating_mode="Medium",
        key_update_interval_steps=20,
        transmission_frequency_packets_per_second=2,
        issued_epoch=0,
        effective_epoch=effective_epoch,
    )


def game_replay_resistance(seed, trials):
    """Test replay rejection and complete receiver-state preservation."""
    replay_violations = 0

    for index in range(trials):
        (
            device, receiver, server, _, _, device_id, _
        ) = _device_receiver(seed, index, "REPLAY")

        config = _configuration(server, device_id, 1, 1, 3)
        device.apply_configuration(config)
        receiver.apply_configuration(config)

        packet = device.protect_packet(b"replay-game-payload")
        first = receiver.receive(packet)

        first_state_valid = (
            first.accepted
            and first.reason == "accepted"
            and first.payload == b"replay-game-payload"
            and receiver.current_epoch == packet.epoch
            and receiver.last_sequence == packet.sequence
            and receiver._last_accepted_packet is packet
        )

        checkpoint_before = receiver._generator.export_checkpoint()
        epoch_before = receiver.current_epoch
        sequence_before = receiver.last_sequence
        last_packet_before = receiver._last_accepted_packet

        replay = receiver.receive(packet)

        state_unchanged = (
            receiver.current_epoch == epoch_before
            and receiver.last_sequence == sequence_before
            and receiver._generator.export_checkpoint() == checkpoint_before
            and receiver._last_accepted_packet is last_packet_before
        )

        replay_rejected_correctly = (
            not replay.accepted
            and replay.reason == "duplicate_ack_eligible"
            and replay.payload is None
            and replay.epoch == epoch_before
            and replay.sequence == sequence_before
        )

        if not (
            first_state_valid
            and replay_rejected_correctly
            and state_unchanged
        ):
            replay_violations += 1

    return (
        replay_violations,
        "one exact replay of the latest accepted packet per trial; "
        "checks duplicate ACK eligibility without application redelivery, "
        "epoch, sequence, generator checkpoint, and last accepted packet"
    )



def game_state_compromise(seed, trials):
    """Compare generator-checkpoint disclosure with blind key guessing.

    The full-checkpoint attacker receives the generator checkpoint and
    reproduces the next epoch's temporary material.

    The session-key-only attacker receives the previous operational
    session key but not the next epoch's temporary material. It makes
    one independent uniformly random 256-bit key guess.

    This is an empirical compromise diagnostic, not a formal forward
    secrecy proof.
    """
    from energy_aware_iot_crypto.device.state_generator import (
        GenerationContext,
        StateGenerator,
    )

    rng = random.Random(seed ^ 0x5A17C0DE)
    full_checkpoint_reproductions = 0
    key_only_guesses = 0

    for index in range(trials):
        shared = hashlib.sha256(
            b"STATE-COMPROMISE/" + seed.to_bytes(8, "big")
            + index.to_bytes(8, "big")
        ).digest()

        shared_z = hashlib.sha256(
            b"EA-IOT-SECURITY-SHARED-Z/" + shared
        ).digest()

        transcript = hashlib.sha256(
            b"TRANSCRIPT/" + shared
        ).digest()

        context = GenerationContext(
            "STATE_DEVICE_{:04d}".format(index),
            "STATE_SESSION_{:04d}".format(index),
            transcript,
        )

        generator = StateGenerator(
            shared_secret=shared,
            context=context,
            initial_epoch=0,
        )

        # Bootstrap epoch uses the protocol's p_0 = 0 policy.
        generated_0 = generator.generate(0, 0.0)

        previous_key = derive_initial_session_key(
            shared_secret_z=shared_z,
            temporary_material_0=generated_0.temporary_material,
            session_binding=transcript,
            device_id=context.device_id,
            controller_id=context.control_center_id,
        )

        checkpoint = generator.export_checkpoint()

        attacker = StateGenerator(
            shared_secret=shared,
            context=context,
            initial_epoch=1,
        )
        attacker.restore_checkpoint(checkpoint)

        genuine_next = generator.generate(1, 0.5)
        attacker_next = attacker.generate(1, 0.5)

        reproduced = hmac.compare_digest(
            genuine_next.temporary_material,
            attacker_next.temporary_material,
        )
        full_checkpoint_reproductions += int(reproduced)

        actual_next_key = evolve_session_key(
            previous_session_key=previous_key,
            temporary_material=genuine_next.temporary_material,
            session_binding=transcript,
            next_epoch=1,
        )

        # The session-key-only attacker has no next-epoch temporary
        # material and makes one independent 256-bit blind guess.
        guessed_key = rng.getrandbits(256).to_bytes(32, "big")

        key_only_guesses += int(
            hmac.compare_digest(actual_next_key, guessed_key)
        )

    return (
        full_checkpoint_reproductions,
        key_only_guesses,
        "actual HKDF initial-key derivation and HKDF epoch evolution; "
        "generator-checkpoint reproduction versus one uniform "
        "256-bit session-key-only blind guess; empirical diagnostic",
    )

def game_state_compromise_checkpoint_only(seed, trials):
    """Test future-state reproduction after full generator-state disclosure.

    The attacker does not receive the original shared secret and deliberately
    bypasses the trusted restore API: this models disclosure of checkpoint
    contents, not successful forgery of its HMAC authenticator.
    """
    from energy_aware_iot_crypto.device.state_generator import (
        GenerationContext,
        StateGenerator,
    )
    from energy_aware_iot_crypto.crypto.hmac_drbg import HMACDRBGState
    from energy_aware_iot_crypto.crypto.state_conditioning import (
        IVCAuxiliaryConditioning,
    )
    from energy_aware_iot_crypto.device.whitening import Whitening

    reproductions = 0

    for index in range(trials):
        shared = hashlib.sha256(
            b"CHECKPOINT-ONLY/" + seed.to_bytes(8, "big")
            + index.to_bytes(8, "big")
        ).digest()
        transcript = hashlib.sha256(
            b"CHECKPOINT-TRANSCRIPT/" + shared
        ).digest()
        context = GenerationContext(
            "CHECKPOINT_DEVICE_{:04d}".format(index),
            "CHECKPOINT_SESSION_{:04d}".format(index),
            transcript,
        )

        genuine = StateGenerator(
            shared_secret=shared, context=context, initial_epoch=0
        )
        genuine.generate(0, 0.0)
        checkpoint = genuine.export_checkpoint()

        # Attacker has checkpoint contents and public session context only.
        # The unrelated secret is intentionally not the genuine shared secret.
        attacker = StateGenerator(
            shared_secret=hashlib.sha256(
                b"UNRELATED-ATTACKER-SECRET/" + seed.to_bytes(8, "big")
                + index.to_bytes(8, "big")
            ).digest(),
            context=context,
            initial_epoch=1,
        )

        # Reconstruct the current IV-C conditioning configuration from
        # disclosed Seed_i and public session context. This deliberately
        # bypasses checkpoint authentication to model content disclosure.
        attacker._seed = checkpoint["seed"]

        conditioning = IVCAuxiliaryConditioning(
            seed_i=checkpoint["seed"],
            t_sess=context.session_token,
            device_id=context.device_id,
            session_id=context.session_id,
            control_center_id=context.control_center_id,
        )

        if not hmac.compare_digest(
            conditioning.condition_key,
            checkpoint["condition_key"],
        ):
            raise RuntimeError(
                "disclosed checkpoint condition key does not match "
                "the reconstructed conditioning context"
            )

        conditioning.import_auxiliary_state(checkpoint["auxiliary_state"])
        attacker._conditioning = conditioning
        attacker._condition_key = conditioning.condition_key

        attacker._whitening = Whitening(
            whitening_key=conditioning.white_key,
            device_id=context.encoded_device_id,
            decision_truncation_bits=attacker._decision_truncation_bits,
            half_probability_threshold=attacker._half_probability_threshold,
        )

        drbg_key, drbg_value, reseed_counter = checkpoint["drbg_state"]
        attacker._drbg.restore_state(
            HMACDRBGState(
                key=drbg_key,
                value=drbg_value,
                reseed_counter=reseed_counter,
            )
        )
        attacker._last_epoch = checkpoint["last_epoch"]

        genuine_next = genuine.generate(1, 0.5)
        attacker_next = attacker.generate(1, 0.5)

        reproductions += int(
            hmac.compare_digest(
                genuine_next.temporary_material,
                attacker_next.temporary_material,
            )
        )

    return reproductions, (
        "full generator-checkpoint content disclosure, including seed, "
        "conditioning and DRBG state; original shared secret withheld; "
        "trusted restore API deliberately bypassed"
    )


def game_key_evolution(seed, trials):
    """Check actual device key evolution and a session-key-only blind guess.

    A parallel StateGenerator follows the same bootstrap and whitening
    inputs as the device. Its temporary material is passed through the
    protocol's actual derive_initial_session_key() and evolve_session_key()
    functions. The resulting expected key must match the committed device
    key. A separate attacker makes one uniform 256-bit blind guess.

    This is an implementation-conformance and empirical guessing
    diagnostic, not a formal forward secrecy proof.
    """
    from energy_aware_iot_crypto.device.state_generator import (
        GenerationContext,
        StateGenerator,
    )

    rng = random.Random(seed ^ 0x4B455931)
    successful_guesses = 0
    completed_trials = 0

    for index in range(trials):
        shared = hashlib.sha256(
            b"KEY-EVOLUTION/" + seed.to_bytes(8, "big")
            + index.to_bytes(8, "big")
        ).digest()

        shared_z = hashlib.sha256(
            b"EA-IOT-SECURITY-SHARED-Z/" + shared
        ).digest()

        master_rekey_key = hashlib.sha256(
            b"EA-IOT-SECURITY-MASTER-REKEY/" + shared
        ).digest()

        authentication_key = hashlib.sha256(
            b"KEY-EVOLUTION-AUTH/" + shared
        ).digest()

        transcript = hashlib.sha256(
            b"KEY-TRANSCRIPT/" + shared
        ).digest()

        device_id = "EVOLUTION_DEVICE_{:04d}".format(index)
        session_id = "EVOLUTION_SESSION_{:04d}".format(index)

        context = GenerationContext(
            device_id=device_id,
            session_id=session_id,
            transcript_hash=transcript,
        )

        # Reproduce the device's generator inputs independently.
        reference_generator = StateGenerator(
            shared_secret=shared,
            context=context,
            initial_epoch=0,
        )

        generated_0 = reference_generator.generate(0, 0.0)
        generated_1 = reference_generator.generate(1, 0.5)

        expected_initial_key = derive_initial_session_key(
            shared_secret_z=shared_z,
            temporary_material_0=generated_0.temporary_material,
            session_binding=transcript,
            device_id=device_id,
            controller_id=context.control_center_id,
        )

        expected_next_key = evolve_session_key(
            previous_session_key=expected_initial_key,
            temporary_material=generated_1.temporary_material,
            session_binding=transcript,
            next_epoch=1,
        )

        checkpoint_directory = tempfile.TemporaryDirectory(
            prefix="ea_iot_evolution_"
        )

        checkpoint_store = CheckpointVersionStore(
            str(Path(checkpoint_directory.name) / "checkpoints.sqlite3")
        )

        device = IoTDevice(
            device_id=device_id,
            session_id=session_id,
            shared_secret=shared,
            shared_secret_z=shared_z,
            authentication_key=authentication_key,
            transcript_hash=transcript,
            master_rekey_key=master_rekey_key,
            checkpoint_store=checkpoint_store,
            counter_store=checkpoint_store,
        )

        # Retain the temporary checkpoint database during this trial.
        device._security_checkpoint_directory = checkpoint_directory

        control = ControlProtocol()
        control.register_device(
            device_id=device_id,
            session_id=session_id,
            authentication_key=authentication_key,
            shared_secret=shared,
            transcript_hash=transcript,
            master_rekey_key=master_rekey_key,
        )

        configuration = control.create_configuration(
            device_id=device_id,
            sequence=1,
            whitening_probability=0.5,
            max_recovery_depth=3,
            operating_mode="Medium",
            key_update_interval_steps=20,
            transmission_frequency_packets_per_second=2,
            issued_epoch=0,
            effective_epoch=1,
        )

        device.apply_configuration(configuration)

        committed_state = device.advance_key_epoch(step=1)

        if device.current_epoch != 1 or committed_state.epoch != 1:
            raise RuntimeError(
                "Device did not commit the expected next key epoch"
            )

        # Verify the generated state independently before checking
        # the final HKDF-derived session key.
        expected_state_digest = hashlib.sha256(
            generated_1.whitened_output
            + generated_1.temporary_material
        ).digest()

        if not hmac.compare_digest(
            committed_state.state_digest,
            expected_state_digest,
        ):
            raise RuntimeError(
                "Actual IoTDevice generated state differs from "
                "the independent reference generator at epoch 1"
            )

        if device.last_whitening_applied != generated_1.whitening_applied:
            raise RuntimeError(
                "Actual IoTDevice whitening decision differs from "
                "the independent reference generator at epoch 1"
            )

        # Verify the actual committed key against the protocol's
        # HKDF initial-key and epoch-evolution calculations.
        if not hmac.compare_digest(
            committed_state.session_key,
            expected_next_key,
        ):
            raise RuntimeError(
                "Actual IoTDevice key differs from the protocol "
                "HKDF key-evolution calculation at epoch 1"
            )

        guessed_key = rng.getrandbits(256).to_bytes(32, "big")

        successful_guesses += int(
            hmac.compare_digest(committed_state.session_key, guessed_key)
        )

        completed_trials += 1

    return successful_guesses, (
        "actual IoTDevice epoch advancement verified against "
        "derive_initial_session_key() and evolve_session_key(); "
        "one uniform 256-bit session-key-only blind guess; "
        "completed trials={}".format(completed_trials)
    )

def game_bounded_recovery(seed, trials):
    """Check legitimate bounded recovery and rejection of over-depth/tampered packets."""
    violations = 0
    for index in range(trials):
        # Within-bound recovery: receiver misses epoch 1 and receives epoch 2.
        device, receiver, server, _, _, device_id, _ = _device_receiver(
            seed, index, "RECOVERY"
        )
        for epoch in (1, 2):
            config = _configuration(server, device_id, epoch, epoch, 2)
            device.apply_configuration(config)
            receiver.apply_configuration(config)
        device.advance_key_epoch(step=1)
        device.advance_key_epoch(step=2)
        packet = device.protect_packet(b"bounded-recovery-payload")
        synchronization_message = (
            device.create_current_synchronization_message()
        )

        recovered = receiver.receive(
            packet,
            synchronization_message=synchronization_message,
        )

        if not (
            recovered.accepted
            and recovered.reason == "recovered"
            and recovered.recovery_started
            and recovered.recovery_succeeded
            and recovered.recovery_work == 2
            and recovered.payload == b"bounded-recovery-payload"
            and receiver.current_epoch == device.current_epoch
            and receiver.last_sequence == packet.sequence
        ):
            violations += 1

        # Beyond-bound recovery must be rejected.
        device2, receiver2, server2, _, _, device_id2, _ = _device_receiver(
            seed, index, "OVERDEPTH"
        )
        for epoch in (1, 2):
            config = _configuration(server2, device_id2, epoch, epoch, 1)
            device2.apply_configuration(config)
            receiver2.apply_configuration(config)
        device2.advance_key_epoch(step=1)
        device2.advance_key_epoch(step=2)
        packet2 = device2.protect_packet(b"over-depth-payload")
        synchronization_message2 = (
            device2.create_current_synchronization_message()
        )

        epoch_before = receiver2.current_epoch
        sequence_before = receiver2.last_sequence
        checkpoint_before = receiver2._generator.export_checkpoint()

        rejected = receiver2.receive(
            packet2,
            synchronization_message=synchronization_message2,
        )

        if not (
            not rejected.accepted
            and rejected.reason == "recovery_depth_exceeded"
            and rejected.payload is None
            and rejected.recovery_started
            and not rejected.recovery_succeeded
            and rejected.recovery_work == 0
            and receiver2.current_epoch == epoch_before
            and receiver2.last_sequence == sequence_before
            and receiver2._generator.export_checkpoint()
                == checkpoint_before
        ):
            violations += 1

        # Tampered packet must not be accepted.
        device3, receiver3, server3, _, _, device_id3, _ = _device_receiver(
            seed, index, "TAMPER"
        )
        config3 = _configuration(server3, device_id3, 1, 1, 2)
        device3.apply_configuration(config3)
        receiver3.apply_configuration(config3)
        device3.advance_key_epoch(step=1)

        packet3 = device3.protect_packet(b"tamper-payload")

        synchronization_message3 = (
            device3.create_current_synchronization_message()
        )

        changed = bytearray(packet3.payload)
        changed[0] ^= 1
        tampered = replace(packet3, payload=bytes(changed))

        epoch_before = receiver3.current_epoch
        sequence_before = receiver3.last_sequence
        checkpoint_before = receiver3._generator.export_checkpoint()

        tamper_result = receiver3.receive(
            tampered,
            synchronization_message=synchronization_message3,
        )

        if not (
            not tamper_result.accepted
            and tamper_result.reason == "synchronization_packet_mismatch"
            and tamper_result.payload is None
            and tamper_result.recovery_started
            and not tamper_result.recovery_succeeded
            and tamper_result.recovery_work == 0
            and receiver3.current_epoch == epoch_before
            and receiver3.last_sequence == sequence_before
            and receiver3._generator.export_checkpoint()
                == checkpoint_before
        ):
            violations += 1

    return violations, "within-depth recovery, over-depth rejection, and tamper no-commit"


def _trial_record(game, trial_index, seed, successes, denominator, interpretation):
    record = {
        "game": game,
        "trial": trial_index + 1,
        "seed": seed,
        "observations": denominator,
        "interpretation": interpretation,
    }

    if game == "bounded_synchronization_recovery":
        record["violations"] = successes
        record["checks_passed"] = denominator - successes
        record["trial_violation"] = int(successes > 0)
    else:
        record["adversary_successes"] = successes
        record["adversary_success_rate"] = successes / float(denominator)

    return record


def summarize_games(trial_rows, significance_level):
    summaries = []
    category_by_game = {
        "confidentiality": "confidentiality",
        "key_indistinguishability": "key_indistinguishability",
        "authentication_forgery": "authentication_forgery",
        "replay_resistance": "replay_resistance",
        "state_compromise_shared_secret_and_checkpoint": "state_compromise",
        "state_compromise_session_key_only": "state_compromise",
        "state_compromise_checkpoint_only": "state_compromise",
        "key_evolution": "key_evolution_diagnostic",
        "bounded_synchronization_recovery": "bounded_synchronization_recovery",
    }
    names = sorted(set(row["game"] for row in trial_rows))
    unknown = set(names) - set(category_by_game)
    if unknown:
        raise ValueError(
            "unmapped security-game outcomes: {}".format(sorted(unknown))
        )

    for name in names:
        selected = [row for row in trial_rows if row["game"] == name]
        total_observations = sum(row["observations"] for row in selected)

        if name == "bounded_synchronization_recovery":
            total_violations = sum(row["violations"] for row in selected)
            total_checks_passed = sum(
                row["checks_passed"] for row in selected
            )
            trial_violations = sum(
                row["trial_violation"] for row in selected
            )
            rate, lower, upper = _confidence_interval(
                trial_violations, len(selected), significance_level
            )
            summaries.append({
                "category": category_by_game[name],
                "game": name,
                "trials": len(selected),
                "significance_level": significance_level,
                "confidence_level": 1.0 - significance_level,
                "violations": total_violations,
                "checks_passed": total_checks_passed,
                "observations": total_observations,
                "trial_violation_rate": rate,
                "ci_lower": lower,
                "ci_upper": upper,
                "ci_basis": "independent trials with at least one violation",
                "interpretation": selected[0]["interpretation"],
            })
        else:
            total_successes = sum(
                row["adversary_successes"] for row in selected
            )
            rate, lower, upper = _confidence_interval(
                total_successes, total_observations, significance_level
            )
            summaries.append({
                "category": category_by_game[name],
                "game": name,
                "trials": len(selected),
                "significance_level": significance_level,
                "confidence_level": 1.0 - significance_level,
                "adversary_successes": total_successes,
                "observations": total_observations,
                "adversary_success_rate": rate,
                "ci_lower": lower,
                "ci_upper": upper,
                "ci_basis": "pooled Bernoulli observations",
                "interpretation": selected[0]["interpretation"],
            })

    return summaries


def write_csv(path, rows):
    if not rows:
        raise ValueError("cannot write an empty result set")
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(dict.fromkeys(
        key for row in rows for key in row.keys()
    ))
    with path.open("w", newline="") as output_file:
        writer = csv.DictWriter(
            output_file, fieldnames=fieldnames, extrasaction="raise"
        )
        writer.writeheader()
        writer.writerows(rows)


def run_security_games(config, trials=None, return_trial_rows=False):
    if trials is None:
        trials = config.monte_carlo_trials
    if not isinstance(trials, int) or not 1 <= trials <= config.monte_carlo_trials:
        raise ValueError("trials must be within the configured trial range")

    games = []
    for trial_index in range(trials):
        seed = config.seed_for_trial(trial_index)

        successes, interpretation = game_confidentiality(seed, 1)
        games.append(_trial_record(
            "confidentiality", trial_index, seed, successes, 1, interpretation
        ))

        successes, interpretation = game_key_indistinguishability(seed, 1)
        games.append(_trial_record(
            "key_indistinguishability", trial_index, seed,
            successes, 1, interpretation
        ))

        successes, interpretation = game_authentication_forgery(seed, 1)
        games.append(_trial_record(
            "authentication_forgery", trial_index, seed,
            successes, 1, interpretation
        ))

        successes, interpretation = game_replay_resistance(seed, 1)
        games.append(_trial_record(
            "replay_resistance", trial_index, seed,
            successes, 1, interpretation
        ))

        full, key_only, interpretation = game_state_compromise(seed, 1)
        games.append(_trial_record(
            "state_compromise_shared_secret_and_checkpoint", trial_index, seed,
            full, 1,
            "shared-secret plus generator-checkpoint disclosure; future-state reproduction"
        ))
        games.append(_trial_record(
            "state_compromise_session_key_only", trial_index, seed,
            key_only, 1, interpretation
        ))

        checkpoint_only, checkpoint_description = (
            game_state_compromise_checkpoint_only(seed, 1)
        )
        games.append(_trial_record(
            "state_compromise_checkpoint_only", trial_index, seed,
            checkpoint_only, 1, checkpoint_description
        ))

        successes, interpretation = game_key_evolution(seed, 1)
        games.append(_trial_record(
            "key_evolution", trial_index, seed,
            successes, 1, interpretation
        ))

        successes, interpretation = game_bounded_recovery(seed, 1)
        games.append(_trial_record(
            "bounded_synchronization_recovery", trial_index, seed,
            successes, 3, interpretation
        ))

    summaries = summarize_games(games, config.significance_level)
    if return_trial_rows:
        return summaries, games
    return summaries




def write_experiment_metadata(path, config, trials, command_line):
    """Write environment, configuration, source, and seed provenance."""
    project_root = Path(__file__).resolve().parents[3]
    config_path = config.path.resolve()
    source_path = Path(__file__).resolve()

    def sha256_file(file_path):
        digest = hashlib.sha256()
        with file_path.open("rb") as input_file:
            for chunk in iter(lambda: input_file.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    package_versions = {}
    for package in ("PyYAML", "cryptography"):
        try:
            package_versions[package] = importlib_metadata.version(package)
        except importlib_metadata.PackageNotFoundError:
            package_versions[package] = "not-installed"

    metadata_record = {
        "experiment": "EA-IoT empirical security games",
        "experiment_type": (
            "implementation-level empirical diagnostics using actual protocol "
            "HKDF key evolution; not formal cryptographic proofs"
        ),
        "generated_utc": datetime.utcnow().replace(
            microsecond=0
        ).isoformat() + "Z",
        "command_line": command_line,
        "trials_per_game": trials,
        "number_of_games": 7,
        "number_of_detailed_outcome_series": 9,
        "security_game_categories": [
            "confidentiality",
            "key_indistinguishability",
            "authentication_forgery",
            "replay_resistance",
            "state_compromise",
            "key_evolution_diagnostic",
            "bounded_synchronization_recovery",
        ],
        "significance_level": config.significance_level,
        "confidence_level": 1.0 - config.significance_level,
        "random_seed_start": config.seed_start,
        "random_seed_end": config.seed_start + trials - 1,
        "configured_seed_end": config.seed_end,
        "confidence_interval": (
            "two-sided {:.2f}% Wilson score interval".format(
                (1.0 - config.significance_level) * 100.0
            )
        ),
        "python_version": sys.version,
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "package_versions": package_versions,
        "configuration_file": str(config_path.relative_to(project_root)),
        "configuration_sha256": sha256_file(config_path),
        "security_games_source": str(source_path.relative_to(project_root)),
        "security_games_source_sha256": sha256_file(source_path),
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as output_file:
        json.dump(metadata_record, output_file, indent=2, sort_keys=True)
        output_file.write("\n")

def main():
    parser = argparse.ArgumentParser(
        description="Run empirical EA-IoT cryptographic security games."
    )
    parser.add_argument("--trials", type=int, default=None)
    parser.add_argument("--output-dir", default="results/security_games")
    args = parser.parse_args()

    config = SimulationConfiguration()
    trials = (
        args.trials
        if args.trials is not None
        else config.monte_carlo_trials
    )
    summaries, trial_rows = run_security_games(
        config, trials=trials, return_trial_rows=True
    )
    output_dir = Path(args.output_dir)
    write_csv(output_dir / "security_game_trial_results.csv", trial_rows)
    write_csv(output_dir / "security_game_summary.csv", summaries)
    write_experiment_metadata(
        output_dir / "security_game_metadata.json",
        config,
        trials,
        sys.argv,
    )

    print("Security games completed: {}".format(len(summaries)))
    print("Independent trials per game: {}".format(trials))
    for row in summaries:
        if row["game"] == "bounded_synchronization_recovery":
            print(
                "{:<40} violations={}/{} checks_passed={}/{} "
                "trial_violation_rate={:.6f} CI{:.2f}%=[{:.6f},{:.6f}]".format(
                    row["game"],
                    row["violations"],
                    row["observations"],
                    row["checks_passed"],
                    row["observations"],
                    row["trial_violation_rate"],
                    row["confidence_level"] * 100.0,
                    row["ci_lower"],
                    row["ci_upper"],
                )
            )
        else:
            print(
                "{:<40} success={:.6f} ({}/{}) CI{:.2f}%=[{:.6f},{:.6f}]".format(
                    row["game"],
                    row["adversary_success_rate"],
                    row["adversary_successes"],
                    row["observations"],
                    row["confidence_level"] * 100.0,
                    row["ci_lower"],
                    row["ci_upper"],
                )
            )
    print("Results: {}".format(output_dir.resolve()))


if __name__ == "__main__":
    main()
