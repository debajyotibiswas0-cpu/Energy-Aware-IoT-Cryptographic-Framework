"""Controlled recovery-energy experiment for the proposed model."""

from dataclasses import dataclass
from math import isfinite

from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)


EXPERIMENT_NAME = "recovery_energy_vs_epoch_gap"

DEFAULT_OUTPUT_ROOT = (
    "results/monte_carlo/recovery_energy"
)

EPOCH_GAPS = tuple(range(1, 11))

MODE_INITIAL_ENERGY = (
    ("HIGH", 1.0),
    ("MEDIUM", 0.5),
    ("LOW", 0.2),
)

PAYLOAD_BYTES = 128

OFFERED_LOAD = 3.0

DATA_LOSS_PROBABILITY = 0.0

ACK_LOSS_PROBABILITY = 0.0

ENERGY_SENSITIVITY = "nominal_cost"


@dataclass(frozen=True)
class RecoveryEnergyScenario:
    case_id: str
    operating_mode: str
    initial_energy: float
    epoch_gap: int
    maximum_recovery_depth: int
    expected_mechanism: str
    payload_bytes: int
    offered_load: float
    data_loss_probability: float
    ack_loss_probability: float
    energy_sensitivity: str


def validate_recovery_scenarios(config, scenarios):
    """Validate the complete controlled factorial design."""

    scenarios = tuple(scenarios)

    expected_pairs = {
        (mode, gap)
        for mode, _ in MODE_INITIAL_ENERGY
        for gap in EPOCH_GAPS
    }

    expected_energy = dict(MODE_INITIAL_ENERGY)

    if len(scenarios) != len(expected_pairs):
        raise ValueError(
            "Incomplete recovery-energy scenario design"
        )

    observed_pairs = set()
    observed_ids = set()

    for case in scenarios:

        if not isinstance(case, RecoveryEnergyScenario):
            raise TypeError("Invalid recovery scenario")

        pair = (case.operating_mode, case.epoch_gap)

        if pair not in expected_pairs:
            raise ValueError("Unexpected mode-gap pair")

        if pair in observed_pairs:
            raise ValueError("Duplicate mode-gap pair")

        if case.case_id in observed_ids:
            raise ValueError("Duplicate scenario identifier")

        expected_id = "{}_gap_{:02d}".format(
            case.operating_mode.lower(),
            case.epoch_gap,
        )

        if case.case_id != expected_id:
            raise ValueError("Invalid scenario identifier")

        if (
            isinstance(case.epoch_gap, bool)
            or not isinstance(case.epoch_gap, int)
        ):
            raise ValueError("Invalid epoch gap")

        if (
            isinstance(case.initial_energy, bool)
            or not isinstance(
                case.initial_energy, (int, float)
            )
            or not isfinite(case.initial_energy)
            or case.initial_energy
            != expected_energy[case.operating_mode]
        ):
            raise ValueError("Invalid initial energy")

        mode_config = config.operating_modes[
            case.operating_mode.lower()
        ]

        configured_depth = mode_config[
            "maximum_recovery_depth"
        ]

        if (
            isinstance(case.maximum_recovery_depth, bool)
            or not isinstance(
                case.maximum_recovery_depth, int
            )
            or case.maximum_recovery_depth <= 0
            or case.maximum_recovery_depth
            != configured_depth
        ):
            raise ValueError("Recovery depth mismatch")

        expected_mechanism = (
            "bounded_recovery"
            if case.epoch_gap <= configured_depth
            else "partial_rekey"
        )

        if case.expected_mechanism != expected_mechanism:
            raise ValueError("Recovery mechanism mismatch")

        if (
            case.payload_bytes != PAYLOAD_BYTES
            or case.payload_bytes
            not in config.payload_sizes_bytes
        ):
            raise ValueError("Invalid payload size")

        if (
            case.offered_load != OFFERED_LOAD
            or case.offered_load
            not in config.offered_load_scenarios
        ):
            raise ValueError("Invalid offered load")

        if (
            case.data_loss_probability
            != DATA_LOSS_PROBABILITY
            or case.data_loss_probability
            not in config.packet_loss_probabilities
        ):
            raise ValueError("Invalid data loss probability")

        if (
            case.ack_loss_probability
            != ACK_LOSS_PROBABILITY
            or case.ack_loss_probability
            not in config.ack_loss_probabilities
        ):
            raise ValueError("Invalid ACK loss probability")

        if case.energy_sensitivity != ENERGY_SENSITIVITY:
            raise ValueError("Invalid energy sensitivity")

        observed_pairs.add(pair)
        observed_ids.add(case.case_id)

    if observed_pairs != expected_pairs:
        raise ValueError("Missing mode-gap combinations")

    return scenarios


def build_recovery_scenarios(config=None):
    """Construct scenarios using active configuration depths."""

    if config is None:
        config = SimulationConfiguration()

    scenarios = []

    for mode, initial_energy in MODE_INITIAL_ENERGY:

        depth = config.operating_modes[
            mode.lower()
        ]["maximum_recovery_depth"]

        for gap in EPOCH_GAPS:

            scenarios.append(
                RecoveryEnergyScenario(
                    case_id="{}_gap_{:02d}".format(
                        mode.lower(), gap
                    ),
                    operating_mode=mode,
                    initial_energy=initial_energy,
                    epoch_gap=gap,
                    maximum_recovery_depth=depth,
                    expected_mechanism=(
                        "bounded_recovery"
                        if gap <= depth
                        else "partial_rekey"
                    ),
                    payload_bytes=PAYLOAD_BYTES,
                    offered_load=OFFERED_LOAD,
                    data_loss_probability=(
                        DATA_LOSS_PROBABILITY
                    ),
                    ack_loss_probability=(
                        ACK_LOSS_PROBABILITY
                    ),
                    energy_sensitivity=ENERGY_SENSITIVITY,
                )
            )

    return validate_recovery_scenarios(
        config, scenarios
    )


RECOVERY_DEVICE_ID = "DEVICE_01"

RECOVERY_OBSERVATION_STEP = 1

CONTROLLED_INITIAL_QUEUE_PACKETS = 1


@dataclass(frozen=True)
class PreparedRecoveryTrial:
    """Prepared session before the measured recovery step."""

    scenario: RecoveryEnergyScenario
    seed: int
    device_id: str
    engine: object
    observation_step: int
    device_epoch_before: int
    receiver_epoch_before: int
    residual_energy_before: float
    initial_queue_packets: int


def prepare_recovery_trial(
    *,
    config,
    scenario,
    seed,
    counter_store,
):
    """Establish controlled divergence without measuring setup energy."""

    from energy_aware_iot_crypto.simulation.engine import (
        FleetSimulationEngine,
    )

    from energy_aware_iot_crypto.energy.cost_model import (
        NormalizedEnergyCostModel,
    )

    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    if not isinstance(config, SimulationConfiguration):
        raise TypeError("Invalid simulation configuration")

    if not isinstance(scenario, RecoveryEnergyScenario):
        raise TypeError("Invalid recovery-energy scenario")

    if scenario not in build_recovery_scenarios(config):
        raise ValueError("Scenario is outside the configured design")

    if (
        isinstance(seed, bool)
        or not isinstance(seed, int)
        or not config.seed_start <= seed <= config.seed_end
    ):
        raise ValueError("Seed is outside the configured trial range")

    if not isinstance(counter_store, CheckpointVersionStore):
        raise TypeError("An isolated checkpoint store is required")

    device_id = RECOVERY_DEVICE_ID

    session_namespace = "recovery-{}-seed-{}".format(
        scenario.case_id,
        seed,
    )

    session_id = "simulation-session-{}-{}".format(
        device_id,
        session_namespace,
    )

    if counter_store.get_bootstrap_session(
        device_id,
        session_id,
    ) is not None:
        raise RuntimeError(
            "Recovery trial requires a fresh bootstrap session"
        )

    energy_model = NormalizedEnergyCostModel(
        sensitivity=scenario.energy_sensitivity,
        configuration=config,
    )

    engine = FleetSimulationEngine(
        offered_loads={
            device_id: scenario.offered_load,
        },
        seed=seed,
        packet_loss_probability=(
            scenario.data_loss_probability
        ),
        ack_loss_probability=(
            scenario.ack_loss_probability
        ),
        payload_bytes=scenario.payload_bytes,
        controller_interval_steps=(
            config.controller_interval_steps
        ),
        initial_energy=scenario.initial_energy,
        energy_model=energy_model,
        configuration=config,
        counter_store=counter_store,
        session_namespace=session_namespace,
    )

    device = engine.devices[device_id]
    receiver = engine.receivers[device_id]

    if engine.device_ids != (device_id,):
        raise RuntimeError("Expected exactly one controlled device")

    actual_mode = (
        engine.energy.policies[device_id].mode.upper()
    )

    if actual_mode != scenario.operating_mode:
        raise RuntimeError(
            "Authenticated operating mode mismatch"
        )

    if (
        device.current_epoch != 0
        or receiver.current_epoch != 0
    ):
        raise RuntimeError(
            "Controlled trial must begin at epoch zero"
        )

    if (
        device.application_queue_length != 0
        or device.pending_packet is not None
        or device.pending_rekey_reason is not None
    ):
        raise RuntimeError(
            "Controlled trial must begin with an empty session"
        )

    if counter_store.get_pending_partial_rekey_energy_events(
        device_id,
        device.session_id,
    ):
        raise RuntimeError(
            "Unexpected pre-existing partial-rekey energy event"
        )

    initial_energy = engine.energy.residual_energy[device_id]

    if initial_energy != scenario.initial_energy:
        raise RuntimeError("Initial residual energy mismatch")

    scheduler = engine.fleet._devices[device_id]

    if (
        scheduler.next_key_update_step
        <= RECOVERY_OBSERVATION_STEP
    ):
        raise RuntimeError(
            "Ordinary key update overlaps recovery observation"
        )

    if (
        RECOVERY_OBSERVATION_STEP
        % config.controller_interval_steps == 0
    ):
        raise RuntimeError(
            "Controller update overlaps recovery observation"
        )

    # Artificial divergence is an experimental initial condition.
    # These authenticated key advancements are not measured steps.
    for epoch in range(1, scenario.epoch_gap + 1):

        device.advance_key_epoch(step=epoch)

        if device.current_epoch != epoch:
            raise RuntimeError(
                "Controlled device epoch advancement failed"
            )

        if receiver.current_epoch != 0:
            raise RuntimeError(
                "Receiver epoch changed during divergence preparation"
            )

    if (
        device.current_epoch - receiver.current_epoch
        != scenario.epoch_gap
    ):
        raise RuntimeError("Controlled epoch gap mismatch")

    actual_depth = receiver.recovery_depth_for_epoch(
        device.current_epoch
    )

    if actual_depth != scenario.maximum_recovery_depth:
        raise RuntimeError(
            "Authenticated receiver recovery depth mismatch"
        )

    # Guarantee a transmission independently of Poisson arrivals.
    # Use the durable application FIFO rather than altering the
    # scheduler's queue or random-number generator.
    payload = bytes([0x52]) * scenario.payload_bytes

    device.enqueue_application_payloads([payload])

    if (
        device.application_queue_length
        != CONTROLLED_INITIAL_QUEUE_PACKETS
    ):
        raise RuntimeError(
            "Controlled application payload was not queued"
        )

    if device.pending_packet is not None:
        raise RuntimeError(
            "Packet protection occurred before observation"
        )

    if (
        engine.energy.residual_energy[device_id]
        != initial_energy
    ):
        raise RuntimeError(
            "Preparation unexpectedly modified measured energy"
        )

    if counter_store.get_pending_partial_rekey_energy_events(
        device_id,
        device.session_id,
    ):
        raise RuntimeError(
            "Preparation unexpectedly generated a rekey event"
        )

    if engine._last_step != 0:
        raise RuntimeError(
            "Simulation advanced during trial preparation"
        )

    return PreparedRecoveryTrial(
        scenario=scenario,
        seed=seed,
        device_id=device_id,
        engine=engine,
        observation_step=RECOVERY_OBSERVATION_STEP,
        device_epoch_before=device.current_epoch,
        receiver_epoch_before=receiver.current_epoch,
        residual_energy_before=initial_energy,
        initial_queue_packets=(
            device.application_queue_length
        ),
    )


@dataclass(frozen=True)
class ExecutedRecoveryTrial:
    """Observed protocol outcomes from one controlled recovery step."""

    prepared: PreparedRecoveryTrial
    step_result: object
    observed_mechanism: str
    device_epoch_after: int
    receiver_epoch_after: int
    residual_energy_after: float
    recovery_attempts: int
    recovery_successes: int
    recovery_failures: int
    recovery_work: int
    partial_rekey_events: int
    ordinary_key_update_events: int
    delivered_packets: int
    acknowledged_packets: int
    final_queue_packets: int
    failure_reason: object


def execute_recovery_trial(prepared):
    """Execute the actual recovery path through the simulation engine."""

    if not isinstance(prepared, PreparedRecoveryTrial):
        raise TypeError("Invalid prepared recovery trial")

    scenario = prepared.scenario
    engine = prepared.engine
    device_id = prepared.device_id
    step = prepared.observation_step

    device = engine.devices[device_id]
    receiver = engine.receivers[device_id]

    if engine._last_step != 0:
        raise RuntimeError(
            "Prepared recovery trial has already advanced"
        )

    if step != RECOVERY_OBSERVATION_STEP:
        raise RuntimeError("Unexpected observation step")

    if (
        device.current_epoch != prepared.device_epoch_before
        or receiver.current_epoch
        != prepared.receiver_epoch_before
    ):
        raise RuntimeError(
            "Prepared endpoint epochs have changed"
        )

    if (
        device.current_epoch - receiver.current_epoch
        != scenario.epoch_gap
    ):
        raise RuntimeError("Initial recovery gap mismatch")

    if (
        engine.energy.policies[device_id].mode.upper()
        != scenario.operating_mode
    ):
        raise RuntimeError("Initial operating mode mismatch")

    if (
        receiver.recovery_depth_for_epoch(
            device.current_epoch
        )
        != scenario.maximum_recovery_depth
    ):
        raise RuntimeError("Initial recovery depth mismatch")

    if (
        device.application_queue_length
        != prepared.initial_queue_packets
        or prepared.initial_queue_packets
        != CONTROLLED_INITIAL_QUEUE_PACKETS
        or device.pending_packet is not None
        or device.pending_rekey_reason is not None
    ):
        raise RuntimeError(
            "Prepared application state has changed"
        )

    if (
        engine.energy.residual_energy[device_id]
        != prepared.residual_energy_before
    ):
        raise RuntimeError(
            "Prepared residual energy has changed"
        )

    if engine.counter_store.get_pending_partial_rekey_energy_events(
        device_id,
        device.session_id,
    ):
        raise RuntimeError(
            "Unexpected pending rekey energy event before observation"
        )

    # Execute the existing authenticated protocol exactly once.
    # Recovery, transport, partial rekey and energy accounting
    # remain entirely owned by the existing simulation engine.
    result = engine.advance(step)

    if result.step != step or engine._last_step != step:
        raise RuntimeError("Recovery observation step mismatch")

    if set(result.transport_metrics) != {device_id}:
        raise RuntimeError("Unexpected transport result population")

    if set(result.energy) != {device_id}:
        raise RuntimeError("Unexpected energy result population")

    if set(result.traffic) != {device_id}:
        raise RuntimeError("Unexpected traffic result population")

    transport = result.transport_metrics[device_id]
    traffic = result.traffic[device_id]

    attempts = transport.recovery_attempts
    successes = transport.recovery_successes
    failures = transport.recovery_failures
    work = transport.recovery_work

    rekeys = result.partial_rekey_events.get(
        device_id, 0
    )

    ordinary_updates = int(
        result.key_update_events.get(device_id, False)
    )

    for name, value in (
        ("recovery_attempts", attempts),
        ("recovery_successes", successes),
        ("recovery_failures", failures),
        ("recovery_work", work),
        ("partial_rekey_events", rekeys),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise RuntimeError(
                "Invalid observed event count: " + name
            )

    if attempts != successes + failures:
        raise RuntimeError(
            "Recovery outcome conservation failed"
        )

    if attempts != 1:
        raise RuntimeError(
            "Expected exactly one recovery attempt"
        )

    if ordinary_updates != 0:
        raise RuntimeError(
            "Ordinary key update contaminated recovery observation"
        )

    if traffic.key_update_due:
        raise RuntimeError(
            "Scheduled ordinary key update overlaps observation"
        )

    if result.configurations:
        raise RuntimeError(
            "Unexpected controller configuration update"
        )

    if (
        transport.data_drops != 0
        or transport.ack_drops != 0
    ):
        raise RuntimeError(
            "Unexpected channel loss in controlled recovery trial"
        )

    if transport.data_transmissions < 1:
        raise RuntimeError(
            "No recovery-triggering data transmission"
        )

    if (
        transport.acknowledged_packets
        > traffic.delivered
    ):
        raise RuntimeError(
            "Acknowledged packets exceed observed deliveries"
        )

    # Retrieve endpoints after the actual engine operation.
    device = engine.devices[device_id]
    receiver = engine.receivers[device_id]

    device_epoch_after = device.current_epoch
    receiver_epoch_after = receiver.current_epoch

    if successes == 1 and failures == 0 and rekeys == 0:

        observed_mechanism = "bounded_recovery"

        if work != scenario.epoch_gap:
            raise RuntimeError(
                "Bounded recovery reconstruction work mismatch"
            )

        if (
            device_epoch_after
            != prepared.device_epoch_before
            or receiver_epoch_after
            != prepared.device_epoch_before
        ):
            raise RuntimeError(
                "Bounded recovery failed to synchronize endpoints"
            )

        if traffic.delivered < 1:
            raise RuntimeError(
                "Recovered application packet was not delivered"
            )

        if transport.acknowledged_packets < 1:
            raise RuntimeError(
                "Recovered application packet was not acknowledged"
            )

        if transport.failure_reason is not None:
            raise RuntimeError(
                "Unexpected bounded recovery transport failure"
            )

    elif successes == 0 and failures == 1 and rekeys == 1:

        observed_mechanism = "partial_rekey"

        if work != 0:
            raise RuntimeError(
                "Excessive-gap recovery performed unexpected replay"
            )

        if transport.failure_reason != "recovery_depth_exceeded":
            raise RuntimeError(
                "Partial rekey was not triggered by excessive epoch gap"
            )

        if (
            device_epoch_after != 0
            or receiver_epoch_after != 0
        ):
            raise RuntimeError(
                "Partial rekey failed to reset endpoint epochs"
            )

        if (
            traffic.delivered != 0
            or transport.acknowledged_packets != 0
        ):
            raise RuntimeError(
                "Unexpected application delivery during partial rekey"
            )

        # The old ciphertext is invalidated, but the application
        # payload must remain available for later retransmission.
        if (
            device.application_queue_length
            != prepared.initial_queue_packets + traffic.arrivals
        ):
            raise RuntimeError(
                "Partial rekey failed to preserve the application FIFO"
            )

    else:
        raise RuntimeError(
            "Unexpected controlled recovery outcome"
        )

    if observed_mechanism != scenario.expected_mechanism:
        raise RuntimeError(
            "Observed and expected recovery mechanisms disagree"
        )

    if device_epoch_after != receiver_epoch_after:
        raise RuntimeError(
            "Endpoints remain cryptographically unsynchronized"
        )

    if device.pending_packet is not None:
        raise RuntimeError(
            "Unresolved protected packet after recovery observation"
        )

    if device.pending_rekey_reason is not None:
        raise RuntimeError(
            "Unresolved partial-rekey request"
        )

    if engine.counter_store.get_pending_partial_rekey_energy_events(
        device_id,
        device.session_id,
    ):
        raise RuntimeError(
            "Unaccounted partial-rekey energy event"
        )

    residual_energy_after = (
        engine.energy.residual_energy[device_id]
    )

    if (
        not isfinite(residual_energy_after)
        or residual_energy_after < 0
        or residual_energy_after
        > prepared.residual_energy_before
    ):
        raise RuntimeError(
            "Invalid residual energy after recovery observation"
        )

    return ExecutedRecoveryTrial(
        prepared=prepared,
        step_result=result,
        observed_mechanism=observed_mechanism,
        device_epoch_after=device_epoch_after,
        receiver_epoch_after=receiver_epoch_after,
        residual_energy_after=residual_energy_after,
        recovery_attempts=attempts,
        recovery_successes=successes,
        recovery_failures=failures,
        recovery_work=work,
        partial_rekey_events=rekeys,
        ordinary_key_update_events=ordinary_updates,
        delivered_packets=traffic.delivered,
        acknowledged_packets=transport.acknowledged_packets,
        final_queue_packets=device.application_queue_length,
        failure_reason=transport.failure_reason,
    )


RECOVERY_TRIAL_FIELDS = (
    "case_id",
    "seed",
    "device_id",
    "operating_mode",
    "initial_normalized_energy",
    "epoch_gap",
    "maximum_recovery_depth",
    "expected_mechanism",
    "observed_mechanism",
    "payload_bytes",
    "offered_load_packets_per_second_per_device",
    "data_loss_probability",
    "ack_loss_probability",
    "energy_sensitivity",
    "observation_step",
    "device_epoch_before",
    "receiver_epoch_before",
    "device_epoch_after",
    "receiver_epoch_after",
    "final_epoch_gap",
    "endpoints_synchronized",
    "initial_queue_packets",
    "arrivals",
    "final_queue_packets",
    "scheduled_packets",
    "delivered_packets",
    "acknowledged_packets",
    "data_transmissions",
    "data_receipts",
    "data_decryption_attempts",
    "ack_transmissions",
    "ack_receipts",
    "ack_decryption_attempts",
    "data_drops",
    "ack_drops",
    "retransmissions",
    "duplicate_suppressions",
    "ack_recovery_attempts",
    "recovery_attempts",
    "recovery_successes",
    "recovery_failures",
    "recovery_work",
    "partial_rekey_events",
    "ordinary_key_update_events",
    "recovery_success_probability",
    "partial_rekey_completed",
    "failure_reason",
    "residual_energy_before",
    "residual_energy_after",
    "actual_normalized_energy_deduction",
)


def build_recovery_trial_record(executed):
    """Construct a scalar record from actual observed protocol outcomes."""

    from math import isclose

    if not isinstance(executed, ExecutedRecoveryTrial):
        raise TypeError("Invalid executed recovery trial")

    prepared = executed.prepared
    scenario = prepared.scenario

    device_id = prepared.device_id

    result = executed.step_result

    if result.step != prepared.observation_step:
        raise RuntimeError("Observation identity mismatch")

    traffic = result.traffic[device_id]

    transport = result.transport_metrics[device_id]

    energy = result.energy[device_id]

    if executed.observed_mechanism != scenario.expected_mechanism:
        raise RuntimeError("Recovery mechanism mismatch")

    if (
        executed.recovery_attempts
        != transport.recovery_attempts
        or executed.recovery_successes
        != transport.recovery_successes
        or executed.recovery_failures
        != transport.recovery_failures
        or executed.recovery_work
        != transport.recovery_work
    ):
        raise RuntimeError("Recovery event record mismatch")

    if (
        executed.partial_rekey_events
        != result.partial_rekey_events.get(device_id, 0)
    ):
        raise RuntimeError("Partial-rekey event record mismatch")

    if (
        executed.ordinary_key_update_events
        != int(result.key_update_events.get(device_id, False))
    ):
        raise RuntimeError("Ordinary key-update record mismatch")

    if (
        executed.delivered_packets != traffic.delivered
        or executed.acknowledged_packets
        != transport.acknowledged_packets
        or executed.failure_reason != transport.failure_reason
    ):
        raise RuntimeError("Observed transport record mismatch")

    attempts = executed.recovery_attempts
    successes = executed.recovery_successes
    failures = executed.recovery_failures

    if attempts != successes + failures:
        raise RuntimeError("Recovery outcome conservation failed")

    if attempts != 1:
        raise RuntimeError("Expected one controlled recovery attempt")

    final_gap = (
        executed.device_epoch_after
        - executed.receiver_epoch_after
    )

    if final_gap != 0:
        raise RuntimeError("Endpoints remain unsynchronized")

    energy_before = prepared.residual_energy_before

    energy_after = executed.residual_energy_after

    if not all(
        isfinite(value)
        for value in (energy_before, energy_after)
    ):
        raise RuntimeError("Nonfinite residual energy")

    if not 0 <= energy_after <= energy_before <= 1:
        raise RuntimeError("Invalid residual energy range")

    if not isclose(
        energy.energy_before,
        energy_before,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError("Initial energy record mismatch")

    if not isclose(
        energy.energy_after,
        energy_after,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError("Final energy record mismatch")

    record = {
        "case_id": scenario.case_id,
        "seed": prepared.seed,
        "device_id": device_id,
        "operating_mode": scenario.operating_mode,
        "initial_normalized_energy": scenario.initial_energy,
        "epoch_gap": scenario.epoch_gap,
        "maximum_recovery_depth": scenario.maximum_recovery_depth,
        "expected_mechanism": scenario.expected_mechanism,
        "observed_mechanism": executed.observed_mechanism,
        "payload_bytes": scenario.payload_bytes,
        "offered_load_packets_per_second_per_device": (
            scenario.offered_load
        ),
        "data_loss_probability": scenario.data_loss_probability,
        "ack_loss_probability": scenario.ack_loss_probability,
        "energy_sensitivity": scenario.energy_sensitivity,
        "observation_step": prepared.observation_step,
        "device_epoch_before": prepared.device_epoch_before,
        "receiver_epoch_before": prepared.receiver_epoch_before,
        "device_epoch_after": executed.device_epoch_after,
        "receiver_epoch_after": executed.receiver_epoch_after,
        "final_epoch_gap": final_gap,
        "endpoints_synchronized": final_gap == 0,
        "initial_queue_packets": prepared.initial_queue_packets,
        "arrivals": traffic.arrivals,
        "final_queue_packets": executed.final_queue_packets,
        "scheduled_packets": traffic.transmitted,
        "delivered_packets": executed.delivered_packets,
        "acknowledged_packets": executed.acknowledged_packets,
        "data_transmissions": transport.data_transmissions,
        "data_receipts": transport.data_receipts,
        "data_decryption_attempts": (
            transport.data_decryption_attempts
        ),
        "ack_transmissions": transport.ack_transmissions,
        "ack_receipts": transport.ack_receipts,
        "ack_decryption_attempts": (
            transport.ack_decryption_attempts
        ),
        "data_drops": transport.data_drops,
        "ack_drops": transport.ack_drops,
        "retransmissions": transport.retransmissions,
        "duplicate_suppressions": transport.duplicate_suppressions,
        "ack_recovery_attempts": transport.ack_recovery_attempts,
        "recovery_attempts": attempts,
        "recovery_successes": successes,
        "recovery_failures": failures,
        "recovery_work": executed.recovery_work,
        "partial_rekey_events": executed.partial_rekey_events,
        "ordinary_key_update_events": (
            executed.ordinary_key_update_events
        ),
        "recovery_success_probability": successes / attempts,
        "partial_rekey_completed": (
            executed.partial_rekey_events == 1
        ),
        "failure_reason": executed.failure_reason,
        "residual_energy_before": energy_before,
        "residual_energy_after": energy_after,
        "actual_normalized_energy_deduction": (
            energy_before - energy_after
        ),
    }

    if tuple(record) != RECOVERY_TRIAL_FIELDS:
        raise RuntimeError("Recovery trial record schema mismatch")

    count_fields = (
        "seed",
        "epoch_gap",
        "maximum_recovery_depth",
        "payload_bytes",
        "observation_step",
        "device_epoch_before",
        "receiver_epoch_before",
        "device_epoch_after",
        "receiver_epoch_after",
        "final_epoch_gap",
        "initial_queue_packets",
        "arrivals",
        "final_queue_packets",
        "scheduled_packets",
        "delivered_packets",
        "acknowledged_packets",
        "data_transmissions",
        "data_receipts",
        "data_decryption_attempts",
        "ack_transmissions",
        "ack_receipts",
        "ack_decryption_attempts",
        "data_drops",
        "ack_drops",
        "retransmissions",
        "duplicate_suppressions",
        "ack_recovery_attempts",
        "recovery_attempts",
        "recovery_successes",
        "recovery_failures",
        "recovery_work",
        "partial_rekey_events",
        "ordinary_key_update_events",
    )

    for field in count_fields:
        value = record[field]

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise RuntimeError(
                "Invalid trial count: " + field
            )

    if (
        record["device_epoch_before"]
        - record["receiver_epoch_before"]
        != record["epoch_gap"]
    ):
        raise RuntimeError("Initial epoch gap conservation failed")

    if not (
        record["acknowledged_packets"]
        <= record["delivered_packets"]
        <= record["scheduled_packets"]
    ):
        raise RuntimeError("Application packet count mismatch")

    if (
        record["data_receipts"] + record["data_drops"]
        != record["data_transmissions"]
    ):
        raise RuntimeError("Data frame conservation failed")

    if (
        record["ack_receipts"] + record["ack_drops"]
        != record["ack_transmissions"]
    ):
        raise RuntimeError("ACK frame conservation failed")

    if (
        record["initial_queue_packets"]
        + record["arrivals"]
        - record["acknowledged_packets"]
        != record["final_queue_packets"]
    ):
        raise RuntimeError("Application FIFO conservation failed")

    if record["failure_reason"] is not None and not isinstance(
        record["failure_reason"], str
    ):
        raise RuntimeError("Invalid failure reason")

    for field, value in record.items():

        if value is None:
            if field != "failure_reason":
                raise RuntimeError(
                    "Unexpected undefined trial field: " + field
                )

        elif not isinstance(
            value, (str, int, float, bool)
        ):
            raise RuntimeError(
                "Non-scalar trial field: " + field
            )

        elif isinstance(value, float) and not isfinite(value):
            raise RuntimeError(
                "Nonfinite trial field: " + field
            )

    return record


RECOVERY_ENERGY_FIELDS = (
    "key_update_energy",
    "aead_energy",
    "transmission_energy",
    "reception_energy",
    "control_energy",
    "recovery_authentication_energy",
    "recovery_replay_energy",
    "partial_rekey_energy",
    "recovery_attempt_energy",
    "recovery_specific_energy",
    "communication_energy",
    "non_recovery_energy",
    "normalized_energy_cost",
    "energy_clamp_difference",
)


def extract_recovery_energy_components(executed):
    """Extract actual normalized costs from the observed engine step."""

    from math import isclose, fsum

    if not isinstance(executed, ExecutedRecoveryTrial):
        raise TypeError("Invalid executed recovery trial")

    prepared = executed.prepared
    device_id = prepared.device_id

    result = executed.step_result

    if result.step != prepared.observation_step:
        raise RuntimeError("Energy observation identity mismatch")

    energy = result.energy[device_id]

    cost = energy.energy_cost

    component_mapping = (
        ("key_update_energy", "key_update"),
        ("aead_energy", "aead"),
        ("transmission_energy", "transmission"),
        ("reception_energy", "reception"),
        ("control_energy", "control"),
        (
            "recovery_authentication_energy",
            "recovery_authentication",
        ),
        ("recovery_replay_energy", "recovery_replay"),
        ("partial_rekey_energy", "partial_rekey"),
    )

    components = {}

    for output_name, source_name in component_mapping:

        value = getattr(cost, source_name)

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not isfinite(value)
            or value < 0
        ):
            raise RuntimeError(
                "Invalid observed energy component: "
                + source_name
            )

        components[output_name] = float(value)

    total_cost = cost.total

    if (
        isinstance(total_cost, bool)
        or not isinstance(total_cost, (int, float))
        or not isfinite(total_cost)
        or total_cost < 0
    ):
        raise RuntimeError("Invalid total normalized energy cost")

    component_total = fsum(components.values())

    if not isclose(
        component_total,
        total_cost,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError("Energy component conservation failed")

    authentication = components[
        "recovery_authentication_energy"
    ]

    replay = components[
        "recovery_replay_energy"
    ]

    partial_rekey = components[
        "partial_rekey_energy"
    ]

    if executed.recovery_attempts != 1:
        raise RuntimeError(
            "Expected exactly one recovery attempt"
        )

    if authentication <= 0:
        raise RuntimeError(
            "Recovery authentication energy is missing"
        )

    if executed.ordinary_key_update_events != 0:
        raise RuntimeError(
            "Ordinary key update contaminated observation"
        )

    if components["key_update_energy"] != 0:
        raise RuntimeError(
            "Unexpected ordinary key-update energy"
        )

    if components["control_energy"] != 0:
        raise RuntimeError(
            "Unexpected periodic controller energy"
        )

    if executed.observed_mechanism == "bounded_recovery":

        if (
            executed.recovery_successes != 1
            or executed.recovery_failures != 0
            or executed.recovery_work
            != prepared.scenario.epoch_gap
            or executed.partial_rekey_events != 0
        ):
            raise RuntimeError(
                "Invalid bounded recovery event identity"
            )

        if replay <= 0:
            raise RuntimeError(
                "Bounded recovery replay energy is missing"
            )

        if partial_rekey != 0:
            raise RuntimeError(
                "Unexpected partial-rekey energy"
            )

    elif executed.observed_mechanism == "partial_rekey":

        if (
            executed.recovery_successes != 0
            or executed.recovery_failures != 1
            or executed.recovery_work != 0
            or executed.partial_rekey_events != 1
        ):
            raise RuntimeError(
                "Invalid partial-rekey event identity"
            )

        if replay != 0:
            raise RuntimeError(
                "Excessive-gap recovery consumed replay energy"
            )

        if partial_rekey <= 0:
            raise RuntimeError(
                "Partial-rekey energy is missing"
            )

    else:
        raise RuntimeError("Unknown recovery mechanism")

    # Authentication and reconstruction only.
    recovery_attempt_energy = fsum(
        (authentication, replay)
    )

    # Complete recovery-specific expenditure, including
    # partial rekey when the bounded recovery path fails.
    recovery_specific_energy = fsum(
        (authentication, replay, partial_rekey)
    )

    communication_energy = fsum((
        components["transmission_energy"],
        components["reception_energy"],
    ))

    non_recovery_energy = fsum((
        components["key_update_energy"],
        components["aead_energy"],
        components["transmission_energy"],
        components["reception_energy"],
        components["control_energy"],
    ))

    if not isclose(
        recovery_specific_energy + non_recovery_energy,
        total_cost,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError(
            "Recovery and non-recovery energy conservation failed"
        )

    before = prepared.residual_energy_before
    after = executed.residual_energy_after

    if not (
        isfinite(before)
        and isfinite(after)
        and 0 <= after <= before <= 1
    ):
        raise RuntimeError("Invalid residual energy state")

    if not isclose(
        energy.energy_before,
        before,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError("Initial energy mismatch")

    if not isclose(
        energy.energy_after,
        after,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError("Final energy mismatch")

    expected_after = max(0.0, before - total_cost)

    if not isclose(
        after,
        expected_after,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError(
            "Residual energy update conservation failed"
        )

    actual_deduction = before - after

    clamp_difference = max(
        0.0, total_cost - before
    )

    if not isclose(
        actual_deduction + clamp_difference,
        total_cost,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError(
            "Energy deduction and clamp conservation failed"
        )

    # The controlled experiment starts with sufficient
    # residual energy; clamping must not affect its result.
    if clamp_difference != 0:
        raise RuntimeError(
            "Energy depletion contaminated recovery observation"
        )

    components.update({
        "recovery_attempt_energy": recovery_attempt_energy,
        "recovery_specific_energy": recovery_specific_energy,
        "communication_energy": communication_energy,
        "non_recovery_energy": non_recovery_energy,
        "normalized_energy_cost": float(total_cost),
        "energy_clamp_difference": clamp_difference,
    })

    if tuple(components) != RECOVERY_ENERGY_FIELDS:
        raise RuntimeError("Recovery energy schema mismatch")

    for name, value in components.items():

        if not isfinite(value) or value < 0:
            raise RuntimeError(
                "Invalid extracted energy metric: " + name
            )

    return components


def verify_recovery_energy_accounting(
    *,
    config,
    executed,
    record,
    components,
):
    """Independently verify observed energy against event counts."""

    from math import isclose, fsum

    if not isinstance(executed, ExecutedRecoveryTrial):
        raise TypeError("Invalid executed recovery trial")

    if tuple(record) != RECOVERY_TRIAL_FIELDS:
        raise ValueError("Invalid protocol record schema")

    if tuple(components) != RECOVERY_ENERGY_FIELDS:
        raise ValueError("Invalid energy record schema")

    prepared = executed.prepared
    scenario = prepared.scenario

    if (
        record["case_id"] != scenario.case_id
        or record["seed"] != prepared.seed
        or record["device_id"] != prepared.device_id
        or record["payload_bytes"] != scenario.payload_bytes
        or record["energy_sensitivity"]
        != scenario.energy_sensitivity
    ):
        raise RuntimeError("Energy verification identity mismatch")

    model = config.data["energy"]["model"]

    if model["type"] != "normalized_simulation_cost":
        raise RuntimeError("Unsupported energy model")

    if model["unit"] != "fraction_of_reference_energy":
        raise RuntimeError("Unsupported normalized energy unit")

    computation = model["computation"]
    communication = model["communication"]

    multiplier = model["sensitivity_multipliers"][
        scenario.energy_sensitivity
    ]

    if (
        isinstance(multiplier, bool)
        or not isinstance(multiplier, (int, float))
        or not isfinite(multiplier)
        or multiplier <= 0
    ):
        raise RuntimeError("Invalid energy sensitivity multiplier")

    def coefficient(section, name):

        value = section[name]

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not isfinite(value)
            or value < 0
        ):
            raise RuntimeError(
                "Invalid energy coefficient: " + name
            )

        return float(value)

    def count(name):

        value = record[name]

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise RuntimeError(
                "Invalid energy accounting event count: " + name
            )

        return value

    def byte_count(name):

        value = communication[name]

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
        ):
            raise RuntimeError(
                "Invalid protected frame size: " + name
            )

        return value

    payload_bytes = count("payload_bytes")

    tag_bytes = byte_count(
        "data_authentication_tag_bytes"
    )

    ack_plaintext_bytes = byte_count(
        "ack_plaintext_bytes"
    )

    ack_wire_bytes = byte_count("ack_wire_bytes")

    if payload_bytes <= 0:
        raise RuntimeError("Invalid application payload size")

    if ack_wire_bytes != ack_plaintext_bytes + tag_bytes:
        raise RuntimeError("ACK protected-body size mismatch")

    data_wire_bytes = payload_bytes + tag_bytes

    encrypted_packets = count("scheduled_packets")

    data_decryptions = count("data_decryption_attempts")

    ack_encryptions = count("ack_transmissions")

    ack_decryptions = count("ack_decryption_attempts")

    data_transmissions = count("data_transmissions")

    ack_transmissions = count("ack_transmissions")

    data_receipts = count("data_receipts")

    ack_receipts = count("ack_receipts")

    recovery_attempts = count("recovery_attempts")

    recovery_work = count("recovery_work")

    partial_rekeys = count("partial_rekey_events")

    if (
        recovery_attempts != executed.recovery_attempts
        or recovery_work != executed.recovery_work
        or partial_rekeys != executed.partial_rekey_events
    ):
        raise RuntimeError(
            "Recovery accounting event identity mismatch"
        )

    if count("ordinary_key_update_events") != 0:
        raise RuntimeError(
            "Ordinary key update contaminated observation"
        )

    if (
        prepared.observation_step
        % config.controller_interval_steps == 0
    ):
        raise RuntimeError(
            "Periodic controller update overlaps observation"
        )

    # Independent AEAD byte accounting.
    aead_bytes = (
        (encrypted_packets + data_decryptions)
        * payload_bytes
        +
        (ack_encryptions + ack_decryptions)
        * ack_plaintext_bytes
    )

    expected_aead = (
        aead_bytes
        * coefficient(computation, "aead_per_byte")
        * multiplier
    )

    tx_fixed = coefficient(
        communication,
        "transmission_fixed_per_attempt",
    )

    tx_per_byte = coefficient(
        communication,
        "transmission_per_byte",
    )

    rx_fixed = coefficient(
        communication,
        "reception_fixed_per_successful_packet",
    )

    rx_per_byte = coefficient(
        communication,
        "reception_per_byte",
    )

    # Independent transmission accounting.
    expected_transmission = (
        data_transmissions
        * (tx_fixed + data_wire_bytes * tx_per_byte)
        +
        ack_transmissions
        * (tx_fixed + ack_wire_bytes * tx_per_byte)
    ) * multiplier

    # Independent reception accounting.
    expected_reception = (
        data_receipts
        * (rx_fixed + data_wire_bytes * rx_per_byte)
        +
        ack_receipts
        * (rx_fixed + ack_wire_bytes * rx_per_byte)
    ) * multiplier

    expected_authentication = (
        recovery_attempts
        * coefficient(
            computation,
            "recovery_authentication_per_attempt",
        )
        * multiplier
    )

    expected_replay = (
        recovery_work
        * coefficient(
            computation,
            "recovery_step_per_epoch",
        )
        * multiplier
    )

    expected_partial_rekey = (
        partial_rekeys
        * coefficient(
            computation,
            "partial_rekey_per_transaction",
        )
        * multiplier
    )

    expected = {
        "key_update_energy": 0.0,
        "aead_energy": expected_aead,
        "transmission_energy": expected_transmission,
        "reception_energy": expected_reception,
        "control_energy": 0.0,
        "recovery_authentication_energy": (
            expected_authentication
        ),
        "recovery_replay_energy": expected_replay,
        "partial_rekey_energy": expected_partial_rekey,
    }

    expected_total = fsum(expected.values())

    expected_recovery_attempt = fsum((
        expected_authentication,
        expected_replay,
    ))

    expected_recovery_specific = fsum((
        expected_authentication,
        expected_replay,
        expected_partial_rekey,
    ))

    expected_communication = fsum((
        expected_transmission,
        expected_reception,
    ))

    expected_non_recovery = fsum((
        expected_aead,
        expected_transmission,
        expected_reception,
    ))

    energy_before = record["residual_energy_before"]

    expected_after = max(
        0.0, energy_before - expected_total
    )

    expected_clamp_difference = max(
        0.0, expected_total - energy_before
    )

    expected.update({
        "recovery_attempt_energy": (
            expected_recovery_attempt
        ),
        "recovery_specific_energy": (
            expected_recovery_specific
        ),
        "communication_energy": (
            expected_communication
        ),
        "non_recovery_energy": expected_non_recovery,
        "normalized_energy_cost": expected_total,
        "energy_clamp_difference": (
            expected_clamp_difference
        ),
    })

    if tuple(expected) != RECOVERY_ENERGY_FIELDS:
        raise RuntimeError(
            "Independent energy accounting schema mismatch"
        )

    def compare(name, actual, calculated):

        for value in (actual, calculated):

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not isfinite(value)
                or value < 0
            ):
                raise RuntimeError(
                    "Invalid energy comparison: " + name
                )

        if not isclose(
            actual,
            calculated,
            rel_tol=1e-12,
            abs_tol=1e-15,
        ):
            raise RuntimeError(
                "Independent energy mismatch for {}: "
                "observed={!r}, expected={!r}".format(
                    name, actual, calculated
                )
            )

    for name in RECOVERY_ENERGY_FIELDS:

        compare(
            name,
            components[name],
            expected[name],
        )

    compare(
        "residual_energy_before",
        energy_before,
        prepared.residual_energy_before,
    )

    compare(
        "residual_energy_after",
        record["residual_energy_after"],
        expected_after,
    )

    compare(
        "actual_normalized_energy_deduction",
        record["actual_normalized_energy_deduction"],
        energy_before - expected_after,
    )

    if expected_clamp_difference != 0:
        raise RuntimeError(
            "Unexpected energy clamp in controlled observation"
        )

    # Verification only: never replace observed engine costs.
    return None


COMPLETE_RECOVERY_TRIAL_FIELDS = (
    RECOVERY_TRIAL_FIELDS + RECOVERY_ENERGY_FIELDS
)


def build_complete_recovery_trial_record(
    *,
    config,
    executed,
):
    """Build a verified scalar record from one observed recovery event."""

    from math import isclose

    if not isinstance(config, SimulationConfiguration):
        raise TypeError("Invalid simulation configuration")

    if not isinstance(executed, ExecutedRecoveryTrial):
        raise TypeError("Invalid executed recovery trial")

    prepared = executed.prepared

    scenario = prepared.scenario

    # Ensure the observation belongs to the configured
    # controlled recovery-energy experiment.
    valid_scenarios = build_recovery_scenarios(config)

    if scenario not in valid_scenarios:
        raise RuntimeError(
            "Recovery scenario is not part of the configured design"
        )

    if (
        isinstance(prepared.seed, bool)
        or not isinstance(prepared.seed, int)
        or not config.seed_start
        <= prepared.seed
        <= config.seed_end
    ):
        raise RuntimeError("Invalid recovery trial seed")

    # Construct the actual observed protocol record.
    protocol_record = build_recovery_trial_record(
        executed
    )

    # Extract actual engine-generated energy components.
    energy_record = extract_recovery_energy_components(
        executed
    )

    if tuple(protocol_record) != RECOVERY_TRIAL_FIELDS:
        raise RuntimeError("Protocol record schema mismatch")

    if tuple(energy_record) != RECOVERY_ENERGY_FIELDS:
        raise RuntimeError("Energy record schema mismatch")

    if set(protocol_record).intersection(energy_record):
        raise RuntimeError(
            "Protocol and energy field names overlap"
        )

    # Independently verify every energy component.
    # A failed verification prevents record acceptance.
    verify_recovery_energy_accounting(
        config=config,
        executed=executed,
        record=protocol_record,
        components=energy_record,
    )

    complete_record = dict(protocol_record)

    complete_record.update(energy_record)

    if (
        tuple(complete_record)
        != COMPLETE_RECOVERY_TRIAL_FIELDS
    ):
        raise RuntimeError(
            "Complete recovery trial schema mismatch"
        )

    if (
        complete_record["case_id"] != scenario.case_id
        or complete_record["seed"] != prepared.seed
        or complete_record["device_id"] != prepared.device_id
        or complete_record["operating_mode"]
        != scenario.operating_mode
        or complete_record["epoch_gap"] != scenario.epoch_gap
        or complete_record["maximum_recovery_depth"]
        != scenario.maximum_recovery_depth
        or complete_record["observed_mechanism"]
        != scenario.expected_mechanism
    ):
        raise RuntimeError(
            "Complete recovery trial identity mismatch"
        )

    if not complete_record["endpoints_synchronized"]:
        raise RuntimeError(
            "Unsynchronized recovery observation"
        )

    if complete_record["recovery_attempts"] != 1:
        raise RuntimeError(
            "Unexpected controlled recovery attempt count"
        )

    if (
        complete_record["recovery_successes"]
        + complete_record["recovery_failures"]
        != complete_record["recovery_attempts"]
    ):
        raise RuntimeError(
            "Recovery outcome conservation failed"
        )

    if complete_record["energy_clamp_difference"] != 0:
        raise RuntimeError(
            "Energy clamp contaminated observation"
        )

    if not isclose(
        complete_record["normalized_energy_cost"],
        complete_record["actual_normalized_energy_deduction"],
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError(
            "Complete trial energy deduction mismatch"
        )

    if not isclose(
        complete_record["recovery_specific_energy"]
        + complete_record["non_recovery_energy"],
        complete_record["normalized_energy_cost"],
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):
        raise RuntimeError(
            "Complete trial energy decomposition mismatch"
        )

    mechanism = complete_record["observed_mechanism"]

    if mechanism == "bounded_recovery":

        if (
            complete_record["recovery_successes"] != 1
            or complete_record["recovery_failures"] != 0
            or complete_record["partial_rekey_events"] != 0
            or complete_record["partial_rekey_completed"]
            or complete_record["recovery_work"]
            != scenario.epoch_gap
            or complete_record["partial_rekey_energy"] != 0
            or complete_record["recovery_replay_energy"] <= 0
        ):
            raise RuntimeError(
                "Invalid complete bounded recovery record"
            )

    elif mechanism == "partial_rekey":

        if (
            complete_record["recovery_successes"] != 0
            or complete_record["recovery_failures"] != 1
            or complete_record["partial_rekey_events"] != 1
            or not complete_record["partial_rekey_completed"]
            or complete_record["recovery_work"] != 0
            or complete_record["recovery_replay_energy"] != 0
            or complete_record["partial_rekey_energy"] <= 0
        ):
            raise RuntimeError(
                "Invalid complete partial-rekey record"
            )

    else:
        raise RuntimeError("Unsupported recovery mechanism")

    # Preserve observed values and CSV-compatible scalar types.
    for field, value in complete_record.items():

        if value is None:

            if field != "failure_reason":
                raise RuntimeError(
                    "Unexpected undefined field: " + field
                )

        elif not isinstance(
            value, (str, int, float, bool)
        ):
            raise RuntimeError(
                "Non-scalar complete trial field: " + field
            )

        elif isinstance(value, float) and not isfinite(value):
            raise RuntimeError(
                "Nonfinite complete trial field: " + field
            )

    return complete_record


RECOVERY_SUMMARY_METRICS = RECOVERY_ENERGY_FIELDS + (
    "residual_energy_before",
    "residual_energy_after",
    "actual_normalized_energy_deduction",
    "recovery_attempts",
    "recovery_successes",
    "recovery_failures",
    "recovery_work",
    "partial_rekey_events",
    "recovery_success_probability",
    "partial_rekey_completed",
    "endpoints_synchronized",
    "scheduled_packets",
    "delivered_packets",
    "acknowledged_packets",
    "data_transmissions",
    "data_receipts",
    "data_decryption_attempts",
    "ack_transmissions",
    "ack_receipts",
    "ack_decryption_attempts",
    "retransmissions",
    "duplicate_suppressions",
    "final_queue_packets",
)

RECOVERY_BOOLEAN_METRICS = (
    "partial_rekey_completed",
    "endpoints_synchronized",
)

RECOVERY_PRIMARY_METRIC = "recovery_specific_energy"


def summarize_recovery_energy_trials(
    *,
    config,
    scenario,
    rows,
    expected_seeds,
):
    """Aggregate verified observations for one controlled scenario."""

    from math import isclose, sqrt
    from statistics import mean, stdev
    from scipy.stats import t

    if not isinstance(config, SimulationConfiguration):
        raise TypeError("Invalid simulation configuration")

    if scenario not in build_recovery_scenarios(config):
        raise ValueError("Invalid recovery-energy scenario")

    rows = tuple(rows)
    expected_seeds = tuple(expected_seeds)

    if not expected_seeds:
        raise ValueError("Expected seed schedule is empty")

    if len(expected_seeds) > config.monte_carlo_trials:
        raise ValueError("Excessive number of trial seeds")

    for seed in expected_seeds:

        if (
            isinstance(seed, bool)
            or not isinstance(seed, int)
            or not config.seed_start <= seed <= config.seed_end
        ):
            raise ValueError("Invalid expected trial seed")

    if len(set(expected_seeds)) != len(expected_seeds):
        raise ValueError("Duplicate expected trial seeds")

    if len(rows) != len(expected_seeds):
        raise ValueError("Incomplete scenario trial collection")

    alpha = config.significance_level

    if (
        isinstance(alpha, bool)
        or not isinstance(alpha, (int, float))
        or not isfinite(alpha)
        or not 0 < alpha < 1
    ):
        raise ValueError("Invalid statistical significance level")

    confidence = 1.0 - alpha

    confidence_label = format(
        confidence * 100, ".12g"
    ).replace(".", "p")

    lower_field = "ci_{}_lower".format(confidence_label)
    upper_field = "ci_{}_upper".format(confidence_label)

    expected_identity = {
        "case_id": scenario.case_id,
        "operating_mode": scenario.operating_mode,
        "initial_normalized_energy": scenario.initial_energy,
        "epoch_gap": scenario.epoch_gap,
        "maximum_recovery_depth": (
            scenario.maximum_recovery_depth
        ),
        "expected_mechanism": scenario.expected_mechanism,
        "observed_mechanism": scenario.expected_mechanism,
        "payload_bytes": scenario.payload_bytes,
        "offered_load_packets_per_second_per_device": (
            scenario.offered_load
        ),
        "data_loss_probability": (
            scenario.data_loss_probability
        ),
        "ack_loss_probability": (
            scenario.ack_loss_probability
        ),
        "energy_sensitivity": scenario.energy_sensitivity,
    }

    observed_seeds = set()

    metric_values = {
        metric: []
        for metric in RECOVERY_SUMMARY_METRICS
    }

    for row in rows:

        if not isinstance(row, dict):
            raise TypeError("Invalid recovery trial record")

        if tuple(row) != COMPLETE_RECOVERY_TRIAL_FIELDS:
            raise ValueError("Complete trial schema mismatch")

        for field, expected in expected_identity.items():

            if row[field] != expected:
                raise ValueError(
                    "Scenario identity mismatch: " + field
                )

        seed = row["seed"]

        if isinstance(seed, bool) or not isinstance(seed, int):
            raise ValueError("Invalid observed trial seed")

        if seed not in expected_seeds:
            raise ValueError("Unexpected observed trial seed")

        if seed in observed_seeds:
            raise ValueError("Duplicate observed trial seed")

        observed_seeds.add(seed)

        if row["endpoints_synchronized"] is not True:
            raise ValueError("Unsynchronized recovery trial")

        for field in (
            "recovery_attempts",
            "recovery_successes",
            "recovery_failures",
            "recovery_work",
            "partial_rekey_events",
            "ordinary_key_update_events",
        ):

            value = row[field]

            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise ValueError(
                    "Invalid recovery event count: " + field
                )

        if row["recovery_attempts"] != 1:
            raise ValueError("Invalid recovery attempt count")

        if (
            row["recovery_successes"]
            + row["recovery_failures"]
            != row["recovery_attempts"]
        ):
            raise ValueError("Recovery outcome conservation failed")

        if row["ordinary_key_update_events"] != 0:
            raise ValueError("Unexpected ordinary key update")

        if row["energy_clamp_difference"] != 0:
            raise ValueError("Energy clamp contaminated trial")

        probability = row["recovery_success_probability"]

        if (
            isinstance(probability, bool)
            or not isinstance(probability, (int, float))
            or not isfinite(probability)
            or probability != (
                row["recovery_successes"]
                / row["recovery_attempts"]
            )
        ):
            raise ValueError("Invalid recovery success probability")

        if scenario.expected_mechanism == "bounded_recovery":

            if (
                row["recovery_successes"] != 1
                or row["recovery_failures"] != 0
                or row["recovery_work"] != scenario.epoch_gap
                or row["partial_rekey_events"] != 0
                or row["partial_rekey_completed"] is not False
                or row["partial_rekey_energy"] != 0
                or row["recovery_replay_energy"] <= 0
            ):
                raise ValueError(
                    "Invalid bounded recovery observation"
                )

        elif scenario.expected_mechanism == "partial_rekey":

            if (
                row["recovery_successes"] != 0
                or row["recovery_failures"] != 1
                or row["recovery_work"] != 0
                or row["partial_rekey_events"] != 1
                or row["partial_rekey_completed"] is not True
                or row["recovery_replay_energy"] != 0
                or row["partial_rekey_energy"] <= 0
            ):
                raise ValueError(
                    "Invalid partial-rekey observation"
                )

        else:
            raise ValueError("Unknown recovery mechanism")

        if not isclose(
            row["recovery_authentication_energy"]
            + row["recovery_replay_energy"]
            + row["partial_rekey_energy"],
            row["recovery_specific_energy"],
            rel_tol=1e-12,
            abs_tol=1e-15,
        ):
            raise ValueError(
                "Recovery-specific energy conservation failed"
            )

        if not isclose(
            row["recovery_specific_energy"]
            + row["non_recovery_energy"],
            row["normalized_energy_cost"],
            rel_tol=1e-12,
            abs_tol=1e-15,
        ):
            raise ValueError(
                "Total normalized energy conservation failed"
            )

        for metric in RECOVERY_SUMMARY_METRICS:

            value = row[metric]

            if metric in RECOVERY_BOOLEAN_METRICS:

                if not isinstance(value, bool):
                    raise ValueError(
                        "Invalid Boolean outcome: " + metric
                    )

                value = int(value)

            elif (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not isfinite(value)
                or value < 0
            ):
                raise ValueError(
                    "Invalid numeric metric: " + metric
                )

            metric_values[metric].append(float(value))

    if observed_seeds != set(expected_seeds):
        raise ValueError("Incomplete observed seed coverage")

    n = len(rows)

    critical_value = None

    if n > 1:

        critical_value = float(
            t.ppf(1.0 - alpha / 2.0, df=n - 1)
        )

        if not isfinite(critical_value) or critical_value <= 0:
            raise RuntimeError("Invalid Student t critical value")

    summaries = []

    for metric in RECOVERY_SUMMARY_METRICS:

        values = metric_values[metric]

        if len(values) != n:
            raise RuntimeError("Incomplete metric observations")

        average = float(mean(values))

        sample_sd = None
        standard_error = None
        lower = None
        upper = None
        zero_variance = None

        if n > 1:

            sample_sd = float(stdev(values))

            standard_error = sample_sd / sqrt(n)

            margin = critical_value * standard_error

            lower = average - margin
            upper = average + margin

            zero_variance = sample_sd == 0.0

        summary = dict(expected_identity)

        summary.update({
            "metric": metric,
            "is_primary_metric": (
                metric == RECOVERY_PRIMARY_METRIC
            ),
            "aggregation_scope": "all_controlled_trials",
            "total_trials": n,
            "valid_trials": n,
            "excluded_trials": 0,
            "significance_level": alpha,
            "confidence_level": confidence,
            "mean": average,
            "standard_deviation": sample_sd,
            "standard_error": standard_error,
            lower_field: lower,
            upper_field: upper,
            "minimum": min(values),
            "maximum": max(values),
            "zero_variance": zero_variance,
        })

        for field, value in summary.items():

            if isinstance(value, float) and not isfinite(value):
                raise RuntimeError(
                    "Nonfinite summary statistic: " + field
                )

        summaries.append(summary)

    if len(summaries) != len(RECOVERY_SUMMARY_METRICS):
        raise RuntimeError("Incomplete recovery summary")

    return summaries


def run_recovery_energy_trial(
    *,
    config,
    scenario,
    seed,
):
    """Execute one isolated controlled recovery-energy observation."""

    from pathlib import Path
    from tempfile import TemporaryDirectory

    from energy_aware_iot_crypto.device.checkpoint_store import (
        CheckpointVersionStore,
    )

    if not isinstance(config, SimulationConfiguration):
        raise TypeError("Invalid simulation configuration")

    if not isinstance(scenario, RecoveryEnergyScenario):
        raise TypeError("Invalid recovery-energy scenario")

    if scenario not in build_recovery_scenarios(config):
        raise ValueError(
            "Scenario is not part of the configured recovery design"
        )

    if (
        isinstance(seed, bool)
        or not isinstance(seed, int)
        or not config.seed_start <= seed <= config.seed_end
    ):
        raise ValueError("Invalid recovery-energy trial seed")

    # Each observation receives an independent persistent
    # counter database and protocol session.
    with TemporaryDirectory(
        prefix="eac_recovery_energy_"
    ) as temporary_directory:

        database_path = (
            Path(temporary_directory)
            / "bootstrap_counters.sqlite3"
        )

        if database_path.exists():
            raise RuntimeError(
                "Recovery trial database already exists"
            )

        counter_store = CheckpointVersionStore(
            str(database_path)
        )

        # Construct the controlled initial epoch divergence.
        prepared = prepare_recovery_trial(
            config=config,
            scenario=scenario,
            seed=seed,
            counter_store=counter_store,
        )

        if not isinstance(prepared, PreparedRecoveryTrial):
            raise RuntimeError(
                "Invalid prepared recovery trial"
            )

        if (
            prepared.scenario != scenario
            or prepared.seed != seed
            or prepared.device_id != RECOVERY_DEVICE_ID
            or prepared.observation_step
            != RECOVERY_OBSERVATION_STEP
        ):
            raise RuntimeError(
                "Prepared recovery trial identity mismatch"
            )

        # Execute exactly one controlled observation.
        executed = execute_recovery_trial(
            prepared=prepared
        )

        if not isinstance(executed, ExecutedRecoveryTrial):
            raise RuntimeError(
                "Invalid executed recovery trial"
            )

        if executed.prepared is not prepared:
            raise RuntimeError(
                "Executed recovery trial identity mismatch"
            )

        # Construct the observed protocol and energy record.
        # Independent coefficient-based verification is
        # performed inside this function.
        record = build_complete_recovery_trial_record(
            config=config,
            executed=executed,
        )

        if not isinstance(record, dict):
            raise RuntimeError(
                "Invalid complete recovery trial record"
            )

        if tuple(record) != COMPLETE_RECOVERY_TRIAL_FIELDS:
            raise RuntimeError(
                "Complete recovery trial schema mismatch"
            )

        expected_identity = {
            "case_id": scenario.case_id,
            "seed": seed,
            "device_id": RECOVERY_DEVICE_ID,
            "operating_mode": scenario.operating_mode,
            "initial_normalized_energy": (
                scenario.initial_energy
            ),
            "epoch_gap": scenario.epoch_gap,
            "maximum_recovery_depth": (
                scenario.maximum_recovery_depth
            ),
            "expected_mechanism": (
                scenario.expected_mechanism
            ),
            "observed_mechanism": (
                scenario.expected_mechanism
            ),
            "payload_bytes": scenario.payload_bytes,
            "offered_load_packets_per_second_per_device": (
                scenario.offered_load
            ),
            "data_loss_probability": (
                scenario.data_loss_probability
            ),
            "ack_loss_probability": (
                scenario.ack_loss_probability
            ),
            "energy_sensitivity": (
                scenario.energy_sensitivity
            ),
            "observation_step": (
                RECOVERY_OBSERVATION_STEP
            ),
        }

        for field, expected in expected_identity.items():

            if record[field] != expected:
                raise RuntimeError(
                    "Recovery trial identity mismatch: "
                    + field
                )

        if record["endpoints_synchronized"] is not True:
            raise RuntimeError(
                "Recovery trial endpoints remain unsynchronized"
            )

        if record["final_epoch_gap"] != 0:
            raise RuntimeError(
                "Recovery trial retains an epoch gap"
            )

        if record["recovery_attempts"] != 1:
            raise RuntimeError(
                "Unexpected recovery attempt count"
            )

        if (
            record["recovery_successes"]
            + record["recovery_failures"]
            != record["recovery_attempts"]
        ):
            raise RuntimeError(
                "Recovery outcome conservation failed"
            )

        if record["ordinary_key_update_events"] != 0:
            raise RuntimeError(
                "Ordinary key update contaminated trial"
            )

        if record["energy_clamp_difference"] != 0:
            raise RuntimeError(
                "Energy clamp contaminated trial"
            )

        if not database_path.is_file():
            raise RuntimeError(
                "Recovery trial counter database is missing"
            )

        # Retain only scalar observed values. Do not return
        # the engine, endpoint objects, or temporary database.
        accepted_record = dict(record)

        del executed
        del prepared
        del counter_store

    # TemporaryDirectory cleanup must complete before
    # the observation is returned to the experiment runner.
    if database_path.parent.exists():
        raise RuntimeError(
            "Recovery trial temporary directory was not removed"
        )

    return accepted_record


def execute_recovery_energy_experiment(
    *,
    config,
    trials=None,
    output_dir=None,
):
    """Execute and persist the controlled recovery-energy experiment."""

    from pathlib import Path
    from dataclasses import asdict
    import csv
    import platform
    import sys
    import yaml

    from energy_aware_iot_crypto.experiments.monte_carlo import (
        utc_timestamp,
        file_sha256,
        write_json_atomic,
        prepare_output_directory,
        append_trial_csv,
        write_csv,
    )

    from energy_aware_iot_crypto.experiments.sensitivity_runner import (
        validate_execution_dimensions,
        collect_source_fingerprints,
    )

    if not isinstance(config, SimulationConfiguration):
        raise TypeError("Invalid simulation configuration")

    scenarios = build_recovery_scenarios(config)

    scenarios = validate_recovery_scenarios(
        config,
        scenarios,
    )

    trials, steps, seeds = validate_execution_dimensions(
        config,
        trials,
        RECOVERY_OBSERVATION_STEP,
    )

    if steps != 1:
        raise RuntimeError(
            "Recovery experiment requires one observation step"
        )

    if len(scenarios) != 30:
        raise RuntimeError("Incomplete recovery scenario design")

    project_root = Path(__file__).resolve().parents[3]

    config_path = Path(config.path).resolve()

    config_hash = file_sha256(config_path)

    disk_configuration = yaml.safe_load(
        config_path.read_text(encoding="utf-8")
    )

    if disk_configuration != config.data:
        raise RuntimeError(
            "Loaded configuration differs from configuration file"
        )

    fingerprints = collect_source_fingerprints(
        project_root
    )

    # Restrict all new results to the dedicated recovery root.
    results_root = (
        project_root / "results/monte_carlo"
    ).resolve()

    allowed_root = (
        project_root / DEFAULT_OUTPUT_ROOT
    ).resolve()

    if results_root not in allowed_root.parents:
        raise ValueError("Invalid recovery output root")

    if allowed_root != results_root / "recovery_energy":
        raise ValueError("Unexpected recovery output location")

    requested = None

    if output_dir is not None:

        requested = Path(output_dir).resolve()

        if allowed_root not in requested.parents:
            raise ValueError(
                "Output must be inside {}".format(allowed_root)
            )

    output = prepare_output_directory(
        requested_path=requested,
        default_root=str(allowed_root),
    )

    metadata_path = output / "experiment_metadata.json"

    status_path = output / "execution_status.json"

    all_trials_path = (
        output / "recovery_trial_results.csv"
    )

    all_summary_path = (
        output / "recovery_summary.csv"
    )

    primary_path = (
        output / "recovery_primary_metric.csv"
    )

    total_trials = len(scenarios) * trials

    total_summary_rows = (
        len(scenarios) * len(RECOVERY_SUMMARY_METRICS)
    )

    created = utc_timestamp()

    metadata = {
        "schema_version": 1,
        "experiment": EXPERIMENT_NAME,
        "created_utc": created,
        "output_directory": str(output),
        "configurations": len(scenarios),
        "scenarios": [
            asdict(scenario) for scenario in scenarios
        ],
        "devices_per_trial": 1,
        "device_id": RECOVERY_DEVICE_ID,
        "observation_steps_per_trial": steps,
        "trials_per_configuration": trials,
        "requested_total_trials": total_trials,
        "requested_summary_rows": total_summary_rows,
        "requested_primary_metric_rows": len(scenarios),
        "trial_seeds": list(seeds),
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
        "seed_policy": (
            "Same seed schedule reused across configurations"
        ),
        "counter_store_policy": (
            "Fresh temporary SQLite database per trial"
        ),
        "initial_queue_packets": (
            CONTROLLED_INITIAL_QUEUE_PACKETS
        ),
        "traffic_policy": (
            "One prequeued payload; ordinary seeded arrivals "
            "remain enabled during the observation"
        ),
        "epoch_preparation_policy": (
            "Controlled initial divergence is established "
            "before the measured observation"
        ),
        "preparation_energy_included": False,
        "significance_level": config.significance_level,
        "confidence_level": (
            1.0 - config.significance_level
        ),
        "confidence_interval_method": (
            "Two-sided Student t interval for trial-level means"
        ),
        "standard_deviation_method": "sample",
        "trial_weighting": "equal",
        "zero_variance_policy": (
            "Retain observed zero variance without perturbation"
        ),
        "single_trial_policy": (
            "Mean only; sample deviation, standard error "
            "and confidence bounds remain undefined"
        ),
        "energy_units": "fraction_of_reference_energy",
        "energy_scope": (
            "Configured normalized simulation costs; "
            "not physical energy measurements"
        ),
        "primary_metric": RECOVERY_PRIMARY_METRIC,
        "primary_metric_definition": (
            "recovery_authentication_energy + "
            "recovery_replay_energy + partial_rekey_energy"
        ),
        "recovery_attempt_energy_definition": (
            "recovery_authentication_energy + "
            "recovery_replay_energy"
        ),
        "observation_energy_policy": (
            "Total observation energy includes ordinary "
            "data and ACK processing when present"
        ),
        "communication_accounting": (
            "Protected-body byte accounting, not complete "
            "network-frame overhead"
        ),
        "recovery_success_definition": (
            "Successful authenticated bounded receiver recovery; "
            "partial rekey is a separate outcome"
        ),
        "comparative_baselines_included": False,
        "trial_fields": list(COMPLETE_RECOVERY_TRIAL_FIELDS),
        "summary_metrics": list(RECOVERY_SUMMARY_METRICS),
        "configuration_path": str(config_path),
        "configuration_sha256": config_hash,
        "configuration": config.data,
        "source_file_sha256": fingerprints,
        "python_version": sys.version,
        "python_executable": sys.executable,
        "platform": platform.platform(),
    }

    status = {
        "state": "running",
        "created_utc": created,
        "updated_utc": created,
        "requested_trials": total_trials,
        "completed_trials": 0,
        "requested_configurations": len(scenarios),
        "completed_configurations": 0,
        "requested_summary_rows": total_summary_rows,
        "completed_summary_rows": 0,
        "requested_primary_metric_rows": len(scenarios),
        "completed_primary_metric_rows": 0,
        "current_case": None,
        "last_completed_seed": None,
        "error": None,
    }

    def persist_status():

        status["updated_utc"] = utc_timestamp()

        write_json_atomic(
            status_path,
            status,
        )

    def read_csv_rows(path):

        with path.open(
            "r",
            encoding="utf-8",
            newline="",
        ) as handle:

            reader = csv.DictReader(handle)

            fields = tuple(reader.fieldnames or ())

            rows = list(reader)

        if not fields or len(fields) != len(set(fields)):
            raise RuntimeError(
                "Invalid persisted CSV header: " + str(path)
            )

        for row in rows:

            if None in row or any(
                value is None for value in row.values()
            ):
                raise RuntimeError(
                    "Malformed persisted CSV row: " + str(path)
                )

        return fields, rows

    def verify_csv(path, expected_rows, expected_fields):

        fields, observed_rows = read_csv_rows(path)

        if fields != tuple(expected_fields):
            raise RuntimeError(
                "Persisted CSV schema mismatch: " + str(path)
            )

        if len(observed_rows) != len(expected_rows):
            raise RuntimeError(
                "Persisted CSV row count mismatch: " + str(path)
            )

        for observed, expected in zip(
            observed_rows, expected_rows
        ):

            expected_text = {
                field: (
                    "" if value is None else str(value)
                )
                for field, value in expected.items()
            }

            if observed != expected_text:
                raise RuntimeError(
                    "Persisted CSV content mismatch: " + str(path)
                )

    all_trial_rows = []
    all_summary_rows = []
    primary_rows = []

    expected_files = {
        "experiment_metadata.json",
        "execution_status.json",
        "recovery_trial_results.csv",
        "recovery_summary.csv",
        "recovery_primary_metric.csv",
    }

    print("Experiment:", EXPERIMENT_NAME, flush=True)
    print("Output directory:", output, flush=True)
    print("Configurations:", len(scenarios), flush=True)
    print("Requested trials:", total_trials, flush=True)

    try:

        write_json_atomic(metadata_path, metadata)

        persist_status()

        for case_index, scenario in enumerate(
            scenarios,
            start=1,
        ):

            case_id = scenario.case_id

            case_dir = output / case_id

            case_dir.mkdir(exist_ok=False)

            case_trial_path = (
                case_dir / "trial_results.csv"
            )

            case_summary_path = (
                case_dir / "summary.csv"
            )

            case_metadata_path = (
                case_dir / "case_metadata.json"
            )

            case_metadata = asdict(scenario)

            case_metadata.update({
                "trials": trials,
                "trial_seeds": list(seeds),
                "devices_per_trial": 1,
                "observation_step": RECOVERY_OBSERVATION_STEP,
                "primary_metric": RECOVERY_PRIMARY_METRIC,
            })

            write_json_atomic(
                case_metadata_path,
                case_metadata,
            )

            for filename in (
                "case_metadata.json",
                "trial_results.csv",
                "summary.csv",
            ):

                expected_files.add(
                    case_id + "/" + filename
                )

            status["current_case"] = case_id
            status["last_completed_seed"] = None

            persist_status()

            print(
                "Case {}/{}: {}".format(
                    case_index,
                    len(scenarios),
                    case_id,
                ),
                flush=True,
            )

            case_rows = []

            for trial_index, seed in enumerate(
                seeds,
                start=1,
            ):

                row = run_recovery_energy_trial(
                    config=config,
                    scenario=scenario,
                    seed=seed,
                )

                if tuple(row) != COMPLETE_RECOVERY_TRIAL_FIELDS:
                    raise RuntimeError(
                        "Recovery trial output schema mismatch"
                    )

                if (
                    row["case_id"] != case_id
                    or row["seed"] != seed
                ):
                    raise RuntimeError(
                        "Recovery trial output identity mismatch"
                    )

                append_trial_csv(
                    case_trial_path,
                    row,
                )

                append_trial_csv(
                    all_trials_path,
                    row,
                )

                case_rows.append(row)

                all_trial_rows.append(row)

                status["completed_trials"] += 1

                status["last_completed_seed"] = seed

                persist_status()

                print(
                    "  Trial {}/{} | seed={} | total={}/{}".format(
                        trial_index,
                        trials,
                        seed,
                        status["completed_trials"],
                        total_trials,
                    ),
                    flush=True,
                )

            case_summary = summarize_recovery_energy_trials(
                config=config,
                scenario=scenario,
                rows=case_rows,
                expected_seeds=seeds,
            )

            if tuple(
                row["metric"] for row in case_summary
            ) != RECOVERY_SUMMARY_METRICS:

                raise RuntimeError(
                    "Incomplete or unordered scenario summary"
                )

            if any(
                row["case_id"] != case_id
                for row in case_summary
            ):

                raise RuntimeError(
                    "Scenario summary identity mismatch"
                )

            case_primary = [
                row
                for row in case_summary
                if row["metric"] == RECOVERY_PRIMARY_METRIC
            ]

            if len(case_primary) != 1:
                raise RuntimeError(
                    "Invalid primary metric coverage"
                )

            if case_primary[0]["is_primary_metric"] is not True:
                raise RuntimeError(
                    "Primary metric designation mismatch"
                )

            write_csv(
                case_summary_path,
                case_summary,
            )

            verify_csv(
                case_trial_path,
                case_rows,
                COMPLETE_RECOVERY_TRIAL_FIELDS,
            )

            verify_csv(
                case_summary_path,
                case_summary,
                tuple(case_summary[0]),
            )

            all_summary_rows.extend(case_summary)

            primary_rows.extend(case_primary)

            write_csv(
                all_summary_path,
                all_summary_rows,
            )

            write_csv(
                primary_path,
                primary_rows,
            )

            status["completed_configurations"] += 1

            status["completed_summary_rows"] = len(
                all_summary_rows
            )

            status["completed_primary_metric_rows"] = len(
                primary_rows
            )

            persist_status()

        # Verify complete trial and scenario coverage.
        expected_trial_keys = {
            (scenario.case_id, seed)
            for scenario in scenarios
            for seed in seeds
        }

        actual_trial_keys = {
            (row["case_id"], row["seed"])
            for row in all_trial_rows
        }

        if (
            len(all_trial_rows) != total_trials
            or actual_trial_keys != expected_trial_keys
        ):
            raise RuntimeError("Incomplete recovery trial coverage")

        expected_summary_keys = {
            (scenario.case_id, metric)
            for scenario in scenarios
            for metric in RECOVERY_SUMMARY_METRICS
        }

        actual_summary_keys = {
            (row["case_id"], row["metric"])
            for row in all_summary_rows
        }

        if (
            len(all_summary_rows) != total_summary_rows
            or actual_summary_keys != expected_summary_keys
        ):
            raise RuntimeError("Incomplete recovery summary coverage")

        if (
            len(primary_rows) != len(scenarios)
            or {row["case_id"] for row in primary_rows}
            != {scenario.case_id for scenario in scenarios}
        ):
            raise RuntimeError("Incomplete primary metric coverage")

        for name in (
            "trials",
            "configurations",
            "summary_rows",
            "primary_metric_rows",
        ):

            if (
                status["completed_" + name]
                != status["requested_" + name]
            ):
                raise RuntimeError(
                    "Incomplete execution accounting: " + name
                )

        # Verify actual persisted aggregate contents.
        verify_csv(
            all_trials_path,
            all_trial_rows,
            COMPLETE_RECOVERY_TRIAL_FIELDS,
        )

        verify_csv(
            all_summary_path,
            all_summary_rows,
            tuple(all_summary_rows[0]),
        )

        verify_csv(
            primary_path,
            primary_rows,
            tuple(primary_rows[0]),
        )

        if file_sha256(config_path) != config_hash:
            raise RuntimeError(
                "Configuration changed during experiment"
            )

        if config.data != disk_configuration:
            raise RuntimeError(
                "In-memory configuration changed during experiment"
            )

        if collect_source_fingerprints(
            project_root
        ) != fingerprints:

            raise RuntimeError(
                "Source files changed during experiment"
            )

        actual_files = {
            str(path.relative_to(output))
            for path in output.rglob("*")
            if path.is_file()
        }

        if actual_files != expected_files:
            raise RuntimeError(
                "Unexpected or missing recovery output files"
            )

        status["output_sha256"] = {
            name: file_sha256(output / name)
            for name in sorted(expected_files)
            if name != "execution_status.json"
        }

        status["state"] = "completed"
        status["current_case"] = None
        status["finished_utc"] = utc_timestamp()

        persist_status()

    except BaseException as exc:

        status["state"] = (
            "interrupted"
            if isinstance(exc, KeyboardInterrupt)
            else "failed"
        )

        status.pop("output_sha256", None)
        status.pop("finished_utc", None)

        status["error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
        }

        try:
            persist_status()
        except Exception as status_error:
            print(
                "Unable to persist failure status:",
                status_error,
                file=sys.stderr,
                flush=True,
            )

        raise

    print(
        "RECOVERY ENERGY EXPERIMENT COMPLETED",
        flush=True,
    )

    print("Completed trials:", len(all_trial_rows))
    print("Summary rows:", len(all_summary_rows))
    print("Primary metric rows:", len(primary_rows))
    print("Output directory:", output)

    return output
