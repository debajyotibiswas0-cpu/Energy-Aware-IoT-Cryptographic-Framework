"""Independent reporting for controlled recovery-energy experiments.

This module verifies persisted observations without invoking
the simulation engine or recovery experiment producer.
"""

from collections.abc import Mapping

from .reporting_statistics import (
    parse_integer,
    parse_number,
    parse_boolean,
    require_close,
)

RECOVERY_EXPERIMENT = "recovery_energy_vs_epoch_gap"
RECOVERY_PRIMARY_METRIC = "recovery_specific_energy"

RECOVERY_DEVICE_ID = "DEVICE_01"
RECOVERY_OBSERVATION_STEP = 1
CONTROLLED_INITIAL_QUEUE_PACKETS = 1

MODE_INITIAL_ENERGY = {
    "HIGH": 1.0,
    "MEDIUM": 0.5,
    "LOW": 0.2,
}

EPOCH_GAPS = tuple(range(1, 11))

RECOVERY_RELATIVE_TOLERANCE = 1e-12
RECOVERY_ABSOLUTE_TOLERANCE = 1e-15

RECOVERY_TRIAL_FIELDS = (
    'case_id',
    'seed',
    'device_id',
    'operating_mode',
    'initial_normalized_energy',
    'epoch_gap',
    'maximum_recovery_depth',
    'expected_mechanism',
    'observed_mechanism',
    'payload_bytes',
    'offered_load_packets_per_second_per_device',
    'data_loss_probability',
    'ack_loss_probability',
    'energy_sensitivity',
    'observation_step',
    'device_epoch_before',
    'receiver_epoch_before',
    'device_epoch_after',
    'receiver_epoch_after',
    'final_epoch_gap',
    'endpoints_synchronized',
    'initial_queue_packets',
    'arrivals',
    'final_queue_packets',
    'scheduled_packets',
    'delivered_packets',
    'acknowledged_packets',
    'data_transmissions',
    'data_receipts',
    'data_decryption_attempts',
    'ack_transmissions',
    'ack_receipts',
    'ack_decryption_attempts',
    'data_drops',
    'ack_drops',
    'retransmissions',
    'duplicate_suppressions',
    'ack_recovery_attempts',
    'recovery_attempts',
    'recovery_successes',
    'recovery_failures',
    'recovery_work',
    'partial_rekey_events',
    'ordinary_key_update_events',
    'recovery_success_probability',
    'partial_rekey_completed',
    'failure_reason',
    'residual_energy_before',
    'residual_energy_after',
    'actual_normalized_energy_deduction',
)

RECOVERY_ENERGY_FIELDS = (
    'key_update_energy',
    'aead_energy',
    'transmission_energy',
    'reception_energy',
    'control_energy',
    'recovery_authentication_energy',
    'recovery_replay_energy',
    'partial_rekey_energy',
    'recovery_attempt_energy',
    'recovery_specific_energy',
    'communication_energy',
    'non_recovery_energy',
    'normalized_energy_cost',
    'energy_clamp_difference',
)

RECOVERY_SUMMARY_METRICS = (
    'key_update_energy',
    'aead_energy',
    'transmission_energy',
    'reception_energy',
    'control_energy',
    'recovery_authentication_energy',
    'recovery_replay_energy',
    'partial_rekey_energy',
    'recovery_attempt_energy',
    'recovery_specific_energy',
    'communication_energy',
    'non_recovery_energy',
    'normalized_energy_cost',
    'energy_clamp_difference',
    'residual_energy_before',
    'residual_energy_after',
    'actual_normalized_energy_deduction',
    'recovery_attempts',
    'recovery_successes',
    'recovery_failures',
    'recovery_work',
    'partial_rekey_events',
    'recovery_success_probability',
    'partial_rekey_completed',
    'endpoints_synchronized',
    'scheduled_packets',
    'delivered_packets',
    'acknowledged_packets',
    'data_transmissions',
    'data_receipts',
    'data_decryption_attempts',
    'ack_transmissions',
    'ack_receipts',
    'ack_decryption_attempts',
    'retransmissions',
    'duplicate_suppressions',
    'final_queue_packets',
)

RECOVERY_BOOLEAN_METRICS = (
    'partial_rekey_completed',
    'endpoints_synchronized',
)


COMPLETE_RECOVERY_TRIAL_FIELDS = (
    RECOVERY_TRIAL_FIELDS + RECOVERY_ENERGY_FIELDS
)

RECOVERY_SCENARIO_FIELDS = (
    "case_id",
    "operating_mode",
    "initial_energy",
    "epoch_gap",
    "maximum_recovery_depth",
    "expected_mechanism",
    "payload_bytes",
    "offered_load",
    "data_loss_probability",
    "ack_loss_probability",
    "energy_sensitivity",
)

RECOVERY_IDENTITY_FIELDS = (
    "case_id",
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
)

RECOVERY_TEXT_FIELDS = (
    "case_id",
    "device_id",
    "operating_mode",
    "expected_mechanism",
    "observed_mechanism",
    "energy_sensitivity",
)

RECOVERY_NUMBER_FIELDS = (
    "initial_normalized_energy",
    "offered_load_packets_per_second_per_device",
    "data_loss_probability",
    "ack_loss_probability",
    "recovery_success_probability",
    "residual_energy_before",
    "residual_energy_after",
    "actual_normalized_energy_deduction",
) + RECOVERY_ENERGY_FIELDS

RECOVERY_INTEGER_FIELDS = tuple(
    field
    for field in COMPLETE_RECOVERY_TRIAL_FIELDS
    if field not in (
        RECOVERY_TEXT_FIELDS
        + RECOVERY_NUMBER_FIELDS
        + RECOVERY_BOOLEAN_METRICS
        + ("failure_reason",)
    )
)


def _require_equal(observed, expected, context):
    """Reject an inconsistent identity or controlled outcome."""

    if observed != expected:
        raise ValueError(
            "{}: observed={!r}, expected={!r}".format(
                context, observed, expected
            )
        )


def _require_schema(record, fields, context):
    """Require the complete expected ordered schema."""

    if not isinstance(record, Mapping):
        raise TypeError(context + ": invalid record")

    if tuple(record) != tuple(fields):
        raise ValueError(context + ": schema mismatch")


def _recovery_close(observed, expected, context):
    """Apply the recovery experiment numerical tolerances."""

    require_close(
        observed,
        expected,
        context,
        relative_tolerance=RECOVERY_RELATIVE_TOLERANCE,
        absolute_tolerance=RECOVERY_ABSOLUTE_TOLERANCE,
    )


def validate_recovery_scenario(
    scenario,
    *,
    configuration,
):
    """Independently validate one controlled scenario."""

    if not isinstance(scenario, Mapping):
        raise TypeError("Invalid recovery scenario")

    if set(scenario) != set(RECOVERY_SCENARIO_FIELDS):
        raise ValueError("Recovery scenario schema mismatch")

    mode = scenario["operating_mode"]

    if mode not in MODE_INITIAL_ENERGY:
        raise ValueError("Unknown operating mode")

    gap = parse_integer(
        scenario["epoch_gap"],
        "epoch_gap",
        minimum=1,
        maximum=10,
    )

    depth = parse_integer(
        scenario["maximum_recovery_depth"],
        "maximum_recovery_depth",
        minimum=1,
    )

    configured_depth = parse_integer(
        configuration["operating_modes"][
            mode.lower()
        ]["maximum_recovery_depth"],
        "configured recovery depth",
        minimum=1,
    )

    _require_equal(
        depth,
        configured_depth,
        "Configured recovery depth",
    )

    initial_energy = parse_number(
        scenario["initial_energy"],
        "initial_energy",
        minimum=0.0,
        maximum=1.0,
    )

    _require_equal(
        initial_energy,
        MODE_INITIAL_ENERGY[mode],
        "Initial mode energy",
    )

    case_id = "{}_gap_{:02d}".format(
        mode.lower(), gap
    )

    _require_equal(
        scenario["case_id"],
        case_id,
        "Scenario identifier",
    )

    mechanism = (
        "bounded_recovery"
        if gap <= depth
        else "partial_rekey"
    )

    _require_equal(
        scenario["expected_mechanism"],
        mechanism,
        "Expected recovery mechanism",
    )

    payload = parse_integer(
        scenario["payload_bytes"],
        "payload_bytes",
        minimum=1,
    )

    offered_load = parse_number(
        scenario["offered_load"],
        "offered_load",
        minimum=0.0,
    )

    data_loss = parse_number(
        scenario["data_loss_probability"],
        "data_loss_probability",
        minimum=0.0,
        maximum=1.0,
    )

    ack_loss = parse_number(
        scenario["ack_loss_probability"],
        "ack_loss_probability",
        minimum=0.0,
        maximum=1.0,
    )

    _require_equal(payload, 128, "Payload size")
    _require_equal(offered_load, 3.0, "Offered load")
    _require_equal(data_loss, 0.0, "Data loss")
    _require_equal(ack_loss, 0.0, "ACK loss")

    _require_equal(
        scenario["energy_sensitivity"],
        "nominal_cost",
        "Energy sensitivity",
    )

    return {
        "case_id": case_id,
        "operating_mode": mode,
        "initial_normalized_energy": initial_energy,
        "epoch_gap": gap,
        "maximum_recovery_depth": depth,
        "expected_mechanism": mechanism,
        "observed_mechanism": mechanism,
        "payload_bytes": payload,
        "offered_load_packets_per_second_per_device":
            offered_load,
        "data_loss_probability": data_loss,
        "ack_loss_probability": ack_loss,
        "energy_sensitivity": "nominal_cost",
    }


def validate_recovery_scenario_design(
    scenarios,
    *,
    configuration,
):
    """Require every mode-gap combination exactly once."""

    expected_pairs = {
        (mode, gap)
        for mode in MODE_INITIAL_ENERGY
        for gap in EPOCH_GAPS
    }

    indexed = {}
    observed_pairs = set()

    for scenario in scenarios:

        identity = validate_recovery_scenario(
            scenario,
            configuration=configuration,
        )

        case_id = identity["case_id"]

        pair = (
            identity["operating_mode"],
            identity["epoch_gap"],
        )

        if case_id in indexed:
            raise ValueError("Duplicate recovery case")

        if pair in observed_pairs:
            raise ValueError("Duplicate mode-gap pair")

        indexed[case_id] = identity
        observed_pairs.add(pair)

    _require_equal(
        observed_pairs,
        expected_pairs,
        "Complete recovery scenario coverage",
    )

    return indexed


def parse_recovery_trial(record):
    """Convert persisted CSV scalars into validated types."""

    _require_schema(
        record,
        COMPLETE_RECOVERY_TRIAL_FIELDS,
        "Recovery trial",
    )

    parsed = {}

    for field in COMPLETE_RECOVERY_TRIAL_FIELDS:

        value = record[field]

        if field in RECOVERY_TEXT_FIELDS:

            if not isinstance(value, str) or not value:
                raise ValueError(
                    "Invalid text field: " + field
                )

        elif field in RECOVERY_INTEGER_FIELDS:

            value = parse_integer(
                value,
                field,
                minimum=0,
            )

        elif field in RECOVERY_NUMBER_FIELDS:

            value = parse_number(
                value,
                field,
                minimum=0.0,
            )

        elif field in RECOVERY_BOOLEAN_METRICS:

            value = parse_boolean(value, field)

        elif field == "failure_reason":

            if value == "":
                value = None

            if value is not None and (
                not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError(
                    "Invalid recovery failure reason"
                )

        else:
            raise ValueError(
                "Unclassified trial field: " + field
            )

        parsed[field] = value

    return parsed


def verify_recovery_trial_identity(
    trial,
    *,
    case_identity,
    seed,
):
    """Verify scenario, seed and observation identity."""

    if set(case_identity) != set(
        RECOVERY_IDENTITY_FIELDS
    ):
        raise ValueError("Invalid case identity schema")

    seed = parse_integer(
        seed,
        "expected seed",
        minimum=0,
    )

    for field in RECOVERY_IDENTITY_FIELDS:

        _require_equal(
            trial[field],
            case_identity[field],
            "Trial identity: " + field,
        )

    _require_equal(trial["seed"], seed, "Trial seed")

    _require_equal(
        trial["device_id"],
        RECOVERY_DEVICE_ID,
        "Controlled device",
    )

    _require_equal(
        trial["observation_step"],
        RECOVERY_OBSERVATION_STEP,
        "Observation step",
    )

    _require_equal(
        trial["initial_queue_packets"],
        CONTROLLED_INITIAL_QUEUE_PACKETS,
        "Initial queue",
    )

    return True


def verify_recovery_mechanism(trial):
    """Verify bounded recovery and partial rekey separately."""

    gap = trial["epoch_gap"]
    depth = trial["maximum_recovery_depth"]

    mechanism = (
        "bounded_recovery"
        if gap <= depth
        else "partial_rekey"
    )

    _require_equal(
        trial["expected_mechanism"],
        mechanism,
        "Expected mechanism",
    )

    _require_equal(
        trial["observed_mechanism"],
        mechanism,
        "Observed mechanism",
    )

    bounded = mechanism == "bounded_recovery"

    expected_epoch = gap if bounded else 0

    expected = {
        "device_epoch_before": gap,
        "receiver_epoch_before": 0,
        "device_epoch_after": expected_epoch,
        "receiver_epoch_after": expected_epoch,
        "final_epoch_gap": 0,
        "endpoints_synchronized": True,
        "recovery_attempts": 1,
        "recovery_successes": int(bounded),
        "recovery_failures": int(not bounded),
        "recovery_work": gap if bounded else 0,
        "partial_rekey_events": int(not bounded),
        "ordinary_key_update_events": 0,
        "recovery_success_probability": float(bounded),
        "partial_rekey_completed": not bounded,
    }

    for field, value in expected.items():

        _require_equal(
            trial[field],
            value,
            "Recovery outcome: " + field,
        )

    _require_equal(
        trial["recovery_successes"]
        + trial["recovery_failures"],
        trial["recovery_attempts"],
        "Recovery outcome conservation",
    )

    return True


def verify_recovery_transport(trial):
    """Check loss-free observation and transport consistency."""

    for field in ("data_drops", "ack_drops"):

        _require_equal(
            trial[field],
            0,
            "Controlled loss-free transport: " + field,
        )

    for prefix in ("data", "ack"):

        _require_equal(
            trial[prefix + "_receipts"],
            trial[prefix + "_transmissions"],
            prefix + " frame conservation",
        )

        if (
            trial[prefix + "_decryption_attempts"]
            > trial[prefix + "_receipts"]
        ):
            raise ValueError(
                "Excessive decryption attempts: " + prefix
            )

    if trial["scheduled_packets"] < 1:
        raise ValueError(
            "Controlled queued payload was not scheduled"
        )

    if (
        trial["delivered_packets"]
        > trial["scheduled_packets"]
    ):
        raise ValueError(
            "Delivery exceeds scheduled packets"
        )

    if (
        trial["acknowledged_packets"]
        > trial["delivered_packets"]
    ):
        raise ValueError(
            "Acknowledgements exceed delivered packets"
        )

    if (
        trial["scheduled_packets"]
        > trial["initial_queue_packets"] + trial["arrivals"]
    ):
        raise ValueError(
            "Scheduled packets exceed available payloads"
        )


    # The controlled observation must contain a physical
    # data-frame attempt, not merely a scheduled payload.
    if trial["data_transmissions"] < 1:
        raise ValueError(
            "No recovery-triggering data transmission"
        )

    mechanism = trial["observed_mechanism"]

    if mechanism == "bounded_recovery":

        if trial["delivered_packets"] < 1:
            raise ValueError(
                "Recovered application packet was not delivered"
            )

        if trial["acknowledged_packets"] < 1:
            raise ValueError(
                "Recovered application packet was not acknowledged"
            )

        _require_equal(
            trial["failure_reason"],
            None,
            "Bounded recovery transport failure reason",
        )

    elif mechanism == "partial_rekey":

        _require_equal(
            trial["failure_reason"],
            "recovery_depth_exceeded",
            "Partial-rekey triggering failure reason",
        )

        _require_equal(
            trial["delivered_packets"],
            0,
            "Application delivery during partial rekey",
        )

        _require_equal(
            trial["acknowledged_packets"],
            0,
            "Application acknowledgement during partial rekey",
        )

        # Rekey invalidates the old protected packet but
        # must preserve the underlying application FIFO.
        _require_equal(
            trial["final_queue_packets"],
            trial["initial_queue_packets"] + trial["arrivals"],
            "Partial-rekey application FIFO preservation",
        )

    else:

        raise ValueError(
            "Unsupported recovery transport mechanism"
        )

    return True


def verify_recovery_energy_state(trial):
    """Verify basic energy state before coefficient reconstruction."""

    before = trial["residual_energy_before"]
    after = trial["residual_energy_after"]
    cost = trial["normalized_energy_cost"]

    _recovery_close(
        before,
        trial["initial_normalized_energy"],
        "Initial residual energy",
    )

    if not 0.0 <= after <= before <= 1.0:
        raise ValueError("Invalid residual energy state")

    for field in (
        "key_update_energy",
        "control_energy",
        "energy_clamp_difference",
    ):

        _require_equal(
            trial[field],
            0.0,
            "Controlled observation energy: " + field,
        )

    if trial["recovery_authentication_energy"] <= 0.0:
        raise ValueError(
            "Missing recovery authentication energy"
        )

    if trial["observed_mechanism"] == "bounded_recovery":

        _require_equal(
            trial["partial_rekey_energy"],
            0.0,
            "Unexpected partial-rekey energy",
        )

        if trial["recovery_replay_energy"] <= 0.0:
            raise ValueError("Missing replay energy")

    else:

        _require_equal(
            trial["recovery_replay_energy"],
            0.0,
            "Unexpected replay energy",
        )

        if trial["partial_rekey_energy"] <= 0.0:
            raise ValueError("Missing partial-rekey energy")

    _recovery_close(
        after,
        max(0.0, before - cost),
        "Residual energy update",
    )

    _recovery_close(
        trial["actual_normalized_energy_deduction"],
        before - after,
        "Actual energy deduction",
    )

    _recovery_close(
        trial["actual_normalized_energy_deduction"],
        cost,
        "Unclamped energy conservation",
    )

    return True


def validate_recovery_trial(
    record,
    *,
    case_identity,
    seed,
    configuration,
):
    """Validate one complete persisted controlled observation."""

    trial = parse_recovery_trial(record)

    verify_recovery_trial_identity(
        trial,
        case_identity=case_identity,
        seed=seed,
    )

    verify_recovery_mechanism(trial)

    verify_recovery_transport(trial)

    verify_recovery_energy_state(trial)

    verify_recovery_energy_accounting(
        trial,
        configuration=configuration,
    )

    return trial


RECOVERY_FUNDAMENTAL_ENERGY_FIELDS = (
    "key_update_energy",
    "aead_energy",
    "transmission_energy",
    "reception_energy",
    "control_energy",
    "recovery_authentication_energy",
    "recovery_replay_energy",
    "partial_rekey_energy",
)


def validate_recovery_energy_configuration(
    configuration,
    *,
    energy_sensitivity,
):
    """Read and validate the recorded normalized energy model."""

    if not isinstance(configuration, Mapping):
        raise TypeError("Invalid recorded configuration")

    model = configuration["energy"]["model"]

    _require_equal(
        model["type"],
        "normalized_simulation_cost",
        "Energy model type",
    )

    _require_equal(
        model["unit"],
        "fraction_of_reference_energy",
        "Energy model unit",
    )

    reference_energy = parse_number(
        model["reference_energy"],
        "reference_energy",
        minimum=0.0,
    )

    _require_equal(
        reference_energy,
        1.0,
        "Normalized reference energy",
    )

    computation = model["computation"]
    communication = model["communication"]

    multiplier = parse_number(
        model["sensitivity_multipliers"][
            energy_sensitivity
        ],
        "energy cost multiplier",
        minimum=0.0,
    )

    if multiplier <= 0.0:
        raise ValueError("Nonpositive energy multiplier")

    coefficients = {
        "multiplier": multiplier,
    }

    for name in (
        "aead_per_byte",
        "recovery_authentication_per_attempt",
        "recovery_step_per_epoch",
        "partial_rekey_per_transaction",
    ):

        coefficients[name] = parse_number(
            computation[name],
            name,
            minimum=0.0,
        )

    for name in (
        "transmission_fixed_per_attempt",
        "transmission_per_byte",
        "reception_fixed_per_successful_packet",
        "reception_per_byte",
    ):

        coefficients[name] = parse_number(
            communication[name],
            name,
            minimum=0.0,
        )

    for name in (
        "data_authentication_tag_bytes",
        "ack_plaintext_bytes",
        "ack_wire_bytes",
    ):

        coefficients[name] = parse_integer(
            communication[name],
            name,
            minimum=1,
        )

    _require_equal(
        coefficients["ack_wire_bytes"],
        coefficients["ack_plaintext_bytes"]
        + coefficients["data_authentication_tag_bytes"],
        "Protected ACK size",
    )

    for name in (
        "recovery_authentication_per_attempt",
        "recovery_step_per_epoch",
        "partial_rekey_per_transaction",
    ):

        if coefficients[name] <= 0.0:
            raise ValueError(
                "Nonpositive recovery coefficient: " + name
            )

    coefficients["controller_interval_steps"] = (
        parse_integer(
            configuration["simulation"][
                "controller_interval_steps"
            ],
            "controller_interval_steps",
            minimum=1,
        )
    )

    return coefficients


def reconstruct_recovery_energy(
    trial,
    *,
    configuration,
):
    """Reconstruct energy independently from persisted events."""

    from math import fsum, isfinite

    coefficients = validate_recovery_energy_configuration(
        configuration,
        energy_sensitivity=trial["energy_sensitivity"],
    )

    multiplier = coefficients["multiplier"]

    payload = parse_integer(
        trial["payload_bytes"],
        "payload_bytes",
        minimum=1,
    )

    tag = coefficients[
        "data_authentication_tag_bytes"
    ]

    ack_plaintext = coefficients[
        "ack_plaintext_bytes"
    ]

    ack_wire = coefficients["ack_wire_bytes"]

    data_wire = payload + tag

    _require_equal(
        trial["ordinary_key_update_events"],
        0,
        "Ordinary key update during recovery observation",
    )

    if (
        trial["observation_step"]
        % coefficients["controller_interval_steps"] == 0
    ):
        raise ValueError(
            "Periodic controller update overlaps observation"
        )

    def count(name):

        return parse_integer(
            trial[name],
            name,
            minimum=0,
        )

    aead_bytes = (
        (
            count("scheduled_packets")
            + count("data_decryption_attempts")
        ) * payload
        +
        (
            count("ack_transmissions")
            + count("ack_decryption_attempts")
        ) * ack_plaintext
    )

    tx_fixed = coefficients[
        "transmission_fixed_per_attempt"
    ]

    tx_byte = coefficients[
        "transmission_per_byte"
    ]

    rx_fixed = coefficients[
        "reception_fixed_per_successful_packet"
    ]

    rx_byte = coefficients[
        "reception_per_byte"
    ]

    expected = {
        "key_update_energy": 0.0,

        "aead_energy": (
            aead_bytes
            * coefficients["aead_per_byte"]
            * multiplier
        ),

        "transmission_energy": (
            count("data_transmissions")
            * (tx_fixed + data_wire * tx_byte)
            +
            count("ack_transmissions")
            * (tx_fixed + ack_wire * tx_byte)
        ) * multiplier,

        "reception_energy": (
            count("data_receipts")
            * (rx_fixed + data_wire * rx_byte)
            +
            count("ack_receipts")
            * (rx_fixed + ack_wire * rx_byte)
        ) * multiplier,

        "control_energy": 0.0,

        "recovery_authentication_energy": (
            count("recovery_attempts")
            * coefficients[
                "recovery_authentication_per_attempt"
            ]
            * multiplier
        ),

        "recovery_replay_energy": (
            count("recovery_work")
            * coefficients["recovery_step_per_epoch"]
            * multiplier
        ),

        "partial_rekey_energy": (
            count("partial_rekey_events")
            * coefficients[
                "partial_rekey_per_transaction"
            ]
            * multiplier
        ),
    }

    _require_equal(
        tuple(expected),
        RECOVERY_FUNDAMENTAL_ENERGY_FIELDS,
        "Fundamental energy schema",
    )

    total = fsum(expected.values())

    authentication = expected[
        "recovery_authentication_energy"
    ]

    replay = expected["recovery_replay_energy"]

    rekey = expected["partial_rekey_energy"]

    recovery_attempt = fsum((
        authentication,
        replay,
    ))

    recovery_specific = fsum((
        authentication,
        replay,
        rekey,
    ))

    communication = fsum((
        expected["transmission_energy"],
        expected["reception_energy"],
    ))

    non_recovery = fsum((
        expected["key_update_energy"],
        expected["aead_energy"],
        expected["transmission_energy"],
        expected["reception_energy"],
        expected["control_energy"],
    ))

    before = parse_number(
        trial["residual_energy_before"],
        "residual_energy_before",
        minimum=0.0,
        maximum=1.0,
    )

    after = max(0.0, before - total)

    clamp = max(0.0, total - before)

    expected.update({
        "recovery_attempt_energy": recovery_attempt,
        "recovery_specific_energy": recovery_specific,
        "communication_energy": communication,
        "non_recovery_energy": non_recovery,
        "normalized_energy_cost": total,
        "energy_clamp_difference": clamp,
    })

    _require_equal(
        tuple(expected),
        RECOVERY_ENERGY_FIELDS,
        "Reconstructed energy schema",
    )

    for name, value in expected.items():

        if not isfinite(value) or value < 0.0:
            raise ValueError(
                "Invalid reconstructed energy: " + name
            )

    _recovery_close(
        recovery_specific + non_recovery,
        total,
        "Reconstructed energy decomposition",
    )

    _recovery_close(
        before - after + clamp,
        total,
        "Reconstructed energy deduction",
    )

    if clamp != 0.0:
        raise ValueError(
            "Energy depletion contaminated observation"
        )

    return {
        "components": expected,
        "residual_energy_before": before,
        "residual_energy_after": after,
        "actual_normalized_energy_deduction":
            before - after,
    }


def verify_recovery_energy_accounting(
    trial,
    *,
    configuration,
):
    """Compare every observed energy value with reconstruction."""

    from math import fsum

    reconstructed = reconstruct_recovery_energy(
        trial,
        configuration=configuration,
    )

    expected = reconstructed["components"]

    for field in RECOVERY_ENERGY_FIELDS:

        _recovery_close(
            trial[field],
            expected[field],
            "Independent energy accounting: " + field,
        )

        if expected[field] == 0.0:

            _require_equal(
                trial[field],
                0.0,
                "Expected zero energy: " + field,
            )

    for field in (
        "residual_energy_before",
        "residual_energy_after",
        "actual_normalized_energy_deduction",
    ):

        _recovery_close(
            trial[field],
            reconstructed[field],
            "Independent residual energy: " + field,
        )

    _recovery_close(
        fsum(
            trial[field]
            for field in RECOVERY_FUNDAMENTAL_ENERGY_FIELDS
        ),
        trial["normalized_energy_cost"],
        "Observed fundamental energy conservation",
    )

    _recovery_close(
        fsum((
            trial["recovery_authentication_energy"],
            trial["recovery_replay_energy"],
        )),
        trial["recovery_attempt_energy"],
        "Observed recovery-attempt energy",
    )

    _recovery_close(
        fsum((
            trial["recovery_attempt_energy"],
            trial["partial_rekey_energy"],
        )),
        trial["recovery_specific_energy"],
        "Observed recovery-specific energy",
    )

    _recovery_close(
        fsum((
            trial["transmission_energy"],
            trial["reception_energy"],
        )),
        trial["communication_energy"],
        "Observed communication energy",
    )

    _recovery_close(
        fsum((
            trial["key_update_energy"],
            trial["aead_energy"],
            trial["communication_energy"],
            trial["control_energy"],
        )),
        trial["non_recovery_energy"],
        "Observed non-recovery energy",
    )

    _recovery_close(
        fsum((
            trial["recovery_specific_energy"],
            trial["non_recovery_energy"],
        )),
        trial["normalized_energy_cost"],
        "Observed total energy decomposition",
    )

    _require_equal(
        trial["energy_clamp_difference"],
        0.0,
        "Controlled observation clamp",
    )

    # Verification only: never overwrite observed trial values.
    return reconstructed


from .reporting_statistics import (
    validate_significance_level,
    confidence_interval_fields,
    compute_statistics,
    verify_summary_statistics,
    verify_seed_coverage,
)

RECOVERY_AGGREGATION_SCOPE = "all_controlled_trials"


def recovery_summary_fields(significance_level):
    """Return the complete recovery statistical schema."""

    alpha = validate_significance_level(
        significance_level
    )

    lower, upper = confidence_interval_fields(
        alpha,
        decimal_separator="p",
    )

    return RECOVERY_IDENTITY_FIELDS + (
        "metric",
        "is_primary_metric",
        "aggregation_scope",
        "total_trials",
        "valid_trials",
        "excluded_trials",
        "significance_level",
        "confidence_level",
        "mean",
        "standard_deviation",
        "standard_error",
        lower,
        upper,
        "minimum",
        "maximum",
        "zero_variance",
    )


def validate_recovery_seed_schedule(expected_seeds):
    """Require a nonempty, unique, contiguous seed schedule."""

    seeds = tuple(
        parse_integer(
            seed,
            "expected recovery seed",
            minimum=0,
        )
        for seed in expected_seeds
    )

    if not seeds:
        raise ValueError("Empty recovery seed schedule")

    if len(set(seeds)) != len(seeds):
        raise ValueError("Duplicate recovery seeds")

    if seeds != tuple(
        range(seeds[0], seeds[0] + len(seeds))
    ):
        raise ValueError(
            "Noncontiguous recovery seed schedule"
        )

    return seeds


def validate_recovery_case_trials(
    *,
    trial_records,
    case_identity,
    expected_seeds,
    configuration,
):
    """Independently validate every trial in one scenario."""

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    indexed = verify_seed_coverage(
        trial_records,
        expected_seeds=seeds,
        seed_field="seed",
        context="Recovery case " + case_identity["case_id"],
    )

    validated = {}

    for seed in seeds:

        trial = validate_recovery_trial(
            indexed[seed],
            case_identity=case_identity,
            seed=seed,
            configuration=configuration,
        )

        validated[seed] = trial

    _require_equal(
        tuple(validated),
        seeds,
        "Validated recovery seed coverage",
    )

    return validated


def recovery_metric_observations(
    validated_trials,
    *,
    metric,
    expected_seeds,
):
    """Extract one observation per validated trial."""

    if metric not in RECOVERY_SUMMARY_METRICS:
        raise ValueError(
            "Unknown recovery metric: " + metric
        )

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    _require_equal(
        set(validated_trials),
        set(seeds),
        "Recovery observation seed coverage",
    )

    observations = []

    for seed in seeds:

        value = validated_trials[seed][metric]

        if metric in RECOVERY_BOOLEAN_METRICS:

            value = int(
                parse_boolean(value, metric)
            )

        else:

            value = parse_number(
                value,
                metric,
                minimum=0.0,
            )

        observations.append(value)

    _require_equal(
        len(observations),
        len(seeds),
        "Recovery observation count",
    )

    return observations


def build_recovery_summary_record(
    *,
    case_identity,
    metric,
    statistics,
    significance_level,
):
    """Construct an independently calculated summary record."""

    alpha = validate_significance_level(
        significance_level
    )

    if metric not in RECOVERY_SUMMARY_METRICS:
        raise ValueError(
            "Unknown recovery summary metric"
        )

    if set(case_identity) != set(
        RECOVERY_IDENTITY_FIELDS
    ):
        raise ValueError(
            "Invalid recovery summary identity"
        )

    lower, upper = confidence_interval_fields(
        alpha,
        decimal_separator="p",
    )

    record = {
        field: case_identity[field]
        for field in RECOVERY_IDENTITY_FIELDS
    }

    record.update({
        "metric": metric,

        "is_primary_metric":
            metric == RECOVERY_PRIMARY_METRIC,

        "aggregation_scope":
            RECOVERY_AGGREGATION_SCOPE,

        "total_trials":
            statistics["total_trials"],

        "valid_trials":
            statistics["valid_trials"],

        "excluded_trials":
            statistics["excluded_trials"],

        "significance_level": alpha,

        "confidence_level": 1.0 - alpha,

        "mean": statistics["mean"],

        "standard_deviation":
            statistics["standard_deviation"],

        "standard_error":
            statistics["standard_error"],

        lower: statistics[lower],

        upper: statistics[upper],

        "minimum": statistics["minimum"],

        "maximum": statistics["maximum"],

        "zero_variance":
            statistics["zero_variance"],
    })

    _require_schema(
        record,
        recovery_summary_fields(alpha),
        "Independent recovery summary",
    )

    return record


def compute_recovery_case_statistics(
    *,
    validated_trials,
    case_identity,
    expected_seeds,
    significance_level=0.01,
):
    """Independently compute all recovery summary metrics."""

    alpha = validate_significance_level(
        significance_level
    )

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    summaries = []

    for metric in RECOVERY_SUMMARY_METRICS:

        observations = recovery_metric_observations(
            validated_trials,
            metric=metric,
            expected_seeds=seeds,
        )

        statistics = compute_statistics(
            observations,
            significance_level=alpha,
            decimal_separator="p",
            allow_missing=False,
            include_extrema=True,
        )

        _require_equal(
            statistics["total_trials"],
            len(seeds),
            "Total recovery observations",
        )

        _require_equal(
            statistics["valid_trials"],
            len(seeds),
            "Valid recovery observations",
        )

        _require_equal(
            statistics["excluded_trials"],
            0,
            "Excluded recovery observations",
        )

        summaries.append(
            build_recovery_summary_record(
                case_identity=case_identity,
                metric=metric,
                statistics=statistics,
                significance_level=alpha,
            )
        )

    _require_equal(
        len(summaries),
        len(RECOVERY_SUMMARY_METRICS),
        "Recovery statistical metric count",
    )

    return summaries


def verify_recovery_summary_identity(
    record,
    *,
    case_identity,
    metric,
    significance_level,
):
    """Verify persisted summary identity and statistical scope."""

    alpha = validate_significance_level(
        significance_level
    )

    _require_schema(
        record,
        recovery_summary_fields(alpha),
        "Persisted recovery summary",
    )

    for field in RECOVERY_IDENTITY_FIELDS:

        expected = case_identity[field]

        value = record[field]

        if isinstance(expected, int):

            value = parse_integer(
                value,
                field,
                minimum=0,
            )

        elif isinstance(expected, float):

            value = parse_number(
                value,
                field,
                minimum=0.0,
            )

        _require_equal(
            value,
            expected,
            "Recovery summary identity: " + field,
        )

    _require_equal(
        record["metric"],
        metric,
        "Recovery summary metric",
    )

    _require_equal(
        parse_boolean(
            record["is_primary_metric"],
            "is_primary_metric",
        ),
        metric == RECOVERY_PRIMARY_METRIC,
        "Primary recovery metric indicator",
    )

    _require_equal(
        record["aggregation_scope"],
        RECOVERY_AGGREGATION_SCOPE,
        "Recovery statistical aggregation scope",
    )

    _recovery_close(
        parse_number(
            record["significance_level"],
            "significance_level",
        ),
        alpha,
        "Recovery significance level",
    )

    _recovery_close(
        parse_number(
            record["confidence_level"],
            "confidence_level",
        ),
        1.0 - alpha,
        "Recovery confidence level",
    )

    return True


def verify_recovery_case_statistics(
    *,
    summary_records,
    validated_trials,
    case_identity,
    expected_seeds,
    significance_level=0.01,
):
    """Verify persisted summaries against raw trial observations."""

    alpha = validate_significance_level(
        significance_level
    )

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    indexed = {}

    for record in summary_records:

        _require_schema(
            record,
            recovery_summary_fields(alpha),
            "Recovery summary record",
        )

        metric = record["metric"]

        if metric not in RECOVERY_SUMMARY_METRICS:
            raise ValueError(
                "Unexpected recovery metric: " + metric
            )

        if metric in indexed:
            raise ValueError(
                "Duplicate recovery metric: " + metric
            )

        indexed[metric] = record

    _require_equal(
        set(indexed),
        set(RECOVERY_SUMMARY_METRICS),
        "Complete recovery metric coverage",
    )

    verified = []

    for metric in RECOVERY_SUMMARY_METRICS:

        record = indexed[metric]

        verify_recovery_summary_identity(
            record,
            case_identity=case_identity,
            metric=metric,
            significance_level=alpha,
        )

        observations = recovery_metric_observations(
            validated_trials,
            metric=metric,
            expected_seeds=seeds,
        )

        statistics = verify_summary_statistics(
            record,
            observations,
            significance_level=alpha,
            decimal_separator="p",
            allow_missing=False,
            include_extrema=True,
            context=(
                case_identity["case_id"]
                + ": " + metric
            ),
        )

        _require_equal(
            statistics["total_trials"],
            len(seeds),
            "Recovery total trial count",
        )

        _require_equal(
            statistics["valid_trials"],
            len(seeds),
            "Recovery valid trial count",
        )

        _require_equal(
            statistics["excluded_trials"],
            0,
            "Recovery excluded trial count",
        )

        verified.append(
            build_recovery_summary_record(
                case_identity=case_identity,
                metric=metric,
                statistics=statistics,
                significance_level=alpha,
            )
        )

    primary = [
        record
        for record in verified
        if record["is_primary_metric"]
    ]

    _require_equal(
        len(primary),
        1,
        "Primary recovery summary coverage",
    )

    return {
        "verified_trials": len(seeds),
        "verified_summary_records": len(verified),
        "verified_primary_records": len(primary),
        "significance_level": alpha,
        "confidence_level": 1.0 - alpha,
        "summary": verified,
        "primary_summary": primary,
    }


def verify_recovery_case(
    *,
    trial_records,
    summary_records,
    case_identity,
    expected_seeds,
    configuration,
    significance_level=0.01,
):
    """Integrate independent trial and statistical verification."""

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    validated = validate_recovery_case_trials(
        trial_records=trial_records,
        case_identity=case_identity,
        expected_seeds=seeds,
        configuration=configuration,
    )

    result = verify_recovery_case_statistics(
        summary_records=summary_records,
        validated_trials=validated,
        case_identity=case_identity,
        expected_seeds=seeds,
        significance_level=significance_level,
    )

    return {
        "case_id": case_identity["case_id"],
        "case_identity": dict(case_identity),
        "trials": validated,
        **result,
    }

# ------------------------------------------------------------
# Verified case and aggregate CSV reconciliation.
# ------------------------------------------------------------

RECOVERY_CASE_METADATA_EXTRA_FIELDS = (
    "trials",
    "trial_seeds",
    "devices_per_trial",
    "observation_step",
    "primary_metric",
)


def recovery_case_metadata_fields():
    """Return the complete case metadata field collection."""

    return (
        RECOVERY_SCENARIO_FIELDS
        + RECOVERY_CASE_METADATA_EXTRA_FIELDS
    )


def _require_verified_recovery_experiment(experiment):
    """Require a manifest-verified recovery experiment."""

    from energy_aware_iot_crypto.experiments.reporting_io import (
        VerifiedExperiment,
    )

    if not isinstance(experiment, VerifiedExperiment):
        raise TypeError("Expected a verified experiment")

    _require_equal(
        experiment.experiment,
        RECOVERY_EXPERIMENT,
        "Recovery experiment identity",
    )

    return experiment


def _read_exact_recovery_csv(
    experiment,
    filename,
    fields,
):
    """Read a verified CSV using its exact ordered schema."""

    from energy_aware_iot_crypto.experiments.reporting_io import (
        read_verified_csv,
    )

    _require_verified_recovery_experiment(experiment)

    observed_fields, records = read_verified_csv(
        experiment,
        filename,
        expected_fields=tuple(fields),
    )

    _require_equal(
        tuple(observed_fields),
        tuple(fields),
        "Recovery CSV schema: " + filename,
    )

    return records


def _require_recovery_case_id(case_id):
    """Reject invalid or unsafe recovery case identifiers."""

    import re

    if not isinstance(case_id, str):
        raise TypeError("Invalid recovery case identifier")

    if re.fullmatch(
        r"(high|medium|low)_gap_(0[1-9]|10)",
        case_id,
    ) is None:
        raise ValueError(
            "Invalid recovery case identifier: " + case_id
        )

    return case_id


def _recovery_metadata_identity(scenario):
    """Translate producer scenario metadata into CSV identity."""

    if not isinstance(scenario, Mapping):
        raise TypeError("Invalid recovery scenario metadata")

    if set(scenario) != set(RECOVERY_SCENARIO_FIELDS):
        raise ValueError("Recovery scenario schema mismatch")

    case_id = _require_recovery_case_id(
        scenario["case_id"]
    )

    mode = scenario["operating_mode"]

    if mode not in ("HIGH", "MEDIUM", "LOW"):
        raise ValueError("Invalid recovery operating mode")

    gap = parse_integer(
        scenario["epoch_gap"],
        "epoch_gap",
        minimum=1,
        maximum=10,
    )

    depth = parse_integer(
        scenario["maximum_recovery_depth"],
        "maximum_recovery_depth",
        minimum=1,
    )

    _require_equal(
        case_id,
        "{}_gap_{:02d}".format(mode.lower(), gap),
        "Recovery case naming",
    )

    mechanism = (
        "bounded_recovery"
        if gap <= depth
        else "partial_rekey"
    )

    _require_equal(
        scenario["expected_mechanism"],
        mechanism,
        "Recovery scenario mechanism",
    )

    identity = {
        "case_id": case_id,
        "operating_mode": mode,
        "initial_normalized_energy": parse_number(
            scenario["initial_energy"],
            "initial_energy",
            minimum=0.0,
            maximum=1.0,
        ),
        "epoch_gap": gap,
        "maximum_recovery_depth": depth,
        "expected_mechanism": mechanism,
        "observed_mechanism": mechanism,
        "payload_bytes": parse_integer(
            scenario["payload_bytes"],
            "payload_bytes",
            minimum=1,
        ),
        "offered_load_packets_per_second_per_device":
            parse_number(
                scenario["offered_load"],
                "offered_load",
                minimum=0.0,
            ),
        "data_loss_probability": parse_number(
            scenario["data_loss_probability"],
            "data_loss_probability",
            minimum=0.0,
            maximum=1.0,
        ),
        "ack_loss_probability": parse_number(
            scenario["ack_loss_probability"],
            "ack_loss_probability",
            minimum=0.0,
            maximum=1.0,
        ),
        "energy_sensitivity": scenario["energy_sensitivity"],
    }

    if not isinstance(
        identity["energy_sensitivity"], str
    ) or not identity["energy_sensitivity"]:
        raise ValueError("Invalid energy sensitivity")

    _require_schema(
        identity,
        RECOVERY_IDENTITY_FIELDS,
        "Recovery metadata identity",
    )

    return identity


def verify_recovery_case_metadata(
    experiment,
    *,
    scenario,
    expected_seeds,
):
    """Verify the case JSON against experiment-level metadata."""

    from energy_aware_iot_crypto.experiments.reporting_io import (
        read_json_object,
        _file_sha256,
        _reject_symlink_components,
    )

    _require_verified_recovery_experiment(experiment)

    identity = _recovery_metadata_identity(scenario)

    case_id = identity["case_id"]

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    matching = [
        item
        for item in experiment.metadata["scenarios"]
        if item["case_id"] == case_id
    ]

    if len(matching) != 1:
        raise ValueError(
            "Missing or duplicate experiment scenario"
        )

    _require_equal(
        matching[0],
        dict(scenario),
        "Experiment scenario metadata",
    )

    _require_equal(
        tuple(experiment.metadata["trial_seeds"]),
        tuple(seeds),
        "Experiment seed schedule",
    )

    _require_equal(
        experiment.metadata["trials_per_configuration"],
        len(seeds),
        "Experiment trial count",
    )

    filename = case_id + "/case_metadata.json"

    expected_hash = experiment.output_sha256.get(
        filename
    )

    if expected_hash is None:
        raise ValueError(
            "Case metadata absent from verified manifest"
        )

    path = experiment.directory / filename

    _reject_symlink_components(path)

    _require_equal(
        _file_sha256(path),
        expected_hash,
        "Case metadata checksum before reading",
    )

    recorded = read_json_object(path)

    if set(recorded) != set(
        recovery_case_metadata_fields()
    ):
        raise ValueError("Case metadata schema mismatch")

    expected = dict(scenario)

    expected.update({
        "trials": len(seeds),
        "trial_seeds": list(seeds),
        "devices_per_trial": 1,
        "observation_step": RECOVERY_OBSERVATION_STEP,
        "primary_metric": RECOVERY_PRIMARY_METRIC,
    })

    for field, value in expected.items():

        observed = recorded[field]

        if type(observed) is not type(value):
            raise ValueError(
                "Case metadata type mismatch: " + field
            )

        _require_equal(
            observed,
            value,
            "Case metadata: " + field,
        )

    for seed in recorded["trial_seeds"]:
        if type(seed) is not int:
            raise ValueError("Invalid case metadata seed")

    _require_equal(
        _file_sha256(path),
        expected_hash,
        "Case metadata checksum after reading",
    )

    return {
        "case_id": case_id,
        "case_identity": identity,
        "case_metadata": recorded,
        "expected_seeds": tuple(seeds),
    }


def read_recovery_case_csvs(
    experiment,
    *,
    case_id,
    significance_level,
):
    """Read one case's trial and statistical output files."""

    case_id = _require_recovery_case_id(case_id)

    alpha = validate_significance_level(
        significance_level
    )

    trials = _read_exact_recovery_csv(
        experiment,
        case_id + "/trial_results.csv",
        COMPLETE_RECOVERY_TRIAL_FIELDS,
    )

    summaries = _read_exact_recovery_csv(
        experiment,
        case_id + "/summary.csv",
        recovery_summary_fields(alpha),
    )

    return {
        "trial_records": trials,
        "summary_records": summaries,
    }


def _index_recovery_records(
    records,
    *,
    record_type,
    significance_level,
):
    """Index records by their complete logical identities."""

    alpha = validate_significance_level(
        significance_level
    )

    if record_type == "trial":
        fields = COMPLETE_RECOVERY_TRIAL_FIELDS

    elif record_type in ("summary", "primary"):
        fields = recovery_summary_fields(alpha)

    else:
        raise ValueError("Invalid recovery record type")

    indexed = {}

    for record in records:

        _require_schema(
            record,
            fields,
            "Recovery " + record_type,
        )

        case_id = _require_recovery_case_id(
            record["case_id"]
        )

        if record_type == "trial":

            seed = parse_integer(
                record["seed"],
                "seed",
                minimum=0,
            )

            key = (case_id, seed)

        else:

            metric = record["metric"]

            if metric not in RECOVERY_SUMMARY_METRICS:
                raise ValueError(
                    "Unexpected recovery summary metric"
                )

            primary = parse_boolean(
                record["is_primary_metric"],
                "is_primary_metric",
            )

            _require_equal(
                primary,
                metric == RECOVERY_PRIMARY_METRIC,
                "Primary metric designation",
            )

            if record_type == "primary":

                _require_equal(
                    metric,
                    RECOVERY_PRIMARY_METRIC,
                    "Primary CSV metric",
                )

                key = (case_id,)

            else:

                key = (case_id, metric)

        if key in indexed:
            raise ValueError(
                "Duplicate recovery record: {!r}".format(key)
            )

        indexed[key] = record

    return indexed


def _require_recovery_record_coverage(
    indexed,
    expected_keys,
    *,
    context,
):
    """Reject missing or unexpected logical record identities."""

    expected_keys = set(expected_keys)
    observed_keys = set(indexed)

    if observed_keys != expected_keys:

        missing = expected_keys - observed_keys
        unexpected = observed_keys - expected_keys

        raise ValueError(
            "{}: missing={}, unexpected={}".format(
                context,
                sorted(missing)[:10],
                sorted(unexpected)[:10],
            )
        )

    return len(indexed)


def read_recovery_aggregate_csvs(
    experiment,
    *,
    case_ids,
    expected_seeds,
    significance_level,
):
    """Read and reconcile all three aggregate recovery files."""

    _require_verified_recovery_experiment(experiment)

    alpha = validate_significance_level(
        significance_level
    )

    case_ids = tuple(
        _require_recovery_case_id(case_id)
        for case_id in case_ids
    )

    if not case_ids:
        raise ValueError("Empty recovery case collection")

    if len(case_ids) != len(set(case_ids)):
        raise ValueError("Duplicate recovery case identifiers")

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    trials = _read_exact_recovery_csv(
        experiment,
        "recovery_trial_results.csv",
        COMPLETE_RECOVERY_TRIAL_FIELDS,
    )

    summaries = _read_exact_recovery_csv(
        experiment,
        "recovery_summary.csv",
        recovery_summary_fields(alpha),
    )

    primary = _read_exact_recovery_csv(
        experiment,
        "recovery_primary_metric.csv",
        recovery_summary_fields(alpha),
    )

    indexed_trials = _index_recovery_records(
        trials,
        record_type="trial",
        significance_level=alpha,
    )

    indexed_summary = _index_recovery_records(
        summaries,
        record_type="summary",
        significance_level=alpha,
    )

    indexed_primary = _index_recovery_records(
        primary,
        record_type="primary",
        significance_level=alpha,
    )

    trial_count = _require_recovery_record_coverage(
        indexed_trials,
        (
            (case_id, seed)
            for case_id in case_ids
            for seed in seeds
        ),
        context="Aggregate recovery trials",
    )

    summary_count = _require_recovery_record_coverage(
        indexed_summary,
        (
            (case_id, metric)
            for case_id in case_ids
            for metric in RECOVERY_SUMMARY_METRICS
        ),
        context="Aggregate recovery summary",
    )

    primary_count = _require_recovery_record_coverage(
        indexed_primary,
        ((case_id,) for case_id in case_ids),
        context="Aggregate primary metric",
    )

    for case_id in case_ids:

        _require_equal(
            indexed_primary[(case_id,)],
            indexed_summary[
                (case_id, RECOVERY_PRIMARY_METRIC)
            ],
            "Aggregate primary metric: " + case_id,
        )

    return {
        "case_ids": case_ids,
        "expected_seeds": tuple(seeds),
        "indexed_trials": indexed_trials,
        "indexed_summary": indexed_summary,
        "indexed_primary": indexed_primary,
        "aggregate_trial_records": trial_count,
        "aggregate_summary_records": summary_count,
        "aggregate_primary_records": primary_count,
    }


def verify_recovery_aggregate_case(
    *,
    case_id,
    trial_records,
    summary_records,
    expected_seeds,
    significance_level,
    aggregate,
):
    """Reconcile one case against all aggregate representations."""

    case_id = _require_recovery_case_id(case_id)

    seeds = validate_recovery_seed_schedule(
        expected_seeds
    )

    alpha = validate_significance_level(
        significance_level
    )

    if case_id not in aggregate["case_ids"]:
        raise ValueError("Case absent from aggregate design")

    _require_equal(
        tuple(seeds),
        aggregate["expected_seeds"],
        "Aggregate seed schedule",
    )

    trials = _index_recovery_records(
        trial_records,
        record_type="trial",
        significance_level=alpha,
    )

    summaries = _index_recovery_records(
        summary_records,
        record_type="summary",
        significance_level=alpha,
    )

    trial_count = _require_recovery_record_coverage(
        trials,
        ((case_id, seed) for seed in seeds),
        context="Individual recovery trials",
    )

    summary_count = _require_recovery_record_coverage(
        summaries,
        (
            (case_id, metric)
            for metric in RECOVERY_SUMMARY_METRICS
        ),
        context="Individual recovery summary",
    )

    for key, record in trials.items():

        _require_equal(
            record,
            aggregate["indexed_trials"][key],
            "Aggregate trial reconciliation: {!r}".format(
                key
            ),
        )

    for key, record in summaries.items():

        _require_equal(
            record,
            aggregate["indexed_summary"][key],
            "Aggregate summary reconciliation: {!r}".format(
                key
            ),
        )

    _require_equal(
        summaries[(case_id, RECOVERY_PRIMARY_METRIC)],
        aggregate["indexed_primary"][(case_id,)],
        "Case primary metric reconciliation",
    )

    return {
        "case_id": case_id,
        "reconciled_trial_records": trial_count,
        "reconciled_summary_records": summary_count,
        "reconciled_primary_records": 1,
    }


def verify_recovery_case_csvs(
    experiment,
    *,
    scenario,
    expected_seeds,
    configuration,
    significance_level,
    aggregate,
):
    """Verify case metadata, raw observations and statistics."""

    from energy_aware_iot_crypto.experiments.reporting_io import (
        reverify_experiment,
    )

    _require_verified_recovery_experiment(experiment)

    alpha = validate_significance_level(
        significance_level
    )

    _require_equal(
        alpha,
        experiment.metadata["significance_level"],
        "Recovery significance level",
    )

    _require_equal(
        configuration,
        experiment.metadata["configuration"],
        "Recorded recovery configuration",
    )

    metadata = verify_recovery_case_metadata(
        experiment,
        scenario=scenario,
        expected_seeds=expected_seeds,
    )

    case_id = metadata["case_id"]

    records = read_recovery_case_csvs(
        experiment,
        case_id=case_id,
        significance_level=alpha,
    )

    reconciled = verify_recovery_aggregate_case(
        case_id=case_id,
        trial_records=records["trial_records"],
        summary_records=records["summary_records"],
        expected_seeds=metadata["expected_seeds"],
        significance_level=alpha,
        aggregate=aggregate,
    )

    verified = verify_recovery_case(
        trial_records=records["trial_records"],
        summary_records=records["summary_records"],
        case_identity=metadata["case_identity"],
        expected_seeds=metadata["expected_seeds"],
        configuration=configuration,
        significance_level=alpha,
    )

    _require_equal(
        verified["case_id"],
        case_id,
        "Verified recovery case",
    )

    reverify_experiment(experiment)

    return {
        **verified,
        "case_metadata": metadata["case_metadata"],
        "reconciled_trial_records":
            reconciled["reconciled_trial_records"],
        "reconciled_summary_records":
            reconciled["reconciled_summary_records"],
        "reconciled_primary_records":
            reconciled["reconciled_primary_records"],
    }

# ------------------------------------------------------------------
# Independent experiment-level recovery metadata verification.
# ------------------------------------------------------------------

RECOVERY_EXPERIMENT_METADATA_FIELDS = (
    "schema_version",
    "experiment",
    "created_utc",
    "output_directory",
    "configurations",
    "scenarios",
    "devices_per_trial",
    "device_id",
    "observation_steps_per_trial",
    "trials_per_configuration",
    "requested_total_trials",
    "requested_summary_rows",
    "requested_primary_metric_rows",
    "trial_seeds",
    "seed_start",
    "seed_end",
    "seed_policy",
    "counter_store_policy",
    "initial_queue_packets",
    "traffic_policy",
    "epoch_preparation_policy",
    "preparation_energy_included",
    "significance_level",
    "confidence_level",
    "confidence_interval_method",
    "standard_deviation_method",
    "trial_weighting",
    "zero_variance_policy",
    "single_trial_policy",
    "energy_units",
    "energy_scope",
    "primary_metric",
    "primary_metric_definition",
    "recovery_attempt_energy_definition",
    "observation_energy_policy",
    "communication_accounting",
    "recovery_success_definition",
    "comparative_baselines_included",
    "trial_fields",
    "summary_metrics",
    "configuration_path",
    "configuration_sha256",
    "configuration",
    "source_file_sha256",
    "python_version",
    "python_executable",
    "platform",
)

RECOVERY_COMPLETED_STATUS_FIELDS = (
    "state",
    "created_utc",
    "updated_utc",
    "finished_utc",
    "requested_trials",
    "completed_trials",
    "requested_configurations",
    "completed_configurations",
    "requested_summary_rows",
    "completed_summary_rows",
    "requested_primary_metric_rows",
    "completed_primary_metric_rows",
    "current_case",
    "last_completed_seed",
    "error",
    "output_sha256",
)


def _validate_recovery_experiment_policies(metadata):
    """Verify the declared controlled experimental methodology."""

    expected = {
        "schema_version": 1,
        "experiment": "recovery_energy_vs_epoch_gap",
        "devices_per_trial": 1,
        "device_id": "DEVICE_01",
        "observation_steps_per_trial": 1,
        "initial_queue_packets": 1,
        "preparation_energy_included": False,
        "comparative_baselines_included": False,
        "seed_policy": (
            "Same seed schedule reused across configurations"
        ),
        "counter_store_policy": (
            "Fresh temporary SQLite database per trial"
        ),
        "traffic_policy": (
            "One prequeued payload; ordinary seeded arrivals "
            "remain enabled during the observation"
        ),
        "epoch_preparation_policy": (
            "Controlled initial divergence is established "
            "before the measured observation"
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
        "trial_fields": list(COMPLETE_RECOVERY_TRIAL_FIELDS),
        "summary_metrics": list(RECOVERY_SUMMARY_METRICS),
    }

    for field, value in expected.items():

        observed = metadata[field]

        if type(observed) is not type(value):
            raise ValueError(
                "Recovery metadata type mismatch: " + field
            )

        _require_equal(
            observed,
            value,
            "Recovery metadata policy: " + field,
        )

    for field in (
        "created_utc",
        "output_directory",
        "configuration_path",
        "python_version",
        "python_executable",
        "platform",
    ):

        if (
            not isinstance(metadata[field], str)
            or not metadata[field].strip()
        ):
            raise ValueError(
                "Missing recovery metadata: " + field
            )

    return True


def _validate_recovery_experiment_scenarios(
    *,
    scenarios,
    configuration,
):
    """Verify the complete controlled mode-gap factorial design."""

    expected_modes = {
        "HIGH": (1.0, 10),
        "MEDIUM": (0.5, 6),
        "LOW": (0.2, 3),
    }

    expected_pairs = {
        (mode, gap)
        for mode in expected_modes
        for gap in range(1, 11)
    }

    if not isinstance(scenarios, list):
        raise TypeError("Invalid recovery scenario collection")

    _require_equal(
        len(scenarios),
        30,
        "Recovery factorial scenario count",
    )

    if not isinstance(configuration, dict):
        raise TypeError("Invalid recorded configuration")

    modes = configuration["operating_modes"]

    for mode, (_, expected_depth) in expected_modes.items():

        depth = modes[mode.lower()][
            "maximum_recovery_depth"
        ]

        if type(depth) is not int:
            raise ValueError("Invalid configured recovery depth")

        _require_equal(
            depth,
            expected_depth,
            mode + ": configured recovery depth",
        )

    identities = []
    observed_pairs = set()
    observed_ids = set()

    mechanism_counts = {
        "bounded_recovery": 0,
        "partial_rekey": 0,
    }

    for scenario in scenarios:

        identity = _recovery_metadata_identity(scenario)

        mode = identity["operating_mode"]
        gap = identity["epoch_gap"]
        case_id = identity["case_id"]

        pair = (mode, gap)

        if pair not in expected_pairs:
            raise ValueError("Unexpected recovery scenario")

        if pair in observed_pairs:
            raise ValueError("Duplicate recovery mode-gap pair")

        if case_id in observed_ids:
            raise ValueError("Duplicate recovery case identifier")

        initial_energy, depth = expected_modes[mode]

        expected = {
            "initial_normalized_energy": initial_energy,
            "maximum_recovery_depth": depth,
            "payload_bytes": 128,
            "offered_load_packets_per_second_per_device": 3.0,
            "data_loss_probability": 0.0,
            "ack_loss_probability": 0.0,
            "energy_sensitivity": "nominal_cost",
            "expected_mechanism": (
                "bounded_recovery"
                if gap <= depth
                else "partial_rekey"
            ),
        }

        for field, value in expected.items():

            _require_equal(
                identity[field],
                value,
                case_id + ": " + field,
            )

        # Reject numeric strings and boolean substitutes
        # in the persisted JSON scenario schema.
        for field in (
            "epoch_gap",
            "maximum_recovery_depth",
            "payload_bytes",
        ):

            if type(scenario[field]) is not int:
                raise ValueError(
                    "Invalid scenario integer: " + field
                )

        for field in (
            "initial_energy",
            "offered_load",
            "data_loss_probability",
            "ack_loss_probability",
        ):

            if type(scenario[field]) not in (int, float):
                raise ValueError(
                    "Invalid scenario number: " + field
                )

        observed_pairs.add(pair)
        observed_ids.add(case_id)

        mechanism_counts[
            identity["expected_mechanism"]
        ] += 1

        identities.append(identity)

    _require_equal(
        observed_pairs,
        expected_pairs,
        "Complete recovery factorial coverage",
    )

    _require_equal(
        mechanism_counts,
        {
            "bounded_recovery": 19,
            "partial_rekey": 11,
        },
        "Recovery mechanism coverage",
    )

    return {
        "case_identities": identities,
        "case_ids": tuple(
            identity["case_id"]
            for identity in identities
        ),
        "bounded_recovery_configurations": (
            mechanism_counts["bounded_recovery"]
        ),
        "partial_rekey_configurations": (
            mechanism_counts["partial_rekey"]
        ),
    }


def _validate_recovery_experiment_workload(
    *,
    metadata,
    status,
):
    """Verify full or explicitly reduced trial workloads."""

    simulation = metadata["configuration"]["simulation"]
    for field, expected in (
        ("monte_carlo_trials", 300),
        ("random_seed_start", 1001),
        ("random_seed_end", 1300),
    ):
        if type(simulation[field]) is not int:
            raise ValueError("Invalid configuration integer: " + field)
        _require_equal(simulation[field], expected, field)
    configured_alpha = validate_significance_level(simulation["significance_level"])
    require_close(configured_alpha, 0.01, "Configured significance level")
    require_close(metadata["significance_level"], configured_alpha,
                  "Recorded significance level")

    trials = parse_integer(
        metadata["trials_per_configuration"],
        "trials_per_configuration",
        minimum=1,
        maximum=300,
    )

    if type(metadata["trials_per_configuration"]) is not int:
        raise ValueError("Invalid recorded trial count type")

    seeds = validate_recovery_seed_schedule(
        metadata["trial_seeds"]
    )

    if any(
        type(seed) is not int
        for seed in metadata["trial_seeds"]
    ):
        raise ValueError("Invalid recorded seed type")

    expected_seeds = tuple(
        range(1001, 1001 + trials)
    )

    _require_equal(
        seeds,
        expected_seeds,
        "Configured recovery seed schedule",
    )

    configurations = 30

    expected_trials = configurations * trials

    expected_summary = (
        configurations * len(RECOVERY_SUMMARY_METRICS)
    )

    expected_primary = configurations

    metadata_counts = {
        "configurations": configurations,
        "requested_total_trials": expected_trials,
        "requested_summary_rows": expected_summary,
        "requested_primary_metric_rows": expected_primary,
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
    }

    status_counts = {
        "requested_configurations": configurations,
        "completed_configurations": configurations,
        "requested_trials": expected_trials,
        "completed_trials": expected_trials,
        "requested_summary_rows": expected_summary,
        "completed_summary_rows": expected_summary,
        "requested_primary_metric_rows": expected_primary,
        "completed_primary_metric_rows": expected_primary,
        "last_completed_seed": seeds[-1],
    }


    for record, counts in (
        (metadata, metadata_counts),
        (status, status_counts),
    ):

        for field, value in counts.items():

            if type(record[field]) is not int:
                raise ValueError(
                    "Invalid workload count type: " + field
                )

            _require_equal(
                record[field],
                value,
                "Recovery workload: " + field,
            )

    return {
        "configurations": configurations,
        "trials_per_configuration": trials,
        "expected_seeds": seeds,
        "expected_total_trials": expected_trials,
        "expected_summary_records": expected_summary,
        "expected_primary_records": expected_primary,
        "full_scale_experiment": trials == 300,
        "execution_scale": (
            "full_scale"
            if trials == 300
            else "reduced_trial_count"
        ),
    }


def _validate_recovery_experiment_manifest(
    experiment,
    *,
    case_ids,
):
    """Require the exact recovery experiment output inventory."""

    expected = {
        "experiment_metadata.json",
        "recovery_trial_results.csv",
        "recovery_summary.csv",
        "recovery_primary_metric.csv",
    }

    for case_id in case_ids:

        case_id = _require_recovery_case_id(case_id)

        expected.update({
            case_id + "/case_metadata.json",
            case_id + "/trial_results.csv",
            case_id + "/summary.csv",
        })

    observed = set(experiment.output_sha256)

    if observed != expected:

        missing = sorted(expected - observed)
        unexpected = sorted(observed - expected)

        raise ValueError(
            "Recovery manifest inventory mismatch: "
            "missing={!r}; unexpected={!r}".format(
                missing,
                unexpected,
            )
        )

    _require_equal(
        len(expected),
        94,
        "Recovery manifest file count",
    )

    return {
        "manifest_files": len(expected),
        "total_output_files": len(expected) + 1,
    }


def validate_recovery_experiment_metadata(experiment):
    """Independently verify a completed recovery experiment design."""

    from energy_aware_iot_crypto.experiments.reporting_io import (
        validate_common_metadata,
        validate_completed_status,
        reverify_experiment,
    )

    _require_verified_recovery_experiment(experiment)

    metadata = experiment.metadata
    status = experiment.status

    for record, fields, context in (
        (metadata, RECOVERY_EXPERIMENT_METADATA_FIELDS, "Recovery experiment metadata"),
        (status, RECOVERY_COMPLETED_STATUS_FIELDS, "Recovery completed status"),
    ):
        if not isinstance(record, Mapping) or set(record) != set(fields):
            raise ValueError(context + ": schema mismatch")

    validate_completed_status(status)

    validate_common_metadata(
        metadata,
        status,
        expected_experiment="recovery_energy_vs_epoch_gap",
    )

    _validate_recovery_experiment_policies(metadata)

    _require_equal(
        status["created_utc"],
        metadata["created_utc"],
        "Recovery creation timestamp",
    )

    alpha = validate_significance_level(
        metadata["significance_level"]
    )

    require_close(
        alpha,
        0.01,
        "Configured recovery significance level",
    )

    require_close(
        metadata["confidence_level"],
        1.0 - alpha,
        "Recovery confidence level",
    )

    configuration = metadata["configuration"]

    design = _validate_recovery_experiment_scenarios(
        scenarios=metadata["scenarios"],
        configuration=configuration,
    )

    workload = _validate_recovery_experiment_workload(
        metadata=metadata,
        status=status,
    )

    manifest = _validate_recovery_experiment_manifest(
        experiment,
        case_ids=design["case_ids"],
    )

    reverify_experiment(experiment)

    return {
        "experiment": "recovery_energy_vs_epoch_gap",
        "configuration": configuration,
        "scenarios": tuple(metadata["scenarios"]),
        "devices_per_trial": 1,
        "observation_steps_per_trial": 1,
        "significance_level": alpha,
        "confidence_level": 1.0 - alpha,
        "primary_metric": RECOVERY_PRIMARY_METRIC,
        "metrics_per_configuration": (
            len(RECOVERY_SUMMARY_METRICS)
        ),
        **design,
        **workload,
        **manifest,
    }

# ------------------------------------------------------------------
# Public recovery experiment reporting interface.
# ------------------------------------------------------------------


def verify_recovery_experiment(
    directory,
    *,
    project_root=None,
):
    """Independently verify completed controlled recovery results.

    This interface is read-only. It does not execute simulation
    trials, regenerate observations, or modify experiment outputs.
    """

    from energy_aware_iot_crypto.experiments.reporting_io import (
        load_verified_experiment,
        reverify_experiment,
    )

    experiment = load_verified_experiment(
        directory,
        project_root=project_root,
        expected_experiment=RECOVERY_EXPERIMENT,
    )

    design = validate_recovery_experiment_metadata(
        experiment
    )

    alpha = design["significance_level"]
    seeds = design["expected_seeds"]
    configuration = design["configuration"]
    case_ids = design["case_ids"]

    aggregate = read_recovery_aggregate_csvs(
        experiment,
        case_ids=case_ids,
        expected_seeds=seeds,
        significance_level=alpha,
    )

    cases = {}

    verified_trials = 0
    verified_summary_records = 0
    verified_primary_records = 0

    mechanism_counts = {
        "bounded_recovery": 0,
        "partial_rekey": 0,
    }

    mechanism_trial_counts = {
        "bounded_recovery": 0,
        "partial_rekey": 0,
    }

    summary = []
    primary_summary = []

    for scenario in design["scenarios"]:

        case_id = scenario["case_id"]

        if case_id in cases:
            raise ValueError(
                "Duplicate verified recovery case: "
                + case_id
            )

        verified = verify_recovery_case_csvs(
            experiment,
            scenario=scenario,
            expected_seeds=seeds,
            configuration=configuration,
            significance_level=alpha,
            aggregate=aggregate,
        )

        _require_equal(
            verified["case_id"],
            case_id,
            "Verified recovery case identity",
        )

        _require_equal(
            verified["reconciled_trial_records"],
            len(seeds),
            case_id + ": reconciled trial count",
        )

        _require_equal(
            verified["reconciled_summary_records"],
            len(RECOVERY_SUMMARY_METRICS),
            case_id + ": reconciled summary count",
        )

        _require_equal(
            verified["reconciled_primary_records"],
            1,
            case_id + ": reconciled primary count",
        )

        verified_trials += (
            verified["reconciled_trial_records"]
        )

        verified_summary_records += (
            verified["reconciled_summary_records"]
        )

        verified_primary_records += (
            verified["reconciled_primary_records"]
        )

        mechanism = scenario["expected_mechanism"]

        mechanism_counts[mechanism] += 1

        mechanism_trial_counts[mechanism] += (
            verified["reconciled_trial_records"]
        )

        # These serialized records have already been reconciled
        # with the independently verified case-level summaries.
        for metric in RECOVERY_SUMMARY_METRICS:

            summary.append(
                dict(
                    aggregate["indexed_summary"][
                        (case_id, metric)
                    ]
                )
            )

        primary_summary.append(
            dict(
                aggregate["indexed_primary"][
                    (case_id,)
                ]
            )
        )

        cases[case_id] = verified

    _require_equal(
        set(cases),
        set(case_ids),
        "Complete verified recovery case coverage",
    )

    _require_equal(
        len(cases),
        design["configurations"],
        "Verified recovery configuration count",
    )

    _require_equal(
        verified_trials,
        design["expected_total_trials"],
        "Verified recovery trial count",
    )

    _require_equal(
        verified_summary_records,
        design["expected_summary_records"],
        "Verified recovery summary count",
    )

    _require_equal(
        verified_primary_records,
        design["expected_primary_records"],
        "Verified recovery primary metric count",
    )

    _require_equal(
        verified_trials,
        aggregate["aggregate_trial_records"],
        "Aggregate recovery trial count",
    )

    _require_equal(
        verified_summary_records,
        aggregate["aggregate_summary_records"],
        "Aggregate recovery summary count",
    )

    _require_equal(
        verified_primary_records,
        aggregate["aggregate_primary_records"],
        "Aggregate recovery primary count",
    )

    _require_equal(
        len(summary),
        verified_summary_records,
        "Returned recovery summary count",
    )

    _require_equal(
        len(primary_summary),
        verified_primary_records,
        "Returned recovery primary count",
    )

    _require_equal(
        mechanism_counts,
        {
            "bounded_recovery":
                design["bounded_recovery_configurations"],
            "partial_rekey":
                design["partial_rekey_configurations"],
        },
        "Verified recovery mechanism coverage",
    )

    _require_equal(
        mechanism_trial_counts,
        {
            mechanism: count * len(seeds)
            for mechanism, count
            in mechanism_counts.items()
        },
        "Verified recovery mechanism trial coverage",
    )

    _require_equal(
        sum(mechanism_trial_counts.values()),
        verified_trials,
        "Total mechanism trial accounting",
    )

    reverify_experiment(experiment)

    return {
        "experiment": experiment.experiment,
        "directory": str(experiment.directory),
        "configurations": len(cases),
        "trials_per_configuration": len(seeds),
        "expected_seeds": seeds,
        "devices_per_trial": design["devices_per_trial"],
        "observation_steps_per_trial":
            design["observation_steps_per_trial"],
        "significance_level": alpha,
        "confidence_level": design["confidence_level"],
        "full_scale_experiment":
            design["full_scale_experiment"],
        "execution_scale": design["execution_scale"],
        "verified_trials": verified_trials,
        "metrics_per_configuration":
            design["metrics_per_configuration"],
        "verified_summary_records":
            verified_summary_records,
        "verified_primary_records":
            verified_primary_records,
        "bounded_recovery_configurations":
            mechanism_counts["bounded_recovery"],
        "partial_rekey_configurations":
            mechanism_counts["partial_rekey"],
        "bounded_recovery_trials":
            mechanism_trial_counts["bounded_recovery"],
        "partial_rekey_trials":
            mechanism_trial_counts["partial_rekey"],
        "manifest_files": design["manifest_files"],
        "total_output_files": design["total_output_files"],
        "primary_metric": design["primary_metric"],
        "energy_units": experiment.metadata["energy_units"],
        "comparative_baselines_included": False,
        "summary": summary,
        "primary_summary": primary_summary,
        "cases": cases,
    }
