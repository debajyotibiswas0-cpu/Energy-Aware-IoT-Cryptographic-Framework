"""Independent verification of completed fleet experiment outputs."""

import math
import re

from .reporting_io import (
    load_verified_experiment,
    read_verified_csv,
    reverify_experiment,
)

from .reporting_statistics import (
    parse_integer,
    parse_number,
    require_close,
    validate_significance_level,
    confidence_interval_fields,
    verify_summary_statistics,
    verify_seed_coverage,
    index_unique_records,
)


MODES = ("high", "medium", "low")

CASE_FIELDS = (
    "case_id",
    "payload_bytes",
    "offered_load_packets_per_second_per_device",
    "data_loss_probability",
    "ack_loss_probability",
    "initial_normalized_energy",
    "energy_sensitivity",
    "energy_cost_multiplier",
)

TRIAL_METADATA_FIELDS = (
    "seed",
    "devices",
    "time_steps",
) + CASE_FIELDS[1:]

ENERGY_COMPONENT_FIELDS = (
    "key_update_energy",
    "aead_energy",
    "transmission_energy",
    "reception_energy",
    "control_energy",
    "partial_rekey_energy",
    "recovery_authentication_energy",
    "recovery_replay_energy",
)

FLEET_COUNT_FIELDS = (
    "arrivals",
    "scheduled_packets",
    "encrypted_packets",
    "delivered_packets",
    "application_drops",
    "data_transmissions",
    "data_receipts",
    "data_decryption_attempts",
    "ack_receipts",
    "ack_decryption_attempts",
    "data_drops",
    "retransmissions",
    "ack_transmissions",
    "acknowledged_packets",
    "ack_drops",
    "duplicate_suppressions",
    "ack_recovery_attempts",
    "recovery_attempts",
    "recovery_successes",
    "recovery_failures",
    "recovery_work",
    "key_update_events",
    "partial_rekey_events",
    "delivered_payload_bytes",
    "zero_residual_energy_devices",
    "high_mode_device_steps",
    "medium_mode_device_steps",
    "low_mode_device_steps",
)

FLEET_REQUIRED_NUMBER_FIELDS = (
    "delivery_ratio",
    "data_frame_delivery_ratio",
    "packet_ack_completion_ratio",
    "ack_frame_delivery_ratio",
    "normalized_energy_cost",
    "mean_residual_energy",
    "minimum_residual_energy",
    "maximum_residual_energy",
    "initial_total_normalized_energy",
    "final_total_normalized_energy",
    "actual_normalized_energy_deduction",
    "normalized_energy_per_device_step",
) + ENERGY_COMPONENT_FIELDS

FLEET_CONDITIONAL_FIELDS = {
    "normalized_energy_per_delivered_packet":
        "conditional_on_packet_delivery",
    "normalized_energy_per_delivered_byte":
        "conditional_on_packet_delivery",
    "recovery_success_probability":
        "conditional_on_recovery_attempt",
}

FLEET_METRICS = tuple(sorted(
    FLEET_COUNT_FIELDS
    + FLEET_REQUIRED_NUMBER_FIELDS
    + tuple(FLEET_CONDITIONAL_FIELDS)
))

MODE_EVENT_FIELDS = (
    "arrivals",
    "encrypted_packets",
    "delivered_packets",
    "application_drops",
    "data_transmissions",
    "data_receipts",
    "data_decryption_attempts",
    "ack_receipts",
    "ack_decryption_attempts",
    "acknowledged_packets",
    "ack_transmissions",
    "data_drops",
    "ack_drops",
    "retransmissions",
    "duplicate_suppressions",
    "ack_recovery_attempts",
    "recovery_attempts",
    "recovery_successes",
    "recovery_failures",
    "recovery_work",
    "key_update_events",
    "partial_rekey_events",
)

MODE_ENERGY_TOTAL_FIELDS = (
    "normalized_energy_cost",
    "key_energy",
    "aead_energy",
    "tx_rx_energy",
    "control_energy",
    "partial_rekey_energy",
    "recovery_authentication_energy",
    "recovery_replay_energy",
)

MODE_EVENT_RATE_FIELDS = (
    "arrivals",
    "delivered_packets",
    "data_transmissions",
    "data_receipts",
    "data_decryption_attempts",
    "ack_receipts",
    "ack_decryption_attempts",
    "ack_transmissions",
    "retransmissions",
    "ack_recovery_attempts",
    "recovery_attempts",
    "recovery_successes",
    "recovery_failures",
    "recovery_work",
    "key_update_events",
    "partial_rekey_events",
)


def fleet_trial_fields():

    fields = set(TRIAL_METADATA_FIELDS)
    fields.update(FLEET_METRICS)

    mode_fields = (
        "device_steps",
        "observed",
        "occupancy_fraction",
        "energy_per_device_step",
    )

    mode_fields += MODE_EVENT_FIELDS
    mode_fields += MODE_ENERGY_TOTAL_FIELDS

    mode_fields += tuple(
        field + "_per_device_step"
        for field in (
            ENERGY_COMPONENT_FIELDS
            + MODE_EVENT_RATE_FIELDS
        )
    )

    for mode in MODES:
        fields.update(
            mode + "_mode_" + field
            for field in mode_fields
        )

    return tuple(sorted(fields))


def fleet_summary_fields(significance_level):

    lower, upper = confidence_interval_fields(
        significance_level
    )

    return (
        "metric",
        "aggregation_scope",
        "total_trials",
        "valid_trials",
        "excluded_trials",
        "mean",
        "standard_deviation",
        "standard_error",
        lower,
        upper,
    )


def _require_equal(observed, expected, context):

    if observed != expected:
        raise ValueError(
            "Mismatch in {}: observed={!r}, expected={!r}".format(
                context, observed, expected
            )
        )


def _require_schema(row, fields, context):

    observed = set(row)
    expected = set(fields)

    if observed != expected:
        raise ValueError(
            "Schema mismatch in {}; missing={}, unexpected={}".format(
                context,
                sorted(expected - observed),
                sorted(observed - expected),
            )
        )


def _ratio(numerator, denominator, *, undefined=None):

    if denominator == 0:
        return undefined

    return numerator / denominator


def _case_identity(metadata, scenario):

    case_id = scenario["case_id"]

    if (
        not isinstance(case_id, str)
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}",
            case_id,
        ) is None
    ):
        raise ValueError("Invalid scenario identifier")

    sensitivity = scenario["energy_sensitivity"]

    multiplier = metadata[
        "configuration"
    ]["energy"]["model"][
        "sensitivity_multipliers"
    ][sensitivity]

    return {
        "case_id": case_id,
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
            scenario["data_loss"],
            "data_loss",
            minimum=0.0,
            maximum=1.0,
        ),
        "ack_loss_probability": parse_number(
            scenario["ack_loss"],
            "ack_loss",
            minimum=0.0,
            maximum=1.0,
        ),
        "initial_normalized_energy": parse_number(
            scenario["initial_energy"],
            "initial_energy",
            minimum=0.0,
            maximum=1.0,
        ),
        "energy_sensitivity": sensitivity,
        "energy_cost_multiplier": parse_number(
            multiplier,
            "energy_cost_multiplier",
            minimum=0.0,
        ),
    }


def _verify_identity(row, expected, context):

    for field, value in expected.items():

        raw = row[field]

        if type(value) is int:
            observed = parse_integer(raw, field)

        elif type(value) is float:
            observed = parse_number(raw, field)

        else:
            observed = raw

        _require_equal(
            observed,
            value,
            context + ": " + field,
        )


def validate_fleet_trial(
    row,
    *,
    case_identity,
    seed,
    devices,
    steps,
):
    """Validate raw fleet observations and derived metrics."""

    devices = parse_integer(
        devices, "devices", minimum=1
    )

    steps = parse_integer(
        steps, "steps", minimum=1
    )

    context = "{} seed {}".format(
        case_identity["case_id"], seed
    )

    _require_schema(
        row, fleet_trial_fields(), context
    )

    expected = {
        field: value
        for field, value in case_identity.items()
        if field != "case_id"
    }

    expected.update({
        "seed": seed,
        "devices": devices,
        "time_steps": steps,
    })

    _verify_identity(row, expected, context)

    values = {}

    for field in FLEET_COUNT_FIELDS:
        values[field] = parse_integer(
            row[field], field, minimum=0
        )

    for field in FLEET_REQUIRED_NUMBER_FIELDS:

        minimum = (
            None
            if field == "actual_normalized_energy_deduction"
            else 0.0
        )

        values[field] = parse_number(
            row[field],
            field,
            minimum=minimum,
        )

    for field in FLEET_CONDITIONAL_FIELDS:
        values[field] = parse_number(
            row[field],
            field,
            minimum=0.0,
            allow_missing=True,
        )

    def equal(field, expected_value):
        _require_equal(
            values[field],
            expected_value,
            context + ": " + field,
        )

    def close(field, expected_value):
        require_close(
            values[field],
            expected_value,
            context + ": " + field,
        )

    equal(
        "encrypted_packets",
        values["scheduled_packets"],
    )

    equal(
        "recovery_attempts",
        values["recovery_successes"]
        + values["recovery_failures"],
    )

    equal(
        "delivered_payload_bytes",
        values["delivered_packets"]
        * case_identity["payload_bytes"],
    )

    for prefix in ("data", "ack"):

        attempts = values[prefix + "_transmissions"]
        drops = values[prefix + "_drops"]
        receipts = values[prefix + "_receipts"]

        if drops > attempts or receipts > attempts:
            raise ValueError(
                "Invalid frame accounting: " + context
            )

        close(
            prefix + "_frame_delivery_ratio",
            _ratio(
                attempts - drops,
                attempts,
                undefined=0.0,
            ),
        )

    close(
        "delivery_ratio",
        _ratio(
            values["delivered_packets"],
            values["arrivals"],
            undefined=0.0,
        ),
    )

    close(
        "packet_ack_completion_ratio",
        _ratio(
            values["acknowledged_packets"],
            values["scheduled_packets"],
            undefined=0.0,
        ),
    )

    close(
        "recovery_success_probability",
        _ratio(
            values["recovery_successes"],
            values["recovery_attempts"],
        ),
    )

    probability = values["recovery_success_probability"]

    if probability is not None and probability > 1.0:
        raise ValueError(
            "Invalid recovery probability: " + context
        )

    cost = values["normalized_energy_cost"]

    close(
        "normalized_energy_cost",
        math.fsum(
            values[field]
            for field in ENERGY_COMPONENT_FIELDS
        ),
    )

    close(
        "normalized_energy_per_delivered_packet",
        _ratio(cost, values["delivered_packets"]),
    )

    close(
        "normalized_energy_per_delivered_byte",
        _ratio(cost, values["delivered_payload_bytes"]),
    )

    device_steps = devices * steps

    close(
        "normalized_energy_per_device_step",
        cost / device_steps,
    )

    initial = (
        devices
        * case_identity["initial_normalized_energy"]
    )

    final = values["final_total_normalized_energy"]

    deduction = values[
        "actual_normalized_energy_deduction"
    ]

    close(
        "initial_total_normalized_energy",
        initial,
    )

    close(
        "actual_normalized_energy_deduction",
        initial - final,
    )

    close(
        "mean_residual_energy",
        final / devices,
    )

    tolerance = max(
        1e-12,
        1e-10 * max(initial, cost),
    )

    if final > initial + tolerance:
        raise ValueError(
            "Residual energy exceeds initial energy: "
            + context
        )

    if deduction < -tolerance:
        raise ValueError(
            "Negative actual deduction: " + context
        )

    if deduction > cost + tolerance:
        raise ValueError(
            "Actual deduction exceeds modeled cost: "
            + context
        )

    minimum = values["minimum_residual_energy"]
    mean = values["mean_residual_energy"]
    maximum = values["maximum_residual_energy"]

    if (
        minimum > mean + tolerance
        or mean > maximum + tolerance
        or maximum
        > case_identity["initial_normalized_energy"]
        + tolerance
    ):
        raise ValueError(
            "Invalid residual energy bounds: " + context
        )

    zero_devices = values["zero_residual_energy_devices"]

    if zero_devices > devices:
        raise ValueError(
            "Invalid depleted-device count: " + context
        )

    if (minimum == 0.0) != (zero_devices > 0):
        raise ValueError(
            "Minimum energy/depletion mismatch: " + context
        )

    if (maximum == 0.0) != (zero_devices == devices):
        raise ValueError(
            "Maximum energy/depletion mismatch: " + context
        )

    _require_equal(
        sum(
            values[mode + "_mode_device_steps"]
            for mode in MODES
        ),
        device_steps,
        context + ": mode exposure conservation",
    )

    return values


def verify_fleet_case(
    *,
    trial_rows,
    summary_rows,
    case_identity,
    expected_seeds,
    devices,
    steps,
    significance_level,
):
    """Recompute and verify every fleet summary metric."""

    case_id = case_identity["case_id"]

    indexed_trials = verify_seed_coverage(
        trial_rows,
        expected_seeds=expected_seeds,
        context=case_id,
    )

    verified_trials = {}

    for seed, row in indexed_trials.items():

        verified_trials[seed] = validate_fleet_trial(
            row,
            case_identity=case_identity,
            seed=seed,
            devices=devices,
            steps=steps,
        )

    indexed_summary = index_unique_records(
        summary_rows,
        identity_fields=("metric",),
        context=case_id + " fleet summary",
    )

    _require_equal(
        set(indexed_summary),
        {(metric,) for metric in FLEET_METRICS},
        case_id + ": metric coverage",
    )

    fields = fleet_summary_fields(significance_level)

    verified_summary = []

    for metric in FLEET_METRICS:

        recorded = indexed_summary[(metric,)]

        _require_schema(
            recorded,
            fields,
            case_id + ": " + metric,
        )

        scope = FLEET_CONDITIONAL_FIELDS.get(
            metric, "all_trials"
        )

        _require_equal(
            recorded["aggregation_scope"],
            scope,
            case_id + ": aggregation scope",
        )

        observations = [
            values[metric]
            for values in verified_trials.values()
        ]

        statistics = verify_summary_statistics(
            recorded,
            observations,
            significance_level=significance_level,
            allow_missing=(
                metric in FLEET_CONDITIONAL_FIELDS
            ),
            context=case_id + ": " + metric,
        )

        verified_summary.append({
            **case_identity,
            "metric": metric,
            "aggregation_scope": scope,
            **statistics,
        })

    return {
        "case_id": case_id,
        "trial_count": len(verified_trials),
        "metric_count": len(verified_summary),
        "trials": verified_trials,
        "summary": verified_summary,
    }


def verify_fleet_experiment(
    directory,
    *,
    project_root=None,
    expected_experiment=None,
):
    """Verify a completed fleet sweep without modifying outputs."""

    experiment = load_verified_experiment(
        directory,
        project_root=project_root,
        expected_experiment=expected_experiment,
    )

    metadata = experiment.metadata

    if "sweep_metadata.json" not in experiment.output_sha256:
        raise ValueError(
            "Expected a completed fleet sensitivity sweep"
        )

    alpha = validate_significance_level(
        metadata["significance_level"]
    )

    devices = parse_integer(
        metadata["devices"],
        "devices",
        minimum=1,
    )

    steps = parse_integer(
        metadata["steps_per_trial"],
        "steps_per_trial",
        minimum=1,
    )

    trials_per_case = parse_integer(
        metadata["trials_per_configuration"],
        "trials_per_configuration",
        minimum=1,
    )

    seeds = tuple(
        parse_integer(seed, "trial seed", minimum=0)
        for seed in metadata["trial_seeds"]
    )

    _require_equal(
        len(seeds),
        trials_per_case,
        "trial seed count",
    )

    _require_equal(
        len(set(seeds)),
        trials_per_case,
        "unique trial seed count",
    )

    scenarios = metadata["scenarios"]

    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("Missing fleet scenarios")

    _require_equal(
        len(scenarios),
        parse_integer(
            metadata["configurations"],
            "configurations",
            minimum=1,
        ),
        "configuration count",
    )

    case_identities = [
        _case_identity(metadata, scenario)
        for scenario in scenarios
    ]

    case_ids = [
        case["case_id"]
        for case in case_identities
    ]

    _require_equal(
        len(set(case_ids)),
        len(case_ids),
        "unique scenario identifiers",
    )

    scenario_parameters = {
        tuple(case[field] for field in CASE_FIELDS[1:])
        for case in case_identities
    }

    _require_equal(
        len(scenario_parameters),
        len(case_ids),
        "unique scenario parameters",
    )

    trial_fields = fleet_trial_fields()
    summary_fields = fleet_summary_fields(alpha)

    def read_exact(filename, required_fields):

        fields, rows = read_verified_csv(
            experiment,
            filename,
            required_fields=required_fields,
        )

        _require_equal(
            set(fields),
            set(required_fields),
            filename + ": schema",
        )

        return rows

    aggregate_trials = read_exact(
        "sweep_trial_results.csv",
        ("case_id",) + trial_fields,
    )

    aggregate_summary = read_exact(
        "sweep_summary.csv",
        CASE_FIELDS + summary_fields,
    )

    indexed_aggregate_trials = index_unique_records(
        aggregate_trials,
        identity_fields=("case_id", "seed"),
        context="aggregate fleet trials",
    )

    indexed_aggregate_summary = index_unique_records(
        aggregate_summary,
        identity_fields=("case_id", "metric"),
        context="aggregate fleet summaries",
    )

    expected_trial_keys = set()
    expected_summary_keys = set()
    verified_cases = []

    for case_identity in case_identities:

        case_id = case_identity["case_id"]

        trial_rows = read_exact(
            case_id + "/trial_results.csv",
            trial_fields,
        )

        summary_rows = read_exact(
            case_id + "/fleet_summary.csv",
            summary_fields,
        )

        verified = verify_fleet_case(
            trial_rows=trial_rows,
            summary_rows=summary_rows,
            case_identity=case_identity,
            expected_seeds=seeds,
            devices=devices,
            steps=steps,
            significance_level=alpha,
        )

        for row in trial_rows:

            key = (case_id, row["seed"])

            expected_trial_keys.add(key)

            _require_equal(
                indexed_aggregate_trials[key],
                {"case_id": case_id, **row},
                case_id + ": aggregate trial",
            )

        for row in summary_rows:

            key = (case_id, row["metric"])

            expected_summary_keys.add(key)

            aggregate = indexed_aggregate_summary[key]

            _verify_identity(
                aggregate,
                case_identity,
                case_id + ": aggregate summary identity",
            )

            _require_equal(
                {
                    field: aggregate[field]
                    for field in summary_fields
                },
                row,
                case_id + ": aggregate summary",
            )

        verified_cases.append(verified)

    _require_equal(
        set(indexed_aggregate_trials),
        expected_trial_keys,
        "aggregate trial coverage",
    )

    _require_equal(
        set(indexed_aggregate_summary),
        expected_summary_keys,
        "aggregate metric coverage",
    )

    _require_equal(
        len(expected_trial_keys),
        len(case_ids) * trials_per_case,
        "total verified trials",
    )

    _require_equal(
        len(expected_summary_keys),
        len(case_ids) * len(FLEET_METRICS),
        "total verified summaries",
    )

    reverify_experiment(experiment)

    return {
        "experiment": experiment.experiment,
        "directory": str(experiment.directory),
        "significance_level": alpha,
        "configurations": len(case_ids),
        "trials_per_configuration": trials_per_case,
        "verified_trials": len(expected_trial_keys),
        "metrics_per_configuration": len(FLEET_METRICS),
        "verified_summary_rows": len(expected_summary_keys),
        "cases": verified_cases,
    }
