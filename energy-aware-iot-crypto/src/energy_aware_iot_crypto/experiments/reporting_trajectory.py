"""Independent reporting validation for fleet energy trajectories.

This module validates recorded proposed-model energy trajectories
without executing simulations or invoking producer-side aggregation.

All energy quantities remain normalized. Modeled expenditure and
actual residual-energy deduction are treated as distinct quantities.
"""

from collections.abc import Mapping


from energy_aware_iot_crypto.experiments.reporting_io import (
    VerifiedExperiment,
    load_verified_experiment,
    read_verified_csv,
    reverify_experiment,
)

from energy_aware_iot_crypto.experiments.reporting_fleet import (
    CASE_FIELDS,
    _case_identity,
    _verify_identity,
    verify_fleet_experiment,
)

from energy_aware_iot_crypto.experiments.reporting_mode import (
    verify_mode_case_metadata,
)

from energy_aware_iot_crypto.experiments.reporting_statistics import (
    compute_statistics,
    confidence_interval_fields,
    parse_integer,
    parse_number,
    require_close,
    validate_significance_level,
    verify_summary_statistics,
)


TRAJECTORY_EXPERIMENT = "runtime_energy_trajectory"

TRAJECTORY_PRIMARY_METRIC = "residual_energy_percentage"

TRAJECTORY_FIELDS = (
    "seed",
    "step",
    "time_seconds",
    "total_residual_energy",
    "mean_residual_energy",
    "residual_energy_percentage",
    "cumulative_normalized_energy_cost",
    "actual_normalized_energy_deduction",
)

TRAJECTORY_METRICS = (
    "total_residual_energy",
    "mean_residual_energy",
    "residual_energy_percentage",
    "cumulative_normalized_energy_cost",
    "actual_normalized_energy_deduction",
)

TRAJECTORY_ENDPOINT_FIELDS = (
    "initial_total_normalized_energy",
    "final_total_normalized_energy",
    "mean_residual_energy",
    "normalized_energy_cost",
    "actual_normalized_energy_deduction",
)

TRAJECTORY_RELATIVE_TOLERANCE = 1e-9

TRAJECTORY_ABSOLUTE_TOLERANCE = 1e-10


def _trajectory_close(observed, expected, context):
    """Apply the numerical tolerance of the trajectory contract."""

    require_close(
        observed,
        expected,
        context,
        relative_tolerance=TRAJECTORY_RELATIVE_TOLERANCE,
        absolute_tolerance=TRAJECTORY_ABSOLUTE_TOLERANCE,
    )


def _require_not_greater(observed, maximum, context):
    """Reject violations beyond the absolute accounting tolerance."""

    if observed > maximum + TRAJECTORY_ABSOLUTE_TOLERANCE:

        raise ValueError(
            "{}: {} exceeds {}".format(
                context,
                observed,
                maximum,
            )
        )


def _require_trajectory_schema(record):
    """Require the exact producer-defined trajectory schema."""

    if not isinstance(record, Mapping):

        raise ValueError("Trajectory observation must be a mapping")

    if tuple(record) != TRAJECTORY_FIELDS:

        raise ValueError(
            "Unexpected trajectory observation schema"
        )


def validate_trajectory_dimensions(
    *,
    expected_seeds,
    steps,
    time_step_seconds,
    devices,
    initial_energy,
    significance_level=0.01,
):
    """Validate the complete seed-by-time experimental design."""

    seeds = tuple(
        parse_integer(
            seed,
            "expected trajectory seed",
            minimum=0,
        )
        for seed in expected_seeds
    )

    if not seeds:

        raise ValueError("Empty expected seed schedule")

    if len(set(seeds)) != len(seeds):

        raise ValueError("Duplicate expected trajectory seeds")

    steps = parse_integer(
        steps,
        "trajectory steps",
        minimum=1,
    )

    devices = parse_integer(
        devices,
        "trajectory devices",
        minimum=1,
    )

    time_step_seconds = parse_number(
        time_step_seconds,
        "time_step_seconds",
        minimum=0.0,
    )

    if time_step_seconds <= 0.0:

        raise ValueError("Time-step duration must be positive")

    initial_energy = parse_number(
        initial_energy,
        "initial_energy",
        minimum=0.0,
        maximum=1.0,
    )

    significance_level = validate_significance_level(
        significance_level
    )

    initial_total = devices * initial_energy

    return {
        "expected_seeds": seeds,
        "steps": steps,
        "time_step_seconds": time_step_seconds,
        "devices": devices,
        "initial_energy": initial_energy,
        "initial_total": initial_total,
        "significance_level": significance_level,
        "expected_raw_records": len(seeds) * (steps + 1),
        "expected_summary_records": (
            (steps + 1) * len(TRAJECTORY_METRICS)
        ),
    }


def validate_trajectory_record(
    record,
    *,
    dimensions,
):
    """Validate and normalize one recorded trajectory observation."""

    _require_trajectory_schema(record)

    seed = parse_integer(
        record["seed"],
        "trajectory seed",
        minimum=0,
    )

    step = parse_integer(
        record["step"],
        "trajectory step",
        minimum=0,
        maximum=dimensions["steps"],
    )

    if seed not in dimensions["expected_seeds"]:

        raise ValueError(
            "Unexpected trajectory seed: {}".format(seed)
        )

    context = "seed={}, step={}".format(seed, step)

    time_seconds = parse_number(
        record["time_seconds"],
        context + ": time_seconds",
        minimum=0.0,
    )

    _trajectory_close(
        time_seconds,
        step * dimensions["time_step_seconds"],
        context + ": time coordinate",
    )

    row = {
        "seed": seed,
        "step": step,
        "time_seconds": time_seconds,
    }

    initial_total = dimensions["initial_total"]

    for metric in TRAJECTORY_METRICS:

        allow_missing = (
            metric == "residual_energy_percentage"
            and initial_total == 0.0
        )

        value = parse_number(
            record[metric],
            context + ": " + metric,
            minimum=0.0,
            allow_missing=allow_missing,
        )

        if allow_missing and value is not None:

            raise ValueError(
                context
                + ": percentage must be undefined "
                + "for zero initial energy"
            )

        row[metric] = value

    residual = row["total_residual_energy"]

    mean_energy = row["mean_residual_energy"]

    percentage = row["residual_energy_percentage"]

    cost = row["cumulative_normalized_energy_cost"]

    deduction = row["actual_normalized_energy_deduction"]

    _require_not_greater(
        residual,
        initial_total,
        context + ": residual energy",
    )

    _trajectory_close(
        mean_energy,
        residual / dimensions["devices"],
        context + ": mean residual energy",
    )

    _trajectory_close(
        deduction,
        max(0.0, initial_total - residual),
        context + ": actual energy deduction",
    )

    _require_not_greater(
        deduction,
        cost,
        context + ": deduction versus modeled cost",
    )

    if initial_total > 0.0:

        _trajectory_close(
            percentage,
            100.0 * residual / initial_total,
            context + ": residual energy percentage",
        )

    return row


def index_trajectory_records(
    records,
    *,
    dimensions,
):
    """Require one unique observation for every expected seed-step pair."""

    indexed = {}

    for record in records:

        row = validate_trajectory_record(
            record,
            dimensions=dimensions,
        )

        identity = (
            row["seed"],
            row["step"],
        )

        if identity in indexed:

            raise ValueError(
                "Duplicate trajectory observation: {}".format(
                    identity
                )
            )

        indexed[identity] = row

    expected = {
        (seed, step)
        for seed in dimensions["expected_seeds"]
        for step in range(dimensions["steps"] + 1)
    }

    actual = set(indexed)

    if actual != expected:

        raise ValueError(
            "Incomplete trajectory design: "
            "missing={}, unexpected={}".format(
                len(expected - actual),
                len(actual - expected),
            )
        )

    if len(indexed) != dimensions["expected_raw_records"]:

        raise ValueError("Incorrect trajectory record count")

    return indexed


def validate_trajectory_sequence(
    indexed,
    *,
    seed,
    dimensions,
):
    """Validate initial state and monotonic accounting for one trial."""

    seed = parse_integer(
        seed,
        "trajectory sequence seed",
        minimum=0,
    )

    if seed not in dimensions["expected_seeds"]:

        raise ValueError("Unexpected trajectory sequence seed")

    initial_total = dimensions["initial_total"]

    previous_residual = initial_total

    previous_cost = 0.0

    previous_deduction = 0.0

    previous_clamp_difference = 0.0

    sequence = []

    for step in range(dimensions["steps"] + 1):

        identity = (seed, step)

        if identity not in indexed:

            raise ValueError(
                "Missing trajectory observation: {}".format(
                    identity
                )
            )

        row = indexed[identity]

        context = "seed={}, step={}".format(seed, step)

        if row["seed"] != seed or row["step"] != step:

            raise ValueError(
                context + ": indexed identity mismatch"
            )

        residual = row["total_residual_energy"]

        cost = row["cumulative_normalized_energy_cost"]

        deduction = row["actual_normalized_energy_deduction"]

        clamp_difference = cost - deduction

        if step == 0:

            _trajectory_close(
                residual,
                initial_total,
                context + ": initial residual energy",
            )

            _trajectory_close(
                cost,
                0.0,
                context + ": initial runtime cost",
            )

            _trajectory_close(
                deduction,
                0.0,
                context + ": initial energy deduction",
            )

        _require_not_greater(
            residual,
            previous_residual,
            context + ": residual energy increased",
        )

        _require_not_greater(
            previous_cost,
            cost,
            context + ": cumulative cost decreased",
        )

        _require_not_greater(
            previous_deduction,
            deduction,
            context + ": cumulative deduction decreased",
        )

        _require_not_greater(
            deduction - previous_deduction,
            cost - previous_cost,
            context + ": incremental deduction exceeds cost",
        )

        _require_not_greater(
            previous_clamp_difference,
            clamp_difference,
            context + ": cumulative clamp difference decreased",
        )

        previous_residual = residual

        previous_cost = cost

        previous_deduction = deduction

        previous_clamp_difference = clamp_difference

        sequence.append(row)

    return tuple(sequence)


def verify_trajectory_endpoints(
    sequence,
    *,
    fleet_trial,
    seed,
    dimensions,
):
    """Reconcile trajectory endpoints with a validated fleet trial."""

    if not isinstance(fleet_trial, Mapping):

        raise ValueError("Fleet trial must be a mapping")

    if len(sequence) != dimensions["steps"] + 1:

        raise ValueError("Incomplete trajectory sequence")

    if seed not in dimensions["expected_seeds"]:

        raise ValueError("Unexpected endpoint seed")

    for field in TRAJECTORY_ENDPOINT_FIELDS:

        if field not in fleet_trial:

            raise ValueError(
                "Missing fleet endpoint field: " + field
            )

    optional_identity = {
        "seed": seed,
        "devices": dimensions["devices"],
        "time_steps": dimensions["steps"],
    }

    for field, expected in optional_identity.items():

        if field in fleet_trial:

            observed = parse_integer(
                fleet_trial[field],
                field,
                minimum=0,
            )

            if observed != expected:

                raise ValueError(
                    "Fleet endpoint identity mismatch: " + field
                )

    first = sequence[0]

    last = sequence[-1]

    if (
        first["seed"] != seed
        or last["seed"] != seed
        or first["step"] != 0
        or last["step"] != dimensions["steps"]
    ):

        raise ValueError("Invalid trajectory endpoint identity")

    initial_total = parse_number(
        fleet_trial["initial_total_normalized_energy"],
        "fleet initial total energy",
        minimum=0.0,
    )

    _trajectory_close(
        initial_total,
        dimensions["initial_total"],
        "Fleet initial energy versus experimental design",
    )

    _trajectory_close(
        first["total_residual_energy"],
        initial_total,
        "Trajectory initial energy versus fleet trial",
    )

    endpoint_pairs = (
        (
            "total_residual_energy",
            "final_total_normalized_energy",
        ),
        (
            "mean_residual_energy",
            "mean_residual_energy",
        ),
        (
            "cumulative_normalized_energy_cost",
            "normalized_energy_cost",
        ),
        (
            "actual_normalized_energy_deduction",
            "actual_normalized_energy_deduction",
        ),
    )

    for trajectory_field, fleet_field in endpoint_pairs:

        expected = parse_number(
            fleet_trial[fleet_field],
            fleet_field,
        )

        _trajectory_close(
            last[trajectory_field],
            expected,
            "seed={}: endpoint {}".format(
                seed,
                trajectory_field,
            ),
        )

    if "zero_residual_energy_devices" in fleet_trial:

        depleted = parse_integer(
            fleet_trial["zero_residual_energy_devices"],
            "zero_residual_energy_devices",
            minimum=0,
            maximum=dimensions["devices"],
        )

        if depleted == 0:

            _trajectory_close(
                last["cumulative_normalized_energy_cost"],
                last["actual_normalized_energy_deduction"],
                "Energy accounting without device depletion",
            )

    return {
        "seed": seed,
        "initial_total_residual_energy": (
            first["total_residual_energy"]
        ),
        "final_total_residual_energy": (
            last["total_residual_energy"]
        ),
        "final_mean_residual_energy": (
            last["mean_residual_energy"]
        ),
        "final_residual_energy_percentage": (
            last["residual_energy_percentage"]
        ),
        "final_cumulative_normalized_energy_cost": (
            last["cumulative_normalized_energy_cost"]
        ),
        "final_actual_normalized_energy_deduction": (
            last["actual_normalized_energy_deduction"]
        ),
        "final_energy_clamp_difference": max(
            0.0,
            last["cumulative_normalized_energy_cost"]
            - last["actual_normalized_energy_deduction"],
        ),
    }


def validate_trajectory_case(
    *,
    records,
    fleet_trials,
    expected_seeds,
    steps,
    time_step_seconds,
    devices,
    initial_energy,
    significance_level=0.01,
):
    """Validate a complete case against independently verified fleet trials.

    fleet_trials must be a mapping from integer seeds to validated
    fleet-trial metric mappings.
    """

    dimensions = validate_trajectory_dimensions(
        expected_seeds=expected_seeds,
        steps=steps,
        time_step_seconds=time_step_seconds,
        devices=devices,
        initial_energy=initial_energy,
        significance_level=significance_level,
    )

    if not isinstance(fleet_trials, Mapping):

        raise ValueError("Fleet trials must be a seed-indexed mapping")

    if any(type(seed) is not int for seed in fleet_trials):

        raise ValueError("Fleet trial seed keys must be integers")

    if set(fleet_trials) != set(dimensions["expected_seeds"]):

        raise ValueError("Fleet and trajectory seed coverage mismatch")

    indexed = index_trajectory_records(
        records,
        dimensions=dimensions,
    )

    endpoints = {}

    for seed in dimensions["expected_seeds"]:

        sequence = validate_trajectory_sequence(
            indexed,
            seed=seed,
            dimensions=dimensions,
        )

        endpoints[seed] = verify_trajectory_endpoints(
            sequence,
            fleet_trial=fleet_trials[seed],
            seed=seed,
            dimensions=dimensions,
        )

    return {
        "dimensions": dimensions,
        "indexed_records": indexed,
        "endpoints": endpoints,
        "verified_trials": len(endpoints),
        "verified_raw_records": len(indexed),
    }


def trajectory_summary_fields(significance_level):
    """Return the exact producer summary field ordering."""

    alpha = validate_significance_level(
        significance_level
    )

    lower, upper = confidence_interval_fields(alpha)

    return (
        "step",
        "time_seconds",
        "metric",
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
    )


def _trajectory_observations(
    validated_case,
    *,
    step,
    metric,
):
    """Collect one observation per seed at a fixed time point."""

    dimensions = validated_case["dimensions"]
    indexed = validated_case["indexed_records"]

    step = parse_integer(
        step,
        "summary step",
        minimum=0,
        maximum=dimensions["steps"],
    )

    if metric not in TRAJECTORY_METRICS:
        raise ValueError("Unknown trajectory metric")

    allow_missing = (
        metric == "residual_energy_percentage"
        and dimensions["initial_total"] == 0.0
    )

    observations = []

    for seed in dimensions["expected_seeds"]:

        identity = (seed, step)

        if identity not in indexed:
            raise ValueError(
                "Missing trajectory observation: {}".format(
                    identity
                )
            )

        row = indexed[identity]

        if row["seed"] != seed or row["step"] != step:
            raise ValueError("Trajectory identity mismatch")

        value = parse_number(
            row[metric],
            metric,
            minimum=0.0,
            allow_missing=allow_missing,
        )

        if allow_missing and value is not None:
            raise ValueError(
                "Zero-initial-energy percentage must be undefined"
            )

        observations.append(value)

    return observations, allow_missing


def _trajectory_summary_record(
    *,
    dimensions,
    step,
    metric,
    statistics,
):
    """Construct the canonical independently computed summary."""

    alpha = dimensions["significance_level"]

    lower, upper = confidence_interval_fields(alpha)

    return {
        "step": step,
        "time_seconds": (
            step * dimensions["time_step_seconds"]
        ),
        "metric": metric,
        "total_trials": statistics["total_trials"],
        "valid_trials": statistics["valid_trials"],
        "excluded_trials": statistics["excluded_trials"],
        "significance_level": alpha,
        "confidence_level": 1.0 - alpha,
        "mean": statistics["mean"],
        "standard_deviation": statistics["standard_deviation"],
        "standard_error": statistics["standard_error"],
        lower: statistics[lower],
        upper: statistics[upper],
    }


def compute_trajectory_pointwise_statistics(
    validated_case,
):
    """Independently compute trial-level pointwise statistics."""

    dimensions = validated_case["dimensions"]
    alpha = dimensions["significance_level"]

    expected_trials = len(
        dimensions["expected_seeds"]
    )

    if validated_case["verified_trials"] != expected_trials:
        raise ValueError("Incomplete validated trial coverage")

    if (
        validated_case["verified_raw_records"]
        != dimensions["expected_raw_records"]
    ):
        raise ValueError("Incomplete raw trajectory coverage")

    rows = []

    for step in range(dimensions["steps"] + 1):

        for metric in TRAJECTORY_METRICS:

            observations, allow_missing = (
                _trajectory_observations(
                    validated_case,
                    step=step,
                    metric=metric,
                )
            )

            statistics = compute_statistics(
                observations,
                significance_level=alpha,
                allow_missing=allow_missing,
            )

            expected_valid = (
                0 if allow_missing else expected_trials
            )

            if statistics["total_trials"] != expected_trials:
                raise ValueError("Incorrect total trial count")

            if statistics["valid_trials"] != expected_valid:
                raise ValueError("Incorrect valid trial count")

            if (
                statistics["excluded_trials"]
                != expected_trials - expected_valid
            ):
                raise ValueError("Incorrect excluded trial count")

            rows.append(
                _trajectory_summary_record(
                    dimensions=dimensions,
                    step=step,
                    metric=metric,
                    statistics=statistics,
                )
            )

    if len(rows) != dimensions["expected_summary_records"]:
        raise ValueError("Incomplete pointwise statistics")

    return rows


def index_trajectory_summary_records(
    records,
    *,
    dimensions,
):
    """Reject missing, duplicate, or unexpected summary identities."""

    fields = trajectory_summary_fields(
        dimensions["significance_level"]
    )

    indexed = {}

    for record in records:

        if not isinstance(record, Mapping):
            raise ValueError("Summary record must be a mapping")

        if tuple(record) != fields:
            raise ValueError("Unexpected summary schema")

        step = parse_integer(
            record["step"],
            "summary step",
            minimum=0,
            maximum=dimensions["steps"],
        )

        metric = record["metric"]

        if metric not in TRAJECTORY_METRICS:
            raise ValueError("Unexpected summary metric")

        identity = (step, metric)

        if identity in indexed:
            raise ValueError(
                "Duplicate summary identity: {}".format(
                    identity
                )
            )

        indexed[identity] = record

    expected = {
        (step, metric)
        for step in range(dimensions["steps"] + 1)
        for metric in TRAJECTORY_METRICS
    }

    if set(indexed) != expected:
        raise ValueError("Incomplete step-metric summary coverage")

    if len(indexed) != dimensions["expected_summary_records"]:
        raise ValueError("Incorrect summary record count")

    return indexed


def verify_trajectory_summary_record(
    record,
    *,
    validated_case,
    step,
    metric,
):
    """Compare producer statistics with independent observations."""

    dimensions = validated_case["dimensions"]
    alpha = dimensions["significance_level"]

    context = "step={}, metric={}".format(step, metric)

    if tuple(record) != trajectory_summary_fields(alpha):
        raise ValueError(context + ": invalid summary schema")

    observed_step = parse_integer(
        record["step"],
        context + ": step",
        minimum=0,
        maximum=dimensions["steps"],
    )

    if observed_step != step:
        raise ValueError(context + ": step mismatch")

    if record["metric"] != metric:
        raise ValueError(context + ": metric mismatch")

    observed_time = parse_number(
        record["time_seconds"],
        context + ": time_seconds",
        minimum=0.0,
    )

    _trajectory_close(
        observed_time,
        step * dimensions["time_step_seconds"],
        context + ": time coordinate",
    )

    require_close(
        validate_significance_level(
            record["significance_level"]
        ),
        alpha,
        context + ": significance level",
    )

    require_close(
        parse_number(
            record["confidence_level"],
            context + ": confidence level",
            minimum=0.0,
            maximum=1.0,
        ),
        1.0 - alpha,
        context + ": confidence level",
    )

    observations, allow_missing = (
        _trajectory_observations(
            validated_case,
            step=step,
            metric=metric,
        )
    )

    lower, upper = confidence_interval_fields(alpha)

    statistical_fields = (
        "total_trials",
        "valid_trials",
        "excluded_trials",
        "mean",
        "standard_deviation",
        "standard_error",
        lower,
        upper,
    )

    recorded_statistics = {
        field: record[field]
        for field in statistical_fields
    }

    verified = verify_summary_statistics(
        recorded_statistics,
        observations,
        significance_level=alpha,
        allow_missing=allow_missing,
        context=context,
    )

    expected_trials = len(
        dimensions["expected_seeds"]
    )

    expected_valid = (
        0 if allow_missing else expected_trials
    )

    if verified["total_trials"] != expected_trials:
        raise ValueError(context + ": total trial mismatch")

    if verified["valid_trials"] != expected_valid:
        raise ValueError(context + ": valid trial mismatch")

    if (
        verified["excluded_trials"]
        != expected_trials - expected_valid
    ):
        raise ValueError(context + ": excluded trial mismatch")

    return _trajectory_summary_record(
        dimensions=dimensions,
        step=step,
        metric=metric,
        statistics=verified,
    )


def verify_trajectory_pointwise_statistics(
    *,
    validated_case,
    summary_records,
):
    """Verify the complete pointwise trajectory summary."""

    dimensions = validated_case["dimensions"]

    expected_trials = len(
        dimensions["expected_seeds"]
    )

    if validated_case["verified_trials"] != expected_trials:
        raise ValueError("Incomplete validated trial coverage")

    if (
        validated_case["verified_raw_records"]
        != dimensions["expected_raw_records"]
    ):
        raise ValueError("Incomplete raw trajectory coverage")

    indexed = index_trajectory_summary_records(
        summary_records,
        dimensions=dimensions,
    )

    verified_rows = []

    for step in range(dimensions["steps"] + 1):

        for metric in TRAJECTORY_METRICS:

            verified_rows.append(
                verify_trajectory_summary_record(
                    indexed[(step, metric)],
                    validated_case=validated_case,
                    step=step,
                    metric=metric,
                )
            )

    if len(verified_rows) != dimensions["expected_summary_records"]:
        raise ValueError("Incomplete verified summary coverage")

    primary_rows = [
        row
        for row in verified_rows
        if row["metric"] == TRAJECTORY_PRIMARY_METRIC
    ]

    if len(primary_rows) != dimensions["steps"] + 1:
        raise ValueError("Incomplete primary metric coverage")

    return {
        "significance_level": dimensions["significance_level"],
        "confidence_level": (
            1.0 - dimensions["significance_level"]
        ),
        "verified_trials": validated_case["verified_trials"],
        "verified_raw_records": validated_case["verified_raw_records"],
        "verified_summary_records": len(verified_rows),
        "verified_time_points": dimensions["steps"] + 1,
        "metrics_per_time_point": len(TRAJECTORY_METRICS),
        "summary": verified_rows,
        "primary_metric": TRAJECTORY_PRIMARY_METRIC,
        "primary_summary": primary_rows,
        "confidence_interval_scope": "pointwise",
    }


def trajectory_aggregate_summary_fields(significance_level):
    """Return the aggregate trajectory summary schema."""

    return (
        CASE_FIELDS
        + trajectory_summary_fields(significance_level)
    )


def _read_exact_trajectory_csv(
    experiment,
    filename,
    fields,
):
    """Read a manifest-protected CSV with exact field ordering."""

    if not isinstance(experiment, VerifiedExperiment):
        raise ValueError("Verified experiment required")

    observed_fields, records = read_verified_csv(
        experiment,
        filename,
        expected_fields=fields,
    )

    if tuple(observed_fields) != tuple(fields):
        raise ValueError(
            "Unexpected trajectory CSV schema: " + filename
        )

    return records


def _require_trajectory_case_identity(case_identity):
    """Require the complete canonical scenario identity."""

    if not isinstance(case_identity, Mapping):
        raise ValueError("Case identity must be a mapping")

    if set(case_identity) != set(CASE_FIELDS):
        raise ValueError("Incomplete trajectory case identity")

    case_id = case_identity["case_id"]

    if not isinstance(case_id, str) or not case_id:
        raise ValueError("Invalid trajectory case identifier")

    return case_id


def read_trajectory_case_csvs(
    experiment,
    *,
    case_identity,
    significance_level,
):
    """Read raw and summarized trajectories for one verified case."""

    case_id = _require_trajectory_case_identity(
        case_identity
    )

    verify_mode_case_metadata(
        experiment,
        case_identity=case_identity,
    )

    records = _read_exact_trajectory_csv(
        experiment,
        case_id + "/energy_trajectory.csv",
        TRAJECTORY_FIELDS,
    )

    summary_records = _read_exact_trajectory_csv(
        experiment,
        case_id + "/energy_trajectory_summary.csv",
        trajectory_summary_fields(significance_level),
    )

    return {
        "case_id": case_id,
        "records": records,
        "summary_records": summary_records,
    }


def index_aggregate_trajectory_summary(
    records,
    *,
    case_identities,
    steps,
    significance_level,
):
    """Require unique and complete case-step-metric coverage."""

    steps = parse_integer(
        steps,
        "aggregate trajectory steps",
        minimum=1,
    )

    fields = trajectory_aggregate_summary_fields(
        significance_level
    )

    identities = {}

    for identity in case_identities:

        case_id = _require_trajectory_case_identity(
            identity
        )

        if case_id in identities:
            raise ValueError(
                "Duplicate trajectory case identifier"
            )

        identities[case_id] = identity

    if not identities:
        raise ValueError("Empty trajectory case design")

    indexed = {}

    for record in records:

        if not isinstance(record, Mapping):
            raise ValueError("Invalid aggregate summary record")

        if tuple(record) != fields:
            raise ValueError(
                "Unexpected aggregate trajectory schema"
            )

        case_id = record["case_id"]

        if case_id not in identities:
            raise ValueError(
                "Unexpected aggregate trajectory case"
            )

        _verify_identity(
            record,
            identities[case_id],
            "aggregate trajectory case identity",
        )

        step = parse_integer(
            record["step"],
            "aggregate trajectory step",
            minimum=0,
            maximum=steps,
        )

        metric = record["metric"]

        if metric not in TRAJECTORY_METRICS:
            raise ValueError(
                "Unexpected aggregate trajectory metric"
            )

        key = (case_id, step, metric)

        if key in indexed:
            raise ValueError(
                "Duplicate aggregate trajectory identity: "
                + str(key)
            )

        indexed[key] = record

    expected = {
        (case_id, step, metric)
        for case_id in identities
        for step in range(steps + 1)
        for metric in TRAJECTORY_METRICS
    }

    if set(indexed) != expected:
        raise ValueError(
            "Incomplete aggregate trajectory coverage: "
            "missing={}, unexpected={}".format(
                len(expected - set(indexed)),
                len(set(indexed) - expected),
            )
        )

    return indexed


def verify_trajectory_aggregate_case(
    *,
    summary_records,
    case_identity,
    indexed_aggregate,
    dimensions,
):
    """Reconcile case summary rows with their aggregate copies."""

    case_id = _require_trajectory_case_identity(
        case_identity
    )

    indexed_case = index_trajectory_summary_records(
        summary_records,
        dimensions=dimensions,
    )

    fields = trajectory_summary_fields(
        dimensions["significance_level"]
    )

    expected_keys = {
        (case_id, step, metric)
        for step, metric in indexed_case
    }

    observed_keys = {
        key
        for key in indexed_aggregate
        if key[0] == case_id
    }

    if observed_keys != expected_keys:
        raise ValueError(
            "Case-to-aggregate trajectory coverage mismatch"
        )

    verified_count = 0

    for (step, metric), case_row in indexed_case.items():

        key = (case_id, step, metric)

        aggregate_row = indexed_aggregate[key]

        _verify_identity(
            aggregate_row,
            case_identity,
            "trajectory aggregate identity",
        )

        projected = {
            field: aggregate_row[field]
            for field in fields
        }

        if projected != dict(case_row):

            differences = [
                field
                for field in fields
                if projected[field] != case_row[field]
            ]

            raise ValueError(
                "Trajectory case-to-aggregate mismatch: "
                "{}, fields={}".format(
                    key,
                    differences,
                )
            )

        verified_count += 1

    if verified_count != dimensions["expected_summary_records"]:
        raise ValueError(
            "Incorrect reconciled trajectory summary count"
        )

    return verified_count


def read_aggregate_trajectory_summary(
    experiment,
    *,
    case_identities,
    steps,
    significance_level,
):
    """Read and index the protected aggregate trajectory summary."""

    records = _read_exact_trajectory_csv(
        experiment,
        "sweep_energy_trajectory_summary.csv",
        trajectory_aggregate_summary_fields(
            significance_level
        ),
    )

    indexed = index_aggregate_trajectory_summary(
        records,
        case_identities=case_identities,
        steps=steps,
        significance_level=significance_level,
    )

    return indexed


def verify_trajectory_case_csvs(
    experiment,
    *,
    case_identity,
    fleet_trials,
    expected_seeds,
    steps,
    time_step_seconds,
    devices,
    initial_energy,
    significance_level,
    indexed_aggregate,
):
    """Verify one trajectory case and reconcile its aggregate rows."""

    case_id = _require_trajectory_case_identity(
        case_identity
    )

    _trajectory_close(
        parse_number(
            case_identity["initial_normalized_energy"],
            "case initial energy",
            minimum=0.0,
            maximum=1.0,
        ),
        parse_number(
            initial_energy,
            "trajectory initial energy",
            minimum=0.0,
            maximum=1.0,
        ),
        "Trajectory case initial energy",
    )

    case_data = read_trajectory_case_csvs(
        experiment,
        case_identity=case_identity,
        significance_level=significance_level,
    )

    validated = validate_trajectory_case(
        records=case_data["records"],
        fleet_trials=fleet_trials,
        expected_seeds=expected_seeds,
        steps=steps,
        time_step_seconds=time_step_seconds,
        devices=devices,
        initial_energy=initial_energy,
        significance_level=significance_level,
    )

    statistics = verify_trajectory_pointwise_statistics(
        validated_case=validated,
        summary_records=case_data["summary_records"],
    )

    reconciled_count = verify_trajectory_aggregate_case(
        summary_records=case_data["summary_records"],
        case_identity=case_identity,
        indexed_aggregate=indexed_aggregate,
        dimensions=validated["dimensions"],
    )

    if (
        reconciled_count
        != statistics["verified_summary_records"]
    ):
        raise ValueError(
            "Trajectory statistical reconciliation mismatch"
        )

    reverify_experiment(experiment)

    return {
        "case_id": case_id,
        "case_identity": dict(case_identity),
        "dimensions": validated["dimensions"],
        "endpoints": validated["endpoints"],
        "verified_trials": validated["verified_trials"],
        "verified_raw_records": (
            validated["verified_raw_records"]
        ),
        "verified_summary_records": (
            statistics["verified_summary_records"]
        ),
        "reconciled_aggregate_records": reconciled_count,
        "verified_time_points": (
            statistics["verified_time_points"]
        ),
        "metrics_per_time_point": (
            statistics["metrics_per_time_point"]
        ),
        "summary": [
            dict(case_identity, **row)
            for row in statistics["summary"]
        ],
        "primary_summary": [
            dict(case_identity, **row)
            for row in statistics["primary_summary"]
        ],
        "primary_metric": TRAJECTORY_PRIMARY_METRIC,
        "confidence_interval_scope": "pointwise",
    }


def validate_trajectory_experiment_metadata(experiment):
    """Validate the completed trajectory experiment contract."""

    if not isinstance(experiment, VerifiedExperiment):
        raise ValueError("Verified experiment required")

    if experiment.experiment != TRAJECTORY_EXPERIMENT:
        raise ValueError("Unexpected trajectory experiment")

    metadata = experiment.metadata
    status = experiment.status

    if metadata["record_energy_trajectory"] is not True:
        raise ValueError("Trajectory recording was not enabled")

    if status["record_energy_trajectory"] is not True:
        raise ValueError("Trajectory status flag mismatch")

    configurations = parse_integer(
        metadata["configurations"],
        "trajectory configurations",
        minimum=1,
    )

    trials = parse_integer(
        metadata["trials_per_configuration"],
        "trajectory trials per configuration",
        minimum=1,
    )

    steps = parse_integer(
        metadata["steps_per_trial"],
        "trajectory simulation steps",
        minimum=1,
    )

    devices = parse_integer(
        metadata["devices"],
        "trajectory devices",
        minimum=1,
    )

    duration = parse_number(
        metadata["time_step_seconds"],
        "trajectory time step",
        minimum=0.0,
    )

    if duration <= 0.0:
        raise ValueError("Nonpositive trajectory time step")

    alpha = validate_significance_level(
        metadata["significance_level"]
    )

    seeds = tuple(
        parse_integer(
            seed,
            "trajectory seed",
            minimum=0,
        )
        for seed in metadata["trial_seeds"]
    )

    if len(seeds) != trials or len(set(seeds)) != trials:
        raise ValueError("Invalid trajectory seed schedule")

    scenarios = metadata["scenarios"]

    if not isinstance(scenarios, list):
        raise ValueError("Invalid trajectory scenario design")

    if len(scenarios) != configurations:
        raise ValueError("Trajectory configuration count mismatch")

    if configurations != 1:
        raise ValueError(
            "Runtime trajectory experiment requires one case"
        )

    identities = [
        _case_identity(metadata, scenario)
        for scenario in scenarios
    ]

    case_ids = [
        _require_trajectory_case_identity(identity)
        for identity in identities
    ]

    if len(set(case_ids)) != configurations:
        raise ValueError("Duplicate trajectory case identities")

    if case_ids != ["proposed_runtime_energy"]:
        raise ValueError("Unexpected runtime trajectory case")

    initial_energy = parse_number(
        identities[0]["initial_normalized_energy"],
        "runtime initial energy",
        minimum=0.0,
        maximum=1.0,
    )

    if initial_energy <= 0.0:
        raise ValueError(
            "Runtime energy percentage requires positive initial energy"
        )

    if metadata["trajectory_metrics"] != list(TRAJECTORY_METRICS):
        raise ValueError("Trajectory metric declaration mismatch")

    if metadata["trajectory_aggregation_method"] != (
        "equal trial weighting at each simulation step"
    ):
        raise ValueError("Unexpected trajectory aggregation method")

    if metadata["trajectory_confidence_interval_scope"] != (
        "pointwise Student t confidence intervals"
    ):
        raise ValueError("Unexpected trajectory confidence interval scope")

    raw_per_trial = steps + 1

    summary_per_case = (
        (steps + 1) * len(TRAJECTORY_METRICS)
    )

    total_trials = configurations * trials

    raw_total = total_trials * raw_per_trial

    summary_total = configurations * summary_per_case

    metadata_counts = {
        "requested_total_trials": total_trials,
        "trajectory_records_per_trial": raw_per_trial,
        "trajectory_summary_records_per_case": summary_per_case,
        "requested_trajectory_records": raw_total,
        "requested_trajectory_summary_records": summary_total,
    }

    status_counts = {
        "requested_trials": total_trials,
        "completed_trials": total_trials,
        "requested_configurations": configurations,
        "completed_configurations": configurations,
        "trajectory_records_per_trial": raw_per_trial,
        "requested_trajectory_records": raw_total,
        "completed_trajectory_records": raw_total,
        "requested_trajectory_summary_records": summary_total,
        "completed_trajectory_summary_records": summary_total,
    }

    for field, expected in metadata_counts.items():

        observed = parse_integer(
            metadata[field],
            "trajectory metadata " + field,
            minimum=0,
        )

        if observed != expected:
            raise ValueError(
                "Trajectory metadata count mismatch: " + field
            )

    for field, expected in status_counts.items():

        observed = parse_integer(
            status[field],
            "trajectory status " + field,
            minimum=0,
        )

        if observed != expected:
            raise ValueError(
                "Trajectory status count mismatch: " + field
            )

    return {
        "configurations": configurations,
        "trials_per_configuration": trials,
        "steps": steps,
        "devices": devices,
        "time_step_seconds": duration,
        "significance_level": alpha,
        "expected_seeds": seeds,
        "case_identities": identities,
        "expected_total_trials": total_trials,
        "expected_raw_records": raw_total,
        "expected_summary_records": summary_total,
        "expected_primary_records": (
            configurations * (steps + 1)
        ),
    }


def verify_trajectory_experiment(
    directory,
    *,
    project_root=None,
):
    """Verify a completed runtime trajectory experiment.

    This reporting entry point reads existing experiment
    outputs. It never executes simulation trials or rewrites
    experiment data.
    """

    experiment = load_verified_experiment(
        directory,
        project_root=project_root,
        expected_experiment=TRAJECTORY_EXPERIMENT,
    )

    design = validate_trajectory_experiment_metadata(
        experiment
    )

    fleet = verify_fleet_experiment(
        experiment.directory,
        project_root=project_root,
        expected_experiment=TRAJECTORY_EXPERIMENT,
    )

    if fleet["experiment"] != TRAJECTORY_EXPERIMENT:
        raise ValueError("Fleet experiment identity mismatch")

    if fleet["configurations"] != design["configurations"]:
        raise ValueError("Fleet configuration count mismatch")

    if (
        fleet["trials_per_configuration"]
        != design["trials_per_configuration"]
    ):
        raise ValueError("Fleet trial dimension mismatch")

    if (
        fleet["verified_trials"]
        != design["expected_total_trials"]
    ):
        raise ValueError("Fleet trial coverage mismatch")

    require_close(
        fleet["significance_level"],
        design["significance_level"],
        "Fleet and trajectory significance levels",
    )

    fleet_cases = fleet["cases"]

    if isinstance(fleet_cases, Mapping):

        indexed_fleet = dict(fleet_cases)

    else:

        indexed_fleet = {}

        for case in fleet_cases:

            case_id = case["case_id"]

            if case_id in indexed_fleet:
                raise ValueError("Duplicate verified fleet case")

            indexed_fleet[case_id] = case

    expected_case_ids = {
        identity["case_id"]
        for identity in design["case_identities"]
    }

    if set(indexed_fleet) != expected_case_ids:
        raise ValueError("Fleet and trajectory case coverage mismatch")

    indexed_aggregate = read_aggregate_trajectory_summary(
        experiment,
        case_identities=design["case_identities"],
        steps=design["steps"],
        significance_level=design["significance_level"],
    )

    cases = []
    summary = []
    primary_summary = []

    verified_trials = 0
    verified_raw_records = 0
    verified_summary_records = 0
    reconciled_aggregate_records = 0

    for identity in design["case_identities"]:

        case_id = identity["case_id"]

        fleet_case = indexed_fleet[case_id]

        if fleet_case["case_id"] != case_id:
            raise ValueError("Verified fleet case identity mismatch")

        if (
            fleet_case["trial_count"]
            != design["trials_per_configuration"]
        ):
            raise ValueError("Verified fleet case trial count mismatch")

        verified = verify_trajectory_case_csvs(
            experiment,
            case_identity=identity,
            fleet_trials=fleet_case["trials"],
            expected_seeds=design["expected_seeds"],
            steps=design["steps"],
            time_step_seconds=design["time_step_seconds"],
            devices=design["devices"],
            initial_energy=identity["initial_normalized_energy"],
            significance_level=design["significance_level"],
            indexed_aggregate=indexed_aggregate,
        )

        if verified["case_id"] != case_id:
            raise ValueError("Verified trajectory case mismatch")

        if verified["verified_time_points"] != design["steps"] + 1:
            raise ValueError("Incomplete trajectory time coverage")

        if (
            verified["metrics_per_time_point"]
            != len(TRAJECTORY_METRICS)
        ):
            raise ValueError("Incomplete trajectory metric coverage")

        verified_trials += verified["verified_trials"]

        verified_raw_records += verified["verified_raw_records"]

        verified_summary_records += (
            verified["verified_summary_records"]
        )

        reconciled_aggregate_records += (
            verified["reconciled_aggregate_records"]
        )

        summary.extend(verified["summary"])

        primary_summary.extend(verified["primary_summary"])

        cases.append(verified)

    checks = (
        (
            len(cases),
            design["configurations"],
            "configuration coverage",
        ),
        (
            verified_trials,
            design["expected_total_trials"],
            "trial coverage",
        ),
        (
            verified_raw_records,
            design["expected_raw_records"],
            "raw trajectory coverage",
        ),
        (
            verified_summary_records,
            design["expected_summary_records"],
            "statistical summary coverage",
        ),
        (
            reconciled_aggregate_records,
            design["expected_summary_records"],
            "aggregate reconciliation coverage",
        ),
        (
            len(indexed_aggregate),
            design["expected_summary_records"],
            "aggregate index coverage",
        ),
        (
            len(summary),
            design["expected_summary_records"],
            "verified summary coverage",
        ),
        (
            len(primary_summary),
            design["expected_primary_records"],
            "primary trajectory coverage",
        ),
    )

    for observed, expected, context in checks:

        if observed != expected:
            raise ValueError(
                "Incomplete experiment " + context
            )

    reverify_experiment(experiment)

    return {
        "experiment": TRAJECTORY_EXPERIMENT,
        "directory": str(experiment.directory),
        "configurations": design["configurations"],
        "trials_per_configuration": (
            design["trials_per_configuration"]
        ),
        "devices": design["devices"],
        "steps": design["steps"],
        "time_step_seconds": design["time_step_seconds"],
        "significance_level": design["significance_level"],
        "confidence_level": (
            1.0 - design["significance_level"]
        ),
        "confidence_interval_scope": "pointwise",
        "verified_trials": verified_trials,
        "verified_raw_records": verified_raw_records,
        "verified_summary_records": verified_summary_records,
        "reconciled_aggregate_records": (
            reconciled_aggregate_records
        ),
        "verified_time_points_per_case": design["steps"] + 1,
        "metrics_per_time_point": len(TRAJECTORY_METRICS),
        "primary_metric": TRAJECTORY_PRIMARY_METRIC,
        "verified_primary_records": len(primary_summary),
        "summary": summary,
        "primary_summary": primary_summary,
        "cases": cases,
    }
