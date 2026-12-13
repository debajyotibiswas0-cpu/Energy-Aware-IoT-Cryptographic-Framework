"""Independent verification of mode-conditioned trial observations."""

import math

from .reporting_fleet import (
    MODES,
    ENERGY_COMPONENT_FIELDS,
    MODE_EVENT_FIELDS,
    MODE_ENERGY_TOTAL_FIELDS,
    MODE_EVENT_RATE_FIELDS,
    validate_fleet_trial,
)

from .reporting_statistics import (
    parse_integer,
    parse_number,
    require_close,
    confidence_interval_fields,
    validate_significance_level,
    compute_statistics,
    verify_summary_statistics,
    verify_seed_coverage,
    index_unique_records,
)


MODE_EXPOSURE_FIELDS = (
    "device_steps",
    "observed",
    "occupancy_fraction",
)

MODE_COUNT_FIELDS = (
    "device_steps",
    "observed",
) + MODE_EVENT_FIELDS

MODE_REQUIRED_NUMBER_FIELDS = (
    "occupancy_fraction",
) + MODE_ENERGY_TOTAL_FIELDS

MODE_CONDITIONAL_FIELDS = (
    "energy_per_device_step",
) + tuple(
    field + "_per_device_step"
    for field in (
        ENERGY_COMPONENT_FIELDS
        + MODE_EVENT_RATE_FIELDS
    )
)

MODE_METRICS = tuple(sorted(
    MODE_COUNT_FIELDS
    + MODE_REQUIRED_NUMBER_FIELDS
    + MODE_CONDITIONAL_FIELDS
))


MODE_DIRECT_ENERGY_MAPPING = {
    "normalized_energy_cost": "normalized_energy_cost",
    "key_energy": "key_update_energy",
    "aead_energy": "aead_energy",
    "control_energy": "control_energy",
    "partial_rekey_energy": "partial_rekey_energy",
    "recovery_authentication_energy":
        "recovery_authentication_energy",
    "recovery_replay_energy":
        "recovery_replay_energy",
}


def mode_metric_fields():
    """Return all unique mode-specific metric names."""

    return MODE_METRICS


def mode_trial_fields():
    """Return the complete mode-specific trial field schema."""

    return tuple(
        mode + "_mode_" + metric
        for mode in MODES
        for metric in MODE_METRICS
    )


def mode_summary_fields(significance_level):
    """Return the exact mode summary CSV field schema."""

    lower, upper = confidence_interval_fields(
        significance_level
    )

    return (
        "operating_mode",
        "metric",
        "source_field",
        "aggregation_scope",
        "total_trials",
        "mode_observed_trials",
        "valid_trials",
        "excluded_trials",
        "mode_observation_fraction",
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
                context,
                observed,
                expected,
            )
        )


def _normalize_mode(mode):

    if not isinstance(mode, str):

        raise ValueError(
            "Operating mode must be a string"
        )

    normalized = mode.lower()

    if normalized not in MODES:

        raise ValueError(
            "Unsupported operating mode: " + mode
        )

    return normalized


def _conditional_rate(total, exposure):

    if exposure == 0:
        return None

    return total / exposure


def validate_mode_observation(
    row,
    *,
    mode,
    devices,
    steps,
    context="mode observation",
):
    """Verify exposure, event totals, energy totals and conditional rates."""

    mode = _normalize_mode(mode)

    devices = parse_integer(
        devices,
        "devices",
        minimum=1,
    )

    steps = parse_integer(
        steps,
        "steps",
        minimum=1,
    )

    total_device_steps = devices * steps

    prefix = mode + "_mode_"

    context = "{}: {}".format(
        context,
        mode.upper(),
    )

    expected_fields = {
        prefix + metric
        for metric in MODE_METRICS
    }

    actual_fields = {
        field
        for field in row
        if field.startswith(prefix)
    }

    if actual_fields != expected_fields:

        raise ValueError(
            "Mode schema mismatch in {}; "
            "missing={}, unexpected={}".format(
                context,
                sorted(expected_fields - actual_fields),
                sorted(actual_fields - expected_fields),
            )
        )

    values = {}

    for metric in MODE_COUNT_FIELDS:

        values[metric] = parse_integer(
            row[prefix + metric],
            context + ": " + metric,
            minimum=0,
        )

    for metric in MODE_REQUIRED_NUMBER_FIELDS:

        values[metric] = parse_number(
            row[prefix + metric],
            context + ": " + metric,
            minimum=0.0,
        )

    for metric in MODE_CONDITIONAL_FIELDS:

        values[metric] = parse_number(
            row[prefix + metric],
            context + ": " + metric,
            minimum=0.0,
            allow_missing=True,
        )

    exposure = values["device_steps"]

    if exposure > total_device_steps:

        raise ValueError(
            "Mode exposure exceeds fleet device-steps: "
            + context
        )

    _require_equal(
        values["observed"],
        int(exposure > 0),
        context + ": observed",
    )

    occupancy = values["occupancy_fraction"]

    if not 0.0 <= occupancy <= 1.0:

        raise ValueError(
            "Invalid mode occupancy: " + context
        )

    require_close(
        occupancy,
        exposure / total_device_steps,
        context + ": occupancy_fraction",
        relative_tolerance=1e-12,
        absolute_tolerance=1e-12,
    )

    # Recovery outcomes conserve initiated attempts.

    _require_equal(
        values["recovery_attempts"],
        values["recovery_successes"]
        + values["recovery_failures"],
        context + ": recovery outcome conservation",
    )

    # An unobserved mode cannot accumulate events or energy.

    if exposure == 0:

        for metric in MODE_EVENT_FIELDS:

            _require_equal(
                values[metric],
                0,
                context + ": unobserved " + metric,
            )

        for metric in MODE_ENERGY_TOTAL_FIELDS:

            _require_equal(
                values[metric],
                0.0,
                context + ": unobserved " + metric,
            )

        for metric in MODE_CONDITIONAL_FIELDS:

            _require_equal(
                values[metric],
                None,
                context + ": undefined " + metric,
            )

        return values

    # All conditional rates must exist when exposure is positive.

    for metric in MODE_CONDITIONAL_FIELDS:

        if values[metric] is None:

            raise ValueError(
                "Missing observed mode rate: "
                + context + ": " + metric
            )

    # Verify total modeled energy from its nonoverlapping components.

    component_total = math.fsum(
        values[metric]
        for metric in MODE_ENERGY_TOTAL_FIELDS
        if metric != "normalized_energy_cost"
    )

    require_close(
        values["normalized_energy_cost"],
        component_total,
        context + ": energy component conservation",
    )

    require_close(
        values["energy_per_device_step"],
        _conditional_rate(
            values["normalized_energy_cost"],
            exposure,
        ),
        context + ": energy_per_device_step",
    )

    # Verify every exported event rate.

    for metric in MODE_EVENT_RATE_FIELDS:

        rate_field = metric + "_per_device_step"

        require_close(
            values[rate_field],
            _conditional_rate(
                values[metric],
                exposure,
            ),
            context + ": " + rate_field,
        )

    # Verify directly identifiable energy component rates.

    for total_field, component in (
        MODE_DIRECT_ENERGY_MAPPING.items()
    ):

        if component == "normalized_energy_cost":
            continue

        rate_field = component + "_per_device_step"

        require_close(
            values[rate_field],
            _conditional_rate(
                values[total_field],
                exposure,
            ),
            context + ": " + rate_field,
        )

    # Transmission and reception totals are exported jointly.
    # Their individual rates are exported separately.

    require_close(
        values["transmission_energy_per_device_step"]
        + values["reception_energy_per_device_step"],
        _conditional_rate(
            values["tx_rx_energy"],
            exposure,
        ),
        context + ": communication energy rate",
    )

    require_close(
        values["energy_per_device_step"],
        math.fsum(
            values[field + "_per_device_step"]
            for field in ENERGY_COMPONENT_FIELDS
        ),
        context + ": total component rate",
    )

    return values


def validate_mode_trial(
    row,
    *,
    case_identity,
    seed,
    devices,
    steps,
):
    """Verify all modes and reconcile their observations with fleet totals."""

    fleet = validate_fleet_trial(
        row,
        case_identity=case_identity,
        seed=seed,
        devices=devices,
        steps=steps,
    )

    devices = parse_integer(
        devices,
        "devices",
        minimum=1,
    )

    steps = parse_integer(
        steps,
        "steps",
        minimum=1,
    )

    context = "{} seed {}".format(
        case_identity["case_id"],
        seed,
    )

    observations = {}

    for mode in MODES:

        observations[mode] = validate_mode_observation(
            row,
            mode=mode,
            devices=devices,
            steps=steps,
            context=context,
        )

        _require_equal(
            observations[mode]["device_steps"],
            fleet[mode + "_mode_device_steps"],
            context + ": fleet/mode exposure",
        )

    # Each device-step belongs to exactly one starting mode.

    _require_equal(
        sum(
            values["device_steps"]
            for values in observations.values()
        ),
        devices * steps,
        context + ": total exposure",
    )

    require_close(
        math.fsum(
            values["occupancy_fraction"]
            for values in observations.values()
        ),
        1.0,
        context + ": total occupancy",
    )

    # Every mode event must reconcile with its fleet counterpart.

    for metric in MODE_EVENT_FIELDS:

        _require_equal(
            sum(
                values[metric]
                for values in observations.values()
            ),
            fleet[metric],
            context + ": fleet/mode event " + metric,
        )

    # Verify directly exported mode energy totals.

    for mode_field, fleet_field in (
        MODE_DIRECT_ENERGY_MAPPING.items()
    ):

        require_close(
            math.fsum(
                values[mode_field]
                for values in observations.values()
            ),
            fleet[fleet_field],
            context + ": fleet/mode energy " + mode_field,
        )

    require_close(
        math.fsum(
            values["tx_rx_energy"]
            for values in observations.values()
        ),
        fleet["transmission_energy"]
        + fleet["reception_energy"],
        context + ": fleet/mode communication energy",
    )

    # Reconstruct individual energy totals from exposure-weighted
    # mode rates. Undefined rates contribute no energy because
    # the corresponding exposure is zero.

    for component in ENERGY_COMPONENT_FIELDS:

        rate_field = component + "_per_device_step"

        reconstructed = math.fsum(
            values[rate_field] * values["device_steps"]
            for values in observations.values()
            if values["device_steps"] > 0
        )

        require_close(
            reconstructed,
            fleet[component],
            context + ": reconstructed " + component,
        )

    return {
        "case_id": case_identity["case_id"],
        "seed": seed,
        "devices": devices,
        "steps": steps,
        "fleet": fleet,
        "modes": observations,
    }


def mode_aggregation_scope(metric):
    """Identify the population used for each mode statistic."""

    if metric not in MODE_METRICS:

        raise ValueError(
            "Unknown mode metric: " + str(metric)
        )

    if metric in MODE_CONDITIONAL_FIELDS:

        return "conditional_on_mode_observation"

    return "all_trials"


def _prepare_validated_mode_trials(
    validated_trials,
    expected_seeds,
):
    """Require complete and unique validated trial observations."""

    expected_seeds = tuple(expected_seeds)

    if not expected_seeds:

        raise ValueError("Expected seed schedule is empty")

    trials = verify_seed_coverage(
        list(validated_trials),
        expected_seeds=expected_seeds,
        seed_field="seed",
        context="validated mode trials",
    )

    case_ids = {
        trial["case_id"]
        for trial in trials.values()
    }

    if len(case_ids) != 1:

        raise ValueError(
            "Mode statistics cannot mix experiment cases"
        )

    dimensions = {
        (trial["devices"], trial["steps"])
        for trial in trials.values()
    }

    if len(dimensions) != 1:

        raise ValueError(
            "Inconsistent mode trial dimensions"
        )

    for seed, trial in trials.items():

        if set(trial["modes"]) != set(MODES):

            raise ValueError(
                "Incomplete mode coverage for seed "
                + str(seed)
            )

        for mode in MODES:

            observation = trial["modes"][mode]

            if set(observation) != set(MODE_METRICS):

                raise ValueError(
                    "Incomplete metric coverage for seed "
                    + str(seed) + ", mode " + mode
                )

            exposure = parse_integer(
                observation["device_steps"],
                "mode device_steps",
                minimum=0,
            )

            observed = parse_integer(
                observation["observed"],
                "mode observed",
                minimum=0,
                maximum=1,
            )

            _require_equal(
                observed,
                int(exposure > 0),
                "validated mode observation flag",
            )

            for metric in MODE_METRICS:

                missing = observation[metric] is None

                expected_missing = (
                    metric in MODE_CONDITIONAL_FIELDS
                    and exposure == 0
                )

                _require_equal(
                    missing,
                    expected_missing,
                    "mode missing-value contract: "
                    + mode + "/" + metric,
                )

    return trials


def _mode_metric_observations(
    trials,
    mode,
    metric,
):
    """Extract one trial-level observation per configured seed."""

    mode = _normalize_mode(mode)

    scope = mode_aggregation_scope(metric)

    observations = [
        trial["modes"][mode][metric]
        for trial in trials.values()
    ]

    observed_trials = sum(
        trial["modes"][mode]["observed"]
        for trial in trials.values()
    )

    conditional = (
        scope == "conditional_on_mode_observation"
    )

    expected_valid = (
        observed_trials
        if conditional
        else len(trials)
    )

    actual_valid = sum(
        value is not None
        for value in observations
    )

    _require_equal(
        actual_valid,
        expected_valid,
        "valid mode observations: "
        + mode + "/" + metric,
    )

    return (
        observations,
        observed_trials,
        conditional,
    )


def compute_mode_statistics(
    *,
    validated_trials,
    expected_seeds,
    significance_level=0.01,
):
    """Independently calculate all mode-conditioned statistics.

    Each valid trial receives equal statistical weight.
    Unobserved modes contribute zero to unconditional totals
    and missing observations to conditional rates.
    """

    alpha = validate_significance_level(
        significance_level
    )

    trials = _prepare_validated_mode_trials(
        validated_trials,
        expected_seeds,
    )

    total_trials = len(trials)

    result = []

    for mode in MODES:

        for metric in MODE_METRICS:

            (
                observations,
                observed_trials,
                conditional,
            ) = _mode_metric_observations(
                trials,
                mode,
                metric,
            )

            statistics = compute_statistics(
                observations,
                significance_level=alpha,
                decimal_separator="_",
                allow_missing=conditional,
                include_extrema=False,
            )

            expected_valid = (
                observed_trials
                if conditional
                else total_trials
            )

            _require_equal(
                statistics["total_trials"],
                total_trials,
                "mode total trial count",
            )

            _require_equal(
                statistics["valid_trials"],
                expected_valid,
                "mode valid trial count",
            )

            _require_equal(
                statistics["excluded_trials"],
                total_trials - expected_valid,
                "mode excluded trial count",
            )

            record = {
                "operating_mode": mode.upper(),
                "metric": metric,
                "source_field":
                    mode + "_mode_" + metric,
                "aggregation_scope":
                    mode_aggregation_scope(metric),
                "mode_observed_trials":
                    observed_trials,
                "mode_observation_fraction":
                    observed_trials / total_trials,
            }

            record.update(statistics)

            expected_fields = mode_summary_fields(alpha)

            _require_equal(
                set(record),
                set(expected_fields),
                "independent mode summary schema",
            )

            result.append({
                field: record[field]
                for field in expected_fields
            })

    _require_equal(
        len(result),
        len(MODES) * len(MODE_METRICS),
        "independent mode summary coverage",
    )

    return result


def verify_mode_statistics(
    *,
    summary_rows,
    validated_trials,
    expected_seeds,
    significance_level=0.01,
):
    """Verify recorded mode summaries against raw validated trials."""

    alpha = validate_significance_level(
        significance_level
    )

    trials = _prepare_validated_mode_trials(
        validated_trials,
        expected_seeds,
    )

    summary_rows = list(summary_rows)

    expected_fields = set(
        mode_summary_fields(alpha)
    )

    for row in summary_rows:

        _require_equal(
            set(row),
            expected_fields,
            "recorded mode summary schema",
        )

    recorded = index_unique_records(
        summary_rows,
        identity_fields=(
            "operating_mode",
            "metric",
        ),
        context="mode summary",
    )

    expected_keys = {
        (mode.upper(), metric)
        for mode in MODES
        for metric in MODE_METRICS
    }

    _require_equal(
        set(recorded),
        expected_keys,
        "complete mode summary metric coverage",
    )

    total_trials = len(trials)

    verified = []

    for mode in MODES:

        for metric in MODE_METRICS:

            row = recorded[
                (mode.upper(), metric)
            ]

            context = (
                "mode summary: "
                + mode.upper() + "/" + metric
            )

            (
                observations,
                observed_trials,
                conditional,
            ) = _mode_metric_observations(
                trials,
                mode,
                metric,
            )

            source_field = (
                mode + "_mode_" + metric
            )

            scope = mode_aggregation_scope(metric)

            _require_equal(
                row["source_field"],
                source_field,
                context + ": source field",
            )

            _require_equal(
                row["aggregation_scope"],
                scope,
                context + ": aggregation scope",
            )

            recorded_observed = parse_integer(
                row["mode_observed_trials"],
                context + ": mode_observed_trials",
                minimum=0,
                maximum=total_trials,
            )

            _require_equal(
                recorded_observed,
                observed_trials,
                context + ": observed trial count",
            )

            observation_fraction = parse_number(
                row["mode_observation_fraction"],
                context + ": mode_observation_fraction",
                minimum=0.0,
                maximum=1.0,
            )

            require_close(
                observation_fraction,
                observed_trials / total_trials,
                context + ": observation fraction",
            )

            statistics = verify_summary_statistics(
                row,
                observations,
                significance_level=alpha,
                decimal_separator="_",
                allow_missing=conditional,
                include_extrema=False,
                context=context,
            )

            expected_valid = (
                observed_trials
                if conditional
                else total_trials
            )

            _require_equal(
                statistics["valid_trials"],
                expected_valid,
                context + ": valid trials",
            )

            _require_equal(
                statistics["excluded_trials"],
                total_trials - expected_valid,
                context + ": excluded trials",
            )

            verified_record = {
                "operating_mode": mode.upper(),
                "metric": metric,
                "source_field": source_field,
                "aggregation_scope": scope,
                "mode_observed_trials":
                    observed_trials,
                "mode_observation_fraction":
                    observed_trials / total_trials,
            }

            verified_record.update(statistics)

            verified.append({
                field: verified_record[field]
                for field in mode_summary_fields(alpha)
            })

    _require_equal(
        len(verified),
        len(expected_keys),
        "verified mode summary coverage",
    )

    return verified


from .reporting_io import (
    VerifiedExperiment,
    read_verified_csv,
    reverify_experiment,
)

from .reporting_fleet import (
    CASE_FIELDS,
    fleet_trial_fields,
    _case_identity,
)


def _read_exact_mode_csv(
    experiment,
    filename,
    required_fields,
):
    """Read a manifest-verified CSV with an exact field set."""

    required_fields = tuple(required_fields)

    if len(set(required_fields)) != len(required_fields):

        raise ValueError(
            "Duplicate required CSV fields"
        )

    fields, rows = read_verified_csv(
        experiment,
        filename,
        required_fields=required_fields,
        allow_empty=False,
    )

    _require_equal(
        set(fields),
        set(required_fields),
        filename + ": exact CSV schema",
    )

    return rows


def verify_mode_case(
    *,
    trial_rows,
    summary_rows,
    case_identity,
    expected_seeds,
    devices,
    steps,
    significance_level,
):
    """Verify raw mode observations and all case summary records."""

    alpha = validate_significance_level(
        significance_level
    )

    devices = parse_integer(
        devices,
        "devices",
        minimum=1,
    )

    steps = parse_integer(
        steps,
        "steps",
        minimum=1,
    )

    _require_equal(
        set(case_identity),
        set(CASE_FIELDS),
        "mode case identity schema",
    )

    case_id = case_identity["case_id"]

    expected_seeds = tuple(
        parse_integer(
            seed,
            "expected seed",
            minimum=0,
        )
        for seed in expected_seeds
    )

    trial_rows = list(trial_rows)

    summary_rows = list(summary_rows)

    expected_trial_fields = set(
        fleet_trial_fields()
    )

    expected_summary_fields = set(
        mode_summary_fields(alpha)
    )

    for row in trial_rows:

        _require_equal(
            set(row),
            expected_trial_fields,
            case_id + ": trial schema",
        )

    for row in summary_rows:

        _require_equal(
            set(row),
            expected_summary_fields,
            case_id + ": mode summary schema",
        )

    indexed_trials = verify_seed_coverage(
        trial_rows,
        expected_seeds=expected_seeds,
        context=case_id + ": mode trials",
    )

    validated_trials = []

    for seed, row in indexed_trials.items():

        validated = validate_mode_trial(
            row,
            case_identity=case_identity,
            seed=seed,
            devices=devices,
            steps=steps,
        )

        _require_equal(
            validated["case_id"],
            case_id,
            "validated mode case identity",
        )

        _require_equal(
            validated["seed"],
            seed,
            "validated mode seed identity",
        )

        validated_trials.append(validated)

    verified_summary = verify_mode_statistics(
        summary_rows=summary_rows,
        validated_trials=validated_trials,
        expected_seeds=expected_seeds,
        significance_level=alpha,
    )

    expected_summary_count = (
        len(MODES) * len(MODE_METRICS)
    )

    _require_equal(
        len(validated_trials),
        len(expected_seeds),
        case_id + ": validated trial count",
    )

    _require_equal(
        len(verified_summary),
        expected_summary_count,
        case_id + ": verified summary count",
    )

    unconditional_count = sum(
        row["aggregation_scope"] == "all_trials"
        for row in verified_summary
    )

    conditional_count = sum(
        row["aggregation_scope"]
        == "conditional_on_mode_observation"
        for row in verified_summary
    )

    _require_equal(
        unconditional_count,
        len(MODES) * (
            len(MODE_METRICS)
            - len(MODE_CONDITIONAL_FIELDS)
        ),
        case_id + ": unconditional metric coverage",
    )

    _require_equal(
        conditional_count,
        len(MODES) * len(MODE_CONDITIONAL_FIELDS),
        case_id + ": conditional metric coverage",
    )

    _require_equal(
        unconditional_count + conditional_count,
        expected_summary_count,
        case_id + ": complete aggregation coverage",
    )

    return {
        "case_id": case_id,
        "trial_count": len(validated_trials),
        "metric_count": expected_summary_count,
        "unconditional_metric_count":
            unconditional_count,
        "conditional_metric_count":
            conditional_count,
        "trials": {
            row["seed"]: row
            for row in validated_trials
        },
        "summary": [
            {
                **case_identity,
                **row,
            }
            for row in verified_summary
        ],
    }


def verify_mode_case_csv(
    experiment,
    *,
    case_id,
):
    """Verify one case from a completed, manifest-verified sweep."""

    if not isinstance(
        experiment,
        VerifiedExperiment,
    ):

        raise TypeError(
            "Expected a verified experiment"
        )

    if (
        "sweep_metadata.json"
        not in experiment.output_sha256
    ):

        raise ValueError(
            "Mode verification requires a fleet sweep"
        )

    metadata = experiment.metadata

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

    expected_seeds = tuple(
        parse_integer(
            seed,
            "trial seed",
            minimum=0,
        )
        for seed in metadata["trial_seeds"]
    )

    _require_equal(
        len(expected_seeds),
        trials_per_case,
        "configured seed count",
    )

    _require_equal(
        len(set(expected_seeds)),
        trials_per_case,
        "unique configured seed count",
    )

    scenarios = metadata["scenarios"]

    if not isinstance(scenarios, list) or not scenarios:

        raise ValueError(
            "Missing fleet scenarios"
        )

    _require_equal(
        len(scenarios),
        parse_integer(
            metadata["configurations"],
            "configurations",
            minimum=1,
        ),
        "configured scenario count",
    )

    identities = [
        _case_identity(metadata, scenario)
        for scenario in scenarios
    ]

    indexed_cases = index_unique_records(
        identities,
        identity_fields=("case_id",),
        context="mode case identities",
    )

    unique_parameters = {
        tuple(
            identity[field]
            for field in CASE_FIELDS[1:]
        )
        for identity in identities
    }

    _require_equal(
        len(unique_parameters),
        len(identities),
        "unique scenario parameters",
    )

    if not isinstance(case_id, str):

        raise TypeError(
            "Case identifier must be a string"
        )

    if (case_id,) not in indexed_cases:

        raise ValueError(
            "Unknown mode case: " + case_id
        )

    case_identity = indexed_cases[(case_id,)]

    verify_mode_case_metadata(
        experiment,
        case_identity=case_identity,
    )

    trial_rows = _read_exact_mode_csv(
        experiment,
        case_id + "/trial_results.csv",
        fleet_trial_fields(),
    )

    summary_rows = _read_exact_mode_csv(
        experiment,
        case_id + "/mode_summary.csv",
        mode_summary_fields(alpha),
    )

    verified = verify_mode_case(
        trial_rows=trial_rows,
        summary_rows=summary_rows,
        case_identity=case_identity,
        expected_seeds=expected_seeds,
        devices=devices,
        steps=steps,
        significance_level=alpha,
    )

    reverify_experiment(experiment)

    return verified


from .reporting_io import (
    load_verified_experiment,
    read_json_object,
    _file_sha256,
    _reject_symlink_components,
)

from .reporting_fleet import (
    _verify_identity,
)


def verify_mode_case_metadata(
    experiment,
    *,
    case_identity,
):
    """Verify case metadata against the recorded sweep scenario."""

    if not isinstance(experiment, VerifiedExperiment):

        raise TypeError(
            "Expected a verified experiment"
        )

    _require_equal(
        set(case_identity),
        set(CASE_FIELDS),
        "case metadata identity schema",
    )

    case_id = case_identity["case_id"]

    matches = [
        _case_identity(
            experiment.metadata,
            scenario,
        )
        for scenario in experiment.metadata["scenarios"]
        if scenario["case_id"] == case_id
    ]

    _require_equal(
        len(matches),
        1,
        "unique metadata scenario",
    )

    _require_equal(
        matches[0],
        case_identity,
        "recorded metadata scenario identity",
    )

    filename = case_id + "/case_metadata.json"

    expected_hash = experiment.output_sha256.get(
        filename
    )

    if expected_hash is None:

        raise ValueError(
            "Case metadata missing from output manifest"
        )

    path = experiment.directory / filename

    _reject_symlink_components(path)

    _require_equal(
        _file_sha256(path),
        expected_hash,
        filename + ": initial checksum",
    )

    recorded = read_json_object(path)

    _require_equal(
        set(recorded),
        set(CASE_FIELDS),
        filename + ": exact metadata schema",
    )

    _verify_identity(
        recorded,
        case_identity,
        filename,
    )

    _require_equal(
        _file_sha256(path),
        expected_hash,
        filename + ": final checksum",
    )

    return dict(case_identity)


def verify_mode_aggregate_case(
    *,
    trial_rows,
    summary_rows,
    case_identity,
    indexed_aggregate_trials,
    indexed_aggregate_summary,
    significance_level,
):
    """Reconcile case-level and aggregate mode CSV records."""

    alpha = validate_significance_level(
        significance_level
    )

    case_id = case_identity["case_id"]

    trial_fields = fleet_trial_fields()

    summary_fields = mode_summary_fields(alpha)

    trial_keys = set()
    summary_keys = set()

    for row in trial_rows:

        _require_equal(
            set(row),
            set(trial_fields),
            case_id + ": local trial schema",
        )

        key = (
            case_id,
            row["seed"],
        )

        if key in trial_keys:

            raise ValueError(
                "Duplicate case trial identity"
            )

        if key not in indexed_aggregate_trials:

            raise ValueError(
                "Missing aggregate trial: {!r}".format(key)
            )

        aggregate = indexed_aggregate_trials[key]

        _require_equal(
            aggregate,
            {
                "case_id": case_id,
                **row,
            },
            case_id + ": aggregate trial equality",
        )

        trial_keys.add(key)

    for row in summary_rows:

        _require_equal(
            set(row),
            set(summary_fields),
            case_id + ": local mode summary schema",
        )

        key = (
            case_id,
            row["operating_mode"],
            row["metric"],
        )

        if key in summary_keys:

            raise ValueError(
                "Duplicate case mode summary identity"
            )

        if key not in indexed_aggregate_summary:

            raise ValueError(
                "Missing aggregate mode summary: {!r}".format(
                    key
                )
            )

        aggregate = indexed_aggregate_summary[key]

        _require_equal(
            set(aggregate),
            set(CASE_FIELDS + summary_fields),
            case_id + ": aggregate mode summary schema",
        )

        _verify_identity(
            aggregate,
            case_identity,
            case_id + ": aggregate scenario identity",
        )

        _require_equal(
            {
                field: aggregate[field]
                for field in summary_fields
            },
            row,
            case_id + ": aggregate mode summary equality",
        )

        summary_keys.add(key)

    expected_summary_keys = {
        (
            case_id,
            mode.upper(),
            metric,
        )
        for mode in MODES
        for metric in MODE_METRICS
    }

    _require_equal(
        summary_keys,
        expected_summary_keys,
        case_id + ": aggregate mode metric coverage",
    )

    return {
        "trial_keys": trial_keys,
        "summary_keys": summary_keys,
    }


def verify_mode_experiment(
    directory,
    *,
    project_root=None,
    expected_experiment=None,
):
    """Verify all mode results in a completed sensitivity sweep."""

    experiment = load_verified_experiment(
        directory,
        project_root=project_root,
        expected_experiment=expected_experiment,
    )

    if "sweep_metadata.json" not in experiment.output_sha256:

        raise ValueError(
            "Mode reporting requires a completed fleet sweep"
        )

    metadata = experiment.metadata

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

    configurations = parse_integer(
        metadata["configurations"],
        "configurations",
        minimum=1,
    )

    trials_per_case = parse_integer(
        metadata["trials_per_configuration"],
        "trials_per_configuration",
        minimum=1,
    )

    seeds = tuple(
        parse_integer(
            seed,
            "trial seed",
            minimum=0,
        )
        for seed in metadata["trial_seeds"]
    )

    _require_equal(
        len(seeds),
        trials_per_case,
        "configured trial seed count",
    )

    _require_equal(
        len(set(seeds)),
        trials_per_case,
        "unique configured seed count",
    )

    scenarios = metadata["scenarios"]

    if not isinstance(scenarios, list) or not scenarios:

        raise ValueError(
            "Missing experiment scenarios"
        )

    _require_equal(
        len(scenarios),
        configurations,
        "configured scenario count",
    )

    case_identities = [
        _case_identity(metadata, scenario)
        for scenario in scenarios
    ]

    indexed_cases = index_unique_records(
        case_identities,
        identity_fields=("case_id",),
        context="mode experiment cases",
    )

    _require_equal(
        len(indexed_cases),
        configurations,
        "unique scenario identifiers",
    )

    parameter_sets = {
        tuple(
            case[field]
            for field in CASE_FIELDS[1:]
        )
        for case in case_identities
    }

    _require_equal(
        len(parameter_sets),
        configurations,
        "unique scenario parameter sets",
    )

    expected_trials = (
        configurations * trials_per_case
    )

    expected_metrics_per_case = (
        len(MODES) * len(MODE_METRICS)
    )

    expected_summary_rows = (
        configurations * expected_metrics_per_case
    )

    _require_equal(
        parse_integer(
            metadata["requested_total_trials"],
            "requested_total_trials",
            minimum=1,
        ),
        expected_trials,
        "metadata trial workload",
    )

    _require_equal(
        parse_integer(
            experiment.status["completed_trials"],
            "completed_trials",
            minimum=1,
        ),
        expected_trials,
        "completed trial workload",
    )

    _require_equal(
        parse_integer(
            experiment.status["completed_configurations"],
            "completed_configurations",
            minimum=1,
        ),
        configurations,
        "completed configuration workload",
    )

    _require_equal(
        metadata["mode_attribution"],
        "Effective mode at beginning of device-step",
        "mode attribution contract",
    )

    trial_fields = fleet_trial_fields()

    summary_fields = mode_summary_fields(alpha)

    aggregate_trials = _read_exact_mode_csv(
        experiment,
        "sweep_trial_results.csv",
        ("case_id",) + trial_fields,
    )

    aggregate_summary = _read_exact_mode_csv(
        experiment,
        "sweep_mode_summary.csv",
        CASE_FIELDS + summary_fields,
    )

    _require_equal(
        len(aggregate_trials),
        expected_trials,
        "aggregate trial record count",
    )

    _require_equal(
        len(aggregate_summary),
        expected_summary_rows,
        "aggregate mode summary record count",
    )

    indexed_aggregate_trials = index_unique_records(
        aggregate_trials,
        identity_fields=(
            "case_id",
            "seed",
        ),
        context="aggregate mode trials",
    )

    indexed_aggregate_summary = index_unique_records(
        aggregate_summary,
        identity_fields=(
            "case_id",
            "operating_mode",
            "metric",
        ),
        context="aggregate mode summaries",
    )

    expected_trial_keys = set()
    expected_summary_keys = set()

    verified_cases = []

    unconditional_rows = 0
    conditional_rows = 0

    for case_identity in case_identities:

        case_id = case_identity["case_id"]

        verify_mode_case_metadata(
            experiment,
            case_identity=case_identity,
        )

        trial_rows = _read_exact_mode_csv(
            experiment,
            case_id + "/trial_results.csv",
            trial_fields,
        )

        summary_rows = _read_exact_mode_csv(
            experiment,
            case_id + "/mode_summary.csv",
            summary_fields,
        )

        verified = verify_mode_case(
            trial_rows=trial_rows,
            summary_rows=summary_rows,
            case_identity=case_identity,
            expected_seeds=seeds,
            devices=devices,
            steps=steps,
            significance_level=alpha,
        )

        reconciled = verify_mode_aggregate_case(
            trial_rows=trial_rows,
            summary_rows=summary_rows,
            case_identity=case_identity,
            indexed_aggregate_trials=indexed_aggregate_trials,
            indexed_aggregate_summary=indexed_aggregate_summary,
            significance_level=alpha,
        )

        if expected_trial_keys.intersection(
            reconciled["trial_keys"]
        ):

            raise ValueError(
                "Overlapping aggregate trial identities"
            )

        if expected_summary_keys.intersection(
            reconciled["summary_keys"]
        ):

            raise ValueError(
                "Overlapping aggregate summary identities"
            )

        expected_trial_keys.update(
            reconciled["trial_keys"]
        )

        expected_summary_keys.update(
            reconciled["summary_keys"]
        )

        unconditional_rows += verified[
            "unconditional_metric_count"
        ]

        conditional_rows += verified[
            "conditional_metric_count"
        ]

        verified_cases.append(verified)

    _require_equal(
        set(indexed_aggregate_trials),
        expected_trial_keys,
        "complete aggregate trial coverage",
    )

    _require_equal(
        set(indexed_aggregate_summary),
        expected_summary_keys,
        "complete aggregate mode summary coverage",
    )

    _require_equal(
        len(expected_trial_keys),
        expected_trials,
        "verified trial workload",
    )

    _require_equal(
        len(expected_summary_keys),
        expected_summary_rows,
        "verified mode summary workload",
    )

    _require_equal(
        len(verified_cases),
        configurations,
        "verified case workload",
    )

    _require_equal(
        unconditional_rows,
        configurations * len(MODES) * (
            len(MODE_METRICS)
            - len(MODE_CONDITIONAL_FIELDS)
        ),
        "unconditional summary coverage",
    )

    _require_equal(
        conditional_rows,
        configurations * len(MODES)
        * len(MODE_CONDITIONAL_FIELDS),
        "conditional summary coverage",
    )

    _require_equal(
        unconditional_rows + conditional_rows,
        expected_summary_rows,
        "complete aggregation scope coverage",
    )

    reverify_experiment(experiment)

    return {
        "experiment": experiment.experiment,
        "directory": str(experiment.directory),
        "significance_level": alpha,
        "configurations": configurations,
        "trials_per_configuration": trials_per_case,
        "verified_trials": len(expected_trial_keys),
        "metrics_per_mode": len(MODE_METRICS),
        "metrics_per_configuration":
            expected_metrics_per_case,
        "verified_summary_rows":
            len(expected_summary_keys),
        "unconditional_summary_rows":
            unconditional_rows,
        "conditional_summary_rows":
            conditional_rows,
        "verified_case_metadata":
            len(verified_cases),
        "cases": verified_cases,
    }
