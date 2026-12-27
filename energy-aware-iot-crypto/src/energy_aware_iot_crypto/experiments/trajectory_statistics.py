"""Time-wise Monte Carlo aggregation for proposed-model energy trajectories."""

import csv
import math
from pathlib import Path

from energy_aware_iot_crypto.experiments.monte_carlo import (
    summarize,
)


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


def _close(left, right):
    return math.isclose(
        left,
        right,
        rel_tol=1e-9,
        abs_tol=1e-10,
    )


def _finite_nonnegative(value, name):
    if isinstance(value, bool):
        raise ValueError("Boolean value for " + name)

    try:
        value = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid numeric value for " + name) from exc

    if not math.isfinite(value) or value < 0.0:
        raise ValueError("Invalid nonnegative value for " + name)

    return value


def _parse_integer(value, name):
    if isinstance(value, bool):
        raise ValueError("Boolean value for " + name)

    if isinstance(value, int):
        return value

    if not isinstance(value, str):
        raise ValueError("Invalid integer for " + name)

    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError("Invalid integer for " + name) from exc

    if str(parsed) != value.strip():
        raise ValueError("Noncanonical integer for " + name)

    return parsed


def _validate_dimensions(
    *,
    expected_seeds,
    steps,
    time_step_seconds,
    devices,
    initial_energy,
    significance_level,
):
    seeds = tuple(expected_seeds)

    if not seeds:
        raise ValueError("Expected seed schedule is empty")

    if any(
        isinstance(seed, bool)
        or not isinstance(seed, int)
        or seed < 0
        for seed in seeds
    ):
        raise ValueError("Invalid expected seed schedule")

    if len(set(seeds)) != len(seeds):
        raise ValueError("Duplicate expected seeds")

    if (
        isinstance(steps, bool)
        or not isinstance(steps, int)
        or steps <= 0
    ):
        raise ValueError("Invalid trajectory horizon")

    if (
        isinstance(devices, bool)
        or not isinstance(devices, int)
        or devices <= 0
    ):
        raise ValueError("Invalid device count")

    time_step_seconds = _finite_nonnegative(
        time_step_seconds,
        "time_step_seconds",
    )

    if time_step_seconds <= 0.0:
        raise ValueError("Time step must be positive")

    initial_energy = _finite_nonnegative(
        initial_energy,
        "initial_energy",
    )

    if initial_energy > 1.0:
        raise ValueError("Initial normalized energy exceeds one")

    significance_level = _finite_nonnegative(
        significance_level,
        "significance_level",
    )

    if not 0.0 < significance_level < 1.0:
        raise ValueError("Invalid significance level")

    return (
        seeds,
        time_step_seconds,
        initial_energy,
        significance_level,
    )


def summarize_energy_trajectories(
    records,
    *,
    expected_seeds,
    steps,
    time_step_seconds,
    devices,
    initial_energy,
    significance_level=0.01,
):
    """Aggregate complete seed-by-time trajectories without pooling steps."""

    (
        seeds,
        time_step_seconds,
        initial_energy,
        significance_level,
    ) = _validate_dimensions(
        expected_seeds=expected_seeds,
        steps=steps,
        time_step_seconds=time_step_seconds,
        devices=devices,
        initial_energy=initial_energy,
        significance_level=significance_level,
    )

    expected_seed_set = set(seeds)

    initial_total = devices * initial_energy

    indexed = {}

    for raw in records:

        if tuple(raw) != TRAJECTORY_FIELDS:
            raise ValueError("Unexpected trajectory record schema")

        seed = _parse_integer(raw["seed"], "seed")
        step = _parse_integer(raw["step"], "step")

        if seed not in expected_seed_set:
            raise ValueError("Unexpected trajectory seed")

        if not 0 <= step <= steps:
            raise ValueError("Trajectory step outside horizon")

        identity = (seed, step)

        if identity in indexed:
            raise ValueError("Duplicate seed-step observation")

        time_seconds = _finite_nonnegative(
            raw["time_seconds"],
            "time_seconds",
        )

        if not _close(
            time_seconds,
            step * time_step_seconds,
        ):
            raise ValueError("Incorrect trajectory time")

        row = {
            "seed": seed,
            "step": step,
            "time_seconds": time_seconds,
        }

        for metric in TRAJECTORY_METRICS:

            value = raw[metric]

            if metric == "residual_energy_percentage":

                if initial_total == 0.0:

                    if value not in (None, ""):
                        raise ValueError(
                            "Percentage must be undefined "
                            "for zero initial energy"
                        )

                    row[metric] = None
                    continue

            row[metric] = _finite_nonnegative(
                value,
                metric,
            )

        residual = row["total_residual_energy"]
        mean_energy = row["mean_residual_energy"]
        percentage = row["residual_energy_percentage"]
        cost = row["cumulative_normalized_energy_cost"]
        deduction = row["actual_normalized_energy_deduction"]

        if residual > initial_total + 1e-10:
            raise ValueError("Residual energy exceeds initial energy")

        if not _close(mean_energy, residual / devices):
            raise ValueError("Incorrect mean residual energy")

        if not _close(
            deduction,
            max(0.0, initial_total - residual),
        ):
            raise ValueError("Incorrect actual energy deduction")

        if deduction > cost + 1e-10:
            raise ValueError("Energy deduction exceeds modeled cost")

        if initial_total > 0.0:

            if not _close(
                percentage,
                100.0 * residual / initial_total,
            ):
                raise ValueError("Incorrect residual energy percentage")

        indexed[identity] = row

    expected_count = len(seeds) * (steps + 1)

    if len(indexed) != expected_count:
        raise ValueError("Incomplete seed-by-time trajectory design")

    # Validate each complete trial independently.
    for seed in seeds:

        previous_residual = initial_total
        previous_cost = 0.0
        previous_deduction = 0.0

        for step in range(steps + 1):

            if (seed, step) not in indexed:
                raise ValueError("Missing seed-step observation")

            row = indexed[(seed, step)]

            residual = row["total_residual_energy"]
            cost = row["cumulative_normalized_energy_cost"]
            deduction = row["actual_normalized_energy_deduction"]

            if step == 0:

                if not _close(residual, initial_total):
                    raise ValueError("Incorrect initial residual energy")

                if not _close(cost, 0.0):
                    raise ValueError("Nonzero initial runtime cost")

                if not _close(deduction, 0.0):
                    raise ValueError("Nonzero initial energy deduction")

            if residual > previous_residual + 1e-10:
                raise ValueError("Residual energy increased")

            if cost + 1e-10 < previous_cost:
                raise ValueError("Cumulative cost decreased")

            if deduction + 1e-10 < previous_deduction:
                raise ValueError("Actual energy deduction decreased")

            previous_residual = residual
            previous_cost = cost
            previous_deduction = deduction

    confidence_label = format(
        100.0 * (1.0 - significance_level),
        ".12g",
    ).replace(".", "_")

    lower_name = "ci_{}_lower".format(confidence_label)
    upper_name = "ci_{}_upper".format(confidence_label)

    output = []

    # Aggregate across trials at the same time point.
    for step in range(steps + 1):

        time_rows = [
            indexed[(seed, step)]
            for seed in seeds
        ]

        for metric in TRAJECTORY_METRICS:

            valid_rows = [
                row for row in time_rows
                if row[metric] is not None
            ]

            if valid_rows:

                stats = summarize(
                    valid_rows,
                    (metric,),
                    significance_level=significance_level,
                )[metric]

            else:

                stats = {
                    "mean": None,
                    "standard_deviation": None,
                    "standard_error": None,
                    lower_name: None,
                    upper_name: None,
                }

            output.append({
                "step": step,
                "time_seconds": step * time_step_seconds,
                "metric": metric,
                "total_trials": len(seeds),
                "valid_trials": len(valid_rows),
                "excluded_trials": len(seeds) - len(valid_rows),
                "significance_level": significance_level,
                "confidence_level": 1.0 - significance_level,
                **stats,
            })

    if len(output) != (steps + 1) * len(TRAJECTORY_METRICS):
        raise RuntimeError("Incomplete trajectory statistical output")

    return output


def summarize_energy_trajectory_csv(
    path,
    *,
    expected_seeds,
    steps,
    time_step_seconds,
    devices,
    initial_energy,
    significance_level=0.01,
):
    """Read a trajectory CSV and aggregate its complete trial design."""

    path = Path(path)

    with path.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as handle:

        reader = csv.DictReader(handle)

        if tuple(reader.fieldnames or ()) != TRAJECTORY_FIELDS:
            raise ValueError("Unexpected trajectory CSV header")

        return summarize_energy_trajectories(
            reader,
            expected_seeds=expected_seeds,
            steps=steps,
            time_step_seconds=time_step_seconds,
            devices=devices,
            initial_energy=initial_energy,
            significance_level=significance_level,
        )
