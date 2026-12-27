"""Reusable configuration-isolated Monte Carlo sensitivity runner."""

import math
import platform
import re
import sys
import tempfile

from pathlib import Path

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)

from energy_aware_iot_crypto.experiments.monte_carlo import (
    run_trial,
    summarize_fleet_metrics,
    summarize_mode_conditioned,
    write_csv,
    append_trial_csv,
    prepare_output_directory,
    write_json_atomic,
    file_sha256,
    utc_timestamp,
)

from energy_aware_iot_crypto.experiments.trajectory_statistics import (
    TRAJECTORY_METRICS,
    summarize_energy_trajectory_csv,
)


SCENARIO_FIELDS = (
    "case_id",
    "payload_bytes",
    "offered_load",
    "data_loss",
    "ack_loss",
    "initial_energy",
    "energy_sensitivity",
)


def reference_scenario(config):
    """Return the proposed reference experimental conditions."""

    return {
        "payload_bytes": 128,
        "offered_load": 3.0,
        "data_loss": 0.1,
        "ack_loss": 0.1,
        "initial_energy": config.initial_energy,
        "energy_sensitivity": "nominal_cost",
    }


def validate_scenarios(config, scenarios):
    """Validate complete and uniquely identified scenarios."""

    scenarios = [dict(case) for case in scenarios]

    if not scenarios:
        raise ValueError("at least one scenario is required")

    identifiers = set()
    configurations = set()

    multipliers = config.data[
        "energy"
    ]["model"]["sensitivity_multipliers"]

    for case in scenarios:

        if set(case) != set(SCENARIO_FIELDS):

            raise ValueError(
                "invalid scenario fields: {}".format(case)
            )

        case_id = case["case_id"]

        if (
            not isinstance(case_id, str)
            or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}",
                case_id,
            )
        ):

            raise ValueError("invalid case identifier")

        if case_id in identifiers:

            raise ValueError(
                "duplicate case identifier: {}".format(case_id)
            )

        identifiers.add(case_id)

        payload = case["payload_bytes"]

        if (
            isinstance(payload, bool)
            or not isinstance(payload, int)
            or payload not in config.payload_sizes_bytes
        ):

            raise ValueError("invalid configured payload size")

        for field, allowed in (
            ("offered_load", config.offered_load_scenarios),
            ("data_loss", config.packet_loss_probabilities),
            ("ack_loss", config.ack_loss_probabilities),
        ):

            value = case[field]

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value not in allowed
            ):

                raise ValueError(
                    "invalid configured scenario: {}".format(field)
                )

        energy = case["initial_energy"]

        if (
            isinstance(energy, bool)
            or not isinstance(energy, (int, float))
            or not math.isfinite(energy)
            or not 0.0 <= energy <= 1.0
        ):

            raise ValueError("invalid initial normalized energy")

        sensitivity = case["energy_sensitivity"]

        if (
            not isinstance(sensitivity, str)
            or sensitivity not in multipliers
        ):

            raise ValueError("invalid energy-cost sensitivity")

        signature = tuple(
            case[field]
            for field in SCENARIO_FIELDS
            if field != "case_id"
        )

        if signature in configurations:

            raise ValueError(
                "duplicate experimental configuration"
            )

        configurations.add(signature)

    return scenarios


def validate_execution_dimensions(config, trials, steps):
    """Resolve and validate trial and time-step counts."""

    if trials is None:
        trials = config.monte_carlo_trials

    if steps is None:
        steps = config.time_steps

    if (
        isinstance(trials, bool)
        or not isinstance(trials, int)
        or not 1 <= trials <= config.monte_carlo_trials
    ):

        raise ValueError("invalid Monte Carlo trial count")

    if (
        isinstance(steps, bool)
        or not isinstance(steps, int)
        or not 1 <= steps <= config.time_steps
    ):

        raise ValueError("invalid simulation step count")

    seeds = [
        config.seed_for_trial(index)
        for index in range(trials)
    ]

    if len(set(seeds)) != trials:

        raise ValueError("duplicate trial seeds")

    return trials, steps, seeds


def collect_source_fingerprints(project_root):
    """Record source, configuration and driver fingerprints."""

    project_root = Path(project_root)

    fingerprints = {}

    for directory in (
        project_root / "src",
        project_root / "config",
        project_root / "configs",
        project_root / "scripts",
    ):

        if not directory.is_dir():
            continue

        for file in sorted(directory.rglob("*")):

            if (
                file.is_file()
                and "__pycache__" not in file.parts
                and file.suffix in (
                    ".py",
                    ".yaml",
                    ".yml",
                    ".json",
                    ".toml",
                )
            ):

                fingerprints[
                    str(file.relative_to(project_root))
                ] = file_sha256(file)

    return fingerprints


def scenario_metadata(config, case):
    """Translate scenario inputs into explicit reporting fields."""

    multiplier = config.data[
        "energy"
    ]["model"]["sensitivity_multipliers"][
        case["energy_sensitivity"]
    ]

    return {
        "case_id": case["case_id"],
        "payload_bytes": case["payload_bytes"],
        "offered_load_packets_per_second_per_device": (
            case["offered_load"]
        ),
        "data_loss_probability": case["data_loss"],
        "ack_loss_probability": case["ack_loss"],
        "initial_normalized_energy": case["initial_energy"],
        "energy_sensitivity": case["energy_sensitivity"],
        "energy_cost_multiplier": multiplier,
    }


def validate_trial_identity(
    row,
    config,
    case,
    seed,
    steps,
):
    """Prevent results from being assigned to an incorrect case."""

    expected = scenario_metadata(config, case)

    expected.pop("case_id")

    expected.update({
        "seed": seed,
        "devices": config.number_of_devices,
        "time_steps": steps,
    })

    for field, value in expected.items():

        if field not in row or row[field] != value:

            raise RuntimeError(
                "trial identity mismatch: {}".format(field)
            )



def _export_energy_trajectory(
    *,
    records,
    trial_row,
    seed,
    steps,
    time_step_seconds,
    output_path,
):
    """Validate and export one complete fleet energy trajectory."""
    import math

    if len(records) != steps + 1:
        raise ValueError("Incomplete energy trajectory")

    expected_fields = (
        "seed",
        "step",
        "time_seconds",
        "total_residual_energy",
        "mean_residual_energy",
        "residual_energy_percentage",
        "cumulative_normalized_energy_cost",
        "actual_normalized_energy_deduction",
    )

    initial_total = float(
        trial_row["initial_total_normalized_energy"]
    )

    devices = int(trial_row["devices"])

    if devices <= 0:
        raise ValueError("Invalid device count")

    def close(left, right):
        return math.isclose(
            float(left),
            float(right),
            rel_tol=1e-9,
            abs_tol=1e-10,
        )

    previous_residual = initial_total
    previous_cost = 0.0
    previous_deduction = 0.0

    for expected_step, record in enumerate(records):

        if tuple(record) != expected_fields:
            raise ValueError("Invalid trajectory schema")

        if record["seed"] != seed:
            raise ValueError("Trajectory seed mismatch")

        if record["step"] != expected_step:
            raise ValueError("Nonconsecutive trajectory steps")

        if not close(
            record["time_seconds"],
            expected_step * time_step_seconds,
        ):
            raise ValueError("Trajectory time mismatch")

        residual = record["total_residual_energy"]
        mean_energy = record["mean_residual_energy"]
        cost = record["cumulative_normalized_energy_cost"]
        deduction = record["actual_normalized_energy_deduction"]
        percentage = record["residual_energy_percentage"]

        for value in (
            residual, mean_energy, cost, deduction
        ):
            if not math.isfinite(value) or value < 0.0:
                raise ValueError("Invalid trajectory energy")

        if residual > previous_residual + 1e-10:
            raise ValueError("Residual energy increased")

        if cost + 1e-10 < previous_cost:
            raise ValueError("Cumulative cost decreased")

        if deduction + 1e-10 < previous_deduction:
            raise ValueError("Energy deduction decreased")

        if not close(mean_energy, residual / devices):
            raise ValueError("Incorrect mean residual energy")

        if not close(
            deduction,
            max(0.0, initial_total - residual),
        ):
            raise ValueError("Incorrect energy deduction")

        if deduction > cost + 1e-10:
            raise ValueError("Deduction exceeds modeled cost")

        if initial_total > 0.0:
            if percentage is None or not close(
                percentage,
                100.0 * residual / initial_total,
            ):
                raise ValueError("Incorrect residual percentage")
        elif percentage is not None:
            raise ValueError(
                "Zero initial energy percentage must be undefined"
            )

        previous_residual = residual
        previous_cost = cost
        previous_deduction = deduction

    first = records[0]
    last = records[-1]

    if not close(
        first["total_residual_energy"],
        initial_total,
    ):
        raise ValueError("Initial energy mismatch")

    if not close(
        first["cumulative_normalized_energy_cost"], 0.0
    ):
        raise ValueError("Nonzero initial runtime cost")

    if not close(
        last["total_residual_energy"],
        trial_row["final_total_normalized_energy"],
    ):
        raise ValueError("Final residual energy mismatch")

    if not close(
        last["cumulative_normalized_energy_cost"],
        trial_row["normalized_energy_cost"],
    ):
        raise ValueError("Final cumulative cost mismatch")

    if not close(
        last["actual_normalized_energy_deduction"],
        trial_row["actual_normalized_energy_deduction"],
    ):
        raise ValueError("Final energy deduction mismatch")

    # Export only after validating the complete trajectory.
    for record in records:
        append_trial_csv(output_path, record)


def execute_sensitivity(
    *,
    config,
    experiment_name,
    scenarios,
    default_root,
    output_dir=None,
    trials=None,
    steps=None,
    record_energy_trajectory=False,
):
    """Execute validated scenarios using independent trial stores."""

    if (
        not isinstance(experiment_name, str)
        or not experiment_name.strip()
    ):

        raise ValueError("experiment name is required")

    scenarios = validate_scenarios(config, scenarios)

    trials, steps, seeds = validate_execution_dimensions(
        config,
        trials,
        steps,
    )

    project_root = Path(__file__).resolve().parents[3]

    config_path = Path(config.path).resolve()

    config_hash = file_sha256(config_path)

    fingerprints = collect_source_fingerprints(
        project_root
    )

    # Keep new sensitivity outputs within their dedicated root.
    allowed_root = (
        project_root / default_root
    ).resolve()

    results_root = (
        project_root / "results" / "monte_carlo"
    ).resolve()

    if results_root not in allowed_root.parents:

        raise ValueError(
            "sensitivity root must be inside results/monte_carlo"
        )

    if output_dir is not None:

        requested = Path(output_dir).resolve()

        if allowed_root not in requested.parents:

            raise ValueError(
                "output directory must be inside {}".format(
                    allowed_root
                )
            )

    output = prepare_output_directory(
        requested_path=output_dir,
        default_root=str(allowed_root),
    )

    total_trials = len(scenarios) * trials

    created = utc_timestamp()

    metadata_path = output / "sweep_metadata.json"
    status_path = output / "execution_status.json"

    all_trials_path = (
        output / "sweep_trial_results.csv"
    )

    fleet_summary_path = (
        output / "sweep_summary.csv"
    )

    mode_summary_path = (
        output / "sweep_mode_summary.csv"
    )

    trajectory_summary_path = (
        output / "sweep_energy_trajectory_summary.csv"
    )

    metadata = {
        "schema_version": 1,
        "experiment": experiment_name,
        "created_utc": created,
        "output_directory": str(output),
        "configurations": len(scenarios),
        "scenarios": scenarios,
        "devices": config.number_of_devices,
        "trials_per_configuration": trials,
        "requested_total_trials": total_trials,
        "steps_per_trial": steps,
        "time_step_seconds": config.time_step_seconds,
        "controller_interval_steps": (
            config.controller_interval_steps
        ),
        "trial_seeds": seeds,
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
        "seed_policy": (
            "Same seed schedule reused across configurations"
        ),
        "counter_store_policy": (
            "Fresh temporary SQLite database per trial"
        ),
        "significance_level": config.significance_level,
        "confidence_level": (
            1.0 - config.significance_level
        ),
        "confidence_interval_method": (
            "Two-sided Student t interval for trial-level means"
        ),
        "standard_deviation_method": "sample",
        "energy_units": "normalized",
        "mode_attribution": (
            "Effective mode at beginning of device-step"
        ),
        "recovery_probability_definition": {
            "metric": "recovery_success_probability",
            "numerator": (
                "Successful authenticated bounded receiver "
                "recovery commits, including single-epoch recovery"
            ),
            "denominator": (
                "Initiated synchronization recovery "
                "authentication attempts"
            ),
            "formula": "recovery_successes / recovery_attempts",
            "count_fields": [
                "recovery_attempts",
                "recovery_successes",
                "recovery_failures",
            ],
            "conservation_rule": (
                "recovery_attempts = "
                "recovery_successes + recovery_failures"
            ),
            "failure_definition": (
                "Initiated recovery attempt without "
                "successful bounded receiver recovery"
            ),
            "partial_rekey_policy": (
                "Partial rekey events are accounted separately "
                "and are not bounded recovery successes"
            ),
            "acknowledgement_policy": (
                "Receiver recovery success does not require "
                "subsequent ACK delivery"
            ),
            "excluded_events": [
                "Data lost before receiver recovery initiation",
                "Recovery deferred before authentication",
                "Same-epoch packet processing",
                "ACK-only recovery",
            ],
            "undefined_when": "recovery_attempts == 0",
            "undefined_value": None,
            "aggregation_scope": (
                "conditional_on_recovery_attempt"
            ),
            "aggregation_method": (
                "Arithmetic mean of valid trial-level "
                "recovery success probabilities"
            ),
            "trial_weighting": "equal",
            "zero_attempt_trial_policy": (
                "Exclude from probability aggregation; "
                "retain in unconditional count aggregation"
            ),
            "confidence_interval_method": (
                "Two-sided Student t interval using "
                "valid trial count and configured significance level"
            ),
            "confidence_interval_clipping": False,
            "single_valid_trial_policy": (
                "Report mean; sample deviation, standard error "
                "and confidence interval remain undefined"
            ),
            "no_valid_trials_policy": (
                "All probability statistics remain undefined"
            ),
            "mode_attribution": (
                "Effective operating mode at beginning "
                "of device-step"
            ),
            "mode_reporting": (
                "Recovery counts and event rates per device-step; "
                "not mode-specific recovery success probabilities"
            ),
        },
        "undefined_rate_policy": (
            "Null; excluded from conditional aggregation"
        ),
        "configuration_path": str(config_path),
        "configuration_sha256": config_hash,
        "configuration": config.data,
        "source_file_sha256": fingerprints,
        "python_version": sys.version,
        "python_executable": sys.executable,
        "platform": platform.platform(),
    }

    if not isinstance(record_energy_trajectory, bool):
        raise TypeError("record_energy_trajectory must be Boolean")

    trajectory_records_per_trial = (
        steps + 1 if record_energy_trajectory else 0
    )

    trajectory_summary_records_per_case = (
        (steps + 1) * len(TRAJECTORY_METRICS)
        if record_energy_trajectory else 0
    )

    requested_trajectory_records = (
        len(scenarios)
        * len(seeds)
        * trajectory_records_per_trial
    )

    requested_trajectory_summary_records = (
        len(scenarios)
        * trajectory_summary_records_per_case
    )

    metadata.update({
        "record_energy_trajectory": record_energy_trajectory,
        "trajectory_records_per_trial": trajectory_records_per_trial,
        "trajectory_summary_records_per_case":
            trajectory_summary_records_per_case,
        "requested_trajectory_records":
            requested_trajectory_records,
        "requested_trajectory_summary_records":
            requested_trajectory_summary_records,
        "trajectory_metrics": (
            list(TRAJECTORY_METRICS)
            if record_energy_trajectory else []
        ),
        "trajectory_aggregation_method":
            "equal trial weighting at each simulation step"
            if record_energy_trajectory else None,
        "trajectory_confidence_interval_scope":
            "pointwise Student t confidence intervals"
            if record_energy_trajectory else None,
    })

    write_json_atomic(metadata_path, metadata)

    status = {
        "state": "running",
        "created_utc": created,
        "updated_utc": created,
        "requested_trials": total_trials,
        "completed_trials": 0,
        "requested_configurations": len(scenarios),
        "completed_configurations": 0,
        "current_case": None,
        "last_completed_seed": None,
        "error": None,
    }

    status.update({
        "record_energy_trajectory": record_energy_trajectory,
        "trajectory_records_per_trial":
            trajectory_records_per_trial,
        "requested_trajectory_records":
            requested_trajectory_records,
        "completed_trajectory_records": 0,
        "requested_trajectory_summary_records":
            requested_trajectory_summary_records,
        "completed_trajectory_summary_records": 0,
    })

    write_json_atomic(status_path, status)

    fleet_summaries = []
    mode_summaries = []
    trajectory_summaries = []

    print("Experiment:", experiment_name, flush=True)
    print("Output directory:", output, flush=True)
    print("Planned trials:", total_trials, flush=True)

    try:

        for case_index, case in enumerate(
            scenarios,
            start=1,
        ):

            case_id = case["case_id"]

            case_dir = output / case_id

            case_dir.mkdir(exist_ok=False)

            case_trial_path = (
                case_dir / "trial_results.csv"
            )

            case_fleet_path = (
                case_dir / "fleet_summary.csv"
            )

            case_mode_path = (
                case_dir / "mode_summary.csv"
            )

            case_metadata = scenario_metadata(
                config,
                case,
            )

            write_json_atomic(
                case_dir / "case_metadata.json",
                case_metadata,
            )

            status["current_case"] = case_id
            status["last_completed_seed"] = None
            status["updated_utc"] = utc_timestamp()

            write_json_atomic(status_path, status)

            rows = []

            print(
                "\nCase {}/{}: {}".format(
                    case_index,
                    len(scenarios),
                    case_id,
                ),
                flush=True,
            )

            for trial_index, seed in enumerate(
                seeds,
                start=1,
            ):

                print(
                    "  Trial {}/{} | seed={}".format(
                        trial_index,
                        trials,
                        seed,
                    ),
                    flush=True,
                )

                with tempfile.TemporaryDirectory(
                    prefix="iot-sensitivity-trial-"
                ) as state_dir:

                    database = (
                        Path(state_dir)
                        / "bootstrap_counters.sqlite3"
                    )

                    counter_store = CheckpointVersionStore(
                        str(database)
                    )

                    trajectory_records = []
                    row = run_trial(
                        config=config,
                        seed=seed,
                        payload_bytes=case["payload_bytes"],
                        offered_load=case["offered_load"],
                        data_loss=case["data_loss"],
                        ack_loss=case["ack_loss"],
                        time_steps=steps,
                        initial_energy=case["initial_energy"],
                        counter_store=counter_store,
                        energy_sensitivity=(
                            case["energy_sensitivity"]
                        ),
                        trajectory_sink=(
                            trajectory_records.append
                            if record_energy_trajectory
                            else None
                        ),
                    )

                validate_trial_identity(
                    row,
                    config,
                    case,
                    seed,
                    steps,
                )

                if record_energy_trajectory:
                    _export_energy_trajectory(
                        records=trajectory_records,
                        trial_row=row,
                        seed=seed,
                        steps=steps,
                        time_step_seconds=config.time_step_seconds,
                        output_path=case_dir / "energy_trajectory.csv",
                    )

                    status["completed_trajectory_records"] += len(
                        trajectory_records
                    )

                    if (
                        status["completed_trajectory_records"]
                        > status["requested_trajectory_records"]
                    ):
                        raise RuntimeError(
                            "Trajectory record count exceeds requested workload"
                        )

                append_trial_csv(
                    case_trial_path,
                    row,
                )

                append_trial_csv(
                    all_trials_path,
                    {
                        "case_id": case_id,
                        **row,
                    },
                )

                rows.append(row)

                status["completed_trials"] += 1
                status["last_completed_seed"] = seed
                status["updated_utc"] = utc_timestamp()

                write_json_atomic(status_path, status)

                print(
                    "  Persisted {}/{} total trials".format(
                        status["completed_trials"],
                        total_trials,
                    ),
                    flush=True,
                )

            # Aggregate only trials from the current configuration.
            fleet_rows = summarize_fleet_metrics(
                rows,
                significance_level=config.significance_level,
            )

            mode_rows = summarize_mode_conditioned(
                rows,
                significance_level=config.significance_level,
            )

            write_csv(case_fleet_path, fleet_rows)
            write_csv(case_mode_path, mode_rows)

            if record_energy_trajectory:

                trajectory_rows = summarize_energy_trajectory_csv(
                    case_dir / "energy_trajectory.csv",
                    expected_seeds=seeds,
                    steps=steps,
                    time_step_seconds=config.time_step_seconds,
                    devices=config.number_of_devices,
                    initial_energy=case["initial_energy"],
                    significance_level=config.significance_level,
                )

                expected_summary_records = (
                    (steps + 1) * len(TRAJECTORY_METRICS)
                )

                if len(trajectory_rows) != expected_summary_records:
                    raise RuntimeError(
                        "Incomplete case trajectory summary"
                    )

                write_csv(
                    case_dir / "energy_trajectory_summary.csv",
                    trajectory_rows,
                )

                trajectory_summaries.extend(
                    {
                        **case_metadata,
                        **trajectory_row,
                    }
                    for trajectory_row in trajectory_rows
                )

                write_csv(
                    trajectory_summary_path,
                    trajectory_summaries,
                )

                status["completed_trajectory_summary_records"] = len(
                    trajectory_summaries
                )

                if (
                    status["completed_trajectory_summary_records"]
                    > status["requested_trajectory_summary_records"]
                ):
                    raise RuntimeError(
                        "Trajectory summary count exceeds requested workload"
                    )

            fleet_summaries.extend(
                {
                    **case_metadata,
                    **row,
                }
                for row in fleet_rows
            )

            mode_summaries.extend(
                {
                    **case_metadata,
                    **row,
                }
                for row in mode_rows
            )

            write_csv(
                fleet_summary_path,
                fleet_summaries,
            )

            write_csv(
                mode_summary_path,
                mode_summaries,
            )

            status["completed_configurations"] += 1
            status["updated_utc"] = utc_timestamp()

            write_json_atomic(status_path, status)

        if status["completed_trials"] != total_trials:

            raise RuntimeError("incomplete trial execution")

        if (
            status["completed_configurations"]
            != len(scenarios)
        ):

            raise RuntimeError("incomplete scenario execution")

        if record_energy_trajectory:

            expected_total_summary_records = (
                len(scenarios)
                * (steps + 1)
                * len(TRAJECTORY_METRICS)
            )

            if (
                len(trajectory_summaries)
                != expected_total_summary_records
            ):
                raise RuntimeError(
                    "Incomplete sweep trajectory summary"
                )

            if not trajectory_summary_path.is_file():
                raise RuntimeError(
                    "Missing sweep trajectory summary"
                )


        if (
            status["completed_trajectory_records"]
            != status["requested_trajectory_records"]
        ):
            raise RuntimeError(
                "Incomplete trajectory record accounting"
            )

        if (
            status["completed_trajectory_summary_records"]
            != status["requested_trajectory_summary_records"]
        ):
            raise RuntimeError(
                "Incomplete trajectory summary accounting"
            )
        if file_sha256(config_path) != config_hash:

            raise RuntimeError(
                "configuration changed during experiment"
            )

        if collect_source_fingerprints(
            project_root
        ) != fingerprints:

            raise RuntimeError(
                "source or driver files changed during experiment"
            )

        status["state"] = "completed"
        status["current_case"] = None
        status["updated_utc"] = utc_timestamp()
        status["finished_utc"] = status["updated_utc"]

        status["output_sha256"] = {
            str(file.relative_to(output)): file_sha256(file)
            for file in sorted(output.rglob("*"))
            if file.is_file() and file != status_path
        }

        write_json_atomic(status_path, status)

    except BaseException as exc:

        status["state"] = (
            "interrupted"
            if isinstance(exc, KeyboardInterrupt)
            else "failed"
        )

        status["updated_utc"] = utc_timestamp()

        status["error"] = {
            "type": type(exc).__name__,
            "message": str(exc),
        }

        write_json_atomic(status_path, status)

        raise

    print("\nSENSITIVITY EXPERIMENT COMPLETED")
    print("Configurations:", len(scenarios))
    print("Completed trials:", status["completed_trials"])
    print("Trial results:", all_trials_path)
    print("Fleet summary:", fleet_summary_path)
    print("Mode summary:", mode_summary_path)

    if record_energy_trajectory:
        print(
            "Energy trajectory summary:",
            trajectory_summary_path,
        )
    print("Metadata:", metadata_path)
    print("Execution status:", status_path)

    return output
