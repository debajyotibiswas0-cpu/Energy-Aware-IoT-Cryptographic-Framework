"""Controlled recovery-energy versus epoch-gap experiment."""

import argparse
import json
import sys

from dataclasses import asdict
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

SRC_ROOT = PROJECT_ROOT / "src"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)

from energy_aware_iot_crypto.experiments.sensitivity_runner import (
    validate_execution_dimensions,
)

from energy_aware_iot_crypto.experiments.recovery_energy import (
    EXPERIMENT_NAME,
    DEFAULT_OUTPUT_ROOT,
    RECOVERY_DEVICE_ID,
    RECOVERY_OBSERVATION_STEP,
    RECOVERY_PRIMARY_METRIC,
    COMPLETE_RECOVERY_TRIAL_FIELDS,
    RECOVERY_SUMMARY_METRICS,
    CONTROLLED_INITIAL_QUEUE_PACKETS,
    build_recovery_scenarios,
    validate_recovery_scenarios,
    execute_recovery_energy_experiment,
)


def validate_requested_output_directory(output_dir):

    if output_dir is None:
        return None

    results_root = (
        PROJECT_ROOT / "results/monte_carlo"
    ).resolve()

    allowed_root = (
        PROJECT_ROOT / DEFAULT_OUTPUT_ROOT
    ).resolve()

    if allowed_root != results_root / "recovery_energy":
        raise ValueError("Unexpected recovery output root")

    requested = Path(output_dir).resolve()

    if allowed_root not in requested.parents:
        raise ValueError(
            "Output directory must be inside {}".format(
                allowed_root
            )
        )

    if requested.exists() or requested.is_symlink():
        raise FileExistsError(
            "Output directory already exists: {}".format(
                requested
            )
        )

    return requested


def build_experiment_plan(
    *,
    config,
    trials=None,
    output_dir=None,
):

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

    requested = validate_requested_output_directory(
        output_dir
    )

    if len(scenarios) != 30:
        raise RuntimeError(
            "Incomplete recovery scenario design"
        )

    if steps != 1:
        raise RuntimeError(
            "Exactly one observation step is required"
        )

    bounded_cases = sum(
        scenario.expected_mechanism == "bounded_recovery"
        for scenario in scenarios
    )

    partial_rekey_cases = sum(
        scenario.expected_mechanism == "partial_rekey"
        for scenario in scenarios
    )

    if bounded_cases + partial_rekey_cases != len(scenarios):
        raise RuntimeError(
            "Unrecognized recovery mechanism"
        )

    return {
        "experiment": EXPERIMENT_NAME,
        "configurations": len(scenarios),
        "operating_modes": sorted({
            scenario.operating_mode
            for scenario in scenarios
        }),
        "epoch_gaps": sorted({
            scenario.epoch_gap
            for scenario in scenarios
        }),
        "recovery_depths": {
            scenario.operating_mode:
                scenario.maximum_recovery_depth
            for scenario in scenarios
        },
        "bounded_recovery_configurations": bounded_cases,
        "partial_rekey_configurations": partial_rekey_cases,
        "trials_per_configuration": trials,
        "devices_per_trial": 1,
        "device_id": RECOVERY_DEVICE_ID,
        "observation_steps_per_trial": steps,
        "initial_queue_packets": (
            CONTROLLED_INITIAL_QUEUE_PACKETS
        ),
        "total_trials": len(scenarios) * trials,
        "total_controlled_observations": (
            len(scenarios) * trials * steps
        ),
        "bounded_recovery_trials": bounded_cases * trials,
        "partial_rekey_trials": partial_rekey_cases * trials,
        "trial_seeds": list(seeds),
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
        "significance_level": config.significance_level,
        "confidence_level": (
            1.0 - config.significance_level
        ),
        "confidence_interval_method": (
            "Two-sided Student t interval"
        ),
        "primary_metric": RECOVERY_PRIMARY_METRIC,
        "energy_units": "fraction_of_reference_energy",
        "preparation_energy_included": False,
        "comparative_baselines_included": False,
        "trial_record_fields": len(
            COMPLETE_RECOVERY_TRIAL_FIELDS
        ),
        "statistical_metrics_per_configuration": len(
            RECOVERY_SUMMARY_METRICS
        ),
        "expected_summary_rows": (
            len(scenarios)
            * len(RECOVERY_SUMMARY_METRICS)
        ),
        "expected_primary_metric_rows": len(scenarios),
        "expected_output_files": 5 + 3 * len(scenarios),
        "expected_output_sha256_entries": (
            4 + 3 * len(scenarios)
        ),
        "default_output_root": str(
            PROJECT_ROOT / DEFAULT_OUTPUT_ROOT
        ),
        "requested_output_directory": (
            str(requested)
            if requested is not None
            else None
        ),
        "scenarios": [
            asdict(scenario)
            for scenario in scenarios
        ],
    }


def main(argv=None):

    parser = argparse.ArgumentParser(
        description=(
            "Controlled recovery-energy experiment "
            "across operating modes and epoch gaps"
        )
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help=(
            "Trials per configuration; "
            "default: configured Monte Carlo trial count"
        ),
    )

    parser.add_argument(
        "--output-dir",
        default=None,
        help=(
            "New output directory inside "
            + DEFAULT_OUTPUT_ROOT
        ),
    )

    execution = parser.add_mutually_exclusive_group()

    execution.add_argument(
        "--plan-only",
        action="store_true",
        help="Display the experiment plan without execution",
    )

    execution.add_argument(
        "--execute",
        action="store_true",
        help="Explicitly execute the controlled experiment",
    )

    args = parser.parse_args(argv)

    config = SimulationConfiguration()

    try:

        plan = build_experiment_plan(
            config=config,
            trials=args.trials,
            output_dir=args.output_dir,
        )

    except (TypeError, ValueError, FileExistsError) as exc:

        parser.error(str(exc))

    plan["execution_requested"] = args.execute

    print(
        json.dumps(
            plan,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        ),
        flush=True,
    )

    if not args.execute:

        print(
            "PLAN ONLY: no experiment executed.",
            flush=True,
        )

        return 0

    output = execute_recovery_energy_experiment(
        config=config,
        trials=plan["trials_per_configuration"],
        output_dir=plan["requested_output_directory"],
    )

    print(
        "Completed recovery-energy experiment:",
        output,
        flush=True,
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
