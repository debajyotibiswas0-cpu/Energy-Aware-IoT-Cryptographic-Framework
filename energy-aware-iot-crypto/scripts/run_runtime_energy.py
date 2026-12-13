"""Proposed-model runtime residual-energy experiment.

Collect the complete fleet energy trajectory using the
existing adaptive simulation engine and common Monte Carlo
sensitivity runner.

The default invocation produces a plan only.
Experimental execution requires explicit --execute.
"""

import argparse
import json

from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)

from energy_aware_iot_crypto.experiments.sensitivity_runner import (
    reference_scenario,
    validate_scenarios,
    validate_execution_dimensions,
    execute_sensitivity,
)

from energy_aware_iot_crypto.experiments.trajectory_statistics import (
    TRAJECTORY_FIELDS,
    TRAJECTORY_METRICS,
)


EXPERIMENT_NAME = "runtime_energy_trajectory"

DEFAULT_OUTPUT_ROOT = (
    "results/monte_carlo/runtime_energy"
)

PRIMARY_METRIC = "residual_energy_percentage"


def build_runtime_energy_scenarios(config):
    """Construct one proposed-model reference configuration."""

    case = dict(reference_scenario(config))

    case["case_id"] = "proposed_runtime_energy"

    scenarios = validate_scenarios(
        config,
        [case],
    )

    if len(scenarios) != 1:
        raise RuntimeError(
            "Exactly one runtime energy scenario is required"
        )

    if scenarios[0]["initial_energy"] <= 0.0:
        raise ValueError(
            "Positive initial energy is required"
        )

    return scenarios


def build_experiment_plan(
    config,
    scenarios,
    trials=None,
    steps=None,
):
    """Describe the workload without running simulations."""

    scenarios = validate_scenarios(
        config,
        scenarios,
    )

    expected_scenarios = build_runtime_energy_scenarios(
        config
    )

    if scenarios != expected_scenarios:
        raise ValueError(
            "Runtime energy experiment must use "
            "the proposed reference configuration"
        )

    trials, steps, seeds = validate_execution_dimensions(
        config,
        trials,
        steps,
    )

    configurations = len(scenarios)

    total_trials = configurations * trials

    observations_per_trial = steps + 1

    total_raw_records = (
        total_trials * observations_per_trial
    )

    total_summary_records = (
        configurations
        * observations_per_trial
        * len(TRAJECTORY_METRICS)
    )

    return {
        "experiment": EXPERIMENT_NAME,
        "model": "proposed_adaptive_framework",
        "comparative_strategies": False,
        "configurations": configurations,
        "scenarios": scenarios,
        "devices": config.number_of_devices,
        "trials_per_configuration": trials,
        "total_trials": total_trials,
        "steps_per_trial": steps,
        "time_step_seconds": config.time_step_seconds,
        "simulation_duration_seconds": (
            steps * config.time_step_seconds
        ),
        "controller_interval_steps": (
            config.controller_interval_steps
        ),
        "total_fleet_steps": total_trials * steps,
        "total_device_steps": (
            total_trials
            * steps
            * config.number_of_devices
        ),
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
        "trial_seeds": seeds,
        "significance_level": config.significance_level,
        "confidence_level": (
            1.0 - config.significance_level
        ),
        "confidence_interval_method": (
            "Pointwise two-sided Student t intervals"
        ),
        "record_energy_trajectory": True,
        "includes_initial_time_point": True,
        "trajectory_records_per_trial": (
            observations_per_trial
        ),
        "requested_trajectory_records": (
            total_raw_records
        ),
        "requested_trajectory_summary_records": (
            total_summary_records
        ),
        "trajectory_fields": list(TRAJECTORY_FIELDS),
        "trajectory_metrics": list(TRAJECTORY_METRICS),
        "primary_metric": PRIMARY_METRIC,
        "primary_metric_unit": "percent",
        "energy_units": "normalized",
        "aggregation_method": (
            "Equal trial weighting at each simulation step"
        ),
        "default_output_root": DEFAULT_OUTPUT_ROOT,
    }


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Proposed-model runtime energy trajectory experiment"
        )
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help="Number of trials; default from configuration",
    )

    parser.add_argument(
        "--steps",
        type=int,
        default=None,
        help="Simulation steps; default from configuration",
    )

    parser.add_argument(
        "--output-dir",
        default=None,
        help="New output directory inside the experiment root",
    )

    mode = parser.add_mutually_exclusive_group()

    mode.add_argument(
        "--plan-only",
        action="store_true",
        help="Display the experimental plan without execution",
    )

    mode.add_argument(
        "--execute",
        action="store_true",
        help="Explicitly authorize experimental execution",
    )

    args = parser.parse_args()

    config = SimulationConfiguration()

    scenarios = build_runtime_energy_scenarios(
        config
    )

    plan = build_experiment_plan(
        config,
        scenarios,
        trials=args.trials,
        steps=args.steps,
    )

    plan["execution_requested"] = args.execute

    plan["requested_output_directory"] = args.output_dir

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
            "PLAN ONLY: no simulation trials executed.",
            flush=True,
        )
        return

    output = execute_sensitivity(
        config=config,
        experiment_name=EXPERIMENT_NAME,
        scenarios=scenarios,
        default_root=DEFAULT_OUTPUT_ROOT,
        output_dir=args.output_dir,
        trials=plan["trials_per_configuration"],
        steps=plan["steps_per_trial"],
        record_energy_trajectory=True,
    )

    print(
        "Runtime energy experiment output:",
        output,
        flush=True,
    )


if __name__ == "__main__":
    main()
