"""Initial-energy sensitivity of the proposed IoT framework."""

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


EXPERIMENT_NAME = "initial_energy_sensitivity"

DEFAULT_OUTPUT_ROOT = (
    "results/monte_carlo/initial_energy_sensitivity"
)


# Supplementary sensitivity levels, not manuscript measurements.
# Zero initial energy is excluded because the normalized model
# does not implement physical shutdown at energy depletion.
INITIAL_ENERGY_LEVELS = (
    0.1,
    0.2,
    0.3,
    0.4,
    0.5,
    0.6,
    0.7,
    0.8,
    0.9,
    1.0,
)


def build_initial_energy_scenarios(config):
    """Vary initial energy while preserving reference conditions."""

    reference = reference_scenario(config)

    scenarios = []

    for initial_energy in INITIAL_ENERGY_LEVELS:

        case = dict(reference)

        case["case_id"] = "initial_energy_{}".format(
            format(float(initial_energy), ".1f").replace(".", "p")
        )

        case["initial_energy"] = float(initial_energy)

        scenarios.append(case)

    return validate_scenarios(
        config,
        scenarios,
    )


def build_experiment_plan(
    config,
    scenarios,
    trials=None,
    steps=None,
):
    """Describe the planned workload without running experiments."""

    scenarios = validate_scenarios(
        config,
        scenarios,
    )

    trials, steps, seeds = (
        validate_execution_dimensions(
            config,
            trials,
            steps,
        )
    )

    total_trials = len(scenarios) * trials

    total_steps = total_trials * steps

    total_device_steps = (
        total_steps * config.number_of_devices
    )

    return {
        "experiment": EXPERIMENT_NAME,
        "varied_parameter": "initial_normalized_energy",
        "configurations": len(scenarios),
        "initial_normalized_energy_levels": [
            case["initial_energy"]
            for case in scenarios
        ],
        "energy_level_selection": (
            "supplementary sensitivity settings"
        ),
        "initial_energy_assignment": (
            "same initial normalized energy for every device "
            "within each trial"
        ),
        "zero_energy_policy": (
            "zero initial energy excluded; "
            "residual energy is bounded below by zero; "
            "physical shutdown is not modeled"
        ),
        "reference_conditions": (
            reference_scenario(config)
        ),
        "scenarios": scenarios,
        "devices": config.number_of_devices,
        "trials_per_configuration": trials,
        "steps_per_trial": steps,
        "time_step_seconds": config.time_step_seconds,
        "controller_interval_steps": (
            config.controller_interval_steps
        ),
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
        "trial_seeds": seeds,
        "significance_level": config.significance_level,
        "confidence_level": (
            1.0 - config.significance_level
        ),
        "total_trials": total_trials,
        "total_simulation_steps": total_steps,
        "total_device_steps": total_device_steps,
        "default_output_root": DEFAULT_OUTPUT_ROOT,
    }


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Initial-energy sensitivity analysis "
            "of the proposed IoT framework."
        )
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help="Trials per initial-energy configuration.",
    )

    parser.add_argument(
        "--steps",
        type=int,
        default=None,
        help="Simulation steps per trial.",
    )

    parser.add_argument(
        "--output-dir",
        default=None,
        help=(
            "New output directory within the "
            "dedicated initial-energy-sensitivity root."
        ),
    )

    execution = parser.add_mutually_exclusive_group()

    execution.add_argument(
        "--plan-only",
        action="store_true",
        help="Display experiment plan without execution.",
    )

    execution.add_argument(
        "--execute",
        action="store_true",
        help="Explicitly authorize Monte Carlo execution.",
    )

    args = parser.parse_args()

    config = SimulationConfiguration()

    try:

        scenarios = build_initial_energy_scenarios(
            config
        )

        plan = build_experiment_plan(
            config=config,
            scenarios=scenarios,
            trials=args.trials,
            steps=args.steps,
        )

    except ValueError as exc:

        parser.error(str(exc))

    print(
        json.dumps(
            plan,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        ),
        flush=True,
    )

    # Safe default: no simulation unless explicitly authorized.
    if not args.execute:

        print(
            "\nPLAN ONLY: no experiments executed.",
            flush=True,
        )

        return

    execute_sensitivity(
        config=config,
        experiment_name=EXPERIMENT_NAME,
        scenarios=scenarios,
        default_root=DEFAULT_OUTPUT_ROOT,
        output_dir=args.output_dir,
        trials=plan["trials_per_configuration"],
        steps=plan["steps_per_trial"],
    )


if __name__ == "__main__":

    main()
