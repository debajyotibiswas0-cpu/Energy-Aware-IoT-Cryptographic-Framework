"""Energy-cost sensitivity of the proposed IoT framework."""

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


EXPERIMENT_NAME = "energy_cost_sensitivity"

DEFAULT_OUTPUT_ROOT = (
    "results/monte_carlo/energy_cost_sensitivity"
)


def build_energy_cost_scenarios(config):
    """Vary energy-cost multipliers under reference conditions."""

    reference = reference_scenario(config)

    multipliers = config.data[
        "energy"
    ]["model"]["sensitivity_multipliers"]

    scenarios = []

    # Order cases by their configured numerical multiplier.
    for sensitivity in sorted(
        multipliers,
        key=lambda name: (
            float(multipliers[name]),
            name,
        ),
    ):

        case = dict(reference)

        case["case_id"] = "energy_cost_{}".format(
            sensitivity
        )

        case["energy_sensitivity"] = sensitivity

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

    multipliers = config.data[
        "energy"
    ]["model"]["sensitivity_multipliers"]

    total_trials = len(scenarios) * trials

    total_steps = total_trials * steps

    total_device_steps = (
        total_steps * config.number_of_devices
    )

    return {
        "experiment": EXPERIMENT_NAME,
        "varied_parameter": "energy_cost_multiplier",
        "configurations": len(scenarios),
        "energy_sensitivity_settings": [
            case["energy_sensitivity"]
            for case in scenarios
        ],
        "energy_cost_multipliers": {
            case["energy_sensitivity"]: float(
                multipliers[case["energy_sensitivity"]]
            )
            for case in scenarios
        },
        "energy_cost_model": (
            "normalized_simulation_cost"
        ),
        "energy_units": (
            "fraction_of_reference_energy"
        ),
        "coefficient_provenance": (
            "explicit simulation assumptions, "
            "not physical measurements"
        ),
        "multiplier_application": (
            "uniform scaling of all eight "
            "energy expenditure components"
        ),
        "adaptive_policy": (
            "operating mode and protocol parameters "
            "remain adaptive to residual energy "
            "and offered load"
        ),
        "zero_energy_policy": (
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
            "Energy-cost sensitivity analysis "
            "of the proposed IoT framework."
        )
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help="Trials per energy-cost configuration.",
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
            "dedicated energy-cost-sensitivity root."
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

        scenarios = build_energy_cost_scenarios(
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
