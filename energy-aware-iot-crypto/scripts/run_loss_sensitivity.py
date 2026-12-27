"""Factorial data-loss and ACK-loss sensitivity experiment."""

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


EXPERIMENT_NAME = "data_loss_ack_loss_sensitivity"

DEFAULT_OUTPUT_ROOT = (
    "results/monte_carlo/loss_sensitivity"
)



# Preserve the historical factorial experiment setting.
# The common reference scenario remains unchanged.
LOSS_EXPERIMENT_OFFERED_LOAD = 2.0


def loss_reference_scenario(config):
    """Return fixed conditions for the factorial loss experiment."""

    reference = reference_scenario(config)

    reference["offered_load"] = (
        LOSS_EXPERIMENT_OFFERED_LOAD
    )

    return reference


def build_loss_scenarios(config):
    """Construct the complete configured two-factor loss design."""

    reference = loss_reference_scenario(config)

    scenarios = []

    for data_loss in config.packet_loss_probabilities:

        for ack_loss in config.ack_loss_probabilities:

            case = dict(reference)

            data_label = format(
                float(data_loss), ".15g"
            ).replace(".", "p")

            ack_label = format(
                float(ack_loss), ".15g"
            ).replace(".", "p")

            case["case_id"] = (
                "data_{}_ack_{}".format(
                    data_label,
                    ack_label,
                )
            )

            case["data_loss"] = float(data_loss)

            case["ack_loss"] = float(ack_loss)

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
    """Describe the factorial workload without running experiments."""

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

    data_levels = list(
        config.packet_loss_probabilities
    )

    ack_levels = list(
        config.ack_loss_probabilities
    )

    expected_pairs = {
        (float(data_loss), float(ack_loss))
        for data_loss in data_levels
        for ack_loss in ack_levels
    }

    actual_pairs = {
        (
            case["data_loss"],
            case["ack_loss"],
        )
        for case in scenarios
    }

    if (
        actual_pairs != expected_pairs
        or len(scenarios) != len(expected_pairs)
    ):

        raise ValueError(
            "Incomplete or duplicated factorial design"
        )

    reference = loss_reference_scenario(config)

    fixed_fields = (
        "payload_bytes",
        "offered_load",
        "initial_energy",
        "energy_sensitivity",
    )

    for case in scenarios:

        for field in fixed_fields:

            if case[field] != reference[field]:

                raise ValueError(
                    "Unexpected variation in fixed field: "
                    + field
                )

    total_trials = len(scenarios) * trials

    total_steps = total_trials * steps

    total_device_steps = (
        total_steps * config.number_of_devices
    )

    return {
        "experiment": EXPERIMENT_NAME,
        "experimental_design": "full_two_factor_factorial",
        "varied_parameters": [
            "data_loss_probability",
            "ack_loss_probability",
        ],
        "configurations": len(scenarios),
        "data_loss_levels": data_levels,
        "ack_loss_levels": ack_levels,
        "common_reference_conditions": (
            reference_scenario(config)
        ),
        "loss_reference_conditions": reference,
        "offered_load_selection": (
            "Preserve historical factorial experiment setting"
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
        "seed_policy": (
            "Same seed schedule reused across configurations"
        ),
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
            "Full factorial data-loss and ACK-loss sensitivity analysis "
            "of the proposed IoT framework."
        )
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=None,
        help="Trials per loss configuration.",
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
            "dedicated loss-sensitivity root."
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

        scenarios = build_loss_scenarios(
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
