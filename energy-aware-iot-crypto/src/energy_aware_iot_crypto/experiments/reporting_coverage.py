"""Independent experimental coverage specifications.

This module defines the proposed-model experimental design.
It does not execute experiments or modify result files.
"""

from dataclasses import dataclass
from itertools import product


COVERAGE_SCHEMA_VERSION = 1

TRIALS_PER_CONFIGURATION = 300
SEED_START = 1001
SEED_END = 1300
FLEET_DEVICES = 25
FLEET_STEPS = 200
SIGNIFICANCE_LEVEL = 0.01

PAYLOAD_LEVELS = (
    64, 128, 256, 512, 1024, 2048, 4096,
)

OFFERED_LOAD_LEVELS = (
    0.5, 1.0, 1.5, 2.0, 2.5,
    3.0, 3.5, 4.0, 4.5, 5.0,
)

LOSS_LEVELS = (
    0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6,
)

INITIAL_ENERGY_LEVELS = (
    0.1, 0.2, 0.3, 0.4, 0.5,
    0.6, 0.7, 0.8, 0.9, 1.0,
)

ENERGY_COST_LEVELS = (
    0.5, 1.0, 2.0,
)

RECOVERY_MODE_DEPTHS = (
    ("HIGH", 10),
    ("MEDIUM", 6),
    ("LOW", 3),
)

RECOVERY_EPOCH_GAPS = tuple(range(1, 11))

REFERENCE_PARAMETERS = (
    ("payload_bytes", 128),
    ("offered_load", 3.0),
    ("data_loss", 0.1),
    ("ack_loss", 0.1),
    ("initial_energy", 1.0),
    ("energy_sensitivity", "nominal_cost"),
)


@dataclass(frozen=True)
class CoverageSpecification:
    experiment: str
    varied_fields: tuple
    expected_combinations: tuple
    configurations: int
    devices_per_trial: int
    steps_per_trial: int
    reporting_kind: str
    supplementary: bool = False

    @property
    def full_scale_trials(self):
        return (
            self.configurations
            * TRIALS_PER_CONFIGURATION
        )

    @property
    def full_scale_device_steps(self):
        return (
            self.full_scale_trials
            * self.devices_per_trial
            * self.steps_per_trial
        )


def build_coverage_specifications():
    """Construct independent expected experiment designs."""

    recovery_combinations = tuple(
        (mode, gap)
        for mode, depth in RECOVERY_MODE_DEPTHS
        for gap in RECOVERY_EPOCH_GAPS
    )

    return (
        CoverageSpecification(
            "payload_size_sensitivity",
            ("payload_bytes",),
            tuple((value,) for value in PAYLOAD_LEVELS),
            7, 25, 200, "fleet",
        ),
        CoverageSpecification(
            "offered_load_sensitivity",
            ("offered_load",),
            tuple((value,) for value in OFFERED_LOAD_LEVELS),
            10, 25, 200, "fleet",
        ),
        CoverageSpecification(
            "initial_energy_sensitivity",
            ("initial_energy",),
            tuple((value,) for value in INITIAL_ENERGY_LEVELS),
            10, 25, 200, "fleet",
            supplementary=True,
        ),
        CoverageSpecification(
            "energy_cost_sensitivity",
            ("energy_cost_multiplier",),
            tuple((value,) for value in ENERGY_COST_LEVELS),
            3, 25, 200, "fleet",
            supplementary=True,
        ),
        CoverageSpecification(
            "data_loss_ack_loss_sensitivity",
            ("data_loss", "ack_loss"),
            tuple(product(LOSS_LEVELS, LOSS_LEVELS)),
            49, 25, 200, "fleet",
        ),
        CoverageSpecification(
            "runtime_energy_trajectory",
            ("case_id",),
            (("proposed_runtime_energy",),),
            1, 25, 200, "trajectory",
        ),
        CoverageSpecification(
            "recovery_energy_vs_epoch_gap",
            ("operating_mode", "epoch_gap"),
            recovery_combinations,
            30, 1, 1, "recovery",
        ),
    )


def get_coverage_specification(experiment):
    """Return the expected design for one supported experiment."""

    for specification in build_coverage_specifications():
        if specification.experiment == experiment:
            return specification

    raise ValueError(
        "Unsupported coverage experiment: "
        + str(experiment)
    )


def expected_trial_seeds():
    """Return the full configured trial seed schedule."""

    return tuple(range(SEED_START, SEED_END + 1))


def expected_coverage_workload():
    """Return planned workloads, not observed results."""

    specifications = build_coverage_specifications()

    return {
        "experiments": len(specifications),
        "configurations": sum(
            item.configurations
            for item in specifications
        ),
        "full_scale_trials": sum(
            item.full_scale_trials
            for item in specifications
        ),
        "full_scale_device_steps": sum(
            item.full_scale_device_steps
            for item in specifications
        ),
        "trials_per_configuration":
            TRIALS_PER_CONFIGURATION,
        "significance_level": SIGNIFICANCE_LEVEL,
        "comparative_baselines_included": False,
    }

# Independent recorded-configuration validation.

ENERGY_SENSITIVITY_MULTIPLIERS = (
    ("low_cost", 0.5),
    ("nominal_cost", 1.0),
    ("high_cost", 2.0),
)

OPERATING_MODE_PARAMETERS = (
    ("high", 1.0, 10, 5, 10),
    ("medium", 0.5, 20, 2, 6),
    ("low", 0.0, 40, 1, 3),
)


def _coverage_mapping(value, context):
    """Require a recorded configuration mapping."""

    if not isinstance(value, dict):
        raise ValueError(
            context + " must be a mapping"
        )

    return value


def _coverage_field(mapping, field, context):
    """Read a required recorded field without defaults."""

    mapping = _coverage_mapping(mapping, context)

    if field not in mapping:
        raise ValueError(
            context + ": missing field " + field
        )

    return mapping[field]


def _coverage_integer(value, context, minimum=None,
                      maximum=None):
    """Require a genuine integer, excluding booleans."""

    if type(value) is not int:
        raise ValueError(
            context + " must be an integer"
        )

    if minimum is not None and value < minimum:
        raise ValueError(
            context + " is below its permitted minimum"
        )

    if maximum is not None and value > maximum:
        raise ValueError(
            context + " exceeds its permitted maximum"
        )

    return value


def _coverage_number(value, context):
    """Require a finite recorded numerical value."""

    import math

    if type(value) not in (int, float):
        raise ValueError(
            context + " must be numerical"
        )

    try:
        number = float(value)
    except (OverflowError, ValueError):
        raise ValueError(
            context + " must be finite"
        )

    if not math.isfinite(number):
        raise ValueError(
            context + " must be finite"
        )

    return number


def _coverage_equal(observed, expected, context):
    """Compare recorded values against independent expectations."""

    if type(expected) is int:

        observed = _coverage_integer(
            observed, context
        )

    elif type(expected) is float:

        observed = _coverage_number(
            observed, context
        )

    elif type(expected) is str:

        if type(observed) is not str:
            raise ValueError(
                context + " must be a string"
            )

    if observed != expected:
        raise ValueError(
            "{}: expected {!r}, observed {!r}".format(
                context, expected, observed
            )
        )

    return observed


def _coverage_sequence(observed, expected, context):
    """Require complete ordered numerical level coverage."""

    if not isinstance(observed, (list, tuple)):
        raise ValueError(
            context + " must be a sequence"
        )

    if len(observed) != len(expected):
        raise ValueError(
            context + ": incorrect sequence length"
        )

    for index, (actual, required) in enumerate(
        zip(observed, expected)
    ):

        _coverage_equal(
            actual,
            required,
            "{}[{}]".format(context, index),
        )

    return tuple(observed)


def _coverage_verify_fields(mapping, expected, context):
    """Verify required fields without accepting missing defaults."""

    mapping = _coverage_mapping(mapping, context)

    for field, required in expected.items():

        _coverage_equal(
            _coverage_field(mapping, field, context),
            required,
            context + "." + field,
        )

    return True


def validate_recorded_coverage_configuration(configuration):
    """Validate recorded design parameters independently.

    The supplied configuration is taken from experiment
    metadata, not from the current local YAML file.
    """

    configuration = _coverage_mapping(
        configuration, "configuration"
    )

    for section in (
        "simulation",
        "identities",
        "traffic",
        "energy",
        "operating_modes",
        "recovery",
        "cryptography",
    ):

        _coverage_mapping(
            _coverage_field(
                configuration,
                section,
                "configuration",
            ),
            "configuration." + section,
        )

    simulation = configuration["simulation"]
    traffic = configuration["traffic"]
    energy = configuration["energy"]
    modes = configuration["operating_modes"]
    recovery = configuration["recovery"]

    _coverage_verify_fields(
        simulation,
        {
            "number_of_devices": FLEET_DEVICES,
            "monte_carlo_trials":
                TRIALS_PER_CONFIGURATION,
            "time_steps": FLEET_STEPS,
            "time_step_seconds": 1,
            "controller_interval_steps": 10,
            "initial_normalized_energy": 1.0,
            "random_seed_start": SEED_START,
            "random_seed_end": SEED_END,
            "significance_level": SIGNIFICANCE_LEVEL,
        },
        "configuration.simulation",
    )

    for field, expected in (
        ("payload_sizes_bytes", PAYLOAD_LEVELS),
        (
            "offered_load_scenarios_packets_per_second",
            OFFERED_LOAD_LEVELS,
        ),
        ("packet_loss_probabilities", LOSS_LEVELS),
        ("ack_loss_probabilities", LOSS_LEVELS),
    ):

        _coverage_sequence(
            _coverage_field(
                traffic, field, "configuration.traffic"
            ),
            expected,
            "configuration.traffic." + field,
        )

    _coverage_verify_fields(
        traffic,
        {
            "traffic_threshold_packets_per_second": 2.0,
        },
        "configuration.traffic",
    )

    load_bounds = _coverage_field(
        traffic,
        "offered_load_packets_per_second",
        "configuration.traffic",
    )

    _coverage_verify_fields(
        load_bounds,
        {"minimum": 0.5, "maximum": 5.0},
        "configuration.traffic.offered_load_packets_per_second",
    )

    _coverage_verify_fields(
        energy,
        {
            "lower_threshold": 0.3,
            "upper_threshold": 0.7,
        },
        "configuration.energy",
    )

    model = _coverage_mapping(
        _coverage_field(
            energy, "model", "configuration.energy"
        ),
        "configuration.energy.model",
    )

    _coverage_verify_fields(
        model,
        {
            "type": "normalized_simulation_cost",
            "reference_energy": 1.0,
            "unit": "fraction_of_reference_energy",
            "values_are":
                "explicit_simulation_assumptions_not_paper_measurements",
        },
        "configuration.energy.model",
    )

    multipliers = _coverage_mapping(
        _coverage_field(
            model,
            "sensitivity_multipliers",
            "configuration.energy.model",
        ),
        "configuration.energy.model.sensitivity_multipliers",
    )

    expected_multipliers = dict(
        ENERGY_SENSITIVITY_MULTIPLIERS
    )

    if set(multipliers) != set(expected_multipliers):
        raise ValueError(
            "Incorrect energy sensitivity settings"
        )

    _coverage_verify_fields(
        multipliers,
        expected_multipliers,
        "configuration.energy.model.sensitivity_multipliers",
    )

    if set(modes) != {"high", "medium", "low"}:
        raise ValueError(
            "Incorrect operating-mode coverage"
        )

    for (
        mode,
        whitening,
        interval,
        frequency,
        depth,
    ) in OPERATING_MODE_PARAMETERS:

        _coverage_verify_fields(
            modes[mode],
            {
                "whitening_probability": whitening,
                "key_update_interval_steps": interval,
                "transmission_frequency_packets_per_second":
                    frequency,
                "maximum_recovery_depth": depth,
            },
            "configuration.operating_modes." + mode,
        )

    _coverage_verify_fields(
        recovery,
        {
            "maximum_retransmissions_per_packet": 3,
            "maximum_ack_recovery_attempts": 3,
            "maximum_attempts_per_control_interval": 5,
            "maximum_partial_rekeys_per_control_interval": 1,
        },
        "configuration.recovery",
    )

    return {
        "configuration_verified": True,
        "configured_devices": FLEET_DEVICES,
        "configured_steps": FLEET_STEPS,
        "configured_trials": TRIALS_PER_CONFIGURATION,
        "configured_seed_start": SEED_START,
        "configured_seed_end": SEED_END,
        "configured_significance_level": SIGNIFICANCE_LEVEL,
        "energy_sensitivity_multipliers":
            dict(expected_multipliers),
        "recovery_mode_depths":
            dict(RECOVERY_MODE_DEPTHS),
    }


def validate_recorded_coverage_seeds(metadata):
    """Verify the exact recorded prefix of the seed schedule."""

    metadata = _coverage_mapping(
        metadata, "metadata"
    )

    trials = _coverage_integer(
        _coverage_field(
            metadata,
            "trials_per_configuration",
            "metadata",
        ),
        "metadata.trials_per_configuration",
        minimum=1,
        maximum=TRIALS_PER_CONFIGURATION,
    )

    expected = expected_trial_seeds()[:trials]

    recorded = _coverage_field(
        metadata,
        "trial_seeds",
        "metadata",
    )

    _coverage_sequence(
        recorded,
        expected,
        "metadata.trial_seeds",
    )

    _coverage_verify_fields(
        metadata,
        {
            "seed_start": expected[0],
            "seed_end": expected[-1],
        },
        "metadata",
    )

    return {
        "trials_per_configuration": trials,
        "expected_seeds": expected,
        "seed_start": expected[0],
        "seed_end": expected[-1],
        "seed_schedule_verified": True,
    }


def validate_recorded_coverage_dimensions(
    metadata,
    status,
    specification,
):
    """Verify recorded execution dimensions and completion counts."""

    metadata = _coverage_mapping(
        metadata, "metadata"
    )

    status = _coverage_mapping(
        status, "status"
    )

    if not isinstance(
        specification, CoverageSpecification
    ):
        raise ValueError(
            "Invalid coverage specification"
        )

    configuration = _coverage_field(
        metadata,
        "configuration",
        "metadata",
    )

    configuration_result = (
        validate_recorded_coverage_configuration(
            configuration
        )
    )

    seed_result = validate_recorded_coverage_seeds(
        metadata
    )

    trials = seed_result["trials_per_configuration"]

    expected_trials = (
        specification.configurations * trials
    )

    _coverage_verify_fields(
        metadata,
        {
            "experiment": specification.experiment,
            "configurations": specification.configurations,
            "requested_total_trials": expected_trials,
            "significance_level": SIGNIFICANCE_LEVEL,
            "confidence_level": 1.0 - SIGNIFICANCE_LEVEL,
        },
        "metadata",
    )

    if specification.reporting_kind == "recovery":

        _coverage_verify_fields(
            metadata,
            {
                "devices_per_trial": 1,
                "observation_steps_per_trial": 1,
            },
            "metadata",
        )

        devices = 1
        steps = 1

    else:

        _coverage_verify_fields(
            metadata,
            {
                "devices": FLEET_DEVICES,
                "time_step_seconds": 1,
                "controller_interval_steps": 10,
            },
            "metadata",
        )

        devices = FLEET_DEVICES

        steps = _coverage_integer(
            _coverage_field(
                metadata,
                "steps_per_trial",
                "metadata",
            ),
            "metadata.steps_per_trial",
            minimum=1,
            maximum=FLEET_STEPS,
        )

    _coverage_verify_fields(
        status,
        {
            "state": "completed",
            "requested_trials": expected_trials,
            "completed_trials": expected_trials,
            "requested_configurations":
                specification.configurations,
            "completed_configurations":
                specification.configurations,
        },
        "status",
    )

    for field in ("error", "current_case"):

        if _coverage_field(
            status, field, "status"
        ) is not None:

            raise ValueError(
                "Completed experiment has nonempty " + field
            )

    return {
        "experiment": specification.experiment,
        "configurations": specification.configurations,
        "devices_per_trial": devices,
        "steps_per_trial": steps,
        "trials_per_configuration": trials,
        "expected_total_trials": expected_trials,
        "recorded_completed_trials":
            status["completed_trials"],
        "expected_device_steps":
            expected_trials * devices * steps,
        "significance_level": SIGNIFICANCE_LEVEL,
        "confidence_level": 1.0 - SIGNIFICANCE_LEVEL,
        "configuration_validation": configuration_result,
        "seed_validation": seed_result,
        "dimensions_verified": True,
    }

# Independent scenario-combination validation.

FLEET_COVERAGE_SCENARIO_FIELDS = (
    "case_id",
    "payload_bytes",
    "offered_load",
    "data_loss",
    "ack_loss",
    "initial_energy",
    "energy_sensitivity",
)

RECOVERY_COVERAGE_SCENARIO_FIELDS = (
    "case_id",
    "operating_mode",
    "initial_energy",
    "epoch_gap",
    "maximum_recovery_depth",
    "expected_mechanism",
    "payload_bytes",
    "offered_load",
    "data_loss_probability",
    "ack_loss_probability",
    "energy_sensitivity",
)

RECOVERY_COVERAGE_INITIAL_ENERGY = (
    ("HIGH", 1.0),
    ("MEDIUM", 0.5),
    ("LOW", 0.2),
)


def _coverage_exact_schema(record, fields, context):
    """Reject missing and unexpected scenario fields."""

    record = _coverage_mapping(record, context)

    expected = set(fields)
    observed = set(record)

    if observed != expected:

        raise ValueError(
            "{}: missing={!r}, unexpected={!r}".format(
                context,
                expected - observed,
                observed - expected,
            )
        )

    return record


def _coverage_case_id(value):
    """Validate a safe, nonempty scenario identifier."""

    import re

    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}",
            value,
        ) is None
    ):

        raise ValueError(
            "Invalid scenario case identifier"
        )

    return value


def _coverage_level(value, permitted, context):
    """Require a value belonging to an approved design level."""

    for expected in permitted:

        try:

            return _coverage_equal(
                value,
                expected,
                context,
            )

        except ValueError:
            continue

    raise ValueError(
        "{}: unsupported design level {!r}".format(
            context, value
        )
    )


def validate_fleet_coverage_scenario(
    scenario,
    specification,
):
    """Validate one fleet or trajectory scenario."""

    if specification.reporting_kind not in (
        "fleet", "trajectory"
    ):

        raise ValueError(
            "Invalid fleet coverage specification"
        )

    scenario = _coverage_exact_schema(
        scenario,
        FLEET_COVERAGE_SCENARIO_FIELDS,
        "fleet scenario",
    )

    case_id = _coverage_case_id(
        scenario["case_id"]
    )

    context = "scenario." + case_id

    normalized = {
        "case_id": case_id,

        "payload_bytes": _coverage_level(
            scenario["payload_bytes"],
            PAYLOAD_LEVELS,
            context + ".payload_bytes",
        ),

        "offered_load": _coverage_level(
            scenario["offered_load"],
            OFFERED_LOAD_LEVELS,
            context + ".offered_load",
        ),

        "data_loss": _coverage_level(
            scenario["data_loss"],
            LOSS_LEVELS,
            context + ".data_loss",
        ),

        "ack_loss": _coverage_level(
            scenario["ack_loss"],
            LOSS_LEVELS,
            context + ".ack_loss",
        ),

        "initial_energy": _coverage_level(
            scenario["initial_energy"],
            INITIAL_ENERGY_LEVELS,
            context + ".initial_energy",
        ),

        "energy_sensitivity": _coverage_level(
            scenario["energy_sensitivity"],
            tuple(
                name
                for name, multiplier
                in ENERGY_SENSITIVITY_MULTIPLIERS
            ),
            context + ".energy_sensitivity",
        ),
    }

    multipliers = dict(
        ENERGY_SENSITIVITY_MULTIPLIERS
    )

    normalized["energy_cost_multiplier"] = (
        multipliers[
            normalized["energy_sensitivity"]
        ]
    )

    reference = dict(REFERENCE_PARAMETERS)

    varied = set(specification.varied_fields)

    if specification.experiment == (
        "data_loss_ack_loss_sensitivity"
    ):

        # Preserve the dedicated factorial loss reference.
        reference["offered_load"] = 2.0

    if "energy_cost_multiplier" in varied:

        # The multiplier is selected through the
        # recorded energy sensitivity setting.
        varied.add("energy_sensitivity")

    for field, expected in reference.items():

        if field not in varied:

            _coverage_equal(
                normalized[field],
                expected,
                context + "." + field,
            )

    combination = tuple(
        normalized[field]
        for field in specification.varied_fields
    )

    if combination not in (
        specification.expected_combinations
    ):

        raise ValueError(
            context + ": unexpected scenario combination"
        )

    return {
        "case_id": case_id,
        "combination": combination,
        "scenario": normalized,
    }


def validate_recovery_coverage_scenario(
    scenario,
    specification,
):
    """Validate one controlled recovery scenario."""

    if specification.reporting_kind != "recovery":

        raise ValueError(
            "Invalid recovery coverage specification"
        )

    scenario = _coverage_exact_schema(
        scenario,
        RECOVERY_COVERAGE_SCENARIO_FIELDS,
        "recovery scenario",
    )

    case_id = _coverage_case_id(
        scenario["case_id"]
    )

    context = "scenario." + case_id

    depths = dict(RECOVERY_MODE_DEPTHS)

    initial_energies = dict(
        RECOVERY_COVERAGE_INITIAL_ENERGY
    )

    mode = _coverage_level(
        scenario["operating_mode"],
        tuple(depths),
        context + ".operating_mode",
    )

    gap = _coverage_level(
        scenario["epoch_gap"],
        RECOVERY_EPOCH_GAPS,
        context + ".epoch_gap",
    )

    depth = depths[mode]

    mechanism = (
        "bounded_recovery"
        if gap <= depth
        else "partial_rekey"
    )

    expected_case_id = "{}_gap_{:02d}".format(
        mode.lower(),
        gap,
    )

    _coverage_verify_fields(
        scenario,
        {
            "case_id": expected_case_id,
            "operating_mode": mode,
            "initial_energy": initial_energies[mode],
            "epoch_gap": gap,
            "maximum_recovery_depth": depth,
            "expected_mechanism": mechanism,
            "payload_bytes": 128,
            "offered_load": 3.0,
            "data_loss_probability": 0.0,
            "ack_loss_probability": 0.0,
            "energy_sensitivity": "nominal_cost",
        },
        context,
    )

    combination = (mode, gap)

    if combination not in (
        specification.expected_combinations
    ):

        raise ValueError(
            context + ": unexpected recovery combination"
        )

    return {
        "case_id": case_id,
        "combination": combination,
        "scenario": dict(scenario),
    }


def validate_recorded_coverage_scenarios(
    metadata,
    specification,
):
    """Verify exact scenario coverage from recorded metadata."""

    metadata = _coverage_mapping(
        metadata, "metadata"
    )

    if not isinstance(
        specification, CoverageSpecification
    ):

        raise ValueError(
            "Invalid coverage specification"
        )

    canonical = get_coverage_specification(
        specification.experiment
    )

    if specification != canonical:

        raise ValueError(
            "Noncanonical coverage specification"
        )

    _coverage_verify_fields(
        metadata,
        {
            "experiment": specification.experiment,
            "configurations": specification.configurations,
        },
        "metadata",
    )

    scenarios = _coverage_field(
        metadata,
        "scenarios",
        "metadata",
    )

    if not isinstance(scenarios, (list, tuple)):

        raise ValueError(
            "Recorded scenarios must be a sequence"
        )

    if len(scenarios) != specification.configurations:

        raise ValueError(
            "Incorrect recorded scenario count"
        )

    expected = set(
        specification.expected_combinations
    )

    if len(expected) != specification.configurations:

        raise ValueError(
            "Invalid independent scenario specification"
        )

    indexed = {}
    combinations = set()

    bounded = 0
    partial = 0

    for scenario in scenarios:

        if specification.reporting_kind == "recovery":

            result = (
                validate_recovery_coverage_scenario(
                    scenario,
                    specification,
                )
            )

        else:

            result = (
                validate_fleet_coverage_scenario(
                    scenario,
                    specification,
                )
            )

        case_id = result["case_id"]
        combination = result["combination"]

        if case_id in indexed:

            raise ValueError(
                "Duplicate scenario identifier: "
                + case_id
            )

        if combination in combinations:

            raise ValueError(
                "Duplicate scenario combination: "
                + repr(combination)
            )

        indexed[case_id] = result["scenario"]

        combinations.add(combination)

        if specification.reporting_kind == "recovery":

            mechanism = result[
                "scenario"
            ]["expected_mechanism"]

            if mechanism == "bounded_recovery":
                bounded += 1

            elif mechanism == "partial_rekey":
                partial += 1

            else:

                raise ValueError(
                    "Unsupported recovery mechanism"
                )

    missing = expected - combinations
    unexpected = combinations - expected

    if missing or unexpected:

        raise ValueError(
            "Scenario coverage mismatch: "
            "missing={!r}, unexpected={!r}".format(
                sorted(missing),
                sorted(unexpected),
            )
        )

    if specification.reporting_kind == "recovery":

        if bounded != 19 or partial != 11:

            raise ValueError(
                "Incorrect recovery mechanism coverage"
            )

    return {
        "experiment": specification.experiment,
        "reporting_kind": specification.reporting_kind,
        "expected_configurations":
            specification.configurations,
        "verified_configurations": len(indexed),
        "case_ids": tuple(indexed),
        "scenarios_by_case": indexed,
        "verified_combinations": tuple(
            combination
            for combination
            in specification.expected_combinations
        ),
        "missing_combinations": (),
        "unexpected_combinations": (),
        "duplicate_case_ids": 0,
        "duplicate_combinations": 0,
        "bounded_recovery_configurations":
            bounded
            if specification.reporting_kind == "recovery"
            else None,
        "partial_rekey_configurations":
            partial
            if specification.reporting_kind == "recovery"
            else None,
        "fixed_parameters_verified": True,
        "scenario_coverage_verified": True,
    }
