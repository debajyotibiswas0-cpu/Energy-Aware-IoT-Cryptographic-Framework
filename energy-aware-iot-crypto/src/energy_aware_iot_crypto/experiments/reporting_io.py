"""Read-only verification of completed Monte Carlo results."""

import csv
import hashlib
import json
import math
import re

from dataclasses import dataclass
from pathlib import Path, PurePosixPath


EXPERIMENT_ROOTS = {
    "payload_size_sensitivity": "payload_sensitivity",
    "offered_load_sensitivity": "offered_load_sensitivity",
    "initial_energy_sensitivity": "initial_energy_sensitivity",
    "energy_cost_sensitivity": "energy_cost_sensitivity",
    "data_loss_ack_loss_sensitivity": "loss_sensitivity",
    "runtime_energy_trajectory": "runtime_energy",
    "recovery_energy_vs_epoch_gap": "recovery_energy",
}

RECOVERY_EXPERIMENT = "recovery_energy_vs_epoch_gap"

STATUS_FILENAME = "execution_status.json"

SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")

CASE_ID_PATTERN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}"
)


@dataclass(frozen=True)
class VerifiedExperiment:
    """Verified experiment identity and recorded output contract."""

    directory: Path
    experiment: str
    metadata: dict
    status: dict
    output_sha256: dict
    status_sha256: str


def _file_sha256(path):

    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:

        for block in iter(
            lambda: handle.read(1024 * 1024),
            b"",
        ):

            digest.update(block)

    return digest.hexdigest()


def _positive_integer(value, name):

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value <= 0
    ):

        raise ValueError(
            "Invalid positive integer: " + name
        )

    return value


def _nonnegative_integer(value, name):

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 0
    ):

        raise ValueError(
            "Invalid nonnegative integer: " + name
        )

    return value


def _finite_number(value, name):

    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
    ):

        raise ValueError(
            "Invalid finite number: " + name
        )

    return float(value)


def _unique_json_object(pairs):

    result = {}

    for key, value in pairs:

        if key in result:

            raise ValueError(
                "Duplicate JSON key: " + key
            )

        result[key] = value

    return result


def _reject_json_constant(value):

    raise ValueError(
        "Nonfinite JSON constant: " + value
    )


def _reject_nonfinite_values(value):

    if isinstance(value, float):

        if not math.isfinite(value):
            raise ValueError("Nonfinite JSON number")

    elif isinstance(value, dict):

        for item in value.values():
            _reject_nonfinite_values(item)

    elif isinstance(value, list):

        for item in value:
            _reject_nonfinite_values(item)


def _safe_relative_name(name):

    if (
        not isinstance(name, str)
        or not name
        or "\\" in name
        or "\x00" in name
    ):

        raise ValueError(
            "Invalid relative output filename"
        )

    path = PurePosixPath(name)

    if (
        path.is_absolute()
        or any(
            part in ("", ".", "..")
            for part in name.split("/")
        )
        or path.as_posix() != name
    ):

        raise ValueError(
            "Unsafe relative output filename: " + name
        )

    return path


def _reject_symlink_components(path):

    path = Path(path)

    for component in (path, *path.parents):

        if component.is_symlink():

            raise ValueError(
                "Symbolic link is not permitted: "
                + str(component)
            )


def resolve_experiment_directory(
    directory,
    *,
    project_root=None,
    expected_experiment=None,
):

    """Resolve only explicitly selected current experiment runs."""

    if project_root is None:

        project_root = (
            Path(__file__).resolve().parents[3]
        )

    project_root = Path(project_root).resolve(
        strict=True
    )

    requested = Path(directory).expanduser()

    if not requested.is_absolute():
        requested = Path.cwd() / requested

    if ".." in requested.parts:
        raise ValueError("Parent traversal is not permitted")

    _reject_symlink_components(requested)

    resolved = requested.resolve(strict=True)

    if not resolved.is_dir():
        raise ValueError("Experiment path is not a directory")

    results_root = (
        project_root / "results" / "monte_carlo"
    )

    _reject_symlink_components(results_root)

    allowed = {}

    for experiment, folder in EXPERIMENT_ROOTS.items():

        root = results_root / folder

        _reject_symlink_components(root)

        allowed[experiment] = root.resolve()

    matches = [
        experiment
        for experiment, root in allowed.items()
        if root in resolved.parents
    ]

    if len(matches) != 1:

        raise ValueError(
            "Directory is outside approved experiment roots"
        )

    experiment = matches[0]

    if (
        expected_experiment is not None
        and experiment != expected_experiment
    ):

        raise ValueError(
            "Unexpected experiment directory"
        )

    return resolved, experiment


def read_json_object(path):

    """Read a JSON object without duplicate or nonfinite values."""

    path = Path(path)

    _reject_symlink_components(path)

    if not path.is_file():
        raise FileNotFoundError(str(path))

    with path.open(
        "r",
        encoding="utf-8",
    ) as handle:

        value = json.load(
            handle,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )

    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")

    _reject_nonfinite_values(value)

    return value


def read_csv_records(
    path,
    *,
    expected_fields=None,
    required_fields=(),
    allow_empty=False,
):

    """Read strict CSV records while preserving empty observations."""

    path = Path(path)

    _reject_symlink_components(path)

    if not path.is_file():
        raise FileNotFoundError(str(path))

    with path.open(
        "r",
        encoding="utf-8",
        newline="",
    ) as handle:

        reader = csv.DictReader(
            handle,
            strict=True,
        )

        fields = tuple(reader.fieldnames or ())

        if (
            not fields
            or any(
                not field or field != field.strip()
                for field in fields
            )
            or len(fields) != len(set(fields))
        ):

            raise ValueError(
                "Invalid CSV header: " + str(path)
            )

        if (
            expected_fields is not None
            and fields != tuple(expected_fields)
        ):

            raise ValueError(
                "Unexpected CSV schema: " + str(path)
            )

        if not set(required_fields).issubset(fields):

            raise ValueError(
                "Missing required CSV fields: " + str(path)
            )

        rows = []

        for row in reader:

            if (
                None in row
                or any(
                    value is None
                    for value in row.values()
                )
            ):

                raise ValueError(
                    "Malformed CSV row at line {}: {}".format(
                        reader.line_num,
                        path,
                    )
                )

            rows.append(row)

    if not rows and not allow_empty:

        raise ValueError(
            "CSV contains no observations: " + str(path)
        )

    return fields, rows


def _collect_output_files(directory):

    directory = Path(directory)

    observed = set()

    for path in directory.rglob("*"):

        if path.is_symlink():

            raise ValueError(
                "Unexpected symbolic link: " + str(path)
            )

        if path.is_dir():
            continue

        if not path.is_file():

            raise ValueError(
                "Unexpected filesystem entry: " + str(path)
            )

        name = path.relative_to(
            directory
        ).as_posix()

        _safe_relative_name(name)

        observed.add(name)

    return observed


def verify_output_manifest(directory, status):

    """Verify exact file coverage and every recorded output hash."""

    directory = Path(directory)

    manifest = status.get("output_sha256")

    if not isinstance(manifest, dict) or not manifest:

        raise ValueError(
            "Missing output checksum manifest"
        )

    for name, expected_hash in manifest.items():

        _safe_relative_name(name)

        if name == STATUS_FILENAME:

            raise ValueError(
                "Status file cannot hash itself"
            )

        if (
            not isinstance(expected_hash, str)
            or SHA256_PATTERN.fullmatch(
                expected_hash
            ) is None
        ):

            raise ValueError(
                "Invalid output checksum: " + name
            )

    expected_files = (
        set(manifest) | {STATUS_FILENAME}
    )

    observed_files = _collect_output_files(
        directory
    )

    if observed_files != expected_files:

        raise ValueError(
            "Output inventory mismatch; "
            "missing={}, unexpected={}".format(
                sorted(expected_files - observed_files),
                sorted(observed_files - expected_files),
            )
        )

    for name, expected_hash in manifest.items():

        path = directory / name

        _reject_symlink_components(path)

        if _file_sha256(path) != expected_hash:

            raise ValueError(
                "Output checksum mismatch: " + name
            )

    return dict(manifest)


def validate_completed_status(status):

    """Reject incomplete, interrupted or failed experiment runs."""

    if status.get("state") != "completed":

        raise ValueError(
            "Experiment is not completed"
        )

    if status.get("error") is not None:

        raise ValueError(
            "Completed experiment contains an error"
        )

    if status.get("current_case") is not None:

        raise ValueError(
            "Completed experiment has an active case"
        )

    if not isinstance(
        status.get("finished_utc"),
        str,
    ) or not status["finished_utc"].strip():

        raise ValueError(
            "Missing experiment completion timestamp"
        )

    for name in ("trials", "configurations"):

        requested = _positive_integer(
            status.get("requested_" + name),
            "requested_" + name,
        )

        completed = _positive_integer(
            status.get("completed_" + name),
            "completed_" + name,
        )

        if requested != completed:

            raise ValueError(
                "Incomplete execution accounting: " + name
            )

    optional_counts = (
        "trajectory_records",
        "trajectory_summary_records",
        "summary_rows",
        "primary_metric_rows",
    )

    for name in optional_counts:

        requested_key = "requested_" + name
        completed_key = "completed_" + name

        if (
            requested_key not in status
            and completed_key not in status
        ):

            continue

        requested = _nonnegative_integer(
            status.get(requested_key),
            requested_key,
        )

        completed = _nonnegative_integer(
            status.get(completed_key),
            completed_key,
        )

        if requested != completed:

            raise ValueError(
                "Incomplete output accounting: " + name
            )


def validate_common_metadata(
    metadata,
    status,
    *,
    expected_experiment,
):

    """Validate common experiment dimensions and statistical metadata."""

    version = metadata.get("schema_version")

    if type(version) is not int or version != 1:

        raise ValueError(
            "Unsupported experiment schema version"
        )

    if metadata.get("experiment") != expected_experiment:

        raise ValueError(
            "Experiment identity mismatch"
        )

    configurations = _positive_integer(
        metadata.get("configurations"),
        "configurations",
    )

    trials = _positive_integer(
        metadata.get("trials_per_configuration"),
        "trials_per_configuration",
    )

    requested = _positive_integer(
        metadata.get("requested_total_trials"),
        "requested_total_trials",
    )

    if requested != configurations * trials:

        raise ValueError(
            "Incorrect requested trial count"
        )

    if (
        status["requested_trials"] != requested
        or status["requested_configurations"]
        != configurations
    ):

        raise ValueError(
            "Metadata/status workload mismatch"
        )

    seeds = metadata.get("trial_seeds")

    if not isinstance(seeds, list) or len(seeds) != trials:

        raise ValueError(
            "Invalid recorded seed schedule"
        )

    for seed in seeds:

        _nonnegative_integer(
            seed,
            "trial seed",
        )

    if len(set(seeds)) != len(seeds):

        raise ValueError(
            "Duplicate recorded trial seeds"
        )

    if (
        metadata.get("seed_start") != seeds[0]
        or metadata.get("seed_end") != seeds[-1]
    ):

        raise ValueError(
            "Recorded seed boundary mismatch"
        )

    if status.get("last_completed_seed") != seeds[-1]:

        raise ValueError(
            "Final completed seed mismatch"
        )

    scenarios = metadata.get("scenarios")

    if (
        not isinstance(scenarios, list)
        or len(scenarios) != configurations
    ):

        raise ValueError(
            "Incomplete scenario metadata"
        )

    case_ids = []

    for scenario in scenarios:

        if not isinstance(scenario, dict):

            raise ValueError(
                "Invalid scenario metadata object"
            )

        case_id = scenario.get("case_id")

        if (
            not isinstance(case_id, str)
            or CASE_ID_PATTERN.fullmatch(case_id) is None
        ):

            raise ValueError(
                "Invalid scenario identifier"
            )

        case_ids.append(case_id)

    if len(set(case_ids)) != len(case_ids):

        raise ValueError(
            "Duplicate scenario identifiers"
        )

    alpha = _finite_number(
        metadata.get("significance_level"),
        "significance_level",
    )

    confidence = _finite_number(
        metadata.get("confidence_level"),
        "confidence_level",
    )

    if not 0.0 < alpha < 1.0:

        raise ValueError(
            "Invalid significance level"
        )

    if not math.isclose(
        confidence,
        1.0 - alpha,
        rel_tol=1e-12,
        abs_tol=1e-15,
    ):

        raise ValueError(
            "Confidence level mismatch"
        )

    if metadata.get("standard_deviation_method") != "sample":

        raise ValueError(
            "Unexpected standard deviation method"
        )

    if metadata.get("confidence_interval_method") != (
        "Two-sided Student t interval for trial-level means"
    ):

        raise ValueError(
            "Unexpected confidence interval method"
        )

    if not isinstance(
        metadata.get("configuration"),
        dict,
    ):

        raise ValueError(
            "Missing recorded configuration"
        )

    config_hash = metadata.get(
        "configuration_sha256"
    )

    if (
        not isinstance(config_hash, str)
        or SHA256_PATTERN.fullmatch(config_hash) is None
    ):

        raise ValueError(
            "Invalid configuration fingerprint"
        )

    fingerprints = metadata.get(
        "source_file_sha256"
    )

    if (
        not isinstance(fingerprints, dict)
        or not fingerprints
    ):

        raise ValueError(
            "Missing source fingerprints"
        )

    for name, digest in fingerprints.items():

        _safe_relative_name(name)

        if (
            not isinstance(digest, str)
            or SHA256_PATTERN.fullmatch(digest) is None
        ):

            raise ValueError(
                "Invalid source fingerprint: " + name
            )

    if expected_experiment == RECOVERY_EXPERIMENT:

        if metadata.get("devices_per_trial") != 1:

            raise ValueError(
                "Unexpected controlled device count"
            )

        if metadata.get("observation_steps_per_trial") != 1:

            raise ValueError(
                "Unexpected recovery observation horizon"
            )

        if metadata.get("comparative_baselines_included") is not False:

            raise ValueError(
                "Comparative recovery results are not supported"
            )

    else:

        _positive_integer(
            metadata.get("devices"),
            "devices",
        )

        _positive_integer(
            metadata.get("steps_per_trial"),
            "steps_per_trial",
        )

        _positive_integer(
            metadata.get("controller_interval_steps"),
            "controller_interval_steps",
        )

        if _finite_number(
            metadata.get("time_step_seconds"),
            "time_step_seconds",
        ) <= 0:

            raise ValueError(
                "Invalid time-step duration"
            )

        if metadata.get("energy_units") != "normalized":

            raise ValueError(
                "Unexpected energy units"
            )

        if type(
            metadata.get("record_energy_trajectory")
        ) is not bool:

            raise ValueError(
                "Invalid trajectory recording flag"
            )


def load_verified_experiment(
    directory,
    *,
    project_root=None,
    expected_experiment=None,
):

    """Load a completed run after verifying its common contract."""

    directory, experiment = resolve_experiment_directory(
        directory,
        project_root=project_root,
        expected_experiment=expected_experiment,
    )

    status_path = directory / STATUS_FILENAME

    initial_status_hash = _file_sha256(status_path)

    status = read_json_object(status_path)

    validate_completed_status(status)

    manifest = verify_output_manifest(
        directory,
        status,
    )

    metadata_name = (
        "experiment_metadata.json"
        if experiment == RECOVERY_EXPERIMENT
        else "sweep_metadata.json"
    )

    if metadata_name not in manifest:

        raise ValueError(
            "Metadata missing from checksum manifest"
        )

    metadata = read_json_object(
        directory / metadata_name
    )

    validate_common_metadata(
        metadata,
        status,
        expected_experiment=experiment,
    )

    if _file_sha256(
        directory / metadata_name
    ) != manifest[metadata_name]:

        raise RuntimeError(
            "Metadata changed during verification"
        )

    if _file_sha256(status_path) != initial_status_hash:

        raise RuntimeError(
            "Execution status changed during verification"
        )

    return VerifiedExperiment(
        directory=directory,
        experiment=experiment,
        metadata=metadata,
        status=status,
        output_sha256=manifest,
        status_sha256=initial_status_hash,
    )


def read_verified_csv(
    experiment,
    filename,
    *,
    expected_fields=None,
    required_fields=(),
    allow_empty=False,
):

    """Read only a CSV belonging to the verified output manifest."""

    if not isinstance(experiment, VerifiedExperiment):

        raise TypeError(
            "Expected a verified experiment"
        )

    _safe_relative_name(filename)

    if not filename.endswith(".csv"):

        raise ValueError(
            "Expected a CSV output filename"
        )

    expected_hash = experiment.output_sha256.get(
        filename
    )

    if expected_hash is None:

        raise ValueError(
            "CSV is absent from verified output manifest"
        )

    path = experiment.directory / filename

    _reject_symlink_components(path)

    if _file_sha256(path) != expected_hash:

        raise RuntimeError(
            "CSV changed after experiment verification"
        )

    fields, rows = read_csv_records(
        path,
        expected_fields=expected_fields,
        required_fields=required_fields,
        allow_empty=allow_empty,
    )

    if _file_sha256(path) != expected_hash:

        raise RuntimeError(
            "CSV changed during reading"
        )

    return fields, rows


def reverify_experiment(experiment):

    """Recheck input integrity before completing a report."""

    if not isinstance(experiment, VerifiedExperiment):

        raise TypeError(
            "Expected a verified experiment"
        )

    status_path = (
        experiment.directory / STATUS_FILENAME
    )

    _reject_symlink_components(status_path)

    if _file_sha256(status_path) != experiment.status_sha256:

        raise RuntimeError(
            "Experiment status changed after loading"
        )

    current_status = read_json_object(status_path)

    validate_completed_status(current_status)

    if current_status != experiment.status:

        raise RuntimeError(
            "Recorded status differs from loaded status"
        )

    current_manifest = verify_output_manifest(
        experiment.directory,
        current_status,
    )

    if current_manifest != experiment.output_sha256:

        raise RuntimeError(
            "Experiment manifest changed after loading"
        )

    if _file_sha256(status_path) != experiment.status_sha256:

        raise RuntimeError(
            "Experiment status changed during reverification"
        )

    return True
