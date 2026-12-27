"""
Independent offline performance analysis for controlled
residual-energy ESP32 experiments.

Controlled residual energy is a controller input.
It is not a physical energy measurement.

Physical energy accounting and physical experiment
acceptance remain independent.
"""

import argparse
import csv
import hashlib
import json
import math
import re
import statistics

from collections import defaultdict
from pathlib import Path

import energy_analysis as physical_analysis


SCHEMA_VERSION = 1

CONTROLLED_PERCENTAGES = (90, 50, 20)

EXPECTED_MODES = {
    90: "HIGH",
    50: "MEDIUM",
    20: "LOW",
}

CONTROLLED_LOG_TYPES = {
    "IV_G_CONTROLLED_RUN_START": "controlled_start",
    "IV_G_CONTROLLED_RESULT_IDENTITY": "controlled_identity",
    "IV_G_CONTROLLED_FINAL_HEAP": "controlled_heap",
}

LOG_TYPES = {
    **physical_analysis.LOG_TYPES,
    **CONTROLLED_LOG_TYPES,
}

LOG_PATTERN = re.compile(
    r"(" + "|".join(
        re.escape(name)
        for name in sorted(
            LOG_TYPES,
            key=len,
            reverse=True
        )
    ) + r"):\s*(.*)"
)

FIELD_PATTERN = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)=([^,\s]+)"
)

ANSI_PATTERN = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
)


def require(condition, reason):

    if not condition:
        raise ValueError(reason)


def file_sha256(path):

    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:

        for block in iter(
            lambda: handle.read(1024 * 1024),
            b""
        ):
            digest.update(block)

    return digest.hexdigest()


def integer_field(row, name, minimum=0):

    value = row[name]

    require(
        type(value) is int
        or (
            isinstance(value, str)
            and re.fullmatch(r"-?[0-9]+", value)
            is not None
        ),
        "invalid_integer_" + name
    )

    value = int(value)

    require(
        value >= minimum,
        "out_of_range_" + name
    )

    return value


def finite_field(row, name):

    raw = row[name]

    require(
        not isinstance(raw, bool),
        "invalid_numeric_" + name
    )

    value = float(raw)

    require(
        math.isfinite(value),
        "nonfinite_" + name
    )

    return value


def read_controlled_firmware_log(path):
    """Parse identifiable records without modifying archived logs.

    Ambiguous segments are excluded with explicit diagnostics.
    Semantic validation remains the responsibility of downstream
    analysis functions.
    """
    import re
    import warnings

    records = defaultdict(list)

    marker_pattern = re.compile(
        r"(?:" + "|".join(
            re.escape(name)
            for name in sorted(
                LOG_TYPES,
                key=len,
                reverse=True
            )
        ) + r"):"
    )

    with Path(path).open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as handle:

        for line_number, line in enumerate(handle, 1):

            line = ANSI_PATTERN.sub("", line)

            markers = list(marker_pattern.finditer(line))

            for index, marker in enumerate(markers):

                end = (
                    markers[index + 1].start()
                    if index + 1 < len(markers)
                    else len(line)
                )

                tag = marker.group()[:-1]

                pairs = FIELD_PATTERN.findall(
                    line[marker.end():end]
                )

                fields = dict(pairs)

                if not pairs or len(fields) != len(pairs):

                    reason = (
                        "empty_record"
                        if not pairs
                        else "duplicate_fields"
                    )

                    warnings.warn(
                        "quarantined_firmware_segment:"
                        " line={} segment={} tag={} reason={}"
                        .format(
                            line_number,
                            index + 1,
                            tag,
                            reason
                        ),
                        RuntimeWarning
                    )

                    continue

                fields["source_line"] = line_number

                records[LOG_TYPES[tag]].append(fields)

    return records


def read_controlled_server_log(path):

    events = []

    with Path(path).open(
        "r",
        encoding="utf-8"
    ) as handle:

        for line_number, line in enumerate(
            handle, 1
        ):

            if not line.strip():
                continue

            event = json.loads(line)

            require(
                isinstance(event, dict),
                "invalid_server_event"
            )

            require(
                isinstance(event.get("event"), str),
                "missing_server_event_type"
            )

            event["source_line"] = line_number

            events.append(event)

    require(
        bool(events),
        "empty_controlled_server_log"
    )

    return events


def read_controlled_manifest(path):

    with Path(path).open(
        "r",
        encoding="utf-8"
    ) as handle:

        manifest = json.load(handle)

    require(
        isinstance(manifest, dict),
        "invalid_server_manifest"
    )

    return manifest


def verify_controlled_provenance(
    records,
    server_events,
    manifest
):

    starts = records.get(
        "controlled_start", []
    )

    require(
        len(starts) == 1,
        "one_controlled_startup_required"
    )

    start = starts[0]

    device = start["device_id"]

    require(
        isinstance(device, str) and bool(device),
        "invalid_controlled_device_identity"
    )

    run_id = integer_field(
        start,
        "controlled_run_id",
        minimum=1
    )

    dynamic = (
        manifest.get("controlled_energy_mode") == "dynamic"
    )

    schedule_fields = {
        "controlled_energy_mode": "dynamic",
        "controlled_energy_schedule": "90:50:20",
        "controlled_energy_stage_duration_s": 300,
        "controlled_energy_total_duration_s": 900,
        "controlled_initial_energy_percent": 90,
    }

    def verify_dynamic_identity(row, firmware=False):
        require(
            "controlled_energy_percent" not in row,
            "unexpected_fixed_energy_in_dynamic_campaign"
        )

        for field, expected_value in schedule_fields.items():
            if firmware and type(expected_value) is int:
                actual = integer_field(row, field)
            else:
                actual = row.get(field)

            require(
                type(actual) is type(expected_value)
                and actual == expected_value,
                "dynamic_identity_mismatch:" + field
            )

    source_start_us = None

    if dynamic:
        verify_dynamic_identity(manifest)
        verify_dynamic_identity(start, firmware=True)

        percent = None

        accounting = records.get(
            "application_final_accounting", []
        )

        require(
            len(accounting) == 1,
            "one_dynamic_final_accounting_required"
        )

        final = accounting[0]

        source_start_us = integer_field(
            final, "source_start_us", minimum=1
        )

        require(
            integer_field(final, "duration_s") == 900
            and integer_field(final, "accounting_valid") == 1,
            "invalid_dynamic_final_accounting"
        )

        require(
            integer_field(final, "observation_end_us")
            == source_start_us + 900000000,
            "dynamic_observation_window_mismatch"
        )

        traffic = records.get("traffic", [])

        require(
            bool(traffic),
            "missing_dynamic_traffic_time_reference"
        )

        for row in traffic:
            require(
                integer_field(row, "source_start_us")
                == source_start_us,
                "mixed_dynamic_time_origin"
            )

        stopped = records.get(
            "application_transport_stopped", []
        )

        require(
            len(stopped) == 1,
            "one_dynamic_transport_stop_required"
        )

        require(
            integer_field(stopped[0], "source_start_us")
            == source_start_us
            and integer_field(
                stopped[0], "configured_duration_s"
            ) == 900,
            "dynamic_transport_time_reference_mismatch"
        )

    else:
        require(
            start.get("controlled_energy_mode") != "dynamic",
            "unexpected_dynamic_firmware_identity"
        )

        percent = integer_field(
            start, "controlled_energy_percent"
        )

        require(
            percent in CONTROLLED_PERCENTAGES,
            "unsupported_controlled_energy_percentage"
        )

    require(
        start["energy_input_source"] == "controlled",
        "invalid_firmware_energy_source"
    )

    for field in (
        "physical_energy_measurement_enabled",
        "physical_energy_measurement_valid",
    ):

        require(
            integer_field(start, field) == 0,
            "unexpected_firmware_" + field
        )

        require(
            manifest.get(field) is False,
            "unexpected_manifest_" + field
        )

    require(
        manifest.get("energy_input_source")
        == "controlled",
        "invalid_manifest_energy_source"
    )

    if not dynamic:
        require(
            type(manifest.get("controlled_energy_percent")) is int
            and manifest["controlled_energy_percent"] == percent,
            "firmware_server_energy_percentage_mismatch"
        )

        require(
            math.isclose(
                finite_field(
                    manifest, "configured_residual_energy"
                ),
                percent / 100.0,
                rel_tol=0.0,
                abs_tol=1e-9
            ),
            "manifest_residual_energy_mismatch"
        )

    campaign = manifest.get("campaign_id")

    require(
        isinstance(campaign, str)
        and re.fullmatch(
            r"[0-9a-f]{64}",
            campaign
        ) is not None,
        "invalid_server_campaign_identity"
    )

    require(
        manifest.get("configuration_scope")
        == "server_expected_condition",
        "invalid_manifest_configuration_scope"
    )

    require(
        manifest.get("firmware_source_verified")
        is False,
        "unexpected_firmware_attestation_claim"
    )

    require(
        isinstance(
            manifest.get(
                "experimental_udp_configuration"
            ),
            dict
        ),
        "missing_udp_experiment_configuration"
    )

    for event in server_events:

        require(
            event.get("campaign_id") == campaign,
            "mixed_server_campaign_identity"
        )

        require(
            event.get("energy_input_source")
            == "controlled",
            "mixed_server_energy_source"
        )

        if dynamic:
            verify_dynamic_identity(event)
        else:
            require(
                type(event.get("controlled_energy_percent")) is int
                and event["controlled_energy_percent"] == percent,
                "mixed_server_energy_percentage"
            )

        require(
            event.get(
                "physical_energy_measurement_enabled"
            ) is False,
            "unexpected_server_physical_measurement"
        )

        require(
            event.get(
                "physical_energy_measurement_valid"
            ) is False,
            "unexpected_server_physical_validity"
        )

        require(
            event.get("configuration_scope")
            == "server_expected_condition",
            "invalid_server_configuration_scope"
        )

        require(
            event.get("firmware_source_verified")
            is False,
            "unexpected_server_attestation_claim"
        )

        if "device_id" in event:

            require(
                event["device_id"] == device,
                "unrelated_server_device"
            )

    for category, rows in records.items():

        for row in rows:

            require(
                row["source_line"]
                >= start["source_line"],
                "record_precedes_controlled_startup"
            )

            if "device_id" in row:

                require(
                    row["device_id"] == device,
                    "mixed_firmware_device_identity"
                )

            if "boot_counter" in row:

                require(
                    integer_field(
                        row,
                        "boot_counter",
                        minimum=1
                    ) == run_id,
                    "mixed_firmware_boot_identity"
                )

            if "controlled_run_id" in row:

                require(
                    integer_field(
                        row,
                        "controlled_run_id",
                        minimum=1
                    ) == run_id,
                    "mixed_controlled_run_identity"
                )

            if "energy_run_id" in row:

                require(
                    integer_field(
                        row,
                        "energy_run_id"
                    ) == 0,
                    "unexpected_physical_energy_run"
                )

            if dynamic:
                if (
                    category in (
                        "controlled_start",
                        "controlled_identity",
                        "controlled_heap",
                    )
                    or any(
                        field in row
                        for field in schedule_fields
                    )
                ):
                    verify_dynamic_identity(
                        row, firmware=True
                    )

                require(
                    "controlled_energy_percent" not in row,
                    "mixed_fixed_dynamic_firmware_identity"
                )

            elif "controlled_energy_percent" in row:
                require(
                    integer_field(
                        row, "controlled_energy_percent"
                    ) == percent,
                    "mixed_firmware_energy_percentage"
                )

    require(
        not records.get("energy", []),
        "unexpected_physical_energy_accounting"
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "device_id": device,
        "controlled_run_id": run_id,
        "controlled_energy_percent": percent,
        "configured_residual_energy":
            None if dynamic else percent / 100.0,
        "expected_controller_mode":
            None if dynamic else EXPECTED_MODES[percent],
        **(
            {
                **schedule_fields,
                "application_source_start_us": source_start_us,
                "dynamic_stage_timing_verified": False,
            }
            if dynamic else {}
        ),
        "campaign_id": campaign,
        "energy_input_source": "controlled",
        "physical_energy_measurement_enabled": False,
        "physical_energy_measurement_valid": False,
        "startup_source_line": start["source_line"],
        "startup_manifest_correspondence_valid": True,
        "firmware_source_attested": False,
        "controller_input_verified": False,
        "protocol_execution_valid": False,
        "performance_measurement_valid": False,
        "experimental_acceptance": False,
    }


def load_controlled_inputs(
    firmware_log,
    server_log,
    manifest_path
):

    firmware_log = Path(firmware_log)
    server_log = Path(server_log)
    manifest_path = Path(manifest_path)

    paths = (
        firmware_log,
        server_log,
        manifest_path,
    )

    for path in paths:

        require(
            path.is_file(),
            "missing_input_file:" + str(path)
        )

    require(
        len({
            path.resolve()
            for path in paths
        }) == 3,
        "input_files_must_be_distinct"
    )

    before = {
        str(path): file_sha256(path)
        for path in paths
    }

    records = read_controlled_firmware_log(
        firmware_log
    )

    events = read_controlled_server_log(
        server_log
    )

    manifest = read_controlled_manifest(
        manifest_path
    )

    provenance = verify_controlled_provenance(
        records,
        events,
        manifest
    )

    after = {
        str(path): file_sha256(path)
        for path in paths
    }

    require(
        before == after,
        "input_files_changed_during_analysis"
    )

    provenance["input_sha256"] = before

    return records, events, manifest, provenance



def signed_integer_field(row, name):

    value = row[name]

    require(
        type(value) is int
        or (
            isinstance(value, str)
            and re.fullmatch(r"-?[0-9]+", value)
            is not None
        ),
        "invalid_signed_integer_" + name
    )

    return int(value)


def controlled_result_metadata(provenance):

    metadata = {
        "device_id": provenance["device_id"],
        "controlled_run_id":
            provenance["controlled_run_id"],
        "controlled_energy_percent":
            provenance["controlled_energy_percent"],
        "campaign_id":
            provenance["campaign_id"],
        "energy_input_source": "controlled",
        "physical_energy_measurement_valid": 0,
    }

    if provenance.get("controlled_energy_mode") == "dynamic":

        for field in (
            "controlled_energy_mode",
            "controlled_energy_schedule",
            "controlled_energy_stage_duration_s",
            "controlled_energy_total_duration_s",
            "controlled_initial_energy_percent",
            "application_source_start_us",
            "dynamic_stage_timing_verified",
        ):
            metadata[field] = provenance[field]

    return metadata


def extract_controlled_operation_latencies(
    records,
    provenance
):

    observations = []

    metadata = controlled_result_metadata(
        provenance
    )

    for event in records.get("operations", []):

        row = {
            **metadata,
            "source_line": event["source_line"],
            "operation": event.get("operation", ""),
            "boot_counter": "",
            "key_update_attempt_id": "",
            "recovery_invocation_id": "",
            "operation_result": "",
            "operation_start_us": "",
            "operation_end_us": "",
            "operation_duration_us": "",
            "operation_duration_ms": "",
            "operation_execution_success": "",
            "timing_valid": 0,
            "performance_observation_valid": 0,
            "isolated_operation_energy_valid": 0,
            "rejection_reason": "",
        }

        try:

            require(
                event["device_id"]
                == provenance["device_id"],
                "operation_device_mismatch"
            )

            boot = integer_field(
                event,
                "boot_counter",
                minimum=1
            )

            require(
                boot == provenance["controlled_run_id"],
                "operation_boot_mismatch"
            )

            operation = event["operation"]

            require(
                isinstance(operation, str)
                and bool(operation),
                "invalid_operation_name"
            )

            attempt = integer_field(
                event,
                "key_update_attempt_id"
            )

            recovery = integer_field(
                event,
                "recovery_invocation_id"
            )

            result = signed_integer_field(
                event,
                "operation_result"
            )

            row.update({
                "boot_counter": boot,
                "key_update_attempt_id": attempt,
                "recovery_invocation_id": recovery,
                "operation_result": result,
                "operation_execution_success":
                    int(result == 0),
            })

            for field in (
                "before_snapshot_valid",
                "after_snapshot_valid",
                "sample_window_valid",
                "sample_count_sufficient",
                "isolated_operation_energy_valid",
            ):

                require(
                    integer_field(event, field) == 0,
                    "unexpected_physical_validity_" + field
                )

            for field in (
                "before_sample_us",
                "after_sample_us",
                "before_energy_uj",
                "after_energy_uj",
                "before_sample_count",
                "after_sample_count",
                "sample_intervals",
                "sampled_window_energy_uj",
            ):

                require(
                    integer_field(event, field) == 0,
                    "unexpected_physical_sample_" + field
                )

            # Physical sampling is disabled in controlled
            # experiments. The unavailable-window sentinel
            # must not be interpreted as measured energy.
            require(
                signed_integer_field(
                    event,
                    "sampled_window_duration_us"
                ) == -1,
                "unexpected_physical_sampling_window"
            )

            require(
                integer_field(
                    event,
                    "timing_valid"
                ) == 1,
                "firmware_timing_invalid"
            )

            start = integer_field(
                event,
                "operation_start_us",
                minimum=1
            )

            end = integer_field(
                event,
                "operation_end_us",
                minimum=1
            )

            duration = integer_field(
                event,
                "operation_duration_us"
            )

            require(
                end >= start,
                "operation_timestamp_order_invalid"
            )

            require(
                duration == end - start,
                "operation_duration_mismatch"
            )

            row.update({
                "operation_start_us": start,
                "operation_end_us": end,
                "operation_duration_us": duration,
                "operation_duration_ms":
                    duration / 1000.0,
                "timing_valid": 1,
                "performance_observation_valid": 1,
            })

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            row["rejection_reason"] = str(error)

        observations.append(row)

    # Reject repeated copies of the same measurement.
    indexed = defaultdict(list)

    for row in observations:

        if row["performance_observation_valid"] != 1:
            continue

        identity = (
            row["device_id"],
            row["boot_counter"],
            row["key_update_attempt_id"],
            row["recovery_invocation_id"],
            row["operation"],
            row["operation_start_us"],
            row["operation_end_us"],
        )

        indexed[identity].append(row)

    for group in indexed.values():

        if len(group) > 1:

            for row in group:

                row["performance_observation_valid"] = 0

                row["rejection_reason"] = (
                    "duplicate_operation_measurement"
                )

    return observations


def controlled_percentile(values, probability):

    require(
        bool(values),
        "empty_percentile_input"
    )

    require(
        0.0 <= probability <= 1.0,
        "invalid_percentile_probability"
    )

    ordered = sorted(values)

    position = probability * (len(ordered) - 1)

    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return float(ordered[lower])

    fraction = position - lower

    return (
        ordered[lower]
        + fraction
        * (ordered[upper] - ordered[lower])
    )


def summarize_controlled_operation_latencies(
    observations,
    provenance
):

    grouped = defaultdict(list)

    for row in observations:

        grouped[row["operation"]].append(row)

    output = []

    for operation, rows in sorted(grouped.items()):

        valid = [
            row for row in rows
            if row["performance_observation_valid"] == 1
        ]

        successful = [
            row for row in valid
            if row["operation_execution_success"] == 1
        ]

        failed = [
            row for row in valid
            if row["operation_execution_success"] == 0
        ]

        rejected_count = len(rows) - len(valid)

        # Successful and failed executions are kept separate.
        for outcome, selected in (
            ("success", successful),
            ("failure", failed),
        ):

            values = [
                row["operation_duration_us"]
                for row in selected
            ]

            count = len(values)

            result = {
                **controlled_result_metadata(provenance),
                "operation": operation,
                "execution_outcome": outcome,
                "total_observed_records": len(rows),
                "valid_timing_records": len(valid),
                "rejected_timing_records": rejected_count,
                "successful_timing_records": len(successful),
                "failed_timing_records": len(failed),
                "sample_count": count,
                "mean_latency_us": "",
                "median_latency_us": "",
                "sample_std_latency_us": "",
                "minimum_latency_us": "",
                "maximum_latency_us": "",
                "p95_latency_us": "",
                "mean_latency_ms": "",
                "latency_statistics_available": 0,
                "sample_std_available": 0,
                "all_observed_timing_records_valid":
                    int(rejected_count == 0),
                "complete_execution_capture_verified": 0,
                "final_experiment_accepted": 0,
            }

            if count > 0:

                mean = statistics.mean(values)

                result.update({
                    "mean_latency_us": mean,
                    "median_latency_us":
                        statistics.median(values),
                    "minimum_latency_us": min(values),
                    "maximum_latency_us": max(values),
                    "p95_latency_us":
                        controlled_percentile(
                            values, 0.95
                        ),
                    "mean_latency_ms": mean / 1000.0,
                    "latency_statistics_available": 1,
                })

            if count >= 2:

                result["sample_std_latency_us"] = (
                    statistics.stdev(values)
                )

                result["sample_std_available"] = 1

            output.append(result)

    return output



def controlled_finite_number(row, name):

    value = row[name]

    require(
        type(value) in (int, float)
        or (
            isinstance(value, str)
            and bool(value.strip())
        ),
        "invalid_numeric_field_" + name
    )

    value = float(value)

    require(
        math.isfinite(value),
        "nonfinite_numeric_field_" + name
    )

    return value


def expected_controlled_policy(
    energy,
    traffic,
    synchronization
):

    require(
        0.0 <= energy <= 1.0,
        "invalid_normalized_energy"
    )

    require(
        math.isfinite(traffic) and traffic >= 0.0,
        "invalid_offered_traffic"
    )

    require(
        synchronization in (
            "SYNCED", "DEGRADED", "UNSYNC"
        ),
        "invalid_synchronization"
    )

    if energy > 0.70:

        mode = "HIGH"
        probability = 1.0
        tx_limit = 5
        depth = 10
        interval = 10 if traffic > 2.0 else 20

    elif energy > 0.30:

        mode = "MEDIUM"
        probability = 0.5
        tx_limit = 2
        depth = 6
        interval = 20

    else:

        mode = "LOW"
        probability = 0.0
        tx_limit = 1
        depth = 3
        interval = 10

    if synchronization == "DEGRADED":

        interval = min(interval, 20)

    elif synchronization == "UNSYNC":

        interval = 10

    return {
        "mode": mode,
        "whitening_probability": probability,
        "key_update_interval_s": interval,
        "tx_limit_pps": tx_limit,
        "recovery_depth": depth,
        "effective_tx_rate_pps":
            min(traffic, tx_limit),
    }


def extract_controlled_controller_decisions(
    server_log,
    provenance
):

    rows = []

    dynamic = (
        provenance.get("controlled_energy_mode")
        == "dynamic"
    )

    if dynamic:

        require(
            provenance[
                "startup_manifest_correspondence_valid"
            ] is True,
            "unverified_dynamic_provenance"
        )

        schedule_fields = (
            "controlled_energy_mode",
            "controlled_energy_schedule",
            "controlled_energy_stage_duration_s",
            "controlled_energy_total_duration_s",
            "controlled_initial_energy_percent",
        )

        permitted_energies = tuple(
            int(value) / 100.0
            for value in provenance[
                "controlled_energy_schedule"
            ].split(":")
        )

        require(
            permitted_energies == (0.9, 0.5, 0.2),
            "unsupported_dynamic_energy_schedule"
        )

        expected_energy = None

    else:

        expected_energy = (
            provenance["controlled_energy_percent"]
            / 100.0
        )

    metadata = controlled_result_metadata(
        provenance
    )

    with Path(server_log).open(
        "r",
        encoding="utf-8"
    ) as handle:

        for line_number, line in enumerate(handle, 1):

            if not line.strip():
                continue

            event = json.loads(line)

            if (
                event.get("event")
                != "IV_G_CONTROLLER_DECISION"
            ):
                continue

            row = {
                **event,
                **metadata,
                "source_line": line_number,
                "expected_controlled_energy":
                    expected_energy,
                "controlled_energy_correspondence_valid": 0,
                "policy_consistent": 0,
                "controller_decision_valid": 0,
                "matching_device_application_observed": 0,
                "rejection_reason": "",
            }

            if dynamic:
                row["dynamic_schedule_membership_valid"] = 0

            try:

                require(
                    event["device_id"]
                    == provenance["device_id"],
                    "controller_device_mismatch"
                )

                require(
                    event["campaign_id"]
                    == provenance["campaign_id"],
                    "controller_campaign_mismatch"
                )

                require(
                    event["energy_input_source"]
                    == "controlled",
                    "invalid_controller_energy_source"
                )

                if dynamic:

                    require(
                        "controlled_energy_percent" not in event,
                        "unexpected_fixed_energy_condition"
                    )

                    for field in schedule_fields:

                        require(
                            type(event[field])
                            is type(provenance[field])
                            and event[field] == provenance[field],
                            "controller_schedule_mismatch:" + field
                        )

                else:

                    require(
                        type(event["controlled_energy_percent"])
                        is int
                        and event["controlled_energy_percent"]
                        == provenance["controlled_energy_percent"],
                        "controller_energy_condition_mismatch"
                    )

                require(
                    event["physical_energy_measurement_enabled"]
                    is False,
                    "unexpected_physical_measurement"
                )

                require(
                    event["physical_energy_measurement_valid"]
                    is False,
                    "unexpected_physical_energy_validity"
                )

                interval = event["control_interval_id"]

                require(
                    type(interval) is int
                    and 1 <= interval <= 9007199254740991,
                    "invalid_controller_interval"
                )

                require(
                    event["challenge_verified"] is True,
                    "unverified_control_observation"
                )

                energy = controlled_finite_number(
                    event, "energy"
                )

                traffic = controlled_finite_number(
                    event, "offered_traffic_pps"
                )

                if dynamic:

                    require(
                        any(
                            math.isclose(
                                energy,
                                permitted,
                                rel_tol=0.0,
                                abs_tol=1e-6
                            )
                            for permitted in permitted_energies
                        ),
                        "energy_outside_dynamic_schedule"
                    )

                    row["dynamic_schedule_membership_valid"] = 1

                    # Membership does not establish independent
                    # correspondence with the scheduled time stage.
                    row["expected_controlled_energy"] = None

                    row[
                        "controlled_energy_correspondence_valid"
                    ] = 0

                else:

                    require(
                        math.isclose(
                            energy,
                            expected_energy,
                            rel_tol=0.0,
                            abs_tol=1e-6
                        ),
                        "observed_controlled_energy_mismatch"
                    )

                    row[
                        "controlled_energy_correspondence_valid"
                    ] = 1

                for name in (
                    "time_unix",
                    "observation_age_s",
                    "energy_age_us",
                    "traffic_age_us",
                ):

                    value = controlled_finite_number(
                        event, name
                    )

                    require(
                        value >= 0,
                        "negative_" + name
                    )

                require(
                    controlled_finite_number(
                        event, "energy_age_us"
                    ) <= 100000,
                    "energy_observation_age_exceeded"
                )

                require(
                    controlled_finite_number(
                        event, "traffic_age_us"
                    ) < 1000000,
                    "traffic_observation_age_exceeded"
                )

                expected = expected_controlled_policy(
                    energy,
                    traffic,
                    event["synchronization"]
                )

                for name in (
                    "key_update_interval_s",
                    "tx_limit_pps",
                    "recovery_depth",
                ):

                    require(
                        type(event[name]) is int,
                        "invalid_integer_policy_" + name
                    )

                for name, value in expected.items():

                    if name in (
                        "whitening_probability",
                        "effective_tx_rate_pps",
                    ):

                        actual = controlled_finite_number(
                            event, name
                        )

                        require(
                            math.isclose(
                                actual,
                                value,
                                rel_tol=1e-9,
                                abs_tol=1e-9
                            ),
                            "policy_mismatch_" + name
                        )

                    else:

                        require(
                            event[name] == value,
                            "policy_mismatch_" + name
                        )

                row["policy_consistent"] = 1
                row["controller_decision_valid"] = 1

            except (
                KeyError,
                ValueError,
                TypeError,
                OverflowError,
            ) as error:

                row["rejection_reason"] = str(error)

            rows.append(row)

    indexed = defaultdict(list)

    for row in rows:

        device = row.get("device_id")
        interval = row.get("control_interval_id")

        if (
            isinstance(device, str)
            and type(interval) is int
        ):

            indexed[(device, interval)].append(row)

    for group in indexed.values():

        if len(group) > 1:

            for row in group:

                row["controller_decision_valid"] = 0

                row["rejection_reason"] = (
                    "duplicate_or_ambiguous_controller_decision"
                )

    return rows


def extract_controlled_controller_correspondence(
    records,
    decisions,
    provenance
):

    indexed = defaultdict(list)

    for decision in decisions:

        device = decision.get("device_id")
        interval = decision.get("control_interval_id")

        if (
            isinstance(device, str)
            and type(interval) is int
        ):

            indexed[(device, interval)].append(
                decision
            )

    observations = []
    matched = set()

    metadata = controlled_result_metadata(
        provenance
    )

    for event in records.get("config_applied", []):

        row = {
            **event,
            **metadata,
            "server_decision_source_line": "",
            "server_energy": "",
            "server_offered_traffic_pps": "",
            "server_synchronization": "",
            "configured_effective_rate_pps": "",
            "configuration_response_elapsed_us": "",
            "configuration_correspondence_valid": 0,
            "rejection_reason": "",
        }

        try:

            require(
                event["device_id"]
                == provenance["device_id"],
                "configuration_device_mismatch"
            )

            boot = integer_field(
                event,
                "boot_counter",
                minimum=1
            )

            require(
                boot == provenance["controlled_run_id"],
                "configuration_boot_mismatch"
            )

            require(
                integer_field(
                    event,
                    "energy_run_id"
                ) == 0,
                "unexpected_physical_energy_run"
            )

            interval = integer_field(
                event,
                "control_interval_id",
                minimum=1
            )

            require(
                interval <= 9007199254740991,
                "invalid_control_interval"
            )

            require(
                integer_field(
                    event,
                    "profile_applied"
                ) == 1,
                "profile_not_applied"
            )

            observed = integer_field(
                event,
                "observation_time_us"
            )

            applied = integer_field(
                event,
                "applied_at_us",
                minimum=1
            )

            deadline = integer_field(
                event,
                "configuration_deadline_us",
                minimum=1
            )

            require(
                observed <= applied < deadline,
                "invalid_configuration_application_timing"
            )

            for name in (
                "is_control_report",
                "initial_control_exchange",
                "repeated_profile",
                "rekey",
            ):

                require(
                    integer_field(event, name)
                    in (0, 1),
                    "invalid_" + name
                )

            matches = indexed.get(
                (event["device_id"], interval),
                []
            )

            require(
                len(matches) == 1,
                "missing_or_ambiguous_server_decision"
            )

            decision = matches[0]

            require(
                decision["controller_decision_valid"] == 1,
                "invalid_server_controller_decision"
            )

            require(
                event["mode"] == decision["mode"],
                "configuration_mode_mismatch"
            )

            require(
                math.isclose(
                    controlled_finite_number(
                        event,
                        "whitening_probability"
                    ),
                    float(
                        decision["whitening_probability"]
                    ),
                    rel_tol=0.0,
                    abs_tol=1e-9
                ),
                "configuration_whitening_mismatch"
            )

            for name in (
                "key_update_interval_s",
                "tx_limit_pps",
                "recovery_depth",
            ):

                require(
                    integer_field(event, name)
                    == decision[name],
                    "configuration_mismatch_" + name
                )

            row.update({
                "boot_counter": boot,
                "control_interval_id": interval,
                "server_decision_source_line":
                    decision["source_line"],
                "server_energy":
                    decision["energy"],
                "server_offered_traffic_pps":
                    decision["offered_traffic_pps"],
                "server_synchronization":
                    decision["synchronization"],
                "configured_effective_rate_pps":
                    decision["effective_tx_rate_pps"],
                "configuration_response_elapsed_us":
                    applied - observed,
                "configuration_correspondence_valid": 1,
            })

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            row["rejection_reason"] = str(error)

        observations.append(row)

    # Repeated legitimate applications are allowed.
    # Duplicate copies of an identical application are not.

    applications = defaultdict(list)

    for row in observations:

        if row["configuration_correspondence_valid"] != 1:
            continue

        identity = (
            row["device_id"],
            row["boot_counter"],
            row["control_interval_id"],
            int(row["applied_at_us"]),
            int(row["observation_time_us"]),
            int(row["epoch"]),
        )

        applications[identity].append(row)

    for group in applications.values():

        if len(group) > 1:

            for row in group:

                row[
                    "configuration_correspondence_valid"
                ] = 0

                row["rejection_reason"] = (
                    "duplicate_configuration_application"
                )

    for row in observations:

        if row["configuration_correspondence_valid"] == 1:

            matched.add(
                row["server_decision_source_line"]
            )

    decision_status = []

    for decision in decisions:

        row = dict(decision)

        row["matching_device_application_observed"] = int(
            row["source_line"] in matched
        )

        decision_status.append(row)

    return observations, decision_status


def summarize_controlled_controller_correspondence(
    observations,
    decisions,
    provenance
):

    valid_decisions = [
        row for row in decisions
        if row["controller_decision_valid"] == 1
    ]

    matched_decisions = [
        row for row in valid_decisions
        if row["matching_device_application_observed"] == 1
    ]

    valid_applications = [
        row for row in observations
        if row["configuration_correspondence_valid"] == 1
    ]

    latencies = [
        row["configuration_response_elapsed_us"]
        for row in valid_applications
    ]

    all_decisions_valid = (
        bool(decisions)
        and len(valid_decisions) == len(decisions)
    )

    all_applications_valid = (
        bool(observations)
        and len(valid_applications) == len(observations)
    )

    all_decisions_matched = (
        bool(valid_decisions)
        and len(matched_decisions) == len(valid_decisions)
    )

    return {
        **controlled_result_metadata(provenance),
        "server_decision_count": len(decisions),
        "valid_server_decision_count":
            len(valid_decisions),
        "rejected_server_decision_count":
            len(decisions) - len(valid_decisions),
        "matched_server_decision_count":
            len(matched_decisions),
        "unmatched_valid_server_decision_count":
            len(valid_decisions) - len(matched_decisions),
        "configuration_application_count":
            len(observations),
        "valid_configuration_application_count":
            len(valid_applications),
        "rejected_configuration_application_count":
            len(observations) - len(valid_applications),
        "mean_configuration_response_us":
            statistics.mean(latencies)
            if latencies else "",
        "p95_configuration_response_us":
            controlled_percentile(latencies, 0.95)
            if latencies else "",
        "all_observed_decisions_valid":
            int(all_decisions_valid),
        "all_observed_applications_valid":
            int(all_applications_valid),
        "all_valid_decisions_matched":
            int(all_decisions_matched),
        "observed_controller_correspondence_valid":
            int(
                all_decisions_valid
                and all_applications_valid
                and all_decisions_matched
            ),
        "complete_execution_capture_verified": 0,
        "final_experiment_accepted": 0,
    }


def summarize_dynamic_stage_correspondence(
    records,
    decisions,
    provenance
):
    """Report observed dynamic stage correspondence.

    Schedule membership and firmware observation timing
    are distinct from complete execution verification.
    """
    from collections import Counter, defaultdict

    require(
        provenance.get("controlled_energy_mode") == "dynamic",
        "dynamic_provenance_required"
    )

    require(
        provenance.get(
            "startup_manifest_correspondence_valid"
        ) is True,
        "unverified_dynamic_provenance"
    )

    origin = provenance["application_source_start_us"]

    stage_us = (
        provenance["controlled_energy_stage_duration_s"]
        * 1000000
    )

    duration_us = (
        provenance["controlled_energy_total_duration_s"]
        * 1000000
    )

    schedule = tuple(
        int(value) / 100.0
        for value in provenance[
            "controlled_energy_schedule"
        ].split(":")
    )

    require(
        stage_us > 0
        and duration_us == stage_us * len(schedule),
        "invalid_dynamic_schedule_duration"
    )

    def expected_energy(timestamp):

        elapsed = timestamp - origin

        if elapsed < 0 or elapsed >= duration_us:
            return None

        return schedule[elapsed // stage_us]

    observations, decision_status = (
        extract_controlled_controller_correspondence(
            records,
            decisions,
            provenance
        )
    )

    decision_index = defaultdict(list)

    for row in decisions:

        if row["controller_decision_valid"] == 1:

            key = (
                row["device_id"],
                row["control_interval_id"]
            )

            decision_index[key].append(row)

    valid_keys = {
        key for key, rows in decision_index.items()
        if len(rows) == 1
    }

    applications = defaultdict(list)

    counts = Counter()
    decision_counts = Counter()
    details = []

    for row in observations:

        if row["configuration_correspondence_valid"] != 1:

            counts["rejected_configuration"] += 1
            continue

        key = (
            row["device_id"],
            int(row["control_interval_id"])
        )

        if key not in valid_keys:

            counts["missing_unique_valid_decision"] += 1
            continue

        decision = decision_index[key][0]

        observed = int(row["observation_time_us"])
        applied = int(row["applied_at_us"])
        repeated = int(row["repeated_profile"])

        energy = float(decision["energy"])
        expected = expected_energy(observed)

        if expected is None:

            status = "outside_application_window"

        elif math.isclose(
            energy,
            expected,
            rel_tol=0.0,
            abs_tol=1e-6
        ):

            status = "same_stage_application"

        elif repeated == 1:

            status = "repeated_cross_stage_application"

        else:

            status = "nonrepeated_cross_stage_application"

        counts[status] += 1

        item = {
            "device_id": key[0],
            "control_interval_id": key[1],
            "observation_time_us": observed,
            "applied_at_us": applied,
            "observation_elapsed_s":
                (observed - origin) / 1000000.0,
            "application_elapsed_s":
                (applied - origin) / 1000000.0,
            "decision_energy": energy,
            "expected_stage_energy": expected,
            "repeated_profile": repeated,
            "stage_correspondence_status": status,
            "independent_decision_origin_verified": 0
        }

        applications[key].append(item)
        details.append(item)

    for key in valid_keys:

        rows = applications.get(key, [])

        if not rows:

            decision_counts["unmatched_decision"] += 1
            continue

        first = min(
            rows,
            key=lambda row: row["applied_at_us"]
        )

        status = first["stage_correspondence_status"]

        if status == "same_stage_application":

            decision_counts[
                "first_observation_stage_matches"
            ] += 1

        elif status == "outside_application_window":

            decision_counts[
                "first_observation_outside_window"
            ] += 1

        else:

            decision_counts[
                "first_observation_stage_mismatch"
            ] += 1

    require(
        sum(counts.values()) == len(observations),
        "dynamic_application_accounting_mismatch"
    )

    require(
        sum(decision_counts.values()) == len(valid_keys),
        "dynamic_decision_accounting_mismatch"
    )

    summary = {
        **controlled_result_metadata(provenance),

        "server_decision_count": len(decisions),

        "unique_valid_server_decision_count":
            len(valid_keys),

        "configuration_application_count":
            len(observations),

        "same_stage_application_count":
            counts["same_stage_application"],

        "repeated_cross_stage_application_count":
            counts["repeated_cross_stage_application"],

        "nonrepeated_cross_stage_application_count":
            counts["nonrepeated_cross_stage_application"],

        "outside_application_window_count":
            counts["outside_application_window"],

        "missing_unique_valid_decision_count":
            counts["missing_unique_valid_decision"],

        "rejected_configuration_count":
            counts["rejected_configuration"],

        "first_observation_stage_match_count":
            decision_counts[
                "first_observation_stage_matches"
            ],

        "first_observation_stage_mismatch_count":
            decision_counts[
                "first_observation_stage_mismatch"
            ],

        "first_observation_outside_window_count":
            decision_counts[
                "first_observation_outside_window"
            ],

        "unmatched_valid_decision_count":
            decision_counts["unmatched_decision"],

        "independent_decision_origin_verified": 0,
        "dynamic_stage_timing_verified": False,
        "complete_execution_capture_verified": 0,
        "final_experiment_accepted": 0
    }

    return summary, details


def summarize_controlled_application_metrics(
    records,
    server_log,
    provenance
):
    """Summarize run-scoped application and key telemetry.

    Controlled residual-energy inputs are not physical energy
    measurements. Server deliveries are matched by packet identity.
    """
    import energy_analysis as energy
    from collections import Counter

    runs = energy.extract_completed_application_runs(
        records,
        controlled_provenance=provenance
    )

    observations = energy.extract_application_delivery_observations(
        records,
        server_log,
        controlled_provenance=provenance
    )

    key_capture = energy.verify_key_execution_capture(
        records,
        controlled_provenance=provenance
    )

    result = {
        **controlled_result_metadata(provenance),
        "application_metrics_valid": 0,
        "key_capture_verified": 0,
        "final_experiment_accepted": 0,
        "physical_energy_measurement_valid": 0,
        "rejection_reason": "",
    }

    if len(runs) != 1 or runs[0]["complete_run_verified"] != 1:
        result["rejection_reason"] = "incomplete_application_run"
        return result, observations, key_capture

    run = runs[0]

    result.update(run)

    transmitted = run["initial_tx_completed"]
    generated = run["generated"]
    duration = run["duration_s"]

    valid = [
        row for row in observations
        if row["correspondence_valid"] == 1
    ]

    delivered = sum(
        int(row["server_delivery_observed"])
        for row in valid
    )

    configurations = {
        (
            row["payload_bytes"],
            row["offered_load_pps"],
            row["configured_loss_percent"]
        )
        for row in valid
    }

    if (
        len(observations) != transmitted
        or len(valid) != transmitted
        or len(configurations) != 1
        or transmitted <= 0
        or generated <= 0
        or duration <= 0
        or not run["ack_ok"] <= delivered <= transmitted <= generated
        or any(
            row["device_id"] != run["device_id"]
            or row["energy_run_id"] != 0
            or not (
                run["window_start_us"]
                <= row["transmitted_at_us"]
                < run["window_end_us"]
            )
            for row in valid
        )
    ):
        result["rejection_reason"] = "invalid_packet_correspondence"
        return result, observations, key_capture

    payload, offered, configured_loss = next(iter(configurations))

    if offered != run["offered_load_pps"]:
        result["rejection_reason"] = "offered_load_mismatch"
        return result, observations, key_capture

    result.update({
        "payload_bytes": payload,
        "configured_loss_percent": configured_loss,
        "unique_server_deliveries": delivered,
        "packet_delivery_ratio_percent":
            100.0 * delivered / transmitted,
        "end_to_end_delivery_ratio_percent":
            100.0 * delivered / generated,
        "throughput_packets_per_second":
            delivered / duration,
        "throughput_bits_per_second":
            delivered * payload * 8 / duration,
        "retransmission_overhead_percent":
            100.0 * run["retry_attempts"]
            / run["initial_tx_attempts"],
        "ack_confirmed_delivery_percent":
            100.0 * run["ack_ok"] / transmitted,
        "application_metrics_valid": 1,
        "delivery_scope": "matched_firmware_packet_identities",
    })

    if (
        len(key_capture) == 1
        and key_capture[0]["complete_execution_capture_verified"] == 1
    ):
        committed = [
            row for row in records.get("key_execution", [])
            if int(row["local_epoch_committed"]) == 1
        ]

        decisions = Counter(
            int(row["committed_whitening_decision"])
            for row in committed
        )

        result.update({
            "key_capture_verified": 1,
            "key_update_commits": len(committed),
            "key_update_attempts":
                int(key_capture[0]["attempt_count"]),
            "key_update_failures":
                int(key_capture[0]["failure_count"]),
            "whitening_applied": decisions.get(1, 0),
            "whitening_not_applied": decisions.get(0, 0),
        })

    recovery = records.get("recovery_executions", [])

    result.update({
        "observed_recovery_execution_records": len(recovery),
        "observed_recovery_successes": sum(
            int(row["reconciliation_success"]) == 1
            for row in recovery
        ),
        "observed_recovery_failures": sum(
            int(row["reconciliation_success"]) == 0
            for row in recovery
        ),
    })

    return result, observations, key_capture

