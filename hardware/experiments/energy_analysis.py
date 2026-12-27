"""Offline analysis of ESP32 experimental energy telemetry."""

import argparse
import csv
import json
import math
import statistics
import re

from collections import defaultdict
from pathlib import Path


LOG_TYPES = {
    "IV_G_ENERGY_ACCOUNTING": "energy",
    "IV_G_CONFIG_APPLIED": "config_applied",
    "IV_G_OPERATION_MEASUREMENT": "operations",
    "IV_G_RECOVERY_EXECUTION": "recovery_executions",
    "IV_G_RECOVERY_REPLAY_WORK": "recovery_work",
    "IV_G_KEY_COMPONENT_OBSERVATION": "components",
    "IV_G_KEY_DEFERRED_CYCLE_SUMMARY": "key_cycles",
    "IV_G_KEY_DEFERRED_EXECUTION": "key_execution",
    "IV_G_KEY_EXECUTION_FINALIZATION": "key_execution_finalizations",
    "IV_G_TRAFFIC_ACCOUNTING": "traffic",
    "IV_E_APPLICATION_TRANSMITTED": "application_transmissions",
    "IV_E_EXPERIMENT_FINAL_ACCOUNTING": "application_final_accounting",
    "IV_E_EXPERIMENT_TRANSPORT_STOPPED": "application_transport_stopped",
    "IV_E_EXPERIMENT_INCOMPLETE": "application_incomplete_runs",
    "IV_G_BATCH_WINDOW": "batch_windows",
    "IV_G_BATCH_RESULT": "batch_results",
    "IV_G_LIVE_SESSION_EXECUTION": "session_executions",
    "IV_G_LIVE_SESSION_BATCH_COMPLETE": "session_batches",
    "IV_G_LIVE_SESSION_CAMPAIGN_START": "campaign_starts",
    "IV_G_LIVE_SESSION_CAMPAIGN_COMPLETE": "campaign_completions",
    "IV_G_LIVE_SESSION_CAMPAIGN_EXIT": "campaign_exits",
    "IV_G_DRBG_BATCH_CYCLES": "drbg_batch_cycles",
    "IV_G_DRBG_CAMPAIGN_START": "drbg_campaign_starts",
    "IV_G_DRBG_CAMPAIGN_COMPLETE": "drbg_campaign_completions",
    "IV_G_IV_C_BATCH_CYCLES": "iv_c_batch_cycles",
    "IV_G_IV_C_CAMPAIGN_START": "iv_c_campaign_starts",
    "IV_G_IV_C_CAMPAIGN_COMPLETE": "iv_c_campaign_completions",
    "IV_G_IV_D_BATCH_CYCLES": "iv_d_batch_cycles",
    "IV_G_IV_D_CAMPAIGN_START": "iv_d_campaign_starts",
    "IV_G_IV_D_CAMPAIGN_COMPLETE": "iv_d_campaign_completions",
    "IV_G_IV_E_BATCH_CYCLES": "iv_e_batch_cycles",
    "IV_G_IV_E_CAMPAIGN_START": "iv_e_campaign_starts",
    "IV_G_IV_E_CAMPAIGN_COMPLETE": "iv_e_campaign_completions",
    "IV_G_IV_F_BATCH_CYCLES": "iv_f_batch_cycles",
    "IV_G_IV_F_CAMPAIGN_START": "iv_f_campaign_starts",
    "IV_G_IV_F_CAMPAIGN_COMPLETE": "iv_f_campaign_completions",
    "IV_F_COMPUTATION_STARTUP": "iv_f_computation_startup",
    "IV_F_COMPUTATION_CAMPAIGN_START": "iv_f_computation_starts",
    "IV_F_COMPUTATION_BATCH": "iv_f_computation_batches",
    "IV_F_COMPUTATION_CAMPAIGN_COMPLETE": "iv_f_computation_completions",
    "IV_F_COMPUTATION_CAMPAIGN_EXIT": "iv_f_computation_exit",
}

LOG_PATTERN = re.compile(
    r"(" + "|".join(LOG_TYPES) + r"):\s*(.*)"
)

FIELD_PATTERN = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)=([^,\s]+)"
)

COEFFICIENT_NAMES = (
    "beta_drbg",
    "beta_aux",
    "beta_aes",
    "beta_kdf",
)


def read_log(path):
    records = defaultdict(list)

    with path.open("r", errors="replace") as source:
        for line_number, line in enumerate(source, 1):
            line = re.sub(r"\x1b\[[0-9;]*m", "", line)
            match = LOG_PATTERN.search(line)

            if match is None:
                continue

            category = LOG_TYPES[match.group(1)]
            fields = dict(
                FIELD_PATTERN.findall(match.group(2))
            )

            if not fields:
                continue

            fields["source_line"] = line_number
            records[category].append(fields)

    return records


def write_csv(path, rows):
    if not rows:
        return

    columns = list(dict.fromkeys(
        key for row in rows for key in row
    ))

    with path.open("w", newline="") as output:
        writer = csv.DictWriter(
            output,
            fieldnames=columns
        )
        writer.writeheader()
        writer.writerows(rows)


def load_coefficients(path):
    if path is None:
        return None

    coefficients = json.loads(path.read_text())

    for name in COEFFICIENT_NAMES:
        value = coefficients.get(name)

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
        ):
            raise ValueError(
                "Invalid calibrated coefficient: " + name
            )

    if coefficients.get("cpu_frequency_mhz") != 160:
        raise ValueError(
            "Coefficients must be calibrated at 160 MHz"
        )

    if not coefficients.get("calibration_reference"):
        raise ValueError(
            "Calibration reference is required"
        )

    return coefficients


def extract_controller_decisions(server_log):
    """Extract and validate existing IV-G controller decisions."""

    if server_log is None:
        return []

    rows = []

    with server_log.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):

            if not line.strip():
                continue

            event = json.loads(line)

            if event.get("event") != "IV_G_CONTROLLER_DECISION":
                continue

            row = {
                "source_line": line_number,
                "device_id": event.get("device_id"),
                "control_interval_id":
                    event.get("control_interval_id"),
                "time_unix": event.get("time_unix"),
                "energy": event.get("energy"),
                "offered_traffic_pps":
                    event.get("offered_traffic_pps"),
                "synchronization":
                    event.get("synchronization"),
                "mode": event.get("mode"),
                "whitening_probability":
                    event.get("whitening_probability"),
                "key_update_interval_s":
                    event.get("key_update_interval_s"),
                "tx_limit_pps": event.get("tx_limit_pps"),
                "recovery_depth": event.get("recovery_depth"),
                "effective_tx_rate_pps":
                    event.get("effective_tx_rate_pps"),
                "observation_age_s":
                    event.get("observation_age_s"),
                "energy_age_us": event.get("energy_age_us"),
                "traffic_age_us": event.get("traffic_age_us"),
                "challenge_verified":
                    event.get("challenge_verified"),
                "measurement_freshness": json.dumps(
                    event.get("measurement_freshness"),
                    sort_keys=True
                ),
                "policy_consistent": 0,
                "rejection_reason": "",
            }

            try:
                device_id = row["device_id"]
                interval = row["control_interval_id"]

                if not isinstance(device_id, str) or not device_id:
                    raise ValueError("invalid_device_identity")

                if type(interval) is not int or not (
                    1 <= interval <= 9007199254740991
                ):
                    raise ValueError("invalid_controller_interval")

                for name in (
                    "energy",
                    "offered_traffic_pps",
                    "effective_tx_rate_pps",
                    "observation_age_s",
                    "energy_age_us",
                    "traffic_age_us",
                    "time_unix",
                    "whitening_probability",
                ):
                    value = row[name]

                    if (
                        isinstance(value, bool)
                        or not isinstance(value, (int, float))
                        or not math.isfinite(value)
                        or value < 0
                    ):
                        raise ValueError("invalid_" + name)

                for name in (
                    "key_update_interval_s",
                    "tx_limit_pps",
                    "recovery_depth",
                ):
                    if type(row[name]) is not int:
                        raise ValueError("invalid_" + name)

                energy = row["energy"]
                traffic = row["offered_traffic_pps"]
                sync = row["synchronization"]

                if not 0.0 <= energy <= 1.0:
                    raise ValueError("invalid_normalized_energy")

                if sync not in (
                    "SYNCED", "DEGRADED", "UNSYNC"
                ):
                    raise ValueError("invalid_synchronization")

                if row["challenge_verified"] is not True:
                    raise ValueError("unverified_control_observation")

                # Independent comparison with Section IV-G(a).
                if energy > 0.70:
                    mode = "HIGH"
                    probability = 1.0
                    tx_limit = 5
                    depth = 10
                    interval_s = 10 if traffic > 2.0 else 20

                elif energy > 0.30:
                    mode = "MEDIUM"
                    probability = 0.5
                    tx_limit = 2
                    depth = 6
                    interval_s = 20

                else:
                    mode = "LOW"
                    probability = 0.0
                    tx_limit = 1
                    depth = 3
                    interval_s = 10

                if sync == "DEGRADED":
                    interval_s = min(interval_s, 20)

                elif sync == "UNSYNC":
                    interval_s = 10

                expected = {
                    "mode": mode,
                    "whitening_probability": probability,
                    "key_update_interval_s": interval_s,
                    "tx_limit_pps": tx_limit,
                    "recovery_depth": depth,
                }

                for name, value in expected.items():
                    if row[name] != value:
                        raise ValueError("policy_mismatch_" + name)

                if not math.isclose(
                    row["effective_tx_rate_pps"],
                    min(traffic, tx_limit),
                    rel_tol=1e-9,
                    abs_tol=1e-9,
                ):
                    raise ValueError("effective_rate_mismatch")

                row["policy_consistent"] = 1

            except (ValueError, TypeError) as error:
                row["rejection_reason"] = str(error)

            rows.append(row)

    return rows


def extract_controller_correspondence(records, decisions):
    """Associate selected and successfully applied profiles."""

    decision_index = defaultdict(list)

    for decision in decisions:
        device = decision.get("device_id")
        interval = decision.get("control_interval_id")

        if isinstance(device, str) and type(interval) is int:
            decision_index[(device, interval)].append(
                decision
            )

    observations = []
    matched_decisions = set()

    for event in records.get("config_applied", []):

        row = dict(event)

        row.update({
            "server_decision_source_line": "",
            "server_energy": "",
            "server_offered_traffic_pps": "",
            "server_synchronization": "",
            "configured_effective_rate_pps": "",
            "configuration_response_elapsed_us": "",
            "configuration_correspondence_valid": 0,
            "rejection_reason": "",
        })

        try:
            device = event["device_id"]
            interval = int(event["control_interval_id"])
            run_id = int(event["energy_run_id"])
            boot = int(event["boot_counter"])

            if not device or min(interval, run_id, boot) <= 0:
                raise ValueError("invalid_identity")

            if int(event["profile_applied"]) != 1:
                raise ValueError("profile_not_applied")

            applied = int(event["applied_at_us"])
            observed = int(event["observation_time_us"])
            deadline = int(event["configuration_deadline_us"])

            if not 0 <= observed <= applied < deadline:
                raise ValueError("invalid_application_timing")

            for name in (
                "is_control_report",
                "initial_control_exchange",
                "repeated_profile",
                "rekey",
            ):
                if int(event[name]) not in (0, 1):
                    raise ValueError("invalid_" + name)

            matches = decision_index.get(
                (device, interval), []
            )

            if len(matches) != 1:
                raise ValueError(
                    "missing_or_ambiguous_server_decision"
                )

            decision = matches[0]

            if decision["policy_consistent"] != 1:
                raise ValueError("inconsistent_server_policy")

            expected = {
                "mode": event["mode"],
                "whitening_probability":
                    float(event["whitening_probability"]),
                "key_update_interval_s":
                    int(event["key_update_interval_s"]),
                "tx_limit_pps":
                    int(event["tx_limit_pps"]),
                "recovery_depth":
                    int(event["recovery_depth"]),
            }

            for name, value in expected.items():
                if decision[name] != value:
                    raise ValueError(
                        "configuration_mismatch_" + name
                    )

            row.update({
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

            matched_decisions.add(
                decision["source_line"]
            )

        except (KeyError, ValueError, TypeError) as error:
            row["rejection_reason"] = str(error)

        observations.append(row)

    decision_status = []

    for decision in decisions:

        row = dict(decision)

        row["matching_device_application_observed"] = int(
            decision["source_line"] in matched_decisions
        )

        decision_status.append(row)

    return observations, decision_status


def extract_mode_energy_observations(
    intervals,
    correspondence,
):
    """Associate measured energy with observed controller profiles."""

    profiles = defaultdict(list)

    for row in correspondence:

        key = (
            row["device_id"],
            int(row["energy_run_id"]),
        )

        profiles[key].append(row)

    for rows in profiles.values():
        rows.sort(
            key=lambda row: int(row["applied_at_us"])
        )

    observations = []

    for interval in intervals:

        row = {
            **interval,
            "mode": "",
            "control_interval_id": "",
            "whitening_probability": "",
            "key_update_interval_s": "",
            "tx_limit_pps": "",
            "recovery_depth": "",
            "offered_traffic_pps": "",
            "synchronization": "",
            "mode_association_valid": 0,
            "rejection_reason": "",
        }

        key = (
            interval["device_id"],
            interval["energy_run_id"],
        )

        start = interval["start_us"]
        end = interval["end_us"]

        candidates = profiles.get(key, [])

        previous = [
            profile for profile in candidates
            if int(profile["applied_at_us"]) <= start
        ]

        transitions = [
            profile for profile in candidates
            if start < int(profile["applied_at_us"]) < end
        ]

        try:

            if interval["measurement_valid"] != 1:
                raise ValueError("invalid_energy_interval")

            if not previous:
                raise ValueError("no_preceding_applied_profile")

            profile = previous[-1]

            if profile["configuration_correspondence_valid"] != 1:
                raise ValueError("unverified_applied_profile")

            if end > int(
                profile["configuration_deadline_us"]
            ):
                raise ValueError("profile_validity_exceeded")

            for transition in transitions:

                if (
                    transition[
                        "configuration_correspondence_valid"
                    ] != 1
                    or transition["control_interval_id"]
                        != profile["control_interval_id"]
                    or transition["mode"] != profile["mode"]
                ):
                    raise ValueError(
                        "cross_configuration_boundary"
                    )

                if end > int(
                    transition["configuration_deadline_us"]
                ):
                    raise ValueError(
                        "repeated_profile_validity_exceeded"
                    )

            row.update({
                "mode": profile["mode"],
                "control_interval_id":
                    int(profile["control_interval_id"]),
                "whitening_probability":
                    float(profile["whitening_probability"]),
                "key_update_interval_s":
                    int(profile["key_update_interval_s"]),
                "tx_limit_pps":
                    int(profile["tx_limit_pps"]),
                "recovery_depth":
                    int(profile["recovery_depth"]),
                "offered_traffic_pps":
                    profile["server_offered_traffic_pps"],
                "synchronization":
                    profile["server_synchronization"],
                "mode_association_valid": 1,
            })

        except (KeyError, ValueError, TypeError) as error:
            row["rejection_reason"] = str(error)

        observations.append(row)

    return observations


def summarize_mode_energy(observations):
    """Aggregate nonoverlapping physical energy observations."""

    groups = defaultdict(list)

    for row in observations:

        if row["mode_association_valid"] != 1:
            continue

        key = (
            row["device_id"],
            row["energy_run_id"],
            row["mode"],
            row["whitening_probability"],
            row["key_update_interval_s"],
            row["tx_limit_pps"],
            row["recovery_depth"],
            row["offered_traffic_pps"],
            row["synchronization"],
        )

        groups[key].append(row)

    output = []

    for key, rows in sorted(groups.items()):

        rows.sort(key=lambda row: row["start_us"])

        if any(
            current["start_us"] < previous["end_us"]
            for previous, current in zip(rows, rows[1:])
        ):
            raise ValueError(
                "Overlapping mode energy observations"
            )

        duration_s = math.fsum(
            row["duration_s"] for row in rows
        )

        energy_j = math.fsum(
            row["measured_energy_j"] for row in rows
        )

        if duration_s <= 0:
            continue

        output.append({
            "device_id": key[0],
            "energy_run_id": key[1],
            "mode": key[2],
            "whitening_probability": key[3],
            "key_update_interval_s": key[4],
            "tx_limit_pps": key[5],
            "recovery_depth": key[6],
            "offered_traffic_pps": key[7],
            "synchronization": key[8],
            "accepted_energy_intervals": len(rows),
            "observed_duration_s": duration_s,
            "measured_energy_j": energy_j,
            "measured_energy_mj": energy_j * 1000.0,
            "average_power_w": energy_j / duration_s,
            "average_power_mw":
                1000.0 * energy_j / duration_s,
            "first_observed_us": rows[0]["start_us"],
            "last_observed_us": rows[-1]["end_us"],
            "measurement_scope":
                "whole_device_under_observed_profile",
        })

    return output


def extract_mode_traffic_observations(
    records,
    correspondence,
    application_observations,
):
    """Associate observed traffic windows with controller profiles."""

    groups = defaultdict(list)

    for event in records.get("traffic", []):

        if event.get("experimental_udp") != "1":
            continue

        key = (
            event["device_id"],
            int(event["energy_run_id"]),
            int(event["payload_bytes"]),
            int(event["configured_offered_load_pps"]),
            int(event["configured_loss_percent"]),
        )

        groups[key].append(event)

    windows = []

    for key, rows in groups.items():

        for previous, current in zip(rows, rows[1:]):

            extracted = extract_application_traffic_windows({
                "traffic": [previous, current]
            })

            windows.extend(extracted)

    # Reuse existing packet-delivery correspondence.
    metrics = combine_application_window_metrics(
        windows,
        application_observations,
    )

    # Reuse existing controller boundary association.
    boundaries = [
        {
            "device_id": row["device_id"],
            "energy_run_id": row["energy_run_id"],
            "start_us": row["window_start_us"],
            "end_us": row["window_end_us"],
            "measurement_valid":
                row["traffic_window_valid"],
        }
        for row in metrics
    ]

    associations = extract_mode_energy_observations(
        boundaries,
        correspondence,
    )

    output = []

    for metric, association in zip(metrics, associations):

        row = dict(metric)

        for name in (
            "mode",
            "control_interval_id",
            "whitening_probability",
            "key_update_interval_s",
            "tx_limit_pps",
            "recovery_depth",
            "offered_traffic_pps",
            "synchronization",
            "mode_association_valid",
        ):
            row[name] = association[name]

        row["mode_association_rejection_reason"] = (
            association["rejection_reason"]
        )

        row["mode_traffic_valid"] = int(
            association["mode_association_valid"] == 1
            and metric["traffic_window_valid"] == 1
        )

        row["mode_delivery_valid"] = int(
            row["mode_traffic_valid"] == 1
            and metric["window_correspondence_valid"] == 1
        )

        row["measurement_scope"] = (
            "traffic_under_observed_controller_profile"
        )

        output.append(row)

    return output


def extract_mode_key_observations(
    records,
    correspondence,
):
    """Associate actual key executions with controller decisions."""

    profiles = defaultdict(list)

    for row in correspondence:

        if row["configuration_correspondence_valid"] != 1:
            continue

        key = (
            row["device_id"],
            int(row["boot_counter"]),
            int(row["control_interval_id"]),
        )

        profiles[key].append(row)

    observations = []
    seen = set()

    for event in records.get("key_execution", []):

        row = {
            **event,
            "mode": "",
            "energy_run_id": "",
            "configured_key_interval_s": "",
            "configured_whitening_probability": "",
            "actual_whitening_decision": "",
            "successful_key_update": 0,
            "mode_key_observation_valid": 0,
            "rejection_reason": "",
        }

        try:

            device = event["device_id"]
            boot = int(event["boot_counter"])
            interval = int(event["control_interval_id"])
            attempt = int(event["key_update_attempt_id"])

            identity = (device, boot, attempt)

            if not device or min(boot, interval, attempt) <= 0:
                raise ValueError("invalid_execution_identity")

            if identity in seen:
                raise ValueError("duplicate_key_execution")

            seen.add(identity)

            start = int(event["operation_start_us"])
            end = int(event["operation_end_us"])
            duration = int(event["operation_duration_us"])

            if (
                int(event["timing_valid"]) != 1
                or int(event["observation_captured"]) != 1
                or start < 0
                or end <= start
                or duration != end - start
            ):
                raise ValueError("invalid_execution_timing")

            matches = profiles.get(
                (device, boot, interval), []
            )

            if not matches:
                raise ValueError("missing_controller_profile")

            # Accept only configurations that were already
            # applied before execution and remained valid
            # until the complete key operation finished.
            eligible = []

            for item in matches:

                applied = int(item["applied_at_us"])
                deadline = int(
                    item["configuration_deadline_us"]
                )

                if applied <= start and end <= deadline:
                    eligible.append(item)

            if not eligible:
                raise ValueError(
                    "no_configuration_valid_for_execution_window"
                )

            profile_values = {
                (
                    item["mode"],
                    int(item["energy_run_id"]),
                    int(item["key_update_interval_s"]),
                    float(item["whitening_probability"]),
                )
                for item in eligible
            }

            if len(profile_values) != 1:
                raise ValueError(
                    "ambiguous_active_controller_profile"
                )

            # Select the most recently applied valid profile.
            profile = max(
                eligible,
                key=lambda item: int(item["applied_at_us"])
            )

            mode, run_id, interval_s, probability = (
                next(iter(profile_values))
            )

            if float(event["whitening_probability"]) != probability:
                raise ValueError("whitening_probability_mismatch")

            committed = int(event["local_epoch_committed"])
            result = int(event["operation_result"])

            if committed not in (0, 1):
                raise ValueError("invalid_commitment_flag")

            actual = ""

            if committed == 1:

                if result != 0:
                    raise ValueError("inconsistent_commitment")

                previous = int(event["previous_epoch"])
                requested = int(event["requested_epoch"])
                resulting = int(event["resulting_epoch"])

                if (
                    requested != previous + 1
                    or resulting != requested
                ):
                    raise ValueError("invalid_epoch_transition")

                actual = int(
                    event["committed_whitening_decision"]
                )

                if actual not in (0, 1):
                    raise ValueError("invalid_whitening_decision")

                if probability == 1.0 and actual != 1:
                    raise ValueError("high_mode_whitening_mismatch")

                if probability == 0.0 and actual != 0:
                    raise ValueError("low_mode_whitening_mismatch")

            row.update({
                "mode": mode,
                "energy_run_id": run_id,
                "configured_key_interval_s": interval_s,
                "configured_whitening_probability": probability,
                "actual_whitening_decision": actual,
                "successful_key_update": committed,
                "mode_key_observation_valid": 1,
            })

        except (KeyError, ValueError, TypeError) as error:
            row["rejection_reason"] = str(error)

        observations.append(row)

    return observations


def summarize_mode_key_observations(observations):
    """Summarize actual committed key-update and whitening outcomes."""

    groups = defaultdict(list)

    for row in observations:

        if row["mode_key_observation_valid"] != 1:
            continue

        key = (
            row["device_id"],
            int(row["boot_counter"]),
            row["energy_run_id"],
            row["mode"],
            row["configured_key_interval_s"],
            row["configured_whitening_probability"],
        )

        groups[key].append(row)

    output = []

    for key, rows in sorted(groups.items()):

        committed = [
            row for row in rows
            if row["successful_key_update"] == 1
        ]

        whitened = sum(
            row["actual_whitening_decision"]
            for row in committed
        )

        latencies = [
            int(row["operation_duration_us"]) / 1000.0
            for row in committed
        ]

        output.append({
            "device_id": key[0],
            "boot_counter": key[1],
            "energy_run_id": key[2],
            "mode": key[3],
            "configured_key_interval_s": key[4],
            "configured_whitening_probability": key[5],
            "observed_key_update_attempts": len(rows),
            "successful_key_updates": len(committed),
            "unsuccessful_key_updates":
                len(rows) - len(committed),
            "actual_whitening_count": whitened,
            "actual_whitening_fraction": (
                whitened / len(committed)
                if committed else ""
            ),
            "actual_whitening_percent": (
                100.0 * whitened / len(committed)
                if committed else ""
            ),
            "mean_key_update_latency_ms": (
                statistics.mean(latencies)
                if latencies else ""
            ),
            "std_key_update_latency_ms": (
                statistics.stdev(latencies)
                if len(latencies) > 1 else ""
            ),
            "maximum_reported_queue_drops": max(
                int(row["queue_dropped_count"])
                for row in rows
            ),
            "measurement_scope":
                "observed_local_key_update_executions",
        })

    return output


def validate_controlled_analysis_scope(records, provenance):
    """Validate explicitly supplied controlled analysis provenance."""

    if provenance is None:
        return False

    if (
        provenance.get("energy_input_source") != "controlled"
        or provenance.get(
            "startup_manifest_correspondence_valid"
        ) is not True
        or provenance.get(
            "physical_energy_measurement_enabled"
        ) is not False
        or provenance.get(
            "physical_energy_measurement_valid"
        ) is not False
    ):
        raise ValueError("invalid_controlled_analysis_provenance")

    device = provenance["device_id"]
    controlled_id = int(provenance["controlled_run_id"])

    if not device or controlled_id <= 0:
        raise ValueError("invalid_controlled_analysis_identity")

    starts = records.get("controlled_start", [])

    if len(starts) != 1:
        raise ValueError("one_controlled_startup_required")

    start = starts[0]

    if (
        start["device_id"] != device
        or int(start["controlled_run_id"]) != controlled_id
        or start["energy_input_source"] != "controlled"
        or int(start["physical_energy_measurement_enabled"]) != 0
        or int(start["physical_energy_measurement_valid"]) != 0
        or start["source_line"] != provenance["startup_source_line"]
    ):
        raise ValueError("controlled_startup_provenance_mismatch")

    if records.get("energy"):
        raise ValueError("unexpected_physical_energy_accounting")

    for rows in records.values():
        for row in rows:

            if row["source_line"] < start["source_line"]:
                raise ValueError("record_precedes_controlled_startup")

            if "device_id" in row and row["device_id"] != device:
                raise ValueError("mixed_controlled_device_identity")

            if (
                "boot_counter" in row
                and int(row["boot_counter"]) != controlled_id
            ):
                raise ValueError("mixed_controlled_boot_identity")

            if (
                "controlled_run_id" in row
                and int(row["controlled_run_id"]) != controlled_id
            ):
                raise ValueError("mixed_controlled_run_identity")

            if (
                "energy_run_id" in row
                and int(row["energy_run_id"]) != 0
            ):
                raise ValueError("unexpected_physical_energy_run")

    return True


def verify_key_execution_capture(records, *, controlled_provenance=None):
    """Reconcile published key events against final producer counters."""

    controlled_scope = validate_controlled_analysis_scope(
        records, controlled_provenance
    )

    events_by_boot = defaultdict(list)

    for event in records.get("key_execution", []):
        key = (
            event["device_id"],
            int(event["boot_counter"]),
        )
        events_by_boot[key].append(event)

    output = []

    finalizations = records.get(
        "key_execution_finalizations", []
    )

    finalization_counts = defaultdict(int)
    run_finalization_counts = defaultdict(int)
    boot_finalization_counts = defaultdict(int)

    for final in finalizations:
        try:
            identity = (
                final["device_id"],
                int(final["boot_counter"]),
                int(final["energy_run_id"]),
            )
        except (KeyError, ValueError, TypeError):
            continue

        finalization_counts[identity] += 1

        run_finalization_counts[
            (identity[0], identity[2])
        ] += 1

        boot_finalization_counts[
            (identity[0], identity[1])
        ] += 1

    for final in finalizations:

        row = {
            **final,
            "complete_execution_capture_verified": 0,
            "verification_reason": "",
        }

        try:
            device = final["device_id"]
            boot = int(final["boot_counter"])
            run_id = int(final["energy_run_id"])

            identity = (device, boot, run_id)

            if finalization_counts[identity] != 1:
                raise ValueError("duplicate_finalization_record")

            if run_finalization_counts[(device, run_id)] != 1:
                raise ValueError("ambiguous_run_finalization")

            if boot_finalization_counts[(device, boot)] != 1:
                raise ValueError("ambiguous_boot_finalization")

            if (
                boot <= 0
                or (run_id != 0 if controlled_scope else run_id <= 0)
            ):
                raise ValueError("invalid_finalization_identity")

            attempts = int(final["attempt_count"])
            commits = int(final["commit_count"])
            failures = int(final["failure_count"])
            submitted = int(final["submitted_count"])
            published = int(final["published_count"])
            dropped = int(final["dropped_count"])

            pending = int(final["pending_records"])

            if int(final["queue_available"]) != 1:
                raise ValueError("key_telemetry_queue_unavailable")

            if int(final["queue_drained"]) != 1:
                raise ValueError("key_queue_not_drained")

            if pending != 0:
                raise ValueError("pending_key_telemetry_records")

            if int(final["counter_saturated"]) != 0:
                raise ValueError("telemetry_counter_saturated")

            if min(
                attempts, commits, failures,
                submitted, published, dropped
            ) < 0:
                raise ValueError("negative_final_counter")

            if max(
                attempts, commits, failures,
                submitted, published, dropped
            ) >= (1 << 64) - 1:
                raise ValueError("invalid_or_saturated_final_counter")

            if attempts != commits + failures:
                raise ValueError("attempt_commit_failure_mismatch")

            if attempts != submitted + dropped:
                raise ValueError("attempt_submission_drop_mismatch")

            if submitted != published:
                raise ValueError("submitted_published_mismatch")

            events = events_by_boot.get((device, boot), [])

            observed_ids = [
                int(event["key_update_attempt_id"])
                for event in events
            ]

            if len(observed_ids) != len(set(observed_ids)):
                raise ValueError("duplicate_published_attempt")

            if len(events) != published:
                raise ValueError("published_event_count_mismatch")

            observed_commits = sum(
                int(event["local_epoch_committed"]) == 1
                for event in events
            )

            observed_failures = sum(
                int(event["local_epoch_committed"]) == 0
                for event in events
            )

            if observed_commits != commits:
                raise ValueError("observed_commit_count_mismatch")

            if observed_failures != failures:
                raise ValueError("observed_failure_count_mismatch")

            if dropped != 0:
                raise ValueError("telemetry_records_were_dropped")

            ordered_events = sorted(
                events,
                key=lambda event: int(
                    event["key_update_attempt_id"]
                ),
            )

            running_commits = 0
            running_failures = 0

            for expected_id, event in enumerate(
                ordered_events, start=1
            ):

                attempt_id = int(
                    event["key_update_attempt_id"]
                )

                if attempt_id != expected_id:
                    raise ValueError(
                        "attempt_identity_sequence_incomplete"
                    )

                committed = int(
                    event["local_epoch_committed"]
                )

                if committed not in (0, 1):
                    raise ValueError(
                        "invalid_local_commit_indicator"
                    )

                if committed == 1:
                    running_commits += 1

                    if int(event["operation_result"]) != 0:
                        raise ValueError(
                            "committed_execution_result_mismatch"
                        )
                else:
                    running_failures += 1

                if int(event["attempt_count"]) != expected_id:
                    raise ValueError(
                        "cumulative_attempt_counter_mismatch"
                    )

                if int(event["commit_count"]) != running_commits:
                    raise ValueError(
                        "cumulative_commit_counter_mismatch"
                    )

                if int(event["failure_count"]) != running_failures:
                    raise ValueError(
                        "cumulative_failure_counter_mismatch"
                    )

                if int(event["queue_submitted_count"]) != expected_id:
                    raise ValueError(
                        "cumulative_submission_counter_mismatch"
                    )

                if int(event["queue_dropped_count"]) != 0:
                    raise ValueError(
                        "execution_reports_telemetry_drop"
                    )

            if len(ordered_events) != attempts:
                raise ValueError(
                    "attempt_identity_sequence_incomplete"
                )

            row["observed_event_count"] = len(events)
            row["observed_commit_count"] = observed_commits
            row["observed_failure_count"] = observed_failures
            row["complete_execution_capture_verified"] = 1
            row["verification_reason"] = "all_reconciliation_checks_passed"

        except (KeyError, ValueError, TypeError) as error:
            row["verification_reason"] = str(error)

        output.append(row)

    return output


def summarize_observed_key_frequency(
    key_observations,
    energy_observations,
    capture_verification=None,
):
    """Calculate key-update frequency over verified observation windows."""

    windows = defaultdict(list)
    executions = defaultdict(list)

    for row in energy_observations:

        if row["mode_association_valid"] != 1:
            continue

        key = (
            row["device_id"],
            int(row["energy_run_id"]),
            row["mode"],
            int(row["key_update_interval_s"]),
            float(row["whitening_probability"]),
        )

        windows[key].append(row)

    for row in key_observations:

        if row["mode_key_observation_valid"] != 1:
            continue

        if row["successful_key_update"] != 1:
            continue

        key = (
            row["device_id"],
            int(row["energy_run_id"]),
            row["mode"],
            int(row["configured_key_interval_s"]),
            float(row["configured_whitening_probability"]),
        )

        executions[key].append(row)

    capture_status = {}

    for row in capture_verification or []:
        capture_key = (
            row["device_id"],
            int(row["energy_run_id"]),
        )
        verified = int(
            row["complete_execution_capture_verified"]
        )

        capture_status[capture_key] = min(
            capture_status.get(capture_key, 1),
            verified,
        )

    output = []

    for key, intervals in sorted(windows.items()):

        normalized = []

        for row in intervals:

            start = int(row["start_us"])
            end = int(row["end_us"])
            control = int(row["control_interval_id"])

            if (
                start < 0
                or end <= start
                or control <= 0
            ):
                raise ValueError(
                    "Invalid key-frequency observation interval"
                )

            normalized.append((start, end, control, row))

        normalized.sort(
            key=lambda item: (item[0], item[1])
        )

        for previous, current in zip(
            normalized, normalized[1:]
        ):

            if current[0] < previous[1]:
                raise ValueError(
                    "Overlapping key-frequency observation windows"
                )

        duration_us = sum(
            end - start
            for start, end, control, row in normalized
        )

        if duration_us <= 0:
            continue

        # Merge only contiguous windows belonging to
        # the same authoritative controller interval.
        coverage = []

        for start, end, control, row in normalized:

            if (
                coverage
                and coverage[-1][1] == start
                and coverage[-1][2] == control
            ):
                coverage[-1] = (
                    coverage[-1][0],
                    end,
                    control,
                )
            else:
                coverage.append((start, end, control))

        candidates = executions.get(key, [])

        accepted = []

        for event in candidates:

            start = int(event["operation_start_us"])
            end = int(event["operation_end_us"])
            control = int(event["control_interval_id"])

            if start < 0 or end <= start or control <= 0:
                raise ValueError(
                    "Invalid key execution timestamp"
                )

            if any(
                left <= start
                and end <= right
                and control == interval_id
                for left, right, interval_id in coverage
            ):
                accepted.append(event)

        # Queue-drop statistics must use accepted executions
        # only, not events outside matched observation windows.
        accepted_queue_drops = [
            int(event["queue_dropped_count"])
            for event in accepted
        ]

        duration_s = duration_us / 1_000_000.0
        count = len(accepted)

        configured_interval = key[3]

        output.append({
            "device_id": key[0],
            "energy_run_id": key[1],
            "mode": key[2],
            "configured_key_interval_s": configured_interval,
            "configured_whitening_probability": key[4],
            "verified_observation_duration_s": duration_s,
            "accepted_energy_intervals": len(intervals),
            "contiguous_observation_windows": len(coverage),
            "observed_committed_key_updates": count,
            "excluded_committed_key_updates":
                len(candidates) - count,
            "configured_nominal_frequency_hz":
                1.0 / configured_interval,
            "observed_key_update_frequency_hz":
                count / duration_s,
            "observed_key_updates_per_minute":
                60.0 * count / duration_s,
            "maximum_observed_queue_drops": (
                max(accepted_queue_drops)
                if accepted_queue_drops else ""
            ),
            "queue_drop_measurement_scope":
                "accepted_key_executions_only",
            "measurement_scope":
                "observed_local_commits_in_matched_windows",
            "complete_execution_capture_verified":
                capture_status.get((key[0], key[1]), 0),
        })

    return output


def physical_energy_intervals(records):
    previous = {}
    active_run = {}
    invalidated_runs = set()
    output = []

    for row in records:

        device = row["device_id"]
        validity = row.get("measurement_valid")

        if validity not in ("0", "1"):
            raise ValueError(
                "Invalid measurement validity flag"
            )

        run_id = int(row["energy_run_id"])

        if not 0 <= run_id <= (2**64 - 1):
            raise ValueError(
                "Invalid physical energy-run identifier"
            )

        key = (device, run_id)

        # An invalidation record terminates the associated
        # accounting history. Run zero denotes a startup
        # failure before a valid run was established.
        if validity == "0":

            previous.pop(device, None)

            if run_id != 0:
                invalidated_runs.add(key)

            current_run = active_run.get(device)

            if current_run is not None:
                invalidated_runs.add(
                    (device, current_run)
                )

            continue

        if run_id == 0:
            raise ValueError(
                "Valid measurement has zero run identifier"
            )

        if key in invalidated_runs:
            raise ValueError(
                "Valid measurement follows run invalidation: "
                + str(key)
            )

        timestamp = int(row["sampled_at_us"])
        cumulative = int(row["cumulative_energy_uj"])
        reference = float(row["reference_budget_j"])
        initial_energy = float(row["initial_normalized_energy"])
        residual = float(row["normalized_energy"])
        power_mw = float(row["sample_power_mw"])

        acquisition_us = int(
            row["acquisition_duration_us"]
        )

        acquisition_limit_us = int(
            row["acquisition_limit_us"]
        )

        if (
            timestamp <= 0
            or not 0 <= cumulative <= (2**64 - 1)
            or not math.isfinite(reference)
            or reference <= 0
            or not math.isfinite(initial_energy)
            or not 0.0 <= initial_energy <= 1.0
            or not math.isfinite(residual)
            or not 0.0 <= residual <= 1.0
            or not math.isfinite(power_mw)
            or power_mw < 0
            or acquisition_limit_us <= 0
            or acquisition_us <= 0
            or acquisition_us >= acquisition_limit_us
        ):
            raise ValueError(
                "Invalid physical energy observation: "
                + str(key)
            )

        reconstructed = max(
            0.0,
            initial_energy -
            cumulative / 1_000_000.0 / reference
        )

        # Firmware reports normalized energy to six
        # decimal places using single-precision storage.
        if not math.isclose(
            residual,
            reconstructed,
            rel_tol=0.0,
            abs_tol=1e-6
        ):
            raise ValueError(
                "Inconsistent normalized residual energy: "
                + str(key)
            )

        current_run = active_run.get(device)

        if current_run is not None:
            if run_id < current_run:
                raise ValueError(
                    "Nonmonotonic energy-run identifier"
                )

            if run_id != current_run:
                previous.pop(device, None)

        active_run[device] = run_id

        old = previous.get(device)

        previous[device] = (
            timestamp,
            cumulative,
            reference,
            acquisition_limit_us,
            initial_energy
        )

        if old is None:
            continue

        (
            old_time,
            old_energy,
            old_reference,
            old_acquisition_limit,
            old_initial_energy
        ) = old

        # A discontinuity within the same run is an
        # accounting error, not an independent experiment.
        if (
            timestamp <= old_time
            or cumulative < old_energy
            or reference != old_reference
            or initial_energy != old_initial_energy
            or acquisition_limit_us != old_acquisition_limit
        ):
            raise ValueError(
                "Discontinuous physical energy history: "
                + str(key)
            )

        duration_s = (
            timestamp - old_time
        ) / 1_000_000.0

        consumed_j = (
            cumulative - old_energy
        ) / 1_000_000.0

        output.append({
            "device_id": device,
            "energy_run_id": run_id,
            "start_us": old_time,
            "end_us": timestamp,
            "duration_s": duration_s,
            "measured_energy_j": consumed_j,
            "average_power_w": consumed_j / duration_s,
            "reference_budget_j": reference,
            "initial_normalized_energy": initial_energy,
            "reported_residual_energy": residual,
            "reconstructed_residual_energy": reconstructed,
            "endpoint_acquisition_duration_us": acquisition_us,
            "acquisition_limit_us": acquisition_limit_us,
            "measurement_valid": 1
        })

    return output


MIN_ENERGY_SAMPLE_INTERVALS = 10


def operation_observations(records):
    output = []

    for row in records:

        result = dict(row)

        result["latency_ms"] = ""
        result["sampled_window_energy_j"] = ""
        result["timing_consistency_valid"] = 0
        result["energy_window_consistency_valid"] = 0
        result["sample_count_consistency_valid"] = 0
        result["sampled_window_sufficient"] = 0

        for flag in (
            "timing_valid",
            "before_snapshot_valid",
            "after_snapshot_valid",
            "sample_window_valid",
            "sample_count_sufficient",
            "isolated_operation_energy_valid"
        ):
            if row.get(flag) not in ("0", "1"):
                raise ValueError(
                    "Invalid operation measurement flag: "
                    + flag
                )

        if row["isolated_operation_energy_valid"] != "0":
            raise ValueError(
                "Unsupported isolated operation-energy claim"
            )

        if row["timing_valid"] == "1":

            start = int(row["operation_start_us"])
            end = int(row["operation_end_us"])
            duration = int(row["operation_duration_us"])

            if (
                start < 0
                or end < start
                or duration != end - start
            ):
                raise ValueError(
                    "Inconsistent operation timing"
                )

            result["latency_ms"] = duration / 1000.0
            result["timing_consistency_valid"] = 1

        if row.get("sample_window_valid") == "1":

            if (
                row.get("timing_valid") != "1"
                or row.get("before_snapshot_valid") != "1"
                or row.get("after_snapshot_valid") != "1"
            ):
                raise ValueError(
                    "Energy window has invalid endpoint"
                )

            before_time = int(row["before_sample_us"])
            after_time = int(row["after_sample_us"])

            before_energy = int(row["before_energy_uj"])
            after_energy = int(row["after_energy_uj"])

            before_count = int(row["before_sample_count"])
            after_count = int(row["after_sample_count"])

            intervals = int(row["sample_intervals"])

            duration = int(
                row["sampled_window_duration_us"]
            )

            energy = int(
                row["sampled_window_energy_uj"]
            )

            if (
                before_time <= 0
                or before_time > int(row["operation_start_us"])
                or after_time <= before_time
                or before_energy < 0
                or after_energy < before_energy
                or before_count <= 0
                or after_count <= before_count
                or intervals != after_count - before_count
                or duration != after_time - before_time
                or energy != after_energy - before_energy
            ):
                raise ValueError(
                    "Inconsistent sampled energy window"
                )

            result["sampled_window_energy_j"] = (
                energy / 1_000_000.0
            )

            result["energy_window_consistency_valid"] = 1

            sufficient = int(
                intervals >= MIN_ENERGY_SAMPLE_INTERVALS
            )

            if int(row["sample_count_sufficient"]) != sufficient:
                raise ValueError(
                    "Inconsistent energy sample-count sufficiency"
                )

            result["sample_count_consistency_valid"] = 1
            result["sampled_window_sufficient"] = sufficient

        else:
            if row["sample_count_sufficient"] != "0":
                raise ValueError(
                    "Invalid window cannot have sufficient samples"
                )

            result["sample_count_consistency_valid"] = 1

        # Physical device-energy windows may contain
        # concurrent operations and background activity.
        # They are not isolated operation measurements.
        result["isolated_operation_energy_j"] = ""
        result["isolated_operation_energy_valid"] = 0

        output.append(result)

    return output


def attempt_key(row):
    return (
        row["device_id"],
        row["boot_counter"],
        row["key_update_attempt_id"],
    )


def unique_index(records):
    index = {}

    for row in records:
        key = attempt_key(row)

        if key in index:
            raise ValueError(
                "Duplicate key-update record: {}".format(key)
            )

        index[key] = row

    return index


def valid_component_cycles(row):
    if row is None:
        return None

    if row.get("cycle_valid") != "1":
        return None

    if row.get("configured_cpu_frequency_mhz") != "160":
        return None

    cycles = int(row["cycles"])

    return cycles if cycles >= 0 else None


def key_energy_estimates(records, coefficients):
    components = defaultdict(dict)

    for row in records["components"]:
        key = attempt_key(row)
        name = row["component"]

        if name in components[key]:
            raise ValueError(
                "Duplicate component observation: "
                "{} {}".format(key, name)
            )

        components[key][name] = row

    execution = unique_index(records["key_execution"])
    summaries = unique_index(records["key_cycles"])

    output = []

    for key, summary in summaries.items():
        group = components.get(key, {})
        outcome = execution.get(key, {})

        drbg = valid_component_cycles(group.get("DRBG"))
        aux = valid_component_cycles(group.get("AUXILIARY"))

        selected = int(summary["aes_selected"])

        aes = None
        kdf = None

        if selected == 0:
            aes = 0

        elif (
            selected == 1
            and summary.get("aes_cycles_valid") == "1"
            and summary.get("aes_sequence_completed") == "1"
        ):
            aes = int(summary["aes_cycles"])

        if (
            summary.get("kdf_cycles_valid") == "1"
            and summary.get("kdf_sequence_completed") == "1"
        ):
            kdf = int(summary["kdf_cycles"])

        committed = (
            outcome.get("local_epoch_committed") == "1"
            and outcome.get("operation_result") == "0"
        )

        frequency_valid = bool(group) and all(
            row.get("configured_cpu_frequency_mhz") == "160"
            for row in group.values()
        )

        valid = (
            committed
            and frequency_valid
            and selected in (0, 1)
            and all(
                value is not None and value >= 0
                for value in (drbg, aux, aes, kdf)
            )
        )

        result = {
            "device_id": key[0],
            "boot_counter": key[1],
            "key_update_attempt_id": key[2],
            "control_interval_id":
                summary["control_interval_id"],
            "whitening_probability":
                summary["whitening_probability"],
            "actual_whitening_decision": selected,
            "drbg_cycles": drbg,
            "aux_cycles": aux,
            "aes_cycles": aes,
            "kdf_cycles": kdf,
            "local_epoch_committed": int(committed),
            "model_inputs_valid": int(valid),
            "coefficients_available":
                int(coefficients is not None),
            "estimated_key_energy_j": "",
            "estimate_valid": 0,
        }

        if valid and coefficients is not None:
            result["estimated_key_energy_j"] = (
                coefficients["beta_drbg"] * drbg
                + coefficients["beta_aux"] * aux
                + coefficients["beta_aes"] * aes
                + coefficients["beta_kdf"] * kdf
            )
            result["estimate_valid"] = 1

        output.append(result)

    return output



def batch_attempt_key(row):
    device_id = row["device_id"]
    run_id = int(row["energy_run_id"])
    attempt_id = int(row["batch_attempt_id"])

    if not device_id or run_id <= 0 or attempt_id <= 0:
        raise ValueError("Invalid batch identity")

    return device_id, run_id, attempt_id


def index_batch_observations(records):
    """
    Pair raw active and baseline windows with their result.
    Retain incomplete and duplicate observations for rejection.
    """
    grouped = defaultdict(lambda: {
        "active": [],
        "baseline": [],
        "result": [],
        "errors": [],
    })

    for category in ("batch_windows", "batch_results"):
        for row in records.get(category, []):
            key = batch_attempt_key(row)
            group = grouped[key]

            if category == "batch_results":
                group["result"].append(row)
                continue

            window_type = row.get("window_type")

            if window_type not in ("active", "baseline"):
                group["errors"].append(
                    "unknown_window_type"
                )
                continue

            group[window_type].append(row)

    for key, group in grouped.items():
        for name in ("active", "baseline", "result"):
            count = len(group[name])

            if count != 1:
                group["errors"].append(
                    "{}_record_count_{}".format(name, count)
                )

    return grouped


def validate_batch_window(row, expected_run_id,
                          expected_executions):
    """
    Independently validate a raw physical observation window.
    All energy values are retained in microjoules.
    All timing values are retained in microseconds.
    """
    if int(row["schema_version"]) != 1:
        raise ValueError("unsupported_window_schema")

    if row["status"] != "success":
        raise ValueError("unsuccessful_window")

    if int(row["status_id"]) != 1:
        raise ValueError("inconsistent_window_status")

    required_flags = (
        "before_snapshot_valid",
        "after_snapshot_valid",
        "timing_valid",
        "energy_valid",
        "sample_count_sufficient",
        "execution_count_valid",
    )

    for name in required_flags:
        if row.get(name) != "1":
            raise ValueError("invalid_" + name)

    if (
        int(row["energy_run_id"]) != expected_run_id
        or int(row["before_run_id"]) != expected_run_id
        or int(row["after_run_id"]) != expected_run_id
    ):
        raise ValueError("window_run_mismatch")

    requested = int(row["requested_executions"])
    attempted = int(row["attempted_executions"])
    completed = int(row["completed_executions"])
    failed = int(row["failed_executions"])

    if (
        requested != expected_executions
        or attempted != expected_executions
        or completed != expected_executions
        or failed != 0
    ):
        raise ValueError("incomplete_window_executions")

    before_time = int(row["before_sample_us"])
    after_time = int(row["after_sample_us"])

    start_time = int(row["window_start_us"])
    end_time = int(row["window_end_us"])

    duration = int(row["sampled_duration_us"])
    elapsed = int(row["elapsed_window_us"])

    if not (
        0 < before_time <= start_time
        < end_time <= after_time
    ):
        raise ValueError("invalid_window_boundaries")

    if (
        duration != after_time - before_time
        or elapsed != end_time - start_time
        or duration <= 0
        or elapsed <= 0
    ):
        raise ValueError("inconsistent_window_duration")

    before_energy = int(row["before_energy_uj"])
    after_energy = int(row["after_energy_uj"])
    measured_energy = int(row["measured_energy_uj"])

    if (
        before_energy < 0
        or after_energy < before_energy
        or measured_energy != after_energy - before_energy
    ):
        raise ValueError("inconsistent_window_energy")

    before_count = int(row["before_sample_count"])
    after_count = int(row["after_sample_count"])
    intervals = int(row["sample_intervals"])

    if (
        before_count <= 0
        or after_count <= before_count
        or intervals != after_count - before_count
        or intervals < 10
    ):
        raise ValueError("invalid_sample_intervals")

    operation_elapsed = int(row["operation_elapsed_us"])

    if operation_elapsed < 0 or operation_elapsed > elapsed:
        raise ValueError("invalid_operation_elapsed_time")

    average_interval = duration / intervals
    average_power = measured_energy / duration

    if not math.isclose(
        float(row["average_sample_interval_us"]),
        average_interval,
        rel_tol=1e-8,
        abs_tol=1e-8,
    ):
        raise ValueError("inconsistent_average_sample_interval")

    if not math.isclose(
        float(row["average_power_w"]),
        average_power,
        rel_tol=1e-9,
        abs_tol=1e-12,
    ):
        raise ValueError("inconsistent_average_power")

    nominal_flag = row["nominal_window_met"]

    if nominal_flag not in ("0", "1"):
        raise ValueError("invalid_nominal_window_flag")

    return {
        "before_sample_us": before_time,
        "after_sample_us": after_time,
        "before_energy_uj": before_energy,
        "after_energy_uj": after_energy,
        "before_sample_count": before_count,
        "after_sample_count": after_count,
        "sampled_duration_us": duration,
        "elapsed_window_us": elapsed,
        "measured_energy_uj": measured_energy,
        "sample_intervals": intervals,
        "average_sample_interval_us": average_interval,
        "average_power_w": average_power,
        "operation_elapsed_us": operation_elapsed,
        "completed_executions": completed,
        "nominal_window_met": int(nominal_flag),
    }



def normalize_batch_pair(key, group):
    """
    Independently reconstruct a paired physical energy result.

    Physical validity and nominal measurement-window
    compliance are intentionally reported separately.
    """
    device_id, run_id, attempt_id = key

    if group["errors"]:
        raise ValueError(";".join(group["errors"]))

    result = group["result"][0]
    active_row = group["active"][0]
    baseline_row = group["baseline"][0]

    expected_executions = 100
    expected_repetitions = 30
    nominal_window_us = 1000000
    sample_period_us = 10000
    sampling_tolerance_us = 1000

    if int(result["schema_version"]) != 1:
        raise ValueError("unsupported_result_schema")

    if (
        result["status"] != "success"
        or int(result["status_id"]) != 1
    ):
        raise ValueError("unsuccessful_batch_result")

    required_flags = (
        "baseline_comparable",
        "normalization_valid",
        "source_result_valid",
        "run_consistent",
        "configuration_consistent",
        "telemetry_valid",
        "accepted_result",
    )

    for name in required_flags:
        if result.get(name) != "1":
            raise ValueError("invalid_" + name)

    if (
        int(result["requested_executions"])
            != expected_executions
        or int(result["configured_repetitions"])
            != expected_repetitions
        or int(result["configured_cpu_frequency_mhz"])
            != 160
        or int(result["configured_sample_period_ms"])
            != 10
        or int(result["nominal_window_us"])
            != nominal_window_us
    ):
        raise ValueError("batch_configuration_mismatch")

    if result["measurement_order"] != "active_first":
        raise ValueError("unsupported_measurement_protocol")

    batch_index = int(result["batch_index"])

    if not 0 <= batch_index < expected_repetitions:
        raise ValueError("invalid_batch_index")

    operation_specifications = {
        "COMPLETE_SESSION_ESTABLISHMENT": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "authenticated_session_establishment",
        },
        "drbg_generation": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "hmac_drbg_generation",
        },
        "auxiliary_generation": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "tinymt_xorshift_generation",
        },
        "whitening": {
            "probabilities": (1.0,),
            "baseline": "duration_matched_non_aes",
            "scope": "aes_key_setup_and_ctr_only",
        },
        "combined_kdf": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_non_kdf",
            "scope": "temporary_session_and_operational_kdf",
        },
        "complete_key_update": {
            "probabilities": (0.0, 0.5, 1.0),
            "baseline": "duration_matched_idle",
            "scope": "complete_forward_key_update",
        },
        "data_encryption": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "authenticated_data_packet_encryption",
            "payloads": (64, 128, 256, 512),
        },
        "data_decryption": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "authenticated_data_packet_decryption",
            "payloads": (64, 128, 256, 512),
        },
        "ack_generation": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "authenticated_ack_generation",
            "payloads": (1,),
        },
        "ack_verification": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "authenticated_ack_verification",
            "payloads": (1,),
        },
        "recovery_replay": {
            "probabilities": (0.0, 0.5, 1.0),
            "baseline": "duration_matched_idle",
            "scope": "bounded_recovery_candidate_reconstruction",
            "payloads": (0,),
            "recovery_depths": (3,),
        },
        "partial_rekey_computation": {
            "probabilities": (0.0,),
            "baseline": "duration_matched_idle",
            "scope": "authenticated_partial_rekey_computation",
            "payloads": (0,),
            "recovery_depths": (0,),
        },
    }

    operation = result["operation"]

    if operation not in operation_specifications:
        raise ValueError("unsupported_batch_operation")

    specification = operation_specifications[operation]

    whitening_probability = float(
        result["whitening_probability"]
    )

    payload_bytes = int(result["payload_bytes"])
    recovery_depth = int(result["recovery_depth"])

    if (
        payload_bytes not in specification.get(
            "payloads", (0,)
        )
        or not math.isfinite(whitening_probability)
        or whitening_probability
            not in specification["probabilities"]
        or recovery_depth not in specification.get(
            "recovery_depths", (0,)
        )
    ):
        raise ValueError("invalid_batch_operation_configuration")

    if result["baseline_type"] != specification["baseline"]:
        raise ValueError("operation_baseline_mismatch")

    for row in (active_row, baseline_row):
        if batch_attempt_key(row) != key:
            raise ValueError("batch_identity_mismatch")

        for name in (
            "operation",
            "operation_id",
            "batch_index",
        ):
            if row[name] != result[name]:
                raise ValueError("inconsistent_" + name)

    active = validate_batch_window(
        active_row,
        run_id,
        expected_executions,
    )

    baseline = validate_batch_window(
        baseline_row,
        run_id,
        expected_executions,
    )

    if (
        active["after_sample_us"]
            > baseline["before_sample_us"]
    ):
        raise ValueError("overlapping_or_reversed_windows")

    if (
        baseline["before_energy_uj"]
            < active["after_energy_uj"]
        or baseline["before_sample_count"]
            < active["after_sample_count"]
    ):
        raise ValueError("cross_window_counter_regression")

    active_duration = active["sampled_duration_us"]
    baseline_duration = baseline["sampled_duration_us"]

    if abs(active_duration - baseline_duration) > sample_period_us:
        raise ValueError("baseline_duration_mismatch")

    sampling_difference = abs(
        active["average_sample_interval_us"]
        - baseline["average_sample_interval_us"]
    )

    if sampling_difference > sampling_tolerance_us:
        raise ValueError("baseline_sampling_mismatch")

    if (
        int(result["active_completed_executions"])
            != active["completed_executions"]
        or int(result["baseline_completed_executions"])
            != baseline["completed_executions"]
    ):
        raise ValueError("result_execution_count_mismatch")

    if active["operation_elapsed_us"] <= 0:
        raise ValueError("invalid_active_operation_latency")

    # Reconstruct physical energy using raw observations.
    baseline_power_w = (
        baseline["measured_energy_uj"]
        / baseline_duration
    )

    baseline_equivalent_j = (
        baseline_power_w
        * active_duration
        / 1000000.0
    )

    active_energy_j = (
        active["measured_energy_uj"]
        / 1000000.0
    )

    net_energy_j = (
        active_energy_j
        - baseline_equivalent_j
    )

    energy_per_operation_j = (
        net_energy_j
        / active["completed_executions"]
    )

    mean_latency_us = (
        active["operation_elapsed_us"]
        / active["completed_executions"]
    )

    reconstructed = {
        "baseline_average_power_w":
            baseline_power_w,
        "baseline_equivalent_energy_j":
            baseline_equivalent_j,
        "active_energy_j":
            active_energy_j,
        "baseline_subtracted_energy_j":
            net_energy_j,
        "energy_per_completed_operation_j":
            energy_per_operation_j,
        "mean_operation_latency_us":
            mean_latency_us,
    }

    for name, value in reconstructed.items():
        reported = float(result[name])

        if (
            not math.isfinite(value)
            or not math.isfinite(reported)
            or not math.isclose(
                value,
                reported,
                rel_tol=1e-9,
                abs_tol=1e-12,
            )
        ):
            raise ValueError(
                "normalization_mismatch_" + name
            )

    negative_net_energy = int(net_energy_j < 0.0)

    if (
        result["negative_net_energy"]
        != str(negative_net_energy)
    ):
        raise ValueError("negative_energy_flag_mismatch")

    # Match the firmware's nominal-window compliance rule.
    nominal_compliant = int(
        active["nominal_window_met"] == 1
        and baseline["nominal_window_met"] == 1
        and active_duration
            <= nominal_window_us + sample_period_us
        and baseline_duration
            <= nominal_window_us + sample_period_us
    )

    if (
        result["nominal_protocol_compliant"]
        != str(nominal_compliant)
    ):
        raise ValueError("nominal_compliance_mismatch")

    if operation in (
        "data_encryption",
        "data_decryption",
    ):
        protected_bytes = 117 + payload_bytes + 16

    elif operation in (
        "ack_generation",
        "ack_verification",
    ):
        protected_bytes = 20 + payload_bytes + 16

    else:
        protected_bytes = 0

    return {
        "device_id": device_id,
        "energy_run_id": run_id,
        "batch_attempt_id": attempt_id,
        "batch_index": batch_index,
        "operation": result["operation"],
        "payload_bytes": payload_bytes,
        "recovery_depth": recovery_depth,
        "protected_bytes": protected_bytes,
        "measurement_scope":
            specification["scope"],
        "baseline_type":
            specification["baseline"],
        "whitening_probability":
            whitening_probability,
        "configured_cpu_frequency_mhz": 160,
        "configured_sample_period_ms": 10,
        "completed_executions":
            active["completed_executions"],
        "active_before_sample_us":
            active["before_sample_us"],
        "active_after_sample_us":
            active["after_sample_us"],
        "baseline_before_sample_us":
            baseline["before_sample_us"],
        "baseline_after_sample_us":
            baseline["after_sample_us"],
        "active_duration_us": active_duration,
        "baseline_duration_us": baseline_duration,
        "active_sample_intervals":
            active["sample_intervals"],
        "baseline_sample_intervals":
            baseline["sample_intervals"],
        "active_sampling_rate_hz":
            active["sample_intervals"]
            * 1000000.0 / active_duration,
        "baseline_sampling_rate_hz":
            baseline["sample_intervals"]
            * 1000000.0 / baseline_duration,
        "baseline_average_power_w":
            baseline_power_w,
        "baseline_equivalent_energy_j":
            baseline_equivalent_j,
        "active_energy_j":
            active_energy_j,
        "baseline_subtracted_energy_j":
            net_energy_j,
        "energy_per_completed_operation_j":
            energy_per_operation_j,
        "energy_per_completed_operation_mj":
            energy_per_operation_j * 1000.0,
        "mean_operation_latency_us":
            mean_latency_us,
        "mean_operation_latency_ms":
            mean_latency_us / 1000.0,
        "negative_net_energy":
            negative_net_energy,
        "nominal_protocol_compliant":
            nominal_compliant,
        "physical_result_valid": 1,
        "rejection_reason": "",
    }


def batch_observations(records):
    """
    Preserve accepted and rejected experimental attempts.
    """
    grouped = index_batch_observations(records)
    output = []

    for key, group in sorted(grouped.items()):
        try:
            observation = normalize_batch_pair(
                key,
                group,
            )

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            device_id, run_id, attempt_id = key

            operation_names = {
                row.get("operation", "")
                for category in ("active", "baseline", "result")
                for row in group[category]
                if row.get("operation")
            }

            operation = (
                next(iter(operation_names))
                if len(operation_names) == 1
                else "unclassified"
            )

            observation = {
                "device_id": device_id,
                "energy_run_id": run_id,
                "batch_attempt_id": attempt_id,
                "operation": operation,
                "physical_result_valid": 0,
                "nominal_protocol_compliant": 0,
                "rejection_reason": str(error),
            }

        output.append(observation)

    return output



def verify_session_executions(records, observations):
    """
    Associate completed authenticated session executions
    with independently validated physical energy batches.
    """
    executions = defaultdict(list)
    completions = defaultdict(list)
    previous_counters = {}

    for row in records.get("session_executions", []):
        executions[batch_attempt_key(row)].append(row)

    for row in records.get("session_batches", []):
        completions[batch_attempt_key(row)].append(row)

    ordered = sorted(
        observations,
        key=lambda row: (
            row["device_id"],
            row["energy_run_id"],
            row["batch_attempt_id"],
        ),
    )

    for observation in ordered:

        observation["session_execution_valid"] = 0
        observation["verified_session_count"] = 0
        observation["first_session_counter"] = ""
        observation["last_session_counter"] = ""
        observation["session_verification_error"] = ""

        if observation["physical_result_valid"] != 1:
            observation["session_verification_error"] = (
                "invalid_physical_batch"
            )
            continue

        key = batch_attempt_key(observation)
        device_id, run_id, attempt_id = key
        campaign_key = (device_id, run_id)

        try:
            batch_index = int(observation["batch_index"])

            if attempt_id != batch_index + 1:
                raise ValueError("batch_attempt_index_mismatch")

            rows = executions.get(key, [])
            completion_rows = completions.get(key, [])

            if len(rows) != 100:
                raise ValueError(
                    "unexpected_session_record_count"
                )

            if len(completion_rows) != 1:
                raise ValueError(
                    "unexpected_batch_completion_count"
                )

            completion = completion_rows[0]

            if (
                int(completion["batch_index"]) != batch_index
                or int(completion["completed_batches"])
                    != batch_index + 1
                or int(completion["completed_executions"]) != 100
                or int(completion["nominal_protocol_compliant"])
                    != observation["nominal_protocol_compliant"]
            ):
                raise ValueError(
                    "batch_completion_mismatch"
                )

            previous_counter = previous_counters.get(
                campaign_key,
                0,
            )

            counters = []

            for expected_index, row in enumerate(rows):

                if int(row["batch_index"]) != batch_index:
                    raise ValueError(
                        "session_batch_index_mismatch"
                    )

                if (
                    int(row["execution_index"])
                    != expected_index
                ):
                    raise ValueError(
                        "missing_duplicate_or_reordered_execution"
                    )

                if (
                    int(row["completed"]) != 1
                    or int(row["operation_result"]) != 0
                ):
                    raise ValueError(
                        "unsuccessful_authenticated_session"
                    )

                counter = int(row["session_counter"])

                if (
                    counter <= 0
                    or counter <= previous_counter
                ):
                    raise ValueError(
                        "nonincreasing_session_counter"
                    )

                if (
                    int(row["source_line"])
                    >= int(completion["source_line"])
                ):
                    raise ValueError(
                        "invalid_session_completion_order"
                    )

                counters.append(counter)
                previous_counter = counter

            if len(set(counters)) != 100:
                raise ValueError(
                    "duplicate_authenticated_session"
                )

            previous_counters[campaign_key] = (
                counters[-1]
            )

            observation["verified_session_count"] = (
                len(counters)
            )

            observation["first_session_counter"] = (
                counters[0]
            )

            observation["last_session_counter"] = (
                counters[-1]
            )

            observation["session_execution_valid"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            observation["session_verification_error"] = (
                str(error)
            )

    return observations



def read_server_session_records(path):
    """
    Read existing authenticated session completion
    events from the desktop server JSONL log.
    """
    indexed = defaultdict(list)

    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)

            except ValueError as error:
                raise ValueError(
                    "Invalid server JSON at line {}".format(
                        line_number
                    )
                ) from error

            if not isinstance(event, dict):
                raise ValueError(
                    "Invalid server event at line {}".format(
                        line_number
                    )
                )

            if event.get("event") != (
                "IV_A_SESSION_ESTABLISHMENT_COMPLETE"
            ):
                continue

            device_id = event.get("device_id")
            counter = event.get(
                "authenticated_device_session_counter"
            )

            # Cached or legacy observations without an
            # authenticated device counter cannot be matched.
            if counter is None:
                continue

            if (
                not isinstance(device_id, str)
                or not device_id
                or type(counter) is not int
                or not 0 < counter < (1 << 64)
            ):
                raise ValueError(
                    "Invalid authenticated server identity "
                    "at line {}".format(line_number)
                )

            event["source_line"] = line_number

            indexed[(device_id, counter)].append(event)

    return indexed


def verify_server_session_correspondence(
    records,
    observations,
    server_records,
):
    """
    Match device-reported completed sessions against
    authenticated server completion events.
    """
    executions = defaultdict(list)
    previous_center_counters = {}
    previous_server_lines = {}

    for row in records.get("session_executions", []):
        executions[batch_attempt_key(row)].append(row)

    ordered = sorted(
        observations,
        key=lambda row: (
            row["device_id"],
            row["energy_run_id"],
            row["batch_attempt_id"],
        ),
    )

    for observation in ordered:

        observation["server_correspondence_valid"] = 0
        observation["server_verified_session_count"] = 0
        observation["first_center_session_counter"] = ""
        observation["last_center_session_counter"] = ""
        observation["server_verification_error"] = ""

        if observation.get("session_execution_valid") != 1:
            observation["server_verification_error"] = (
                "invalid_device_session_evidence"
            )
            continue

        if server_records is None:
            observation["server_verification_error"] = (
                "server_log_not_provided"
            )
            continue

        key = batch_attempt_key(observation)
        device_id, run_id, attempt_id = key
        campaign_key = (device_id, run_id)

        try:
            rows = executions.get(key, [])

            if len(rows) != 100:
                raise ValueError(
                    "invalid_device_execution_count"
                )

            previous_counter = (
                previous_center_counters.get(
                    campaign_key,
                    0,
                )
            )

            previous_line = previous_server_lines.get(
                campaign_key,
                0,
            )

            center_counters = []

            for row in rows:

                device_counter = int(
                    row["session_counter"]
                )

                matches = server_records.get(
                    (device_id, device_counter),
                    [],
                )

                if len(matches) != 1:
                    raise ValueError(
                        "server_match_count_{}_counter_{}".format(
                            len(matches),
                            device_counter,
                        )
                    )

                event = matches[0]

                if event.get(
                    "session_cache_restored"
                ) is not False:
                    raise ValueError(
                        "cached_server_session"
                    )

                if event.get(
                    "fresh_registration"
                ) is not True:
                    raise ValueError(
                        "server_registration_indicator_invalid"
                    )

                if event.get(
                    "fresh_session_establishment"
                ) is not True:
                    raise ValueError(
                        "server_session_indicator_invalid"
                    )

                epoch = event.get("initial_epoch")

                if type(epoch) is not int or epoch != 0:
                    raise ValueError(
                        "invalid_server_initial_epoch"
                    )

                center_counter = event.get(
                    "center_session_counter"
                )

                if (
                    type(center_counter) is not int
                    or not 0 < center_counter < (1 << 64)
                    or center_counter <= previous_counter
                ):
                    raise ValueError(
                        "invalid_center_session_counter"
                    )

                source_line = int(
                    event["source_line"]
                )

                if source_line <= previous_line:
                    raise ValueError(
                        "invalid_server_completion_order"
                    )

                center_counters.append(center_counter)

                previous_counter = center_counter
                previous_line = source_line

            if len(set(center_counters)) != 100:
                raise ValueError(
                    "duplicate_center_session_counter"
                )

            previous_center_counters[campaign_key] = (
                previous_counter
            )

            previous_server_lines[campaign_key] = (
                previous_line
            )

            observation["server_verified_session_count"] = (
                len(center_counters)
            )

            observation["first_center_session_counter"] = (
                center_counters[0]
            )

            observation["last_center_session_counter"] = (
                center_counters[-1]
            )

            observation["server_correspondence_valid"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            observation["server_verification_error"] = (
                str(error)
            )

    return observations



def aggregate_session_campaigns(records, observations):
    """
    Aggregate complete IV-A experimental campaigns.

    Each campaign requires 30 independently measured
    batches of 100 corresponding authenticated sessions.
    """
    from statistics import mean, stdev

    expected_batches = 30
    executions_per_batch = 100
    expected_sessions = (
        expected_batches * executions_per_batch
    )

    grouped = defaultdict(list)
    completions = defaultdict(list)

    for row in observations:
        key = (
            row["device_id"],
            int(row["energy_run_id"]),
        )
        grouped[key].append(row)

    for row in records.get("campaign_completions", []):
        key = (
            row["device_id"],
            int(row["energy_run_id"]),
        )
        completions[key].append(row)

    output = []

    for key in sorted(set(grouped) | set(completions)):

        device_id, run_id = key
        rows = grouped.get(key, [])

        valid_rows = [
            row for row in rows
            if (
                row.get("physical_result_valid") == 1
                and row.get("session_execution_valid") == 1
                and row.get("server_correspondence_valid") == 1
            )
        ]

        summary = {
            "device_id": device_id,
            "energy_run_id": run_id,
            "operation": "COMPLETE_SESSION_ESTABLISHMENT",
            "expected_batches": expected_batches,
            "observed_batches": len(rows),
            "verified_batches": len(valid_rows),
            "rejected_batches": len(rows) - len(valid_rows),
            "expected_sessions": expected_sessions,
            "verified_sessions": sum(
                int(row["server_verified_session_count"])
                for row in valid_rows
            ),
            "nominal_compliant_batches": sum(
                int(row["nominal_protocol_compliant"])
                for row in valid_rows
            ),
            "negative_net_energy_batches": sum(
                int(row["negative_net_energy"])
                for row in valid_rows
            ),
            "campaign_complete": 0,
            "physical_statistics_available": 0,
            "nominal_protocol_compliant": 0,
            "rejection_reason": "",
        }

        try:
            if len(rows) != expected_batches:
                raise ValueError("incorrect_batch_count")

            if len(valid_rows) != expected_batches:
                raise ValueError("invalid_or_unverified_batches")

            indices = [
                int(row["batch_index"])
                for row in valid_rows
            ]

            if sorted(indices) != list(range(expected_batches)):
                raise ValueError(
                    "missing_or_duplicate_batch_indices"
                )

            if summary["verified_sessions"] != expected_sessions:
                raise ValueError(
                    "incorrect_verified_session_count"
                )

            completion_rows = completions.get(key, [])

            if len(completion_rows) != 1:
                raise ValueError(
                    "invalid_campaign_completion_count"
                )

            completion = completion_rows[0]

            if (
                int(completion["completed_batches"])
                    != expected_batches
                or int(completion["executions_per_batch"])
                    != executions_per_batch
            ):
                raise ValueError(
                    "campaign_completion_mismatch"
                )

            ordered = sorted(
                valid_rows,
                key=lambda row: int(row["batch_index"]),
            )

            previous_end = 0

            for row in ordered:

                if (
                    int(row["completed_executions"])
                        != executions_per_batch
                    or int(row["verified_session_count"])
                        != executions_per_batch
                    or int(row["server_verified_session_count"])
                        != executions_per_batch
                ):
                    raise ValueError(
                        "incorrect_batch_execution_count"
                    )

                if (
                    int(row["configured_cpu_frequency_mhz"])
                        != 160
                    or int(row["configured_sample_period_ms"])
                        != 10
                ):
                    raise ValueError(
                        "inconsistent_campaign_configuration"
                    )

                if (
                    int(row["active_before_sample_us"])
                        < previous_end
                ):
                    raise ValueError(
                        "overlapping_or_reordered_batches"
                    )

                previous_end = int(
                    row["baseline_after_sample_us"]
                )

            metrics = {
                "energy_per_session_mj":
                    "energy_per_completed_operation_mj",

                "session_latency_ms":
                    "mean_operation_latency_ms",

                "active_sampling_rate_hz":
                    "active_sampling_rate_hz",

                "baseline_sampling_rate_hz":
                    "baseline_sampling_rate_hz",
            }

            for name, field in metrics.items():

                values = [
                    float(row[field])
                    for row in ordered
                ]

                if not all(
                    math.isfinite(value)
                    for value in values
                ):
                    raise ValueError(
                        "nonfinite_metric_" + name
                    )

                summary["mean_" + name] = mean(values)
                summary["std_" + name] = stdev(values)

            summary["configured_cpu_frequency_mhz"] = 160
            summary["configured_sample_period_ms"] = 10

            summary["total_active_energy_j"] = sum(
                float(row["active_energy_j"])
                for row in ordered
            )

            summary["total_baseline_equivalent_energy_j"] = sum(
                float(row["baseline_equivalent_energy_j"])
                for row in ordered
            )

            summary["total_baseline_subtracted_energy_j"] = sum(
                float(row["baseline_subtracted_energy_j"])
                for row in ordered
            )

            summary["nominal_protocol_compliant"] = int(
                summary["nominal_compliant_batches"]
                == expected_batches
            )

            summary["campaign_complete"] = 1
            summary["physical_statistics_available"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            summary["rejection_reason"] = str(error)

        output.append(summary)

    return output



def attach_session_heap_statistics(records, campaigns):
    """
    Extract device-wide boot-lifetime heap upper bounds
    from verified IV-A session campaigns.

    Do not interpret these values as isolated
    operation-specific peak heap measurements.
    """
    grouped = defaultdict(list)

    for row in records.get("session_executions", []):
        key = (
            row["device_id"],
            int(row["energy_run_id"]),
        )
        grouped[key].append(row)

    for campaign in campaigns:

        campaign["heap_statistics_available"] = 0
        campaign["heap_verified_observations"] = 0
        campaign["boot_peak_heap_upper_bound_bytes"] = ""
        campaign["boot_peak_heap_upper_bound_kib"] = ""
        campaign["minimum_observed_free_heap_bytes"] = ""
        campaign["isolated_operation_peak_valid"] = 0
        campaign["heap_verification_error"] = ""

        if campaign.get("campaign_complete") != 1:
            campaign["heap_verification_error"] = (
                "incomplete_session_campaign"
            )
            continue

        key = (
            campaign["device_id"],
            int(campaign["energy_run_id"]),
        )

        rows = grouped.get(key, [])

        try:
            if len(rows) != 3000:
                raise ValueError(
                    "incorrect_heap_observation_count"
                )

            peaks = []
            free_values = []
            expected_total = None
            previous_minimum = None

            for row in rows:

                if (
                    int(row["completed"]) != 1
                    or int(row["operation_result"]) != 0
                    or int(row["heap_measurement_valid"]) != 1
                    or int(row["isolated_operation_peak_valid"]) != 0
                ):
                    raise ValueError(
                        "invalid_heap_observation"
                    )

                total = int(row["heap_total_bytes"])

                free_before = int(
                    row["heap_free_before_bytes"]
                )

                free_after = int(
                    row["heap_free_after_bytes"]
                )

                min_before = int(
                    row["heap_min_before_bytes"]
                )

                min_after = int(
                    row["heap_min_after_bytes"]
                )

                peak = int(
                    row["boot_peak_heap_upper_bound_bytes"]
                )

                if not (
                    total > 0
                    and 0 <= min_before <= free_before <= total
                    and 0 <= min_after <= free_after <= total
                    and min_after <= min_before
                    and peak == total - min_after
                ):
                    raise ValueError(
                        "inconsistent_heap_measurement"
                    )

                if expected_total is None:
                    expected_total = total

                elif total != expected_total:
                    raise ValueError(
                        "heap_capacity_changed"
                    )

                if (
                    previous_minimum is not None
                    and min_before > previous_minimum
                ):
                    raise ValueError(
                        "heap_watermark_increased"
                    )

                previous_minimum = min_after

                peaks.append(peak)

                free_values.extend(
                    (free_before, free_after)
                )

            campaign["heap_verified_observations"] = len(peaks)

            campaign["boot_peak_heap_upper_bound_bytes"] = (
                max(peaks)
            )

            campaign["boot_peak_heap_upper_bound_kib"] = (
                max(peaks) / 1024.0
            )

            campaign["minimum_observed_free_heap_bytes"] = (
                min(free_values)
            )

            campaign["heap_statistics_available"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            campaign["heap_verification_error"] = str(error)

    return campaigns




def extract_drbg_calibration(records, observations):
    """
    Associate verified physical energy batches with
    DRBG processor-cycle observations.

    Estimate beta_drbg using the ratio of accumulated
    baseline-subtracted energy to accumulated cycles.
    """

    cycles = defaultdict(list)
    grouped = defaultdict(list)
    starts = defaultdict(list)
    completions = defaultdict(list)

    for row in records.get("drbg_batch_cycles", []):
        key = batch_attempt_key(row)
        cycles[key].append(row)

        grouped.setdefault(key[:2], [])

    for category, destination in (
        ("drbg_campaign_starts", starts),
        ("drbg_campaign_completions", completions),
    ):
        for row in records.get(category, []):
            key = (
                row["device_id"],
                int(row["energy_run_id"]),
            )

            destination[key].append(row)
            grouped.setdefault(key, [])

    for observation in observations:

        key = batch_attempt_key(observation)

        grouped[key[:2]].append(observation)

        observation.update({
            "drbg_cycle_association_valid": 0,
            "total_drbg_cycles": "",
            "beta_drbg_batch_j_per_cycle": "",
            "drbg_association_error": "",
        })

        try:
            if observation["physical_result_valid"] != 1:
                raise ValueError("invalid_physical_batch")

            matches = cycles.get(key, [])

            if len(matches) != 1:
                raise ValueError("invalid_cycle_record_count")

            row = matches[0]

            if (
                row["association_valid"] != "1"
                or int(row["completed_executions"]) != 100
                or observation["completed_executions"] != 100
                or int(row["output_bytes"]) != 32
                or int(row["configured_cpu_frequency_mhz"]) != 160
                or observation["configured_cpu_frequency_mhz"] != 160
                or int(row["batch_index"])
                    != observation["batch_index"]
                or key[2] != observation["batch_index"] + 1
                or int(row["nominal_protocol_compliant"])
                    != observation["nominal_protocol_compliant"]
                or int(row["negative_net_energy"])
                    != observation["negative_net_energy"]
            ):
                raise ValueError("cycle_configuration_mismatch")

            total_cycles = int(row["total_drbg_cycles"])

            if not 0 < total_cycles < 2**64:
                raise ValueError("invalid_drbg_cycle_count")

            energy = float(
                observation["baseline_subtracted_energy_j"]
            )

            beta = energy / total_cycles

            if not math.isfinite(beta):
                raise ValueError("nonfinite_batch_coefficient")

            observation.update({
                "drbg_cycle_association_valid": 1,
                "total_drbg_cycles": total_cycles,
                "beta_drbg_batch_j_per_cycle": beta,
            })

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            observation["drbg_association_error"] = str(error)

    summaries = []

    for key, rows in sorted(grouped.items()):

        device_id, run_id = key

        valid = [
            row for row in rows
            if row.get("drbg_cycle_association_valid") == 1
        ]

        summary = {
            "device_id": device_id,
            "energy_run_id": run_id,
            "configured_cpu_frequency_mhz": 160,
            "configured_sample_period_ms": 10,
            "output_bytes": 32,
            "expected_batches": 30,
            "observed_batches": len(rows),
            "verified_batches": len(valid),
            "expected_executions": 3000,
            "verified_executions": sum(
                row["completed_executions"]
                for row in valid
            ),
            "negative_net_energy_batches": sum(
                row["negative_net_energy"]
                for row in valid
            ),
            "nominal_compliant_batches": sum(
                row["nominal_protocol_compliant"]
                for row in valid
            ),
            "total_drbg_cycles": "",
            "total_net_energy_j": "",
            "beta_drbg": "",
            "campaign_complete": 0,
            "nominal_protocol_compliant": 0,
            "coefficient_valid": 0,
            "rejection_reason": "",
        }

        try:
            if len(rows) != 30 or len(valid) != 30:
                raise ValueError("incomplete_drbg_campaign")

            ordered = sorted(
                valid,
                key=lambda row: row["batch_index"]
            )

            if [
                row["batch_index"] for row in ordered
            ] != list(range(30)):
                raise ValueError("invalid_batch_sequence")

            if summary["verified_executions"] != 3000:
                raise ValueError("invalid_execution_total")

            expected_keys = {
                batch_attempt_key(row)
                for row in ordered
            }

            observed_keys = {
                cycle_key
                for cycle_key in cycles
                if cycle_key[:2] == key
            }

            if expected_keys != observed_keys:
                raise ValueError("unmatched_cycle_records")

            start_records = starts.get(key, [])
            end_records = completions.get(key, [])

            if len(start_records) != 1 or len(end_records) != 1:
                raise ValueError("invalid_campaign_boundary_count")

            start = start_records[0]
            end = end_records[0]

            if (
                int(start["batches"]) != 30
                or int(start["executions_per_batch"]) != 100
                or int(start["output_bytes"]) != 32
                or int(end["completed_batches"]) != 30
                or int(end["executions_per_batch"]) != 100
            ):
                raise ValueError("invalid_campaign_configuration")

            previous_time = 0
            previous_line = int(start["source_line"])

            for row in ordered:

                if (
                    row["active_before_sample_us"]
                    < previous_time
                ):
                    raise ValueError("overlapping_drbg_batches")

                previous_time = row["baseline_after_sample_us"]

                cycle_row = cycles[
                    batch_attempt_key(row)
                ][0]

                current_line = int(cycle_row["source_line"])

                if not (
                    previous_line
                    < current_line
                    < int(end["source_line"])
                ):
                    raise ValueError("invalid_campaign_log_order")

                previous_line = current_line

            total_cycles = sum(
                row["total_drbg_cycles"]
                for row in ordered
            )

            total_energy = math.fsum(
                row["baseline_subtracted_energy_j"]
                for row in ordered
            )

            beta = total_energy / total_cycles

            summary.update({
                "total_drbg_cycles": total_cycles,
                "total_net_energy_j": total_energy,
                "campaign_complete": 1,
                "nominal_protocol_compliant": int(
                    summary["nominal_compliant_batches"] == 30
                ),
            })

            if not math.isfinite(beta) or beta <= 0.0:
                raise ValueError("nonpositive_or_invalid_coefficient")

            summary["beta_drbg"] = beta
            summary["coefficient_valid"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            summary["rejection_reason"] = str(error)

        summaries.append(summary)

    return summaries



def extract_iv_c_calibration(records, observations):
    """
    Extract auxiliary and AES energy-per-cycle coefficients
    from verified INA219 batch measurements.

    Both components share the same validation and
    coefficient extraction procedure.
    """

    specifications = {
        "AUXILIARY": {
            "operation": "auxiliary_generation",
            "scope": "tinymt_xorshift_generation",
            "attempt_offset": 0,
            "coefficient": "beta_aux",
            "probability": 0.0,
        },
        "AES": {
            "operation": "whitening",
            "scope": "aes_key_setup_and_ctr_only",
            "attempt_offset": 30,
            "coefficient": "beta_aes",
            "probability": 1.0,
        },
    }

    operation_components = {
        specification["operation"]: component
        for component, specification
        in specifications.items()
    }

    cycles = defaultdict(list)
    grouped = defaultdict(list)
    starts = defaultdict(list)
    completions = defaultdict(list)

    for row in records.get("iv_c_batch_cycles", []):

        key = batch_attempt_key(row)

        component = row["component"]

        if component not in specifications:
            raise ValueError("unknown_iv_c_component")

        cycles[key].append(row)

        grouped.setdefault(
            key[:2] + (component,),
            []
        )

    for category, destination in (
        ("iv_c_campaign_starts", starts),
        ("iv_c_campaign_completions", completions),
    ):

        for row in records.get(category, []):

            component = row["component"]

            if component not in specifications:
                raise ValueError("unknown_iv_c_campaign_component")

            key = (
                row["device_id"],
                int(row["energy_run_id"]),
                component,
            )

            destination[key].append(row)

            grouped.setdefault(key, [])

    # Associate physical measurements with component cycles.

    for observation in observations:

        key = batch_attempt_key(observation)

        component = operation_components[
            observation["operation"]
        ]

        specification = specifications[component]

        grouped[key[:2] + (component,)].append(
            observation
        )

        observation.update({
            "calibration_component": component,
            "coefficient_name":
                specification["coefficient"],
            "iv_c_cycle_association_valid": 0,
            "total_component_cycles": "",
            "auxiliary_cycles": "",
            "aes_key_setup_cycles": "",
            "aes_ctr_cycles": "",
            "beta_batch_j_per_cycle": "",
            "iv_c_association_error": "",
        })

        try:

            if observation["physical_result_valid"] != 1:
                raise ValueError("invalid_physical_batch")

            matches = cycles.get(key, [])

            if len(matches) != 1:
                raise ValueError("invalid_cycle_record_count")

            row = matches[0]

            if (
                row["component"] != component
                or row["association_valid"] != "1"
                or int(row["completed_executions"]) != 100
                or observation["completed_executions"] != 100
                or int(row["output_bytes"]) != 32
                or int(row["configured_cpu_frequency_mhz"]) != 160
                or observation["configured_cpu_frequency_mhz"] != 160
                or observation["configured_sample_period_ms"] != 10
                or observation["measurement_scope"]
                    != specification["scope"]
                or observation["whitening_probability"]
                    != specification["probability"]
                or int(row["batch_index"])
                    != observation["batch_index"]
                or key[2] != (
                    specification["attempt_offset"]
                    + observation["batch_index"] + 1
                )
                or int(row["nominal_protocol_compliant"])
                    != observation["nominal_protocol_compliant"]
                or int(row["negative_net_energy"])
                    != observation["negative_net_energy"]
            ):
                raise ValueError("cycle_configuration_mismatch")

            total = int(row["total_cycles"])

            auxiliary = int(row["auxiliary_cycles"])

            key_setup = int(row["aes_key_setup_cycles"])

            ctr = int(row["aes_ctr_cycles"])

            if not all(
                0 <= value < 2**64
                for value in (
                    total,
                    auxiliary,
                    key_setup,
                    ctr,
                )
            ):
                raise ValueError("invalid_component_cycle_count")

            if total <= 0:
                raise ValueError("nonpositive_total_cycles")

            if component == "AUXILIARY":

                if (
                    auxiliary != total
                    or key_setup != 0
                    or ctr != 0
                ):
                    raise ValueError(
                        "invalid_auxiliary_cycle_boundary"
                    )

            else:

                if (
                    auxiliary != 0
                    or key_setup <= 0
                    or ctr <= 0
                    or total != key_setup + ctr
                ):
                    raise ValueError(
                        "invalid_aes_cycle_boundary"
                    )

            energy = float(
                observation["baseline_subtracted_energy_j"]
            )

            beta = energy / total

            if not math.isfinite(beta):
                raise ValueError("nonfinite_batch_coefficient")

            observation.update({
                "iv_c_cycle_association_valid": 1,
                "total_component_cycles": total,
                "auxiliary_cycles": auxiliary,
                "aes_key_setup_cycles": key_setup,
                "aes_ctr_cycles": ctr,
                "beta_batch_j_per_cycle": beta,
            })

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            observation["iv_c_association_error"] = str(error)

    # Aggregate complete component calibration campaigns.

    summaries = []

    for key, rows in sorted(grouped.items()):

        device_id, run_id, component = key

        specification = specifications[component]

        valid = [
            row for row in rows
            if row.get("iv_c_cycle_association_valid") == 1
        ]

        summary = {
            "device_id": device_id,
            "energy_run_id": run_id,
            "component": component,
            "measurement_scope": specification["scope"],
            "coefficient_name": specification["coefficient"],
            "configured_cpu_frequency_mhz": 160,
            "configured_sample_period_ms": 10,
            "output_bytes": 32,
            "expected_batches": 30,
            "observed_batches": len(rows),
            "verified_batches": len(valid),
            "expected_executions": 3000,
            "verified_executions": sum(
                row["completed_executions"]
                for row in valid
            ),
            "negative_net_energy_batches": sum(
                row["negative_net_energy"]
                for row in valid
            ),
            "nominal_compliant_batches": sum(
                row["nominal_protocol_compliant"]
                for row in valid
            ),
            "total_component_cycles": "",
            "total_auxiliary_cycles": "",
            "total_aes_key_setup_cycles": "",
            "total_aes_ctr_cycles": "",
            "total_net_energy_j": "",
            "beta_aux": "",
            "beta_aes": "",
            "campaign_complete": 0,
            "nominal_protocol_compliant": 0,
            "coefficient_valid": 0,
            "rejection_reason": "",
        }

        try:

            if len(rows) != 30 or len(valid) != 30:
                raise ValueError("incomplete_iv_c_campaign")

            ordered = sorted(
                valid,
                key=lambda row: row["batch_index"]
            )

            if [
                row["batch_index"] for row in ordered
            ] != list(range(30)):
                raise ValueError("invalid_batch_sequence")

            if summary["verified_executions"] != 3000:
                raise ValueError("invalid_execution_total")

            expected_keys = {
                batch_attempt_key(row)
                for row in ordered
            }

            observed_keys = {
                cycle_key
                for cycle_key, cycle_rows in cycles.items()
                if cycle_key[:2] == key[:2]
                and any(
                    row["component"] == component
                    for row in cycle_rows
                )
            }

            if expected_keys != observed_keys:
                raise ValueError("unmatched_component_cycle_records")

            start_records = starts.get(key, [])

            end_records = completions.get(key, [])

            if (
                len(start_records) != 1
                or len(end_records) != 1
            ):
                raise ValueError(
                    "invalid_campaign_boundary_count"
                )

            start = start_records[0]

            end = end_records[0]

            if (
                int(start["batches"]) != 30
                or int(start["executions_per_batch"]) != 100
                or int(start["output_bytes"]) != 32
                or int(end["completed_batches"]) != 30
                or int(end["executions_per_batch"]) != 100
            ):
                raise ValueError(
                    "invalid_campaign_configuration"
                )

            previous_time = 0

            previous_line = int(start["source_line"])

            for row in ordered:

                if (
                    row["active_before_sample_us"]
                    < previous_time
                ):
                    raise ValueError(
                        "overlapping_component_batches"
                    )

                previous_time = row[
                    "baseline_after_sample_us"
                ]

                cycle_row = cycles[
                    batch_attempt_key(row)
                ][0]

                current_line = int(
                    cycle_row["source_line"]
                )

                if not (
                    previous_line
                    < current_line
                    < int(end["source_line"])
                ):
                    raise ValueError(
                        "invalid_campaign_log_order"
                    )

                previous_line = current_line

            total_cycles = sum(
                row["total_component_cycles"]
                for row in ordered
            )

            total_auxiliary = sum(
                row["auxiliary_cycles"]
                for row in ordered
            )

            total_key_setup = sum(
                row["aes_key_setup_cycles"]
                for row in ordered
            )

            total_ctr = sum(
                row["aes_ctr_cycles"]
                for row in ordered
            )

            if total_cycles != (
                total_auxiliary
                + total_key_setup
                + total_ctr
            ):
                raise ValueError(
                    "inconsistent_aggregate_cycle_count"
                )

            total_energy = math.fsum(
                row["baseline_subtracted_energy_j"]
                for row in ordered
            )

            beta = total_energy / total_cycles

            summary.update({
                "total_component_cycles": total_cycles,
                "total_auxiliary_cycles": total_auxiliary,
                "total_aes_key_setup_cycles": total_key_setup,
                "total_aes_ctr_cycles": total_ctr,
                "total_net_energy_j": total_energy,
                "campaign_complete": 1,
                "nominal_protocol_compliant": int(
                    summary["nominal_compliant_batches"] == 30
                ),
            })

            if not math.isfinite(beta) or beta <= 0.0:
                raise ValueError(
                    "nonpositive_or_invalid_coefficient"
                )

            summary[specification["coefficient"]] = beta

            summary["coefficient_valid"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            summary["rejection_reason"] = str(error)

        summaries.append(summary)

    return summaries



def extract_iv_d_statistics(records, observations):
    """
    Associate INA219 batch measurements with IV-D cycles.

    Extract the combined KDF energy coefficient separately
    from complete forward key-update energy statistics.
    """

    cycles = defaultdict(list)
    starts = defaultdict(list)
    completions = defaultdict(list)
    grouped = defaultdict(list)

    cycle_fields = (
        "total_cycles",
        "temporary_kdf_cycles",
        "session_kdf_cycles",
        "operational_kdf_cycles",
        "kdf_cycles",
        "drbg_cycles",
        "auxiliary_cycles",
        "conditioning_cycles",
        "aes_cycles",
    )

    def campaign_key(row):

        return (
            row["device_id"],
            int(row["energy_run_id"]),
            row["component"],
            float(row["whitening_probability"]),
        )

    for row in records.get("iv_d_batch_cycles", []):

        key = batch_attempt_key(row)

        cycles[key].append(row)

        grouped.setdefault(
            campaign_key(row),
            []
        )

    for category, destination in (
        ("iv_d_campaign_starts", starts),
        ("iv_d_campaign_completions", completions),
    ):

        for row in records.get(category, []):

            key = campaign_key(row)

            destination[key].append(row)

            grouped.setdefault(key, [])

    # Associate physical batch results with cycle records.

    for observation in observations:

        key = batch_attempt_key(observation)

        observation.update({
            "iv_d_cycle_association_valid": 0,
            "component": "",
            "whitening_selected_count": "",
            "actual_whitening_ratio": "",
            "beta_kdf_batch_j_per_cycle": "",
            "iv_d_association_error": "",
        })

        for field in cycle_fields:

            observation[field] = ""

        matches = cycles.get(key, [])

        if len(matches) == 1:

            row = matches[0]

            group_key = campaign_key(row)

            grouped[group_key].append(observation)

            observation["component"] = row["component"]

        try:

            if observation["physical_result_valid"] != 1:

                raise ValueError("invalid_physical_batch")

            if len(matches) != 1:

                raise ValueError("invalid_cycle_record_count")

            row = matches[0]

            probability = float(
                row["whitening_probability"]
            )

            operation = observation["operation"]

            is_kdf = operation == "combined_kdf"

            if operation not in (
                "combined_kdf",
                "complete_key_update",
            ):

                raise ValueError("invalid_iv_d_operation")

            if (
                row["association_valid"] != "1"
                or int(row["completed_executions"]) != 100
                or observation["completed_executions"] != 100
                or int(row["configured_cpu_frequency_mhz"]) != 160
                or observation["configured_cpu_frequency_mhz"] != 160
                or observation["configured_sample_period_ms"] != 10
                or int(row["batch_index"])
                    != observation["batch_index"]
                or probability
                    != observation["whitening_probability"]
                or int(row["nominal_protocol_compliant"])
                    != observation["nominal_protocol_compliant"]
                or int(row["negative_net_energy"])
                    != observation["negative_net_energy"]
            ):

                raise ValueError("cycle_configuration_mismatch")

            if is_kdf:

                expected_scope = (
                    "temporary_session_and_operational_kdf"
                )

                expected_baseline = (
                    "duration_matched_non_kdf"
                )

                attempt_offset = 0

            else:

                expected_scope = (
                    "complete_forward_key_update"
                )

                expected_baseline = (
                    "duration_matched_idle"
                )

                attempt_offset = {
                    1.0: 30,
                    0.5: 60,
                    0.0: 90,
                }[probability]

            expected_component = (
                "COMBINED_KDF"
                if is_kdf
                else {
                    1.0: "KEY_UPDATE_HIGH",
                    0.5: "KEY_UPDATE_MEDIUM",
                    0.0: "KEY_UPDATE_LOW",
                }[probability]
            )

            if row["component"] != expected_component:

                raise ValueError(
                    "iv_d_campaign_identity_mismatch"
                )

            if (
                observation["measurement_scope"]
                    != expected_scope
                or observation["baseline_type"]
                    != expected_baseline
                or key[2] != (
                    attempt_offset
                    + observation["batch_index"]
                    + 1
                )
            ):

                raise ValueError(
                    "measurement_scope_or_attempt_mismatch"
                )

            values = {
                field: int(row[field])
                for field in cycle_fields
            }

            if not all(
                0 <= value < 2**64
                for value in values.values()
            ):

                raise ValueError("invalid_cycle_count")

            selected = int(
                row["whitening_selected_count"]
            )

            if not 0 <= selected <= 100:

                raise ValueError(
                    "invalid_whitening_selection_count"
                )

            total = values["total_cycles"]

            kdf = values["kdf_cycles"]

            if total <= 0 or kdf <= 0:

                raise ValueError("nonpositive_cycle_count")

            if is_kdf:

                parts = (
                    values["temporary_kdf_cycles"],
                    values["session_kdf_cycles"],
                    values["operational_kdf_cycles"],
                )

                if (
                    probability != 0.0
                    or selected != 0
                    or not all(value > 0 for value in parts)
                    or sum(parts) != kdf
                    or total != kdf
                    or values["drbg_cycles"] != 0
                    or values["auxiliary_cycles"] != 0
                    or values["conditioning_cycles"] != 0
                    or values["aes_cycles"] != 0
                ):

                    raise ValueError(
                        "invalid_combined_kdf_boundary"
                    )

            else:

                if (
                    values["temporary_kdf_cycles"] != 0
                    or values["session_kdf_cycles"] != 0
                    or values["operational_kdf_cycles"] != 0
                    or values["drbg_cycles"] <= 0
                    or values["auxiliary_cycles"] <= 0
                    or values["conditioning_cycles"] <= 0
                ):

                    raise ValueError(
                        "invalid_complete_key_update_boundary"
                    )

                if (
                    (probability == 0.0 and selected != 0)
                    or (probability == 1.0 and selected != 100)
                    or (selected == 0 and values["aes_cycles"] != 0)
                    or (selected > 0 and values["aes_cycles"] <= 0)
                ):

                    raise ValueError(
                        "inconsistent_whitening_execution"
                    )

                component_cycles = (
                    values["drbg_cycles"]
                    + values["auxiliary_cycles"]
                    + values["conditioning_cycles"]
                    + values["aes_cycles"]
                    + kdf
                )

                if total < component_cycles:

                    raise ValueError(
                        "inconsistent_complete_update_cycles"
                    )

            energy = float(
                observation["baseline_subtracted_energy_j"]
            )

            if not math.isfinite(energy):

                raise ValueError("nonfinite_batch_energy")

            observation.update(values)

            observation.update({
                "iv_d_cycle_association_valid": 1,
                "whitening_selected_count": selected,
                "actual_whitening_ratio": (
                    selected / 100.0
                    if not is_kdf
                    else ""
                ),
                "beta_kdf_batch_j_per_cycle": (
                    energy / kdf
                    if is_kdf
                    else ""
                ),
            })

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            observation["iv_d_association_error"] = str(error)

    # Aggregate verified experimental campaigns.

    summaries = []

    for key, rows in sorted(grouped.items()):

        device_id, run_id, component, probability = key

        valid = [
            row for row in rows
            if row["iv_d_cycle_association_valid"] == 1
        ]

        summary = {
            "device_id": device_id,
            "energy_run_id": run_id,
            "component": component,
            "operation": "",
            "mode": "",
            "whitening_probability": probability,
            "configured_cpu_frequency_mhz": 160,
            "configured_sample_period_ms": 10,
            "expected_batches": 30,
            "observed_batches": len(rows),
            "verified_batches": len(valid),
            "expected_executions": 3000,
            "verified_executions": sum(
                row["completed_executions"]
                for row in valid
            ),
            "negative_net_energy_batches": sum(
                row["negative_net_energy"]
                for row in valid
            ),
            "nominal_compliant_batches": sum(
                row["nominal_protocol_compliant"]
                for row in valid
            ),
            "total_net_energy_j": "",
            "beta_kdf": "",
            "mean_energy_per_operation_j": "",
            "mean_energy_per_operation_mj": "",
            "std_energy_per_operation_mj": "",
            "mean_operation_latency_ms": "",
            "std_operation_latency_ms": "",
            "mean_active_sampling_rate_hz": "",
            "whitening_selected_count": "",
            "actual_whitening_ratio": "",
            "campaign_complete": 0,
            "coefficient_valid": 0,
            "physical_statistics_available": 0,
            "nominal_protocol_compliant": 0,
            "rejection_reason": "",
        }

        for field in cycle_fields:

            summary[field] = ""

        try:

            if len(rows) != 30 or len(valid) != 30:

                raise ValueError("incomplete_iv_d_campaign")

            ordered = sorted(
                valid,
                key=lambda row: row["batch_index"]
            )

            if [
                row["batch_index"] for row in ordered
            ] != list(range(30)):

                raise ValueError("invalid_batch_sequence")

            if summary["verified_executions"] != 3000:

                raise ValueError("invalid_execution_total")

            operations = {
                row["operation"] for row in ordered
            }

            if len(operations) != 1:

                raise ValueError("mixed_campaign_operations")

            operation = next(iter(operations))

            is_kdf = operation == "combined_kdf"

            summary["operation"] = operation

            summary["mode"] = (
                "KDF_CALIBRATION"
                if is_kdf
                else {
                    1.0: "HIGH",
                    0.5: "MEDIUM",
                    0.0: "LOW",
                }[probability]
            )

            expected_keys = {
                batch_attempt_key(row)
                for row in ordered
            }

            observed_keys = {
                cycle_key
                for cycle_key, cycle_rows in cycles.items()
                if any(
                    campaign_key(row) == key
                    for row in cycle_rows
                )
            }

            if expected_keys != observed_keys:

                raise ValueError(
                    "unmatched_iv_d_cycle_records"
                )

            start_records = starts.get(key, [])

            end_records = completions.get(key, [])

            if (
                len(start_records) != 1
                or len(end_records) != 1
            ):

                raise ValueError(
                    "invalid_campaign_boundary_count"
                )

            start = start_records[0]

            end = end_records[0]

            if (
                int(start["batches"]) != 30
                or int(start["executions_per_batch"]) != 100
                or int(end["completed_batches"]) != 30
                or int(end["executions_per_batch"]) != 100
            ):

                raise ValueError(
                    "invalid_campaign_configuration"
                )

            previous_time = 0

            previous_line = int(start["source_line"])

            for row in ordered:

                if (
                    row["active_before_sample_us"]
                    < previous_time
                ):

                    raise ValueError(
                        "overlapping_iv_d_batches"
                    )

                previous_time = row[
                    "baseline_after_sample_us"
                ]

                cycle_row = cycles[
                    batch_attempt_key(row)
                ][0]

                current_line = int(
                    cycle_row["source_line"]
                )

                if not (
                    previous_line
                    < current_line
                    < int(end["source_line"])
                ):

                    raise ValueError(
                        "invalid_campaign_log_order"
                    )

                previous_line = current_line

            total_energy = math.fsum(
                row["baseline_subtracted_energy_j"]
                for row in ordered
            )

            if not math.isfinite(total_energy):

                raise ValueError("nonfinite_campaign_energy")

            for field in cycle_fields:

                summary[field] = sum(
                    row[field] for row in ordered
                )

            energies_mj = [
                row["energy_per_completed_operation_mj"]
                for row in ordered
            ]

            latencies_ms = [
                row["mean_operation_latency_ms"]
                for row in ordered
            ]

            mean_energy_j = total_energy / 3000.0

            summary.update({
                "total_net_energy_j": total_energy,
                "mean_energy_per_operation_j":
                    mean_energy_j,
                "mean_energy_per_operation_mj":
                    mean_energy_j * 1000.0,
                "std_energy_per_operation_mj":
                    statistics.stdev(energies_mj),
                "mean_operation_latency_ms":
                    statistics.mean(latencies_ms),
                "std_operation_latency_ms":
                    statistics.stdev(latencies_ms),
                "mean_active_sampling_rate_hz":
                    statistics.mean(
                        row["active_sampling_rate_hz"]
                        for row in ordered
                    ),
                "campaign_complete": 1,
                "nominal_protocol_compliant": int(
                    summary["nominal_compliant_batches"] == 30
                ),
            })

            if is_kdf:

                beta = (
                    total_energy
                    / summary["kdf_cycles"]
                )

                if not math.isfinite(beta) or beta <= 0.0:

                    raise ValueError(
                        "nonpositive_or_invalid_kdf_coefficient"
                    )

                summary["beta_kdf"] = beta

                summary["coefficient_valid"] = 1

            else:

                selected = sum(
                    row["whitening_selected_count"]
                    for row in ordered
                )

                summary.update({
                    "whitening_selected_count": selected,
                    "actual_whitening_ratio":
                        selected / 3000.0,
                })

            summary["physical_statistics_available"] = 1

        except (
            KeyError,
            ValueError,
            TypeError,
            OverflowError,
        ) as error:

            summary["rejection_reason"] = str(error)

        summaries.append(summary)

    return summaries



def extract_iv_e_statistics(records, observations):
    """Aggregate authenticated packet-processing measurements."""

    configurations = (
        ("data_encryption", 64),
        ("data_encryption", 128),
        ("data_encryption", 256),
        ("data_encryption", 512),
        ("data_decryption", 64),
        ("data_decryption", 128),
        ("data_decryption", 256),
        ("data_decryption", 512),
        ("ack_generation", 1),
        ("ack_verification", 1),
    )

    expected_batches = 30
    executions_per_batch = 100

    cycles_by_attempt = {}
    starts = {}
    completions = {}
    grouped = {}

    def campaign_key(row):

        device_id = row["device_id"]
        run_id = int(row["energy_run_id"])
        configuration = int(row["configuration_index"])

        if (
            not device_id
            or run_id <= 0
            or not 0 <= configuration < len(configurations)
        ):
            raise ValueError("invalid_iv_e_campaign_identity")

        return device_id, run_id, configuration

    def expected_protected_bytes(operation, payload):

        if operation in (
            "data_encryption",
            "data_decryption",
        ):
            return 117 + payload + 16

        return 37

    def verify_configuration(row, configuration):

        operation, payload = configurations[configuration]

        if (
            row["operation"] != operation
            or int(row["payload_bytes"]) != payload
            or int(row["protected_bytes"])
                != expected_protected_bytes(operation, payload)
        ):
            raise ValueError("iv_e_configuration_mismatch")

    # --------------------------------------------------
    # 1. Index firmware cycle and campaign records.
    # --------------------------------------------------

    for row in records.get("iv_e_batch_cycles", []):

        key = batch_attempt_key(row)

        cycles_by_attempt.setdefault(
            key, []
        ).append(row)

    for row in records.get("iv_e_campaign_starts", []):

        key = campaign_key(row)

        starts.setdefault(key, []).append(row)

    for row in records.get("iv_e_campaign_completions", []):

        key = campaign_key(row)

        completions.setdefault(key, []).append(row)

    # --------------------------------------------------
    # 2. Associate normalized energy and cycle records.
    # --------------------------------------------------

    for observation in observations:

        observation.update({
            "iv_e_cycle_association_valid": 0,
            "configuration_index": "",
            "total_operation_cycles": "",
            "mean_cycles_per_operation": "",
            "total_processed_payload_bytes": "",
            "total_processed_protected_bytes": "",
            "packet_processing_energy_j_per_payload_byte": "",
            "packet_processing_energy_j_per_protected_byte": "",
            "iv_e_association_error": "",
        })

        try:

            key = batch_attempt_key(observation)

            attempt_id = key[2]

            if not 1 <= attempt_id <= 300:

                raise ValueError("invalid_iv_e_attempt_id")

            configuration = (
                attempt_id - 1
            ) // expected_batches

            expected_index = (
                attempt_id - 1
            ) % expected_batches

            group_key = (
                key[0],
                key[1],
                configuration,
            )

            observation["configuration_index"] = (
                configuration
            )

            grouped.setdefault(
                group_key, []
            ).append(observation)

            if observation.get("physical_result_valid") != 1:

                raise ValueError("invalid_physical_measurement")

            matches = cycles_by_attempt.get(key, [])

            if len(matches) != 1:

                raise ValueError(
                    "missing_or_duplicate_iv_e_cycle_record"
                )

            cycle = matches[0]

            if campaign_key(cycle) != group_key:

                raise ValueError("iv_e_campaign_identity_mismatch")

            verify_configuration(
                observation,
                configuration,
            )

            verify_configuration(
                cycle,
                configuration,
            )

            if (
                int(cycle["association_valid"]) != 1

                or int(cycle["batch_index"]) != expected_index

                or int(observation["batch_index"])
                    != expected_index

                or int(cycle["completed_executions"])
                    != executions_per_batch

                or int(observation["completed_executions"])
                    != executions_per_batch

                or int(cycle["configured_cpu_frequency_mhz"])
                    != 160

                or int(
                    observation["configured_cpu_frequency_mhz"]
                ) != 160

                or int(
                    observation["configured_sample_period_ms"]
                ) != 10

                or observation["baseline_type"]
                    != "duration_matched_idle"

                or float(observation["whitening_probability"])
                    != 0.0
            ):
                raise ValueError("iv_e_batch_configuration_invalid")

            for flag in (
                "nominal_protocol_compliant",
                "negative_net_energy",
            ):

                value = int(cycle[flag])

                if (
                    value not in (0, 1)
                    or value != int(observation[flag])
                ):
                    raise ValueError(
                        "iv_e_flag_mismatch_" + flag
                    )

            total_cycles = int(cycle["total_cycles"])

            if not 0 < total_cycles <= (2**64 - 1):

                raise ValueError("invalid_iv_e_cycle_count")

            payload = int(observation["payload_bytes"])

            protected = int(observation["protected_bytes"])

            processed_payload = int(
                cycle["total_processed_payload_bytes"]
            )

            processed_protected = int(
                cycle["total_processed_protected_bytes"]
            )

            if (
                processed_payload
                    != payload * executions_per_batch

                or processed_protected
                    != protected * executions_per_batch
            ):
                raise ValueError("iv_e_processed_byte_mismatch")

            net_energy = float(
                observation["baseline_subtracted_energy_j"]
            )

            latency = float(
                observation["mean_operation_latency_us"]
            )

            if (
                not math.isfinite(net_energy)
                or not math.isfinite(latency)
                or latency <= 0.0
            ):
                raise ValueError("invalid_iv_e_measurement")

            observation.update({
                "total_operation_cycles":
                    total_cycles,

                "mean_cycles_per_operation":
                    total_cycles / executions_per_batch,

                "total_processed_payload_bytes":
                    processed_payload,

                "total_processed_protected_bytes":
                    processed_protected,

                "packet_processing_energy_j_per_payload_byte":
                    net_energy / processed_payload,

                "packet_processing_energy_j_per_protected_byte":
                    net_energy / processed_protected,

                "iv_e_cycle_association_valid": 1,
            })

        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
        ) as error:

            observation["iv_e_association_error"] = str(error)

    # --------------------------------------------------
    # 3. Aggregate each independent configuration.
    # --------------------------------------------------

    summaries = []

    campaign_keys = (
        set(grouped)
        | set(starts)
        | set(completions)
    )

    for key in sorted(campaign_keys):

        device_id, run_id, configuration = key

        operation, payload = configurations[configuration]

        protected = expected_protected_bytes(
            operation,
            payload,
        )

        rows = grouped.get(key, [])

        verified = [
            row for row in rows
            if row["iv_e_cycle_association_valid"] == 1
        ]

        summary = {
            "device_id": device_id,
            "energy_run_id": run_id,
            "configuration_index": configuration,
            "operation": operation,
            "payload_bytes": payload,
            "protected_bytes": protected,
            "configured_cpu_frequency_mhz": 160,
            "configured_sample_period_ms": 10,
            "measurement_scope":
                "authenticated_packet_processing",
            "expected_batches": expected_batches,
            "observed_batches": len(rows),
            "verified_batches": len(verified),
            "expected_executions":
                expected_batches * executions_per_batch,
            "verified_executions": sum(
                int(row["completed_executions"])
                for row in verified
            ),
            "negative_energy_batches": sum(
                int(row["negative_net_energy"])
                for row in verified
            ),
            "nominal_compliant_batches": sum(
                int(row["nominal_protocol_compliant"])
                for row in verified
            ),
            "total_operation_cycles": "",
            "total_processed_payload_bytes": "",
            "total_processed_protected_bytes": "",
            "total_net_energy_j": "",
            "mean_energy_per_operation_j": "",
            "mean_energy_per_operation_mj": "",
            "std_energy_per_operation_mj": "",
            "mean_operation_latency_us": "",
            "mean_operation_latency_ms": "",
            "std_operation_latency_ms": "",
            "mean_cycles_per_operation": "",
            "std_cycles_per_operation": "",
            "mean_active_sampling_rate_hz": "",
            "mean_baseline_sampling_rate_hz": "",
            "packet_processing_energy_j_per_payload_byte": "",
            "packet_processing_energy_j_per_protected_byte": "",
            "campaign_complete": 0,
            "nominal_protocol_compliant": 0,
            "statistical_result_valid": 0,
            "rejection_reason": "",
        }

        try:

            if (
                len(rows) != expected_batches

                or len(verified) != expected_batches

                or summary["verified_executions"]
                    != expected_batches * executions_per_batch
            ):
                raise ValueError("incomplete_iv_e_campaign")

            verified.sort(
                key=lambda row: int(row["batch_index"])
            )

            if [
                int(row["batch_index"])
                for row in verified
            ] != list(range(expected_batches)):

                raise ValueError("invalid_iv_e_batch_indices")

            start_records = starts.get(key, [])
            end_records = completions.get(key, [])

            if (
                len(start_records) != 1
                or len(end_records) != 1
            ):
                raise ValueError(
                    "missing_or_duplicate_iv_e_campaign_boundary"
                )

            start = start_records[0]
            end = end_records[0]

            verify_configuration(start, configuration)
            verify_configuration(end, configuration)

            if (
                int(start["batches"]) != expected_batches

                or int(end["completed_batches"])
                    != expected_batches

                or int(start["executions_per_batch"])
                    != executions_per_batch

                or int(end["executions_per_batch"])
                    != executions_per_batch
            ):
                raise ValueError("iv_e_campaign_count_mismatch")

            expected_keys = {
                (
                    device_id,
                    run_id,
                    configuration * expected_batches + i + 1,
                )
                for i in range(expected_batches)
            }

            actual_keys = {
                attempt_key
                for attempt_key in cycles_by_attempt
                if (
                    attempt_key[:2] == key[:2]
                    and (
                        attempt_key[2] - 1
                    ) // expected_batches == configuration
                )
            }

            if actual_keys != expected_keys:

                raise ValueError("iv_e_cycle_record_set_mismatch")

            previous_sample_us = -1

            previous_source_line = int(start["source_line"])

            end_source_line = int(end["source_line"])

            for row in verified:

                if (
                    int(row["active_before_sample_us"])
                    < previous_sample_us
                ):
                    raise ValueError(
                        "overlapping_iv_e_batch_measurements"
                    )

                previous_sample_us = int(
                    row["baseline_after_sample_us"]
                )

                cycle = cycles_by_attempt[
                    batch_attempt_key(row)
                ][0]

                source_line = int(cycle["source_line"])

                if not (
                    previous_source_line
                    < source_line
                    < end_source_line
                ):
                    raise ValueError(
                        "invalid_iv_e_telemetry_order"
                    )

                previous_source_line = source_line

            # ------------------------------------------
            # 4. Calculate required experimental metrics.
            # ------------------------------------------

            energy_values = [
                float(row["energy_per_completed_operation_j"])
                for row in verified
            ]

            latency_values = [
                float(row["mean_operation_latency_us"])
                for row in verified
            ]

            cycle_values = [
                float(row["mean_cycles_per_operation"])
                for row in verified
            ]

            total_net_energy = math.fsum(
                float(row["baseline_subtracted_energy_j"])
                for row in verified
            )

            total_cycles = sum(
                int(row["total_operation_cycles"])
                for row in verified
            )

            total_payload = sum(
                int(row["total_processed_payload_bytes"])
                for row in verified
            )

            total_protected = sum(
                int(row["total_processed_protected_bytes"])
                for row in verified
            )

            completed = summary["verified_executions"]

            mean_energy = total_net_energy / completed

            mean_latency = statistics.mean(latency_values)

            summary.update({
                "total_operation_cycles":
                    total_cycles,

                "total_processed_payload_bytes":
                    total_payload,

                "total_processed_protected_bytes":
                    total_protected,

                "total_net_energy_j":
                    total_net_energy,

                "mean_energy_per_operation_j":
                    mean_energy,

                "mean_energy_per_operation_mj":
                    mean_energy * 1000.0,

                "std_energy_per_operation_mj":
                    statistics.stdev(energy_values) * 1000.0,

                "mean_operation_latency_us":
                    mean_latency,

                "mean_operation_latency_ms":
                    mean_latency / 1000.0,

                "std_operation_latency_ms":
                    statistics.stdev(latency_values) / 1000.0,

                "mean_cycles_per_operation":
                    total_cycles / completed,

                "std_cycles_per_operation":
                    statistics.stdev(cycle_values),

                "mean_active_sampling_rate_hz":
                    statistics.mean(
                        float(row["active_sampling_rate_hz"])
                        for row in verified
                    ),

                "mean_baseline_sampling_rate_hz":
                    statistics.mean(
                        float(row["baseline_sampling_rate_hz"])
                        for row in verified
                    ),

                "packet_processing_energy_j_per_payload_byte":
                    total_net_energy / total_payload,

                "packet_processing_energy_j_per_protected_byte":
                    total_net_energy / total_protected,

                "campaign_complete": 1,

                "nominal_protocol_compliant": int(
                    summary["nominal_compliant_batches"]
                    == expected_batches
                ),

                "statistical_result_valid": 1,
            })

        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            statistics.StatisticsError,
        ) as error:

            summary["rejection_reason"] = str(error)

        summaries.append(summary)

    return summaries




def extract_iv_f_statistics(records, observations):
    """Aggregate IV-F computational energy and latency."""

    configurations = (
        ("RECOVERY_HIGH", "recovery_replay", 1.0, 3),
        ("RECOVERY_MEDIUM", "recovery_replay", 0.5, 3),
        ("RECOVERY_LOW", "recovery_replay", 0.0, 3),
        (
            "PARTIAL_REKEY_COMPUTATION",
            "partial_rekey_computation",
            0.0,
            0,
        ),
    )

    expected_batches = 30
    executions_per_batch = 100

    configuration_map = {
        configuration[0]: index
        for index, configuration
        in enumerate(configurations)
    }

    cycles = defaultdict(list)
    starts = defaultdict(list)
    completions = defaultdict(list)
    grouped = defaultdict(list)

    def campaign_key(row):

        device_id = row["device_id"]
        run_id = int(row["energy_run_id"])
        configuration = configuration_map[row["component"]]

        if not device_id or run_id <= 0:
            raise ValueError("invalid_iv_f_campaign_identity")

        return device_id, run_id, configuration

    def verify_configuration(row, configuration):

        component, operation, probability, depth = (
            configurations[configuration]
        )

        if (
            row["component"] != component
            or float(row["whitening_probability"])
                != probability
            or int(row["recovery_depth"]) != depth
        ):
            raise ValueError("iv_f_configuration_mismatch")

    for row in records.get("iv_f_batch_cycles", []):
        cycles[batch_attempt_key(row)].append(row)

    for row in records.get("iv_f_campaign_starts", []):
        starts[campaign_key(row)].append(row)

    for row in records.get("iv_f_campaign_completions", []):
        completions[campaign_key(row)].append(row)

    # Associate physical energy with computational work.

    for row in observations:

        row.update({
            "component": "",
            "iv_f_cycle_association_valid": 0,
            "total_operation_cycles": "",
            "mean_cycles_per_operation": "",
            "reconstructed_epochs": "",
            "iv_f_association_error": "",
        })

        try:

            key = batch_attempt_key(row)
            attempt_id = key[2]

            if not 1 <= attempt_id <= 120:
                raise ValueError("invalid_iv_f_attempt_id")

            configuration = (attempt_id - 1) // expected_batches
            batch_index = (attempt_id - 1) % expected_batches

            component, operation, probability, depth = (
                configurations[configuration]
            )

            group_key = (
                key[0],
                key[1],
                configuration,
            )

            row["component"] = component

            grouped[group_key].append(row)

            if row.get("physical_result_valid") != 1:
                raise ValueError("invalid_physical_measurement")

            matches = cycles.get(key, [])

            if len(matches) != 1:
                raise ValueError(
                    "missing_or_duplicate_iv_f_cycle_record"
                )

            cycle = matches[0]

            if campaign_key(cycle) != group_key:
                raise ValueError("iv_f_campaign_identity_mismatch")

            verify_configuration(cycle, configuration)

            if (
                row["operation"] != operation
                or float(row["whitening_probability"])
                    != probability
                or int(row["recovery_depth"]) != depth
                or int(row["payload_bytes"]) != 0
                or int(row["batch_index"]) != batch_index
                or int(cycle["batch_index"]) != batch_index
                or int(cycle["association_valid"]) != 1
                or int(cycle["completed_executions"])
                    != executions_per_batch
                or int(row["completed_executions"])
                    != executions_per_batch
                or int(cycle["configured_cpu_frequency_mhz"])
                    != 160
                or int(row["configured_cpu_frequency_mhz"])
                    != 160
                or int(row["configured_sample_period_ms"])
                    != 10
                or row["baseline_type"]
                    != "duration_matched_idle"
            ):
                raise ValueError("invalid_iv_f_batch_configuration")

            for flag in (
                "nominal_protocol_compliant",
                "negative_net_energy",
            ):

                value = int(cycle[flag])

                if (
                    value not in (0, 1)
                    or value != int(row[flag])
                ):
                    raise ValueError(
                        "iv_f_flag_mismatch_" + flag
                    )

            total_cycles = int(cycle["total_cycles"])

            reconstructed = int(
                cycle["reconstructed_epochs"]
            )

            if not 0 < total_cycles <= 2**64 - 1:
                raise ValueError("invalid_iv_f_cycle_count")

            if reconstructed != depth * executions_per_batch:
                raise ValueError("invalid_reconstructed_epoch_count")

            energy = float(
                row["energy_per_completed_operation_j"]
            )

            latency = float(
                row["mean_operation_latency_us"]
            )

            if (
                not math.isfinite(energy)
                or not math.isfinite(latency)
                or latency <= 0.0
            ):
                raise ValueError("invalid_iv_f_measurement")

            row.update({
                "total_operation_cycles": total_cycles,
                "mean_cycles_per_operation":
                    total_cycles / executions_per_batch,
                "reconstructed_epochs": reconstructed,
                "iv_f_cycle_association_valid": 1,
            })

        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
        ) as error:

            row["iv_f_association_error"] = str(error)

    # Aggregate complete independent campaigns.

    summaries = []

    campaign_keys = (
        set(grouped)
        | set(starts)
        | set(completions)
    )

    for key in sorted(campaign_keys):

        device_id, run_id, configuration = key

        component, operation, probability, depth = (
            configurations[configuration]
        )

        rows = grouped.get(key, [])

        verified = [
            row for row in rows
            if row["iv_f_cycle_association_valid"] == 1
        ]

        summary = {
            "device_id": device_id,
            "energy_run_id": run_id,
            "component": component,
            "operation": operation,
            "whitening_probability": probability,
            "recovery_depth": depth,
            "measurement_scope": (
                "bounded_recovery_candidate_reconstruction"
                if depth > 0
                else "authenticated_partial_rekey_computation"
            ),
            "cycle_measurement_scope": (
                "deterministic_epoch_replay"
                if depth > 0
                else "partial_rekey_computation"
            ),
            "configured_cpu_frequency_mhz": 160,
            "configured_sample_period_ms": 10,
            "expected_batches": expected_batches,
            "observed_batches": len(rows),
            "verified_batches": len(verified),
            "verified_executions": sum(
                int(row["completed_executions"])
                for row in verified
            ),
            "total_reconstructed_epochs": sum(
                int(row["reconstructed_epochs"])
                for row in verified
            ),
            "negative_energy_batches": sum(
                int(row["negative_net_energy"])
                for row in verified
            ),
            "nominal_compliant_batches": sum(
                int(row["nominal_protocol_compliant"])
                for row in verified
            ),
            "campaign_complete": 0,
            "statistical_result_valid": 0,
            "nominal_protocol_compliant": 0,
            "rejection_reason": "",
        }

        try:

            if (
                len(rows) != expected_batches
                or len(verified) != expected_batches
                or summary["verified_executions"]
                    != expected_batches * executions_per_batch
            ):
                raise ValueError("incomplete_iv_f_campaign")

            verified.sort(
                key=lambda row: int(row["batch_index"])
            )

            if [
                int(row["batch_index"])
                for row in verified
            ] != list(range(expected_batches)):
                raise ValueError("invalid_iv_f_batch_indices")

            start_records = starts.get(key, [])
            end_records = completions.get(key, [])

            if (
                len(start_records) != 1
                or len(end_records) != 1
            ):
                raise ValueError(
                    "missing_or_duplicate_iv_f_campaign_boundary"
                )

            start = start_records[0]
            end = end_records[0]

            verify_configuration(start, configuration)
            verify_configuration(end, configuration)

            if (
                int(start["batches"]) != expected_batches
                or int(end["completed_batches"])
                    != expected_batches
                or int(start["executions_per_batch"])
                    != executions_per_batch
                or int(end["executions_per_batch"])
                    != executions_per_batch
            ):
                raise ValueError("iv_f_campaign_count_mismatch")

            expected_keys = {
                (
                    device_id,
                    run_id,
                    configuration * expected_batches + i + 1,
                )
                for i in range(expected_batches)
            }

            actual_keys = {
                attempt_key
                for attempt_key in cycles
                if (
                    attempt_key[:2] == key[:2]
                    and (attempt_key[2] - 1)
                        // expected_batches == configuration
                )
            }

            if actual_keys != expected_keys:
                raise ValueError("iv_f_cycle_record_set_mismatch")

            previous_sample = -1
            previous_line = int(start["source_line"])
            end_line = int(end["source_line"])

            for row in verified:

                if (
                    int(row["active_before_sample_us"])
                    < previous_sample
                ):
                    raise ValueError(
                        "overlapping_iv_f_batch_measurements"
                    )

                previous_sample = int(
                    row["baseline_after_sample_us"]
                )

                cycle = cycles[batch_attempt_key(row)][0]

                line = int(cycle["source_line"])

                if not previous_line < line < end_line:
                    raise ValueError("invalid_iv_f_telemetry_order")

                previous_line = line

            energy_values = [
                float(row["energy_per_completed_operation_j"])
                for row in verified
            ]

            latency_values = [
                float(row["mean_operation_latency_us"])
                for row in verified
            ]

            cycle_values = [
                float(row["mean_cycles_per_operation"])
                for row in verified
            ]

            total_net_energy = math.fsum(
                float(row["baseline_subtracted_energy_j"])
                for row in verified
            )

            total_cycles = sum(
                int(row["total_operation_cycles"])
                for row in verified
            )

            completed = summary["verified_executions"]

            mean_energy = total_net_energy / completed

            summary.update({
                "total_net_energy_j": total_net_energy,
                "mean_energy_per_operation_j": mean_energy,
                "mean_energy_per_operation_mj":
                    mean_energy * 1000.0,
                "std_energy_per_operation_mj":
                    statistics.stdev(energy_values) * 1000.0,
                "mean_operation_latency_us":
                    statistics.mean(latency_values),
                "mean_operation_latency_ms":
                    statistics.mean(latency_values) / 1000.0,
                "std_operation_latency_ms":
                    statistics.stdev(latency_values) / 1000.0,
                "total_operation_cycles": total_cycles,
                "mean_cycles_per_operation":
                    total_cycles / completed,
                "std_cycles_per_operation":
                    statistics.stdev(cycle_values),
                "mean_active_sampling_rate_hz":
                    statistics.mean(
                        float(row["active_sampling_rate_hz"])
                        for row in verified
                    ),
                "mean_baseline_sampling_rate_hz":
                    statistics.mean(
                        float(row["baseline_sampling_rate_hz"])
                        for row in verified
                    ),
                "campaign_complete": 1,
                "statistical_result_valid": 1,
                "nominal_protocol_compliant": int(
                    summary["nominal_compliant_batches"]
                    == expected_batches
                ),
            })

        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            statistics.StatisticsError,
        ) as error:

            summary["rejection_reason"] = str(error)

        summaries.append(summary)

    return summaries


def application_packet_identity(row):
    device_id = row["device_id"]
    session_id = row["session_id"]

    epoch = int(row["epoch"])
    sequence = int(row["sequence"])

    if (
        not isinstance(device_id, str)
        or not device_id
        or not isinstance(session_id, str)
        or re.fullmatch(
            r"[0-9a-f]{64}", session_id
        ) is None
        or not 0 <= epoch < (1 << 64)
        or not 0 <= sequence < (1 << 64)
    ):
        raise ValueError(
            "Invalid application packet identity"
        )

    return (
        device_id,
        session_id,
        epoch,
        sequence,
    )


def read_server_application_deliveries(path):
    indexed = defaultdict(list)

    if path is None:
        return indexed

    with path.open("r", encoding="utf-8") as handle:

        for line_number, line in enumerate(handle, 1):

            if not line.strip():
                continue

            event = json.loads(line)

            if event.get("event") != (
                "IV_E_APPLICATION_DELIVERED"
            ):
                continue

            if (
                event.get("transport") != "udp"
                or event.get("unique_delivery") is not True
            ):
                raise ValueError(
                    "Invalid application delivery event"
                )

            key = application_packet_identity(event)

            event["source_line"] = line_number

            indexed[key].append(event)

    return indexed


def extract_application_delivery_observations(
    records,
    server_log,
    *,
    controlled_provenance=None,
):
    controlled_scope = validate_controlled_analysis_scope(
        records, controlled_provenance
    )
    transmissions = records.get(
        "application_transmissions", []
    )

    deliveries = read_server_application_deliveries(
        server_log
    )

    indexed = defaultdict(list)

    for row in transmissions:
        key = application_packet_identity(row)
        indexed[key].append(row)

    observations = []

    for key, rows in indexed.items():

        row = rows[0]

        matches = deliveries.get(key, [])

        payload_bytes = int(row["payload_bytes"])
        offered_load = int(row["offered_load_pps"])
        loss_percent = int(
            row["configured_loss_percent"]
        )
        run_id = int(row["energy_run_id"])
        transmitted_at = int(
            row["transmitted_at_us"]
        )

        errors = []

        if len(rows) != 1:
            errors.append(
                "duplicate_initial_transmission"
            )

        if len(matches) > 1:
            errors.append(
                "duplicate_server_delivery"
            )

        if server_log is None:
            errors.append(
                "missing_server_log"
            )

        if (
            payload_bytes not in (64, 128, 256, 512)
            or offered_load not in (1, 2, 5)
            or loss_percent not in range(0, 61, 10)
            or (run_id != 0 if controlled_scope else run_id <= 0)
            or transmitted_at <= 0
        ):
            errors.append(
                "invalid_experimental_configuration"
            )

        if len(matches) == 1:

            if int(matches[0]["payload_bytes"]) != (
                payload_bytes
            ):
                errors.append(
                    "payload_size_mismatch"
                )

        valid = not errors

        observations.append({
            "device_id": key[0],
            "session_id": key[1],
            "epoch": key[2],
            "sequence": key[3],
            "energy_run_id": run_id,
            "payload_bytes": payload_bytes,
            "offered_load_pps": offered_load,
            "configured_loss_percent": loss_percent,
            "transmitted_at_us": transmitted_at,
            "device_observation_count": len(rows),
            "server_delivery_count": len(matches),
            "server_delivery_observed": (
                int(len(matches) == 1)
                if valid else ""
            ),
            "correspondence_valid": int(valid),
            "rejection_reason": ";".join(errors),
        })

    return observations


def summarize_application_delivery(observations):
    groups = defaultdict(list)

    for row in observations:

        key = (
            row["device_id"],
            row["energy_run_id"],
            row["payload_bytes"],
            row["offered_load_pps"],
            row["configured_loss_percent"],
        )

        groups[key].append(row)

    summaries = []

    for key, rows in sorted(groups.items()):

        valid_rows = [
            row for row in rows
            if row["correspondence_valid"] == 1
        ]

        transmitted = len(valid_rows)

        delivered = sum(
            row["server_delivery_observed"]
            for row in valid_rows
        )

        valid = (
            transmitted > 0
            and transmitted == len(rows)
        )

        summaries.append({
            "device_id": key[0],
            "energy_run_id": key[1],
            "payload_bytes": key[2],
            "offered_load_pps": key[3],
            "configured_loss_percent": key[4],
            "total_packet_observations": len(rows),
            "valid_packet_observations": transmitted,
            "server_deliveries_observed": delivered,
            "unmatched_transmissions": (
                transmitted - delivered
            ),
            "observed_delivery_ratio_percent": (
                100.0 * delivered / transmitted
                if valid else ""
            ),
            "correspondence_valid": int(valid),
            "measurement_window_verified": 0,
            "final_pdr_valid": 0,
        })

    return summaries



def extract_application_traffic_windows(records):

    groups = defaultdict(list)

    counter_names = (
        "generated",
        "admitted",
        "discarded",
        "initial_tx_attempts",
        "initial_tx_completed",
        "retry_attempts",
        "retry_completed",
        "ack_ok",
        "ack_non_ok",
    )

    for row in records.get("traffic", []):

        if row.get("experimental_udp") != "1":
            continue

        key = (
            row["device_id"],
            int(row["energy_run_id"]),
            int(row["payload_bytes"]),
            int(row["configured_offered_load_pps"]),
            int(row["configured_loss_percent"]),
        )

        groups[key].append(row)

    windows = []

    for key, rows in sorted(groups.items()):

        errors = []

        if len(rows) < 2:
            continue

        first = rows[0]
        last = rows[-1]

        start_us = int(first["sampled_at_us"])
        end_us = int(last["sampled_at_us"])

        duration_us = end_us - start_us

        source_start = int(first["source_start_us"])

        if (
            key[1] <= 0
            or key[2] not in (64, 128, 256, 512)
            or key[3] not in (1, 2, 5)
            or key[4] not in range(0, 61, 10)
        ):
            errors.append("invalid_configuration")

        if (
            source_start <= 0
            or start_us < source_start
            or duration_us <= 0
        ):
            errors.append("invalid_measurement_window")

        previous = None

        for row in rows:

            if int(row["source_start_us"]) != source_start:
                errors.append("source_clock_changed")

            if any(
                int(row[name]) < 0
                for name in counter_names
            ):
                errors.append("negative_counter")

            if previous is not None:

                if int(row["sampled_at_us"]) <= int(
                    previous["sampled_at_us"]
                ):
                    errors.append("nonmonotonic_timestamp")

                if any(
                    int(row[name]) < int(previous[name])
                    for name in counter_names
                ):
                    errors.append("counter_regression")

            previous = row

        delta = {
            name: int(last[name]) - int(first[name])
            for name in counter_names
        }

        if (
            delta["initial_tx_completed"]
                > delta["initial_tx_attempts"]
            or delta["retry_completed"]
                > delta["retry_attempts"]
        ):
            errors.append("inconsistent_transmission_counts")

        duration_s = duration_us / 1000000.0

        valid = not errors

        windows.append({
            "device_id": key[0],
            "energy_run_id": key[1],
            "payload_bytes": key[2],
            "offered_load_pps": key[3],
            "configured_loss_percent": key[4],
            "window_start_us": start_us,
            "window_end_us": end_us,
            "duration_s": duration_s,
            "traffic_snapshots": len(rows),
            **delta,
            "observed_generated_pps": (
                delta["generated"] / duration_s
                if valid else ""
            ),
            "observed_admitted_pps": (
                delta["admitted"] / duration_s
                if valid else ""
            ),
            "initial_transmission_pps": (
                delta["initial_tx_completed"] / duration_s
                if valid else ""
            ),
            "retransmission_pps": (
                delta["retry_completed"] / duration_s
                if valid else ""
            ),
            "ack_confirmed_throughput_pps": (
                delta["ack_ok"] / duration_s
                if valid else ""
            ),
            "traffic_window_valid": int(valid),
            "final_server_throughput_valid": 0,
            "rejection_reason": ";".join(
                sorted(set(errors))
            ),
        })

    return windows



def combine_application_window_metrics(
    windows,
    observations,
):
    indexed = defaultdict(list)

    for row in observations:

        key = (
            row["device_id"],
            row["energy_run_id"],
            row["payload_bytes"],
            row["offered_load_pps"],
            row["configured_loss_percent"],
        )

        indexed[key].append(row)

    results = []

    for window in windows:

        key = (
            window["device_id"],
            window["energy_run_id"],
            window["payload_bytes"],
            window["offered_load_pps"],
            window["configured_loss_percent"],
        )

        start_us = window["window_start_us"]
        end_us = window["window_end_us"]

        selected = [
            row for row in indexed.get(key, [])
            if start_us < row["transmitted_at_us"] <= end_us
        ]

        errors = []

        if window["traffic_window_valid"] != 1:
            errors.append("invalid_traffic_window")

        if any(
            row["correspondence_valid"] != 1
            for row in selected
        ):
            errors.append("invalid_packet_correspondence")

        transmitted = window["initial_tx_completed"]
        generated = window["generated"]
        attempts = window["initial_tx_attempts"]
        retries = window["retry_attempts"]
        acknowledged = window["ack_ok"]
        duration_s = window["duration_s"]

        delivered = sum(
            row["server_delivery_observed"]
            for row in selected
            if row["correspondence_valid"] == 1
        )

        if len(selected) != transmitted:
            errors.append(
                "transmission_observation_count_mismatch"
            )

        if (
            generated <= 0
            or transmitted <= 0
            or attempts <= 0
            or duration_s <= 0
        ):
            errors.append("insufficient_observations")

        if delivered > transmitted:
            errors.append("delivery_count_exceeds_transmissions")

        if transmitted > generated:
            errors.append("possible_cross_window_backlog")

        if acknowledged > delivered:
            errors.append("possible_cross_window_ack")

        valid = not errors

        results.append({
            **window,
            "matched_initial_transmissions": len(selected),
            "unique_server_deliveries": delivered,
            "transmission_pdr_percent": (
                100.0 * delivered / transmitted
                if valid else ""
            ),
            "observed_end_to_end_pdr_percent": (
                100.0 * delivered / generated
                if valid else ""
            ),
            "observed_server_goodput_pps": (
                delivered / duration_s
                if valid else ""
            ),
            "observed_server_goodput_bps": (
                delivered * key[2] * 8 / duration_s
                if valid else ""
            ),
            "ack_confirmed_delivery_percent": (
                100.0 * acknowledged / transmitted
                if valid else ""
            ),
            "retransmission_overhead_percent": (
                100.0 * retries / attempts
                if valid else ""
            ),
            "window_correspondence_valid": int(valid),
            "complete_run_verified": 0,
            "final_pdr_valid": 0,
            "final_server_throughput_valid": 0,
            "window_rejection_reason": ";".join(errors),
        })

    return results



def extract_completed_application_runs(
    records, *, controlled_provenance=None
):
    controlled_scope = validate_controlled_analysis_scope(
        records, controlled_provenance
    )
    indexed = defaultdict(
        lambda: {
            "accounting": [],
            "stopped": [],
            "incomplete": [],
        }
    )

    categories = (
        ("application_final_accounting", "accounting"),
        ("application_transport_stopped", "stopped"),
        ("application_incomplete_runs", "incomplete"),
    )

    for category, label in categories:
        for row in records.get(category, []):
            key = (
                row["device_id"],
                int(row["energy_run_id"]),
            )
            indexed[key][label].append(row)

    results = []

    for key, group in indexed.items():

        result = {
            "device_id": key[0],
            "energy_run_id": key[1],
            "complete_run_verified": 0,
            "rejection_reason": "",
        }

        try:

            if (
                not key[0]
                or (key[1] != 0 if controlled_scope else key[1] <= 0)
            ):
                raise ValueError("invalid_run_identity")

            if group["incomplete"]:
                raise ValueError("incomplete_experiment")

            if len(group["accounting"]) != 1:
                raise ValueError(
                    "missing_or_duplicate_final_accounting"
                )

            if len(group["stopped"]) != 1:
                raise ValueError(
                    "missing_or_duplicate_transport_stop"
                )

            accounting = group["accounting"][0]
            stopped = group["stopped"][0]

            if int(accounting["accounting_valid"]) != 1:
                raise ValueError("invalid_final_accounting")

            if int(stopped["reconnection_disabled"]) != 1:
                raise ValueError("transport_not_terminated")

            start = int(accounting["source_start_us"])
            end = int(accounting["observation_end_us"])
            finalized = int(accounting["finalized_at_us"])
            stopped_at = int(
                stopped["transport_stopped_at_us"]
            )
            duration = int(accounting["duration_s"])

            if not (
                start > 0
                and start < end <= finalized <= stopped_at
                and 60 <= duration <= 3600
                and end - start == duration * 1000000
            ):
                raise ValueError("invalid_experiment_timing")

            if (
                int(stopped["source_start_us"]) != start
                or int(stopped["configured_duration_s"])
                    != duration
                or stopped["source_line"]
                    <= accounting["source_line"]
            ):
                raise ValueError(
                    "termination_correspondence_mismatch"
                )

            counter_names = (
                "generated",
                "admitted",
                "discarded",
                "initial_tx_attempts",
                "initial_tx_completed",
                "retry_attempts",
                "retry_completed",
                "ack_ok",
                "ack_non_ok",
            )

            counters = {
                name: int(accounting[name])
                for name in counter_names
            }

            if any(value < 0 for value in counters.values()):
                raise ValueError("negative_traffic_counter")

            generated = counters["generated"]

            if (
                generated <= 0
                or generated % duration != 0
                or generated // duration not in (1, 2, 5)
            ):
                raise ValueError("invalid_generated_count")

            offered_load = generated // duration

            if (
                generated != (
                    counters["admitted"]
                    + counters["discarded"]
                )
                or counters["initial_tx_completed"]
                    > counters["initial_tx_attempts"]
                or counters["initial_tx_attempts"]
                    > counters["admitted"]
                or counters["retry_completed"]
                    > counters["retry_attempts"]
                or (
                    counters["ack_ok"]
                    + counters["ack_non_ok"]
                ) > counters["initial_tx_completed"]
            ):
                raise ValueError(
                    "inconsistent_final_traffic_counters"
                )

            result.update({
                "window_start_us": start,
                "window_end_us": end,
                "finalized_at_us": finalized,
                "transport_stopped_at_us": stopped_at,
                "duration_s": duration,
                "offered_load_pps": offered_load,
                **counters,
                "admitted_without_completed_transmission": (
                    counters["admitted"]
                    - counters["initial_tx_completed"]
                ),
                "complete_run_verified": 1,
            })

        except (KeyError, ValueError, TypeError) as error:
            result["rejection_reason"] = str(error)

        results.append(result)

    return results



def read_experimental_server_loss_summary(server_log):

    result = {
        "server_loss_summary_valid": 0,
        "server_loss_rejection_reason": "",
    }

    try:

        if server_log is None:
            raise ValueError("missing_server_log")

        summaries = []
        delivery_lines = []

        with server_log.open("r", encoding="utf-8") as handle:

            for line_number, line in enumerate(handle, 1):

                if not line.strip():
                    continue

                event = json.loads(line)

                if event.get("event") == (
                    "IV_E_EXPERIMENTAL_LOSS_SUMMARY"
                ):
                    summaries.append((line_number, event))

                elif event.get("event") == (
                    "IV_E_APPLICATION_DELIVERED"
                ):
                    delivery_lines.append(line_number)

        if len(summaries) != 1:
            raise ValueError(
                "missing_or_duplicate_server_loss_summary"
            )

        summary_line, summary = summaries[0]

        if any(
            line_number >= summary_line
            for line_number in delivery_lines
        ):
            raise ValueError(
                "delivery_record_after_server_summary"
            )

        loss_percent = int(
            summary["configured_loss_percent"]
        )

        seed = int(summary["experimental_seed"])

        data_attempts = int(summary["data_attempts"])
        data_drops = int(summary["data_drops"])
        ack_attempts = int(summary["ack_attempts"])
        ack_drops = int(summary["ack_drops"])

        if loss_percent not in range(0, 61, 10):
            raise ValueError("invalid_configured_loss")

        if not 1 <= seed <= 2147483647:
            raise ValueError("invalid_experimental_seed")

        if not (
            0 <= data_drops <= data_attempts
            and 0 <= ack_drops <= ack_attempts
        ):
            raise ValueError("invalid_packet_loss_counters")

        if loss_percent == 0 and (
            data_drops != 0 or ack_drops != 0
        ):
            raise ValueError(
                "unexpected_injected_loss_at_zero_percent"
            )

        if len(delivery_lines) > (
            data_attempts - data_drops
        ):
            raise ValueError(
                "delivery_count_exceeds_non_dropped_data"
            )

        result.update({
            "configured_loss_percent": loss_percent,
            "experimental_seed": seed,
            "server_data_attempts": data_attempts,
            "server_data_drops": data_drops,
            "server_ack_attempts": ack_attempts,
            "server_ack_drops": ack_drops,
            "server_unique_delivery_records": (
                len(delivery_lines)
            ),
            "observed_data_loss_percent": (
                100.0 * data_drops / data_attempts
                if data_attempts > 0 else ""
            ),
            "observed_ack_loss_percent": (
                100.0 * ack_drops / ack_attempts
                if ack_attempts > 0 else ""
            ),
            "server_loss_summary_line": summary_line,
            "server_loss_summary_valid": 1,
        })

    except (
        OSError,
        KeyError,
        ValueError,
        TypeError,
    ) as error:

        result["server_loss_rejection_reason"] = str(error)

    return result



def finalize_application_experiment(
    records,
    observations,
    server_log,
):
    runs = extract_completed_application_runs(records)

    if not runs:
        return []

    loss = read_experimental_server_loss_summary(
        server_log
    )

    results = []

    for run in runs:

        result = {
            **run,
            **loss,
            "final_pdr_valid": 0,
            "final_server_throughput_valid": 0,
            "final_metrics_valid": 0,
        }

        try:

            if len(runs) != 1:
                raise ValueError(
                    "one_experimental_run_per_log_required"
                )

            if run["complete_run_verified"] != 1:
                raise ValueError(
                    "incomplete_firmware_run"
                )

            if loss["server_loss_summary_valid"] != 1:
                raise ValueError(
                    "invalid_server_loss_summary"
                )

            selected = [
                row for row in observations
                if row["device_id"] == run["device_id"]
                and row["energy_run_id"]
                    == run["energy_run_id"]
            ]

            if len(selected) != len(observations):
                raise ValueError(
                    "unrelated_transmission_records"
                )

            if any(
                row["correspondence_valid"] != 1
                for row in selected
            ):
                raise ValueError(
                    "invalid_packet_correspondence"
                )

            if any(
                not (
                    run["window_start_us"]
                    <= row["transmitted_at_us"]
                    < run["window_end_us"]
                )
                for row in selected
            ):
                raise ValueError(
                    "transmission_outside_observation_window"
                )

            transmitted = run["initial_tx_completed"]
            generated = run["generated"]
            attempts = run["initial_tx_attempts"]
            retries = run["retry_attempts"]
            duration = run["duration_s"]

            if len(selected) != transmitted:
                raise ValueError(
                    "transmission_count_mismatch"
                )

            if transmitted <= 0 or attempts <= 0:
                raise ValueError(
                    "no_completed_transmissions"
                )

            configurations = {
                (
                    row["payload_bytes"],
                    row["offered_load_pps"],
                    row["configured_loss_percent"],
                )
                for row in selected
            }

            if len(configurations) != 1:
                raise ValueError(
                    "mixed_experimental_configurations"
                )

            payload, offered, configured_loss = (
                next(iter(configurations))
            )

            if (
                offered != run["offered_load_pps"]
                or configured_loss
                    != loss["configured_loss_percent"]
            ):
                raise ValueError(
                    "experimental_configuration_mismatch"
                )

            delivered = sum(
                row["server_delivery_observed"]
                for row in selected
            )

            if delivered != (
                loss["server_unique_delivery_records"]
            ):
                raise ValueError(
                    "unmatched_server_delivery_records"
                )

            if not (
                run["ack_ok"]
                <= delivered
                <= transmitted
                <= generated
            ):
                raise ValueError(
                    "inconsistent_delivery_counters"
                )

            result.update({
                "payload_bytes": payload,
                "offered_load_pps": offered,
                "configured_loss_percent": configured_loss,
                "unique_server_deliveries": delivered,

                "packet_delivery_ratio_percent": (
                    100.0 * delivered / transmitted
                ),

                "end_to_end_delivery_ratio_percent": (
                    100.0 * delivered / generated
                ),

                "throughput_packets_per_second": (
                    delivered / duration
                ),

                "throughput_bits_per_second": (
                    delivered * payload * 8 / duration
                ),

                "retransmission_overhead_percent": (
                    100.0 * retries / attempts
                ),

                "ack_confirmed_delivery_percent": (
                    100.0 * run["ack_ok"] / transmitted
                ),

                "end_to_end_packet_loss_percent": (
                    100.0 *
                    (generated - delivered) / generated
                ),

                "final_pdr_valid": 1,
                "final_server_throughput_valid": 1,
                "final_metrics_valid": 1,
                "rejection_reason": "",
            })

        except (KeyError, ValueError, TypeError) as error:
            result["rejection_reason"] = str(error)

        results.append(result)

    return results



def recovery_observation_key(row):

    device_id = row["device_id"]
    boot_counter = int(row["boot_counter"])
    invocation_id = int(row["recovery_invocation_id"])

    if (
        not device_id
        or boot_counter <= 0
        or invocation_id <= 0
    ):
        raise ValueError("Invalid recovery identity")

    return device_id, boot_counter, invocation_id


def extract_recovery_observations(records, operations):

    executions = defaultdict(list)
    work_records = defaultdict(list)
    measurements = defaultdict(list)

    for row in records["recovery_executions"]:
        executions[recovery_observation_key(row)].append(row)

    for row in records["recovery_work"]:
        work_records[recovery_observation_key(row)].append(row)

    for row in operations:

        if row.get("operation") not in (
            "BOUNDED_RECOVERY_EXECUTION",
            "PARTIAL_REKEY",
        ):
            continue

        if int(row.get("recovery_invocation_id", 0)) == 0:
            continue

        key = recovery_observation_key(row)

        measurements[
            (key, row["operation"])
        ].append(row)

    output = []

    for key, rows in executions.items():

        result = {
            "device_id": key[0],
            "boot_counter": key[1],
            "recovery_invocation_id": key[2],
            "recovery_path": "",
            "initial_epoch": "",
            "target_epoch": "",
            "resulting_epoch": "",
            "epoch_gap": "",
            "authorized_replay_depth": "",
            "reconstructed_epochs": "",
            "committed_epochs": "",
            "reconciliation_success": "",
            "reconciliation_latency_ms": "",
            "bounded_recovery_invoked": 0,
            "bounded_recovery_success": "",
            "bounded_recovery_latency_ms": "",
            "bounded_recovery_sampled_energy_j": "",
            "bounded_recovery_energy_window_sufficient": 0,
            "partial_rekey_invoked": 0,
            "partial_rekey_success": "",
            "partial_rekey_latency_ms": "",
            "partial_rekey_sampled_energy_j": "",
            "partial_rekey_energy_window_sufficient": 0,
            "bounded_k3_success": 0,
            "isolated_operation_energy_valid": 0,
            "observation_valid": 0,
            "rejection_reason": "",
        }

        try:

            if len(rows) != 1:
                raise ValueError(
                    "Duplicate recovery execution records"
                )

            row = rows[0]

            path_id = int(row["recovery_path"])

            if path_id not in (0, 1, 2, 3, 4):
                raise ValueError("Unknown recovery path")

            result["recovery_path"] = path_id

            initial = int(row["initial_epoch"])
            target = int(row["target_epoch"])
            resulting = int(row["resulting_epoch"])

            epoch_limit = (1 << 64) - 1

            if 0 <= initial < epoch_limit:
                result["initial_epoch"] = initial

            if (
                row["authenticated_response_received"] == "1"
                and 0 <= target < epoch_limit
            ):
                result["target_epoch"] = target

                if 0 <= initial < epoch_limit:
                    result["epoch_gap"] = target - initial

            if row["resulting_epoch_valid"] == "1":

                if not 0 <= resulting < epoch_limit:
                    raise ValueError(
                        "Invalid resulting epoch"
                    )

                result["resulting_epoch"] = resulting

            depth = int(row["authorized_replay_depth"])

            if not 0 <= depth <= 10:
                raise ValueError("Invalid recovery depth")

            result["authorized_replay_depth"] = depth

            for flag in (
                "authenticated_response_received",
                "resulting_epoch_valid",
                "reconciliation_success",
                "bounded_execution_invoked",
                "partial_rekey_invoked",
                "timing_valid",
            ):
                if row[flag] not in ("0", "1"):
                    raise ValueError(
                        "Invalid recovery flag: " + flag
                    )

            success = int(row["reconciliation_success"])

            if success != int(int(row["result"]) == 0):
                raise ValueError(
                    "Inconsistent reconciliation outcome"
                )

            result["reconciliation_success"] = success

            if row["timing_valid"] == "1":

                start = int(row["started_at_us"])
                end = int(row["ended_at_us"])
                duration = int(row["duration_us"])

                if (
                    start < 0
                    or end < start
                    or duration != end - start
                ):
                    raise ValueError(
                        "Invalid reconciliation timing"
                    )

                result["reconciliation_latency_ms"] = (
                    duration / 1000.0
                )

            bounded = int(row["bounded_execution_invoked"])
            partial = int(row["partial_rekey_invoked"])

            result["bounded_recovery_invoked"] = bounded
            result["partial_rekey_invoked"] = partial

            if bounded:

                work = work_records.get(key, [])

                if len(work) != 1:
                    raise ValueError(
                        "Missing or duplicate recovery work"
                    )

                work = work[0]

                reconstructed = int(
                    work["reconstructed_epochs"]
                )

                committed = int(work["committed_epochs"])

                if not 0 <= committed <= reconstructed <= depth:
                    raise ValueError(
                        "Inconsistent reconstructed epoch count"
                    )

                if int(work["bounded_execution_result"]) != int(
                    row["bounded_execution_result"]
                ):
                    raise ValueError(
                        "Recovery work result mismatch"
                    )

                result["reconstructed_epochs"] = reconstructed
                result["committed_epochs"] = committed

            for invoked, operation, prefix, status_field in (
                (
                    bounded,
                    "BOUNDED_RECOVERY_EXECUTION",
                    "bounded_recovery",
                    "bounded_execution_result",
                ),
                (
                    partial,
                    "PARTIAL_REKEY",
                    "partial_rekey",
                    "partial_rekey_result",
                ),
            ):

                matched = measurements.get(
                    (key, operation), []
                )

                if not invoked:

                    if matched:
                        raise ValueError(
                            "Unexpected operation observation"
                        )

                    continue

                status = int(row[status_field])

                result[prefix + "_success"] = int(status == 0)

                if len(matched) != 1:
                    raise ValueError(
                        "Missing or duplicate " + operation
                    )

                measurement = matched[0]

                if int(measurement["operation_result"]) != status:
                    raise ValueError(
                        "Operation result mismatch"
                    )

                if measurement["timing_consistency_valid"] == 1:

                    result[prefix + "_latency_ms"] = (
                        measurement["latency_ms"]
                    )

                if measurement["energy_window_consistency_valid"] == 1:

                    result[prefix + "_sampled_energy_j"] = (
                        measurement["sampled_window_energy_j"]
                    )

                    result[
                        prefix + "_energy_window_sufficient"
                    ] = measurement["sampled_window_sufficient"]

            if (
                bounded
                and not partial
                and path_id == 2
                and result["epoch_gap"] == 3
                and result["bounded_recovery_success"] == 1
                and result["reconstructed_epochs"] == 3
                and result["committed_epochs"] == 3
                and result["resulting_epoch"] == target
                and success == 1
            ):
                result["bounded_k3_success"] = 1

            if (
                partial
                and result["partial_rekey_success"] == 1
                and success == 1
                and result["resulting_epoch"] != 0
            ):
                raise ValueError(
                    "Successful partial rekey did not reset epoch"
                )

            result["observation_valid"] = 1

        except (KeyError, ValueError, TypeError) as error:

            result["rejection_reason"] = str(error)
            result["observation_valid"] = 0

        output.append(result)

    return output



def extract_iv_f_computation_statistics(records):
    """Validate computation-only IV-F fixture campaigns."""

    configurations = (
        ("RECOVERY_HIGH", 1.0, 3),
        ("RECOVERY_MEDIUM", 0.5, 3),
        ("RECOVERY_LOW", 0.0, 3),
        ("PARTIAL_REKEY_COMPUTATION", 0.0, 0),
    )

    def require(condition, reason):
        if not condition:
            raise ValueError(reason)

    startup = records.get("iv_f_computation_startup", [])
    exits = records.get("iv_f_computation_exit", [])
    starts = records.get("iv_f_computation_starts", [])
    batches = records.get("iv_f_computation_batches", [])
    completions = records.get("iv_f_computation_completions", [])

    require(len(startup) == 1, "invalid_startup_count")
    require(len(exits) == 1, "invalid_exit_count")
    require(len(starts) == 4, "invalid_campaign_start_count")
    require(len(completions) == 4, "invalid_campaign_end_count")
    require(len(batches) == 120, "invalid_total_batch_count")

    first = startup[0]
    last = exits[0]
    device = first["device_id"]

    require(bool(device), "invalid_device_identity")

    require(
        int(first["configured_cpu_frequency_mhz"]) == 160,
        "invalid_cpu_frequency"
    )

    for flag in (
        "physical_energy_measurement_enabled",
        "physical_energy_measurement_valid",
        "network_enabled",
        "persistent_protocol_initialization_enabled",
    ):
        require(int(first[flag]) == 0, "invalid_startup_" + flag)

    require(int(last["result"]) == 0, "campaign_exit_failure")

    for flag in (
        "physical_energy_measurement_enabled",
        "physical_energy_measurement_valid",
        "live_session_commitment",
    ):
        require(int(last[flag]) == 0, "invalid_exit_" + flag)

    all_records = startup + starts + batches + completions + exits

    require(
        all(row["device_id"] == device for row in all_records),
        "device_identity_mismatch"
    )

    source_lines = [
        int(row["source_line"]) for row in all_records
    ]

    require(
        len(source_lines) == len(set(source_lines)),
        "duplicate_telemetry_source_line"
    )

    expected_components = {
        item[0] for item in configurations
    }

    for collection in (starts, batches, completions):
        require(
            all(
                row["component"] in expected_components
                for row in collection
            ),
            "unexpected_component"
        )

    observations = []
    summaries = []
    previous_end = int(first["source_line"])

    for component, probability, depth in configurations:

        begin = [
            row for row in starts
            if row["component"] == component
        ]

        end = [
            row for row in completions
            if row["component"] == component
        ]

        group = [
            row for row in batches
            if row["component"] == component
        ]

        require(len(begin) == 1, "invalid_component_start")
        require(len(end) == 1, "invalid_component_completion")
        require(len(group) == 30, "incomplete_component_batches")

        begin = begin[0]
        end = end[0]

        require(
            previous_end < int(begin["source_line"]),
            "invalid_campaign_order"
        )

        require(
            float(begin["whitening_probability"]) == probability,
            "invalid_campaign_probability"
        )

        require(
            int(begin["physical_energy_measurement_valid"]) == 0,
            "invalid_campaign_energy_flag"
        )

        require(
            int(begin["batches"]) == 30
            and int(begin["executions_per_batch"]) == 100
            and int(end["completed_batches"]) == 30
            and int(end["executions_per_batch"]) == 100,
            "invalid_campaign_configuration"
        )

        group.sort(key=lambda row: int(row["source_line"]))

        require(
            [int(row["batch_index"]) for row in group]
            == list(range(30)),
            "missing_duplicate_or_unordered_batch"
        )

        latencies = []
        cycles = []
        reconstructed_total = 0
        total_operation_us = 0
        total_cycles = 0

        previous_line = int(begin["source_line"])

        for row in group:

            line = int(row["source_line"])

            require(
                previous_line < line < int(end["source_line"]),
                "invalid_batch_telemetry_order"
            )

            previous_line = line

            require(
                float(row["whitening_probability"]) == probability
                and int(row["recovery_depth"]) == depth
                and int(row["configured_cpu_frequency_mhz"]) == 160,
                "batch_configuration_mismatch"
            )

            require(
                int(row["requested_executions"]) == 100
                and int(row["completed_executions"]) == 100
                and int(row["failed_executions"]) == 0,
                "invalid_execution_accounting"
            )

            require(
                int(row["computation_valid"]) == 1,
                "invalid_computation"
            )

            for flag in (
                "physical_energy_measurement_enabled",
                "physical_energy_measurement_valid",
                "live_session_commitment",
            ):
                require(
                    int(row[flag]) == 0,
                    "invalid_batch_" + flag
                )

            reconstructed = int(row["reconstructed_epochs"])
            duration = int(row["total_operation_us"])
            cycle_count = int(row["total_cycles"])

            require(
                reconstructed == depth * 100,
                "invalid_reconstructed_epoch_count"
            )

            require(
                0 < duration <= 2**64 - 1
                and 0 < cycle_count <= 2**64 - 1,
                "invalid_timing_or_cycle_count"
            )

            latency_ms = duration / 100000.0
            cycles_per_operation = cycle_count / 100.0

            latencies.append(latency_ms)
            cycles.append(cycles_per_operation)

            reconstructed_total += reconstructed
            total_operation_us += duration
            total_cycles += cycle_count

            observation = dict(row)

            observation.update({
                "measurement_scope": "computation_only_fixture",
                "mean_operation_latency_ms": latency_ms,
                "mean_cycles_per_operation": cycles_per_operation,
                "observation_valid": 1,
            })

            observations.append(observation)

        summaries.append({
            "device_id": device,
            "component": component,
            "measurement_scope": "computation_only_fixture",
            "whitening_probability": probability,
            "recovery_depth": depth,
            "configured_cpu_frequency_mhz": 160,
            "expected_batches": 30,
            "observed_batches": len(group),
            "verified_batches": len(group),
            "executions_per_batch": 100,
            "verified_executions": 3000,
            "failed_executions": 0,
            "total_reconstructed_epochs": reconstructed_total,
            "total_operation_us": total_operation_us,
            "mean_operation_latency_ms":
                statistics.mean(latencies),
            "std_operation_latency_ms":
                statistics.stdev(latencies),
            "total_operation_cycles": total_cycles,
            "mean_cycles_per_operation":
                statistics.mean(cycles),
            "std_cycles_per_operation":
                statistics.stdev(cycles),
            "statistical_unit": "batch_mean",
            "physical_energy_measurement_enabled": 0,
            "physical_energy_measurement_valid": 0,
            "live_session_commitment": 0,
            "campaign_complete": 1,
            "statistical_result_valid": 1,
        })

        previous_end = int(end["source_line"])

    require(
        previous_end < int(last["source_line"]),
        "invalid_campaign_exit_order"
    )

    require(len(observations) == 120, "invalid_observation_count")
    require(len(summaries) == 4, "invalid_summary_count")

    return observations, summaries


def main():
    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--log",
        required=True,
        type=Path,
        help="ESP32 log from one uninterrupted boot"
    )

    parser.add_argument(
        "--output",
        required=True,
        type=Path
    )

    parser.add_argument(
        "--coefficients",
        type=Path,
        default=None
    )

    parser.add_argument(
        "--server-log",
        type=Path,
        default=None,
        help="Corresponding desktop server JSONL event log"
    )

    args = parser.parse_args()

    coefficients = load_coefficients(
        args.coefficients
    )

    records = read_log(args.log)

    computation_categories = {
        "iv_f_computation_startup",
        "iv_f_computation_starts",
        "iv_f_computation_batches",
        "iv_f_computation_completions",
        "iv_f_computation_exit",
    }

    if any(records.get(key) for key in computation_categories):

        if any(
            rows for key, rows in records.items()
            if key not in computation_categories
        ):
            raise ValueError(
                "Mixed computation-only and operational telemetry"
            )

        if args.coefficients is not None or args.server_log is not None:
            raise ValueError(
                "Computation-only analysis does not use "
                "energy coefficients or server telemetry"
            )

        observations, summaries = (
            extract_iv_f_computation_statistics(records)
        )

        args.output.mkdir(parents=True, exist_ok=False)

        for category, rows in records.items():
            write_csv(
                args.output / (category + "_raw.csv"),
                rows
            )

        write_csv(
            args.output / "iv_f_batch_observations.csv",
            observations
        )

        write_csv(
            args.output / "iv_f_campaign_summary.csv",
            summaries
        )

        import hashlib

        metadata = {
            "source_log": str(args.log),
            "source_log_sha256": hashlib.sha256(
                args.log.read_bytes()
            ).hexdigest(),
            "analysis_source_sha256": hashlib.sha256(
                Path(__file__).read_bytes()
            ).hexdigest(),
            "measurement_scope": "computation_only_fixture",
            "iv_f_batch_observations": len(observations),
            "iv_f_campaign_summaries": len(summaries),
            "iv_f_complete_campaigns": len(summaries),
            "verified_executions": sum(
                row["verified_executions"]
                for row in summaries
            ),
            "total_reconstructed_epochs": sum(
                row["total_reconstructed_epochs"]
                for row in summaries
            ),
            "physical_energy_measurement_enabled": 0,
            "physical_energy_measurement_valid": 0,
            "live_session_commitment": 0,
        }

        with (args.output / "analysis_metadata.json").open("x") as handle:
            json.dump(metadata, handle, indent=2)

        print(json.dumps(metadata, indent=2))
        return

    if not any(records.values()):
        raise ValueError(
            "No recognized experimental telemetry found"
        )

    args.output.mkdir(
        parents=True,
        exist_ok=False
    )

    # Preserve original observations.
    for category, rows in records.items():
        write_csv(
            args.output / (category + "_raw.csv"),
            rows
        )

    application_traffic_windows = (
        extract_application_traffic_windows(records)
    )

    write_csv(
        args.output / "application_traffic_windows.csv",
        application_traffic_windows,
    )

    application_observations = (
        extract_application_delivery_observations(
            records,
            args.server_log,
        )
    )

    application_delivery_summary = (
        summarize_application_delivery(
            application_observations
        )
    )

    application_window_metrics = (
        combine_application_window_metrics(
            application_traffic_windows,
            application_observations,
        )
    )

    write_csv(
        args.output / "application_window_metrics.csv",
        application_window_metrics,
    )

    write_csv(
        args.output /
        "application_delivery_observations.csv",
        application_observations,
    )

    write_csv(
        args.output /
        "application_delivery_summary.csv",
        application_delivery_summary,
    )

    application_final_metrics = (
        finalize_application_experiment(
            records,
            application_observations,
            args.server_log,
        )
    )

    write_csv(
        args.output / "application_final_metrics.csv",
        application_final_metrics,
    )

    controller_decisions = extract_controller_decisions(
        args.server_log
    )

    write_csv(
        args.output / "controller_decisions.csv",
        controller_decisions
    )

    (
        controller_correspondence,
        controller_application_status,
    ) = extract_controller_correspondence(
        records,
        controller_decisions,
    )

    write_csv(
        args.output / "controller_correspondence.csv",
        controller_correspondence
    )

    write_csv(
        args.output / "controller_application_status.csv",
        controller_application_status
    )

    intervals = physical_energy_intervals(
        records["energy"]
    )

    mode_energy_observations = (
        extract_mode_energy_observations(
            intervals,
            controller_correspondence,
        )
    )

    mode_energy_summary = summarize_mode_energy(
        mode_energy_observations
    )

    write_csv(
        args.output / "mode_energy_observations.csv",
        mode_energy_observations
    )

    write_csv(
        args.output / "mode_energy_summary.csv",
        mode_energy_summary
    )

    mode_traffic_observations = (
        extract_mode_traffic_observations(
            records,
            controller_correspondence,
            application_observations,
        )
    )

    write_csv(
        args.output / "mode_traffic_observations.csv",
        mode_traffic_observations
    )

    mode_key_observations = (
        extract_mode_key_observations(
            records,
            controller_correspondence,
        )
    )

    mode_key_summary = summarize_mode_key_observations(
        mode_key_observations
    )

    write_csv(
        args.output / "mode_key_observations.csv",
        mode_key_observations
    )

    key_execution_capture_verification = (
        verify_key_execution_capture(records)
    )

    write_csv(
        args.output / "key_execution_capture_verification.csv",
        key_execution_capture_verification
    )

    write_csv(
        args.output / "mode_key_summary.csv",
        mode_key_summary
    )

    observed_key_frequency = (
        summarize_observed_key_frequency(
            mode_key_observations,
            mode_energy_observations,
            key_execution_capture_verification,
        )
    )

    write_csv(
        args.output / "mode_key_frequency.csv",
        observed_key_frequency
    )

    operations = operation_observations(
        records["operations"]
    )

    recovery_observations = extract_recovery_observations(
        records,
        operations
    )

    write_csv(
        args.output / "recovery_observations.csv",
        recovery_observations
    )

    estimates = key_energy_estimates(
        records,
        coefficients
    )

    write_csv(
        args.output / "physical_energy_intervals.csv",
        intervals
    )

    write_csv(
        args.output / "operation_observations.csv",
        operations
    )

    write_csv(
        args.output / "key_energy_estimates.csv",
        estimates
    )

    # IV-A authenticated session batch analysis.
    server_records = None

    if args.server_log is not None:
        server_records = read_server_session_records(
            args.server_log
        )

    all_batches = batch_observations(records)

    batches = [
        row for row in all_batches
        if row.get("operation")
            == "COMPLETE_SESSION_ESTABLISHMENT"
    ]

    drbg_batches = [
        row for row in all_batches
        if row.get("operation") == "drbg_generation"
    ]

    auxiliary_batches = [
        row for row in all_batches
        if row.get("operation") == "auxiliary_generation"
    ]

    aes_batches = [
        row for row in all_batches
        if row.get("operation") == "whitening"
    ]

    iv_c_batches = auxiliary_batches + aes_batches

    kdf_batches = [
        row for row in all_batches
        if row.get("operation") == "combined_kdf"
    ]

    key_update_batches = [
        row for row in all_batches
        if row.get("operation") == "complete_key_update"
    ]

    iv_d_batches = kdf_batches + key_update_batches

    iv_e_operations = (
        "data_encryption",
        "data_decryption",
        "ack_generation",
        "ack_verification",
    )

    iv_e_batches = [
        row for row in all_batches
        if row.get("operation") in iv_e_operations
    ]


    iv_f_operations = (
        "recovery_replay",
        "partial_rekey_computation",
    )

    iv_f_batches = [
        row for row in all_batches
        if row.get("operation") in iv_f_operations
    ]

    unclassified_batches = [
        row for row in all_batches
        if row.get("operation") not in (
            "COMPLETE_SESSION_ESTABLISHMENT",
            "drbg_generation",
            "auxiliary_generation",
            "whitening",
            "combined_kdf",
            "complete_key_update",
        ) + iv_e_operations + iv_f_operations
    ]

    drbg_calibrations = extract_drbg_calibration(
        records,
        drbg_batches,
    )

    write_csv(
        args.output / "drbg_batch_observations.csv",
        drbg_batches,
    )

    write_csv(
        args.output / "drbg_calibration_summary.csv",
        drbg_calibrations,
    )

    iv_c_calibrations = extract_iv_c_calibration(
        records,
        iv_c_batches,
    )

    write_csv(
        args.output / "iv_c_calibration_summary.csv",
        iv_c_calibrations,
    )

    write_csv(
        args.output / "auxiliary_batch_observations.csv",
        auxiliary_batches,
    )

    write_csv(
        args.output / "aes_batch_observations.csv",
        aes_batches,
    )

    iv_d_statistics = extract_iv_d_statistics(
        records,
        iv_d_batches,
    )

    kdf_calibrations = [
        row for row in iv_d_statistics
        if row["component"] == "COMBINED_KDF"
    ]

    key_update_statistics = [
        row for row in iv_d_statistics
        if row["component"] in (
            "KEY_UPDATE_HIGH",
            "KEY_UPDATE_MEDIUM",
            "KEY_UPDATE_LOW",
        )
    ]

    write_csv(
        args.output / "kdf_batch_observations.csv",
        kdf_batches,
    )

    write_csv(
        args.output / "key_update_batch_observations.csv",
        key_update_batches,
    )

    write_csv(
        args.output / "kdf_calibration_summary.csv",
        kdf_calibrations,
    )

    write_csv(
        args.output / "key_update_campaign_summary.csv",
        key_update_statistics,
    )

    iv_e_statistics = extract_iv_e_statistics(
        records,
        iv_e_batches,
    )

    write_csv(
        args.output / "iv_e_batch_observations.csv",
        iv_e_batches,
    )

    write_csv(
        args.output / "iv_e_campaign_summary.csv",
        iv_e_statistics,
    )

    iv_f_statistics = extract_iv_f_statistics(
        records,
        iv_f_batches,
    )

    write_csv(
        args.output / "iv_f_batch_observations.csv",
        iv_f_batches,
    )

    write_csv(
        args.output / "iv_f_campaign_summary.csv",
        iv_f_statistics,
    )

    write_csv(
        args.output / "unclassified_batch_observations.csv",
        unclassified_batches,
    )

    batches = verify_session_executions(
        records,
        batches,
    )

    batches = verify_server_session_correspondence(
        records,
        batches,
        server_records,
    )

    campaigns = aggregate_session_campaigns(
        records,
        batches,
    )

    campaigns = attach_session_heap_statistics(
        records,
        campaigns,
    )

    write_csv(
        args.output / "session_batch_observations.csv",
        batches,
    )

    write_csv(
        args.output / "session_campaign_summary.csv",
        campaigns,
    )

    metadata = {
        "source_log": str(args.log),
        "source_server_log": (
            str(args.server_log)
            if args.server_log is not None
            else None
        ),
        "total_batch_observations": len(all_batches),
        "drbg_batch_observations": len(drbg_batches),
        "iv_c_batch_observations": len(iv_c_batches),
        "iv_d_batch_observations": len(iv_d_batches),
        "iv_e_batch_observations": len(iv_e_batches),
        "iv_f_batch_observations": len(iv_f_batches),

        "iv_f_campaign_summaries":
            len(iv_f_statistics),

        "iv_f_cycle_associated_batches": sum(
            row.get("iv_f_cycle_association_valid", 0)
            for row in iv_f_batches
        ),

        "iv_f_complete_campaigns": sum(
            row.get("campaign_complete", 0)
            for row in iv_f_statistics
        ),
        "iv_e_campaign_summaries":
            len(iv_e_statistics),

        "iv_e_cycle_associated_batches": sum(
            row.get("iv_e_cycle_association_valid", 0)
            for row in iv_e_batches
        ),

        "iv_e_complete_campaigns": sum(
            row.get("campaign_complete", 0)
            for row in iv_e_statistics
        ),

        "iv_e_valid_statistical_campaigns": sum(
            row.get("statistical_result_valid", 0)
            for row in iv_e_statistics
        ),

        "iv_e_nominal_compliant_campaigns": sum(
            row.get("nominal_protocol_compliant", 0)
            for row in iv_e_statistics
        ),

        "iv_e_verified_executions": sum(
            row.get("verified_executions", 0)
            for row in iv_e_statistics
            if row.get("statistical_result_valid") == 1
        ),

        "iv_e_expected_configurations_per_run": 10,

        "iv_e_expected_batches_per_configuration": 30,

        "iv_e_expected_executions_per_batch": 100,

        "iv_e_expected_executions_per_run": 30000,
        "physically_valid_iv_e_batches": sum(
            row.get("physical_result_valid", 0)
            for row in iv_e_batches
        ),
        "iv_e_measurement_scope":
            "authenticated_packet_processing",
        "iv_e_data_payload_sizes_bytes":
            [64, 128, 256, 512],
        "iv_e_ack_payload_size_bytes": 1,
        "iv_e_data_packet_overhead_bytes": 133,
        "iv_e_protected_ack_size_bytes": 37,
        "iv_e_isolated_aead_energy_available": False,
        "iv_e_physical_radio_energy_available": False,
        "iv_d_experimental_campaigns": len(
            iv_d_statistics
        ),
        "iv_d_cycle_associated_batches": sum(
            row.get("iv_d_cycle_association_valid", 0)
            for row in iv_d_batches
        ),
        "kdf_calibration_campaigns": len(
            kdf_calibrations
        ),
        "valid_kdf_calibration_coefficients": sum(
            row["coefficient_valid"]
            for row in kdf_calibrations
        ),
        "nominal_compliant_kdf_calibrations": sum(
            row["coefficient_valid"]
            and row["nominal_protocol_compliant"]
            for row in kdf_calibrations
        ),
        "key_update_campaigns": len(
            key_update_statistics
        ),
        "complete_key_update_campaigns": sum(
            row["campaign_complete"]
            for row in key_update_statistics
        ),
        "available_key_update_statistics": sum(
            row["physical_statistics_available"]
            for row in key_update_statistics
        ),
        "nominal_compliant_key_update_campaigns": sum(
            row["physical_statistics_available"]
            and row["nominal_protocol_compliant"]
            for row in key_update_statistics
        ),
        "kdf_batch_observations": len(kdf_batches),
        "key_update_batch_observations": len(
            key_update_batches
        ),
        "physically_valid_kdf_batches": sum(
            row.get("physical_result_valid", 0)
            for row in kdf_batches
        ),
        "physically_valid_key_update_batches": sum(
            row.get("physical_result_valid", 0)
            for row in key_update_batches
        ),
        "kdf_calibration_scope":
            "temporary_session_and_operational_kdf",
        "key_update_measurement_scope":
            "complete_forward_key_update",
        "iv_c_calibration_campaigns": len(
            iv_c_calibrations
        ),
        "valid_auxiliary_calibration_coefficients": sum(
            row["coefficient_valid"]
            for row in iv_c_calibrations
            if row["component"] == "AUXILIARY"
        ),
        "valid_aes_calibration_coefficients": sum(
            row["coefficient_valid"]
            for row in iv_c_calibrations
            if row["component"] == "AES"
        ),
        "nominal_compliant_iv_c_campaigns": sum(
            row["nominal_protocol_compliant"]
            for row in iv_c_calibrations
        ),
        "auxiliary_batch_observations": len(auxiliary_batches),
        "aes_batch_observations": len(aes_batches),
        "physically_valid_auxiliary_batches": sum(
            row.get("physical_result_valid", 0)
            for row in auxiliary_batches
        ),
        "physically_valid_aes_batches": sum(
            row.get("physical_result_valid", 0)
            for row in aes_batches
        ),
        "aes_calibration_scope":
            "aes_key_setup_and_ctr_only",
        "drbg_calibration_campaigns": len(
            drbg_calibrations
        ),
        "valid_drbg_calibration_coefficients": sum(
            row["coefficient_valid"]
            for row in drbg_calibrations
        ),
        "physically_valid_drbg_batches": sum(
            row.get("physical_result_valid", 0)
            for row in drbg_batches
        ),
        "unclassified_batch_observations": len(
            unclassified_batches
        ),
        "session_batch_observations": len(batches),
        "physically_valid_session_batches": sum(
            row.get("physical_result_valid", 0)
            for row in batches
        ),
        "device_verified_session_batches": sum(
            row.get("session_execution_valid", 0)
            for row in batches
        ),
        "server_verified_session_batches": sum(
            row.get("server_correspondence_valid", 0)
            for row in batches
        ),
        "session_campaigns": len(campaigns),
        "session_heap_statistics_available": any(
            row.get("heap_statistics_available") == 1
            for row in campaigns
        ),
        "isolated_session_peak_heap_available": False,
        "complete_session_campaigns": sum(
            row["campaign_complete"]
            for row in campaigns
        ),
        "session_campaign_statistics_available": any(
            row["physical_statistics_available"] == 1
            for row in campaigns
        ),
        "nominal_window_compliant_campaigns": sum(
            row["nominal_protocol_compliant"]
            for row in campaigns
        ),
        "record_counts": {
            category: len(records[category])
            for category in LOG_TYPES.values()
        },
        "physical_energy_intervals": len(intervals),
        "operation_observations": len(operations),
        "key_update_observations": len(estimates),
        "valid_key_energy_estimates": sum(
            row["estimate_valid"] for row in estimates
        ),
        "calibrated_coefficients": coefficients,
        "isolated_operation_energy_available": False,
        "radio_airtime_available": False,
        "complete_component_cycle_energy_available": False,
        "limitations": [
            "Use one uninterrupted boot per input log.",
            "Session campaign statistics require 30 verified batches of 100 sessions.",
            "Server correspondence requires the matching server JSONL log.",
            "Session freshness is assessed from available device and server telemetry.",
            "Session latency includes communication and session-management overhead.",
            "Batch energy is duration-matched baseline-subtracted device energy.",
            "AES calibration uses a matched non-AES baseline.",
            "Combined KDF calibration uses a matched non-KDF baseline.",
            "Complete key-update measurements use an idle baseline.",
            "Combined KDF calibration and complete key-update energy are separate measurement scopes.",
            "Complete key-update energy must not be added to its constituent component energy estimates.",
            "The KDF coefficient is estimated from aggregate net energy divided by aggregate measured KDF cycles.",
            "Complete key-update statistics are calculated separately for HIGH, MEDIUM and LOW whitening configurations.",
            "Reported standard deviations describe variation across batch-level means.",
            "MEDIUM whitening statistics use actual recorded selection counts.",
            "Coefficient validity does not independently establish measurement accuracy or manuscript compliance.",
            "Negative baseline-subtracted energy observations are retained rather than clipped.",
            "Batch energy is not isolated cryptographic primitive energy.",
            "IV-E energy covers authenticated packet processing rather than isolated AEAD.",
            "IV-E standard deviations are calculated across 30 batch-level observations.",
            "IV-E energy per operation is total baseline-subtracted energy divided by completed operations.",
            "IV-E negative energy observations are retained without clipping.",
            "IV-E statistical validity does not establish physical measurement accuracy or nominal protocol compliance.",
            "IV-E energy per byte represents authenticated packet processing and is not an isolated AEAD or radio energy coefficient.",
            "IV-E protected packet sizes exclude network and radio framing overhead.",
            "IV-E packet-processing energy must not be counted again as physical radio energy.",
            "Negative baseline-subtracted energy observations are retained.",
            "Standard deviations describe variation across batch-level means.",
            "Repeated batches do not establish statistical independence.",
            "Heap statistics report a device-wide boot-lifetime upper bound.",
            "Heap observations do not establish isolated session-specific peak allocation.",
            "Nominal window compliance does not establish full manuscript compliance.",
            "Current hardware configuration is 160 MHz with a nominal 10 ms sampling period.",
            "Observed sampling rates are reported separately from nominal configuration.",
            "Physical energy records require persistent energy-run identifiers.",
            "Invalidated accounting histories cannot be resumed.",
            "Acquisition-duration checks apply to reported endpoints.",
            "Unreported acquisition durations cannot be reconstructed.",
            "Previously valid intervals do not establish complete run energy.",
            "Sampled operation windows are not isolated operation energy.",
            "Sampled windows require at least ten intervals for sample-count sufficiency.",
            "Sample-count sufficiency does not establish isolated measurement accuracy.",
            "Sampled windows need not cover the complete operation duration.",
            "After-operation snapshots may be newer than the operation-end timestamp.",
            "Sampled energy boundaries are independent of exact operation timing boundaries.",
            "Processor cycles are not exclusive CPU cycles.",
            "Physical energy includes background consumption.",
            "Sampled operation windows may overlap.",
            "Operation-window energies must not be summed.",
            "Socket duration is not physical radio airtime.",
            "Key estimates cover successful forward updates.",
            "Failed attempts and recovery also consume energy.",
            "No complete E_cycle decomposition is inferred.",
        ],
    }

    (args.output / "analysis_metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n"
    )

    print("Offline energy analysis completed.")
    print("Session batch observations:", len(batches))
    print(
        "Physically valid session batches:",
        metadata["physically_valid_session_batches"],
    )
    print(
        "Device-verified session batches:",
        metadata["device_verified_session_batches"],
    )
    print(
        "Server-verified session batches:",
        metadata["server_verified_session_batches"],
    )
    print(
        "Complete session campaigns:",
        metadata["complete_session_campaigns"],
    )
    print(
        "Nominal window compliant campaigns:",
        metadata["nominal_window_compliant_campaigns"],
    )
    print("Output:", args.output)


if __name__ == "__main__":
    main()
