"""Reproducible trial-level Monte Carlo experiments for the IoT fleet."""

import argparse
import csv
import math
import statistics
import tempfile
from pathlib import Path

from scipy.stats import t as student_t

from energy_aware_iot_crypto.device.checkpoint_store import CheckpointVersionStore
from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)
from energy_aware_iot_crypto.simulation.engine import FleetSimulationEngine


from energy_aware_iot_crypto.energy.cost_model import (
    NormalizedEnergyCostModel,
)



import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone



def _record_energy_trajectory(
    trajectory_sink,
    *,
    seed,
    step,
    time_step_seconds,
    initial_total,
    residual_values,
    cumulative_cost,
):
    """Record fleet energy without changing simulation state."""
    import math

    values = tuple(float(value) for value in residual_values)

    if not values:
        raise ValueError("Empty fleet energy trajectory")

    if any(
        not math.isfinite(value)
        or value < 0.0
        or value > 1.0
        for value in values
    ):
        raise ValueError("Invalid residual energy")

    if not math.isfinite(initial_total) or initial_total < 0:
        raise ValueError("Invalid initial fleet energy")

    if not math.isfinite(cumulative_cost) or cumulative_cost < 0:
        raise ValueError("Invalid cumulative energy cost")

    total = math.fsum(values)

    if total > initial_total + 1e-10:
        raise ValueError("Residual energy exceeds initial energy")

    trajectory_sink({
        "seed": seed,
        "step": step,
        "time_seconds": step * time_step_seconds,
        "total_residual_energy": total,
        "mean_residual_energy": total / len(values),
        "residual_energy_percentage": (
            100.0 * total / initial_total
            if initial_total > 0.0 else None
        ),
        "cumulative_normalized_energy_cost": cumulative_cost,
        "actual_normalized_energy_deduction": (
            max(0.0, initial_total - total)
        ),
    })


def run_trial(
    config,
    seed,
    payload_bytes,
    offered_load,
    data_loss,
    ack_loss,
    time_steps,
    initial_energy=None,
    counter_store=None,
    energy_sensitivity="nominal_cost",
    trajectory_sink=None,
):
    """Run one independent trial using an explicitly isolated counter store."""

    if counter_store is None:
        raise ValueError(
            "run_trial requires an isolated counter_store; "
            "the persistent engine default is not suitable for Monte Carlo trials"
        )

    device_ids = [
        "DEVICE_{:02d}".format(index)
        for index in range(1, config.number_of_devices + 1)
    ]

    if initial_energy is None:
        initial_energy = config.initial_energy

    # Use the selected normalized cost model throughout
    # the trial, including adaptive residual-energy updates.
    energy_model = NormalizedEnergyCostModel(
        sensitivity=energy_sensitivity,
        configuration=config,
    )

    engine = FleetSimulationEngine(
        offered_loads={
            device_id: float(offered_load) for device_id in device_ids
        },
        seed=seed,
        packet_loss_probability=float(data_loss),
        ack_loss_probability=float(ack_loss),
        payload_bytes=int(payload_bytes),
        controller_interval_steps=config.controller_interval_steps,
        maximum_retransmissions_per_packet=config.maximum_retransmissions,
        initial_energy=initial_energy,
        energy_model=energy_model,
        configuration=config,
        counter_store=counter_store,
        session_namespace="trial-seed-{}".format(seed),
    )

    if trajectory_sink is not None:
        if not callable(trajectory_sink):
            raise TypeError("trajectory_sink must be callable")

        trajectory_initial_values = tuple(
            engine.energy.residual_energy.values()
        )

        trajectory_initial_total = sum(
            trajectory_initial_values
        )

        trajectory_cumulative_cost = 0.0

        _record_energy_trajectory(
            trajectory_sink,
            seed=seed,
            step=0,
            time_step_seconds=config.time_step_seconds,
            initial_total=trajectory_initial_total,
            residual_values=trajectory_initial_values,
            cumulative_cost=trajectory_cumulative_cost,
        )

    totals = {
        "arrivals": 0,
        "scheduled_packets": 0,
        "delivered_packets": 0,
        "application_drops": 0,
        "data_transmissions": 0,
        "data_receipts": 0,
        "data_decryption_attempts": 0,
        "ack_receipts": 0,
        "ack_decryption_attempts": 0,
        "acknowledged_packets": 0,
        "ack_transmissions": 0,
        "data_drops": 0,
        "ack_drops": 0,
        "retransmissions": 0,
        "duplicate_suppressions": 0,
        "ack_recovery_attempts": 0,
        "recovery_attempts": 0,
        "recovery_successes": 0,
        "recovery_failures": 0,
        "recovery_work": 0,
        "key_update_events": 0,
        "partial_rekey_events": 0,
        "normalized_energy_cost": 0.0,
        "key_update_energy": 0.0,
        "aead_energy": 0.0,
        "transmission_energy": 0.0,
        "reception_energy": 0.0,
        "control_energy": 0.0,
        "partial_rekey_energy": 0.0,
        "recovery_authentication_energy": 0.0,
        "recovery_replay_energy": 0.0,
    }

    mode_counts = {"high": 0, "medium": 0, "low": 0}

    # Mode-conditioned accounting uses the configuration active at the
    # beginning of each device-step, consistent with the adaptive policy.
    mode_event_fields = (
        "arrivals",
        "encrypted_packets",
        "delivered_packets",
        "application_drops",
        "data_transmissions",
        "data_receipts",
        "data_decryption_attempts",
        "ack_receipts",
        "ack_decryption_attempts",
        "acknowledged_packets",
        "ack_transmissions",
        "data_drops",
        "ack_drops",
        "retransmissions",
        "duplicate_suppressions",
        "ack_recovery_attempts",
        "recovery_attempts",
        "recovery_successes",
        "recovery_failures",
        "recovery_work",
        "key_update_events",
        "partial_rekey_events",
    )
    mode_energy_fields = (
        "key_update_energy",
        "aead_energy",
        "transmission_energy",
        "reception_energy",
        "control_energy",
        "partial_rekey_energy",
        "recovery_authentication_energy",
        "recovery_replay_energy",
    )

    mode_totals = {}
    for mode in ("high", "medium", "low"):
        mode_totals[mode] = {
            "device_steps": 0,
            "normalized_energy_cost": 0.0,
        }
        for field in mode_event_fields + mode_energy_fields:
            mode_totals[mode][field] = 0

    def record_modes(policies):
        active_modes = {}
        for device_id, policy in policies.items():
            mode = policy.mode.lower()
            if mode not in mode_counts:
                raise ValueError(
                    "unknown operating mode for {}: {}".format(
                        device_id, policy.mode
                    )
                )
            mode_counts[mode] += 1
            mode_totals[mode]["device_steps"] += 1
            active_modes[device_id] = mode
        return active_modes

    for step in range(1, time_steps + 1):
        # Attribute aggregate step events and expenditure to the
        # effective runtime mode at the beginning of the step.
        # Pending authenticated configurations are excluded.
        active_modes = record_modes({
            device_id: engine.energy.policies[device_id]
            for device_id in device_ids
        })

        result = engine.advance(step)

        if trajectory_sink is not None:
            trajectory_cumulative_cost += sum(
                record.energy_cost.total
                for record in result.energy.values()
            )

            _record_energy_trajectory(
                trajectory_sink,
                seed=seed,
                step=step,
                time_step_seconds=config.time_step_seconds,
                initial_total=trajectory_initial_total,
                residual_values=(
                    record.energy_after
                    for record in result.energy.values()
                ),
                cumulative_cost=trajectory_cumulative_cost,
            )

        for device_id in device_ids:
            traffic = result.traffic[device_id]
            transport = result.transport_metrics[device_id]
            energy = result.energy[device_id]
            cost = energy.energy_cost

            # Record actual executed recovery and key events.
            event_counts = {
                "ack_recovery_attempts": (
                    transport.ack_recovery_attempts
                ),
                "recovery_attempts": (
                    transport.recovery_attempts
                ),
                "recovery_successes": (
                    transport.recovery_successes
                ),
                "recovery_failures": (
                    transport.recovery_failures
                ),
                "recovery_work": transport.recovery_work,
                "key_update_events": int(
                    result.key_update_events.get(
                        device_id, False
                    )
                ),
                "partial_rekey_events": int(
                    result.partial_rekey_events.get(
                        device_id, 0
                    )
                ),
            }

            mode = active_modes[device_id]
            mode_total = mode_totals[mode]

            for field, count in event_counts.items():
                if count < 0:
                    raise RuntimeError(
                        "Negative event count: {}".format(field)
                    )
                totals[field] += count
                mode_total[field] += count

            mode_total["arrivals"] += traffic.arrivals
            mode_total["encrypted_packets"] += traffic.transmitted
            mode_total["delivered_packets"] += traffic.delivered
            mode_total["application_drops"] += traffic.dropped

            mode_total["data_transmissions"] += transport.data_transmissions
            mode_total["data_receipts"] += transport.data_receipts
            mode_total["data_decryption_attempts"] += transport.data_decryption_attempts
            mode_total["ack_receipts"] += transport.ack_receipts
            mode_total["ack_decryption_attempts"] += transport.ack_decryption_attempts
            mode_total["acknowledged_packets"] += (
                transport.acknowledged_packets
            )
            mode_total["ack_transmissions"] += transport.ack_transmissions
            mode_total["data_drops"] += transport.data_drops
            mode_total["ack_drops"] += transport.ack_drops
            mode_total["retransmissions"] += transport.retransmissions
            mode_total["duplicate_suppressions"] += (
                transport.duplicate_suppressions
            )

            mode_total["key_update_energy"] += cost.key_update
            mode_total["aead_energy"] += cost.aead
            mode_total["transmission_energy"] += cost.transmission
            mode_total["reception_energy"] += cost.reception
            mode_total["control_energy"] += cost.control
            mode_total["partial_rekey_energy"] += cost.partial_rekey
            mode_total["recovery_authentication_energy"] += (
                cost.recovery_authentication
            )
            mode_total["recovery_replay_energy"] += cost.recovery_replay
            mode_total["normalized_energy_cost"] += cost.total

            totals["arrivals"] += traffic.arrivals
            totals["scheduled_packets"] += traffic.transmitted
            totals["delivered_packets"] += traffic.delivered
            totals["application_drops"] += traffic.dropped

            totals["data_transmissions"] += transport.data_transmissions
            totals["data_receipts"] += transport.data_receipts
            totals["data_decryption_attempts"] += transport.data_decryption_attempts
            totals["ack_receipts"] += transport.ack_receipts
            totals["ack_decryption_attempts"] += transport.ack_decryption_attempts
            totals["acknowledged_packets"] += (
                transport.acknowledged_packets
            )
            totals["ack_transmissions"] += transport.ack_transmissions
            totals["data_drops"] += transport.data_drops
            totals["ack_drops"] += transport.ack_drops
            totals["retransmissions"] += transport.retransmissions
            totals["duplicate_suppressions"] += (
                transport.duplicate_suppressions
            )

            totals["key_update_energy"] += cost.key_update
            totals["aead_energy"] += cost.aead
            totals["transmission_energy"] += cost.transmission
            totals["reception_energy"] += cost.reception
            totals["control_energy"] += cost.control
            totals["partial_rekey_energy"] += cost.partial_rekey
            totals["recovery_authentication_energy"] += (
                cost.recovery_authentication
            )
            totals["recovery_replay_energy"] += cost.recovery_replay

    totals["normalized_energy_cost"] = sum(
        (
            totals["key_update_energy"],
            totals["aead_energy"],
            totals["transmission_energy"],
            totals["reception_energy"],
            totals["control_energy"],
            totals["partial_rekey_energy"],
            totals["recovery_authentication_energy"],
            totals["recovery_replay_energy"],
        )
    )

    scheduled = totals["scheduled_packets"]
    delivered = totals["delivered_packets"]
    data_attempts = totals["data_transmissions"]
    ack_attempts = totals["ack_transmissions"]

    residual = list(engine.energy.residual_energy.values())

    initial_total_energy = initial_energy * len(device_ids)
    final_total_energy = sum(residual)

    # Distinguish modeled expenditure from actual deduction
    # because residual energy is bounded below by zero.
    actual_energy_deduction = (
        initial_total_energy - final_total_energy
    )

    row = {
        "seed": seed,
        "devices": len(device_ids),
        "time_steps": time_steps,
        "initial_normalized_energy": initial_energy,
        "energy_sensitivity": energy_sensitivity,
        "energy_cost_multiplier": energy_model.sensitivity,
        "payload_bytes": payload_bytes,
        "offered_load_packets_per_second_per_device": offered_load,
        "data_loss_probability": data_loss,
        "ack_loss_probability": ack_loss,
        "arrivals": totals["arrivals"],
        "scheduled_packets": scheduled,
        "encrypted_packets": scheduled,
        "delivered_packets": delivered,
        "application_drops": totals["application_drops"],
        "delivery_ratio": (delivered / totals["arrivals"] if totals["arrivals"] else 0.0),
        "data_transmissions": data_attempts,
        "data_frame_delivery_ratio": (
            (data_attempts - totals["data_drops"])
            / data_attempts if data_attempts else 0.0
        ),
        "data_receipts": totals["data_receipts"],
        "data_decryption_attempts": totals["data_decryption_attempts"],
        "ack_receipts": totals["ack_receipts"],
        "ack_decryption_attempts": totals["ack_decryption_attempts"],
        "data_drops": totals["data_drops"],
        "retransmissions": totals["retransmissions"],
        "ack_transmissions": ack_attempts,
        "acknowledged_packets": totals["acknowledged_packets"],
        "packet_ack_completion_ratio": (
            totals["acknowledged_packets"] / scheduled if scheduled else 0.0
        ),
        "ack_drops": totals["ack_drops"],
        "ack_frame_delivery_ratio": (
            (ack_attempts - totals["ack_drops"]) / ack_attempts
            if ack_attempts else 0.0
        ),
        "duplicate_suppressions": totals["duplicate_suppressions"],
        "ack_recovery_attempts": totals["ack_recovery_attempts"],
        "recovery_attempts": totals["recovery_attempts"],
        "recovery_successes": totals["recovery_successes"],
        "recovery_failures": totals["recovery_failures"],
        "recovery_success_probability": (
            totals["recovery_successes"]
            / totals["recovery_attempts"]
            if totals["recovery_attempts"] > 0
            else None
        ),
        "recovery_work": totals["recovery_work"],
        "key_update_events": totals["key_update_events"],
        "partial_rekey_events": totals["partial_rekey_events"],
        "normalized_energy_cost": totals["normalized_energy_cost"],
        "key_update_energy": totals["key_update_energy"],
        "aead_energy": totals["aead_energy"],
        "transmission_energy": totals["transmission_energy"],
        "reception_energy": totals["reception_energy"],
        "control_energy": totals["control_energy"],
        "partial_rekey_energy": totals["partial_rekey_energy"],
        "recovery_authentication_energy": (
            totals["recovery_authentication_energy"]
        ),
        "recovery_replay_energy": totals["recovery_replay_energy"],
        "mean_residual_energy": statistics.mean(residual),
        "minimum_residual_energy": min(residual),
        "maximum_residual_energy": max(residual),
        "initial_total_normalized_energy": initial_total_energy,
        "final_total_normalized_energy": final_total_energy,
        "actual_normalized_energy_deduction": (
            actual_energy_deduction
        ),
        "normalized_energy_per_device_step": (
            totals["normalized_energy_cost"]
            / (len(device_ids) * time_steps)
        ),
        "normalized_energy_per_delivered_packet": (
            totals["normalized_energy_cost"] / delivered
            if delivered else None
        ),

        # Count unique successfully delivered application payload bytes.
        # Retransmitted duplicates, tags and ACK bytes are excluded
        # from the denominator, but their energy costs remain included.
        "delivered_payload_bytes": delivered * payload_bytes,

        "normalized_energy_per_delivered_byte": (
            totals["normalized_energy_cost"]
            / (delivered * payload_bytes)
            if delivered and payload_bytes > 0 else None
        ),
        "zero_residual_energy_devices": sum(
            value == 0.0 for value in residual
        ),
        "high_mode_device_steps": mode_counts["high"],
        "medium_mode_device_steps": mode_counts["medium"],
        "low_mode_device_steps": mode_counts["low"],
    }

    # Export mode totals and normalized per-device-step rates. These are
    # mode-conditioned step observations, not packet-cohort delivery ratios.
    for mode in ("high", "medium", "low"):
        values = mode_totals[mode]
        prefix = "{}_mode".format(mode)
        device_steps = values["device_steps"]

        row[prefix + "_device_steps"] = device_steps
        row[prefix + "_observed"] = int(device_steps > 0)
        row[prefix + "_occupancy_fraction"] = (
            device_steps / (len(device_ids) * time_steps)
        )
        row[prefix + "_normalized_energy_cost"] = (
            values["normalized_energy_cost"]
        )

        # Main energy terms from the manuscript's cycle-level model.
        row[prefix + "_key_energy"] = values["key_update_energy"]
        row[prefix + "_aead_energy"] = values["aead_energy"]
        row[prefix + "_tx_rx_energy"] = (
            values["transmission_energy"] + values["reception_energy"]
        )
        row[prefix + "_control_energy"] = values["control_energy"]

        # Retain implementation-level detail for bounded recovery/rekeying.
        row[prefix + "_partial_rekey_energy"] = (
            values["partial_rekey_energy"]
        )
        row[prefix + "_recovery_authentication_energy"] = (
            values["recovery_authentication_energy"]
        )
        row[prefix + "_recovery_replay_energy"] = (
            values["recovery_replay_energy"]
        )

        for field in mode_event_fields:
            row[prefix + "_" + field] = values[field]

        # No mode exposure means an undefined conditional rate.
        denominator = float(device_steps) if device_steps else None
        row[prefix + "_energy_per_device_step"] = (
            values["normalized_energy_cost"] / denominator
            if denominator is not None else None
        )

        # Normalize every energy component by active device-steps.
        for field in mode_energy_fields:
            row[prefix + "_" + field + "_per_device_step"] = (
                values[field] / denominator
                if denominator is not None else None
            )

        for field in (
            "arrivals",
            "delivered_packets",
            "data_transmissions",
            "data_receipts",
            "data_decryption_attempts",
            "ack_receipts",
            "ack_decryption_attempts",
            "ack_transmissions",
            "retransmissions",
            "ack_recovery_attempts",
            "recovery_attempts",
            "recovery_successes",
            "recovery_failures",
            "recovery_work",
            "key_update_events",
            "partial_rekey_events",
        ):
            row[prefix + "_" + field + "_per_device_step"] = (
                values[field] / denominator
                if denominator is not None else None
            )

    if sum(mode_counts.values()) != len(device_ids) * time_steps:
        raise RuntimeError("operating-mode device-step accounting is inconsistent")

    # Every executed event must belong to exactly one
    # beginning-of-step operating-mode observation.
    for field in (
        "ack_recovery_attempts",
        "recovery_attempts",
        "recovery_successes",
        "recovery_failures",
        "recovery_work",
        "key_update_events",
        "partial_rekey_events",
    ):
        mode_sum = sum(
            values[field] for values in mode_totals.values()
        )
        if mode_sum != totals[field]:
            raise RuntimeError(
                "Mode event accounting mismatch: {}".format(field)
            )


    # Recovery outcomes must conserve initiated attempts.
    if (
        totals["recovery_attempts"]
        != totals["recovery_successes"]
        + totals["recovery_failures"]
    ):
        raise RuntimeError(
            "Fleet recovery outcome accounting mismatch"
        )

    for recovery_mode, recovery_values in mode_totals.items():
        if (
            recovery_values["recovery_attempts"]
            != recovery_values["recovery_successes"]
            + recovery_values["recovery_failures"]
        ):
            raise RuntimeError(
                "Recovery outcome accounting mismatch "
                "for mode {}".format(recovery_mode)
            )

    return row



def summarize(rows, metrics, significance_level=0.01):
    """Aggregate independent trial-level numeric observations.

    The default confidence level is 99 percent. Confidence
    intervals use Student's t distribution and sample variance.

    A single observation provides a mean but cannot provide
    an estimated sample variance or confidence interval.
    """

    if not rows:
        raise ValueError("cannot summarize an empty trial set")

    if (
        isinstance(significance_level, bool)
        or not isinstance(significance_level, (int, float))
        or not math.isfinite(significance_level)
        or not 0.0 < significance_level < 1.0
    ):
        raise ValueError(
            "significance_level must be strictly between 0 and 1"
        )

    if isinstance(metrics, str):
        raise TypeError("metrics must be a collection of names")

    metrics = tuple(metrics)

    if not metrics:
        raise ValueError("at least one metric is required")

    if any(
        not isinstance(metric, str) or not metric
        for metric in metrics
    ):
        raise ValueError("metric names must be nonempty strings")

    if len(set(metrics)) != len(metrics):
        raise ValueError("duplicate metric names are not allowed")

    n = len(rows)

    confidence_level = 1.0 - significance_level

    confidence_label = format(
        100.0 * confidence_level,
        ".12g",
    ).replace(".", "_")

    lower_name = "ci_{}_lower".format(confidence_label)
    upper_name = "ci_{}_upper".format(confidence_label)

    critical_value = (
        float(
            student_t.isf(
                significance_level / 2.0,
                df=n - 1,
            )
        )
        if n > 1
        else None
    )

    if critical_value is not None and not math.isfinite(
        critical_value
    ):
        raise ValueError("nonfinite confidence critical value")

    summary = {}

    for metric in metrics:

        values = []

        for index, row in enumerate(rows, start=1):

            if metric not in row:
                raise KeyError(
                    "metric {!r} missing from trial {}".format(
                        metric,
                        index,
                    )
                )

            value = row[metric]

            if isinstance(value, bool):
                raise ValueError(
                    "boolean observation for metric {!r}".format(
                        metric
                    )
                )

            try:
                value = float(value)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(
                    "nonnumeric observation for metric {!r} "
                    "in trial {}".format(metric, index)
                ) from exc

            if not math.isfinite(value):
                raise ValueError(
                    "nonfinite observation for metric {!r} "
                    "in trial {}".format(metric, index)
                )

            values.append(value)

        mean = statistics.mean(values)

        if n > 1:

            standard_deviation = statistics.stdev(values)

            standard_error = (
                standard_deviation / math.sqrt(n)
            )

            margin = critical_value * standard_error

            lower = mean - margin
            upper = mean + margin

        else:

            standard_deviation = None
            standard_error = None
            lower = None
            upper = None

        summary[metric] = {
            "mean": mean,
            "standard_deviation": standard_deviation,
            "standard_error": standard_error,
            lower_name: lower,
            upper_name: upper,
        }

    return summary


def summarize_mode_conditioned(
    rows,
    significance_level=0.01,
):
    """Aggregate independent trial-level mode observations.

    Unconditional occupancy and total metrics include all trials.
    Conditional rates include only trials observing the mode.
    Missing conditional observations are never replaced with zero.
    """

    rows = list(rows)

    if not rows:
        raise ValueError("mode aggregation requires trial rows")

    if (
        isinstance(significance_level, bool)
        or not isinstance(significance_level, (int, float))
        or not math.isfinite(significance_level)
        or not 0.0 < significance_level < 1.0
    ):
        raise ValueError("invalid significance level")

    confidence_label = format(
        100.0 * (1.0 - significance_level),
        ".12g",
    ).replace(".", "_")

    empty_statistics = {
        "mean": None,
        "standard_deviation": None,
        "standard_error": None,
        "ci_{}_lower".format(confidence_label): None,
        "ci_{}_upper".format(confidence_label): None,
    }

    expected_fields = set(rows[0])

    for row in rows:
        if set(row) != expected_fields:
            raise ValueError("inconsistent trial result schema")

    output = []

    for mode in ("high", "medium", "low"):

        prefix = mode + "_mode_"
        exposure_field = prefix + "device_steps"
        observed_field = prefix + "observed"
        occupancy_field = prefix + "occupancy_fraction"

        observed_rows = []

        for row in rows:

            exposure = row[exposure_field]

            if (
                isinstance(exposure, bool)
                or not isinstance(exposure, int)
                or exposure < 0
            ):
                raise ValueError("invalid mode device-step count")

            total_steps = row["devices"] * row["time_steps"]

            if total_steps <= 0 or exposure > total_steps:
                raise ValueError("invalid mode exposure")

            if row[observed_field] != int(exposure > 0):
                raise ValueError("inconsistent mode observation flag")

            if not math.isclose(
                row[occupancy_field],
                exposure / total_steps,
                rel_tol=1e-12,
                abs_tol=1e-12,
            ):
                raise ValueError("inconsistent mode occupancy")

            if exposure > 0:
                observed_rows.append(row)

        observed_trials = len(observed_rows)

        metrics = sorted(
            field
            for field in expected_fields
            if field.startswith(prefix)
        )

        if not metrics:
            raise ValueError("missing mode-conditioned metrics")

        for field in metrics:

            conditional = field.endswith("_per_device_step")

            if conditional:

                for row in rows:

                    has_exposure = row[exposure_field] > 0

                    if has_exposure and row[field] is None:
                        raise ValueError(
                            "missing observed rate: {}".format(field)
                        )

                    if not has_exposure and row[field] is not None:
                        raise ValueError(
                            "unobserved rate must be undefined: {}".format(
                                field
                            )
                        )

                selected_rows = observed_rows

            else:
                selected_rows = rows

            if selected_rows:

                values = summarize(
                    selected_rows,
                    (field,),
                    significance_level=significance_level,
                )[field]

            else:
                values = dict(empty_statistics)

            output.append({
                "operating_mode": mode.upper(),
                "metric": field[len(prefix):],
                "source_field": field,
                "aggregation_scope": (
                    "conditional_on_mode_observation"
                    if conditional
                    else "all_trials"
                ),
                "total_trials": len(rows),
                "mode_observed_trials": observed_trials,
                "valid_trials": len(selected_rows),
                "excluded_trials": len(rows) - len(selected_rows),
                "mode_observation_fraction": (
                    observed_trials / len(rows)
                ),
                **values,
            })

    return output


def write_csv(path, rows):
    if not rows:
        raise ValueError("cannot write an empty result set")

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as output_file:
        writer = csv.DictWriter(
            output_file,
            fieldnames=list(rows[0].keys()),
        )
        writer.writeheader()
        writer.writerows(rows)


def utc_timestamp():
    """Return an offset-aware UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def file_sha256(path):
    """Calculate the SHA256 fingerprint of a source file."""

    hasher = hashlib.sha256()

    with Path(path).open("rb") as handle:

        for block in iter(
            lambda: handle.read(1024 * 1024),
            b"",
        ):
            hasher.update(block)

    return hasher.hexdigest()


def write_json_atomic(path, data):
    """Atomically replace a JSON report within a run directory."""

    path = Path(path)

    temporary = path.with_name(
        path.name + ".tmp"
    )

    with temporary.open(
        "x",
        encoding="utf-8",
    ) as handle:

        json.dump(
            data,
            handle,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )

        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())

    os.replace(temporary, path)


def prepare_output_directory(
    requested_path=None,
    default_root="results/monte_carlo/baseline_runs",
):
    """Reserve a new output directory without overwriting results."""

    if requested_path is None:

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%dT%H%M%S_%fZ")

        output_dir = (
            Path(default_root)
            / ("run_" + timestamp)
        )

    else:

        output_dir = Path(requested_path)

    output_dir = output_dir.resolve()

    project_root = Path(
        __file__
    ).resolve().parents[3]

    protected_roots = (
        project_root / "results/accepted_single_run",
        project_root / "results/validated_single_run",
        project_root / "results/reproducibility_snapshots",
        project_root / "results/monte_carlo/baseline",
    )

    for protected in protected_roots:

        protected = protected.resolve()

        if (
            output_dir == protected
            or protected in output_dir.parents
        ):

            raise ValueError(
                "Protected output directory: {}".format(
                    output_dir
                )
            )

    # Require a new directory. Existing directories, even empty
    # ones, are rejected to avoid ambiguous ownership of a run.
    output_dir.mkdir(
        parents=True,
        exist_ok=False,
    )

    return output_dir


def append_trial_csv(path, row):
    """Persist one completed trial and flush it to storage."""

    path = Path(path)
    fields = list(row)

    if path.exists():

        with path.open(
            "r",
            newline="",
            encoding="utf-8",
        ) as handle:

            reader = csv.reader(handle)
            existing_fields = next(reader, None)

        if existing_fields != fields:

            raise ValueError(
                "Trial CSV schema mismatch"
            )

        mode = "a"

    else:

        mode = "x"

    with path.open(
        mode,
        newline="",
        encoding="utf-8",
    ) as handle:

        writer = csv.DictWriter(
            handle,
            fieldnames=fields,
        )

        if mode == "x":
            writer.writeheader()

        writer.writerow(row)

        handle.flush()
        os.fsync(handle.fileno())


def summarize_fleet_metrics(
    rows,
    significance_level=0.01,
):
    """Summarize all fleet-level numerical outcome metrics."""

    rows = list(rows)

    if not rows:

        raise ValueError(
            "fleet aggregation requires trial rows"
        )

    metadata_fields = {
        "seed",
        "devices",
        "time_steps",
        "initial_normalized_energy",
        "energy_sensitivity",
        "energy_cost_multiplier",
        "payload_bytes",
        "offered_load_packets_per_second_per_device",
        "data_loss_probability",
        "ack_loss_probability",
    }

    optional_fields = {
        "normalized_energy_per_delivered_packet",
        "normalized_energy_per_delivered_byte",
        "recovery_success_probability",
    }

    expected_fields = set(rows[0])

    for row in rows:

        if set(row) != expected_fields:

            raise ValueError(
                "inconsistent trial result schema"
            )

        # Validate recovery outcomes when the new schema is present.
        # Historical schemas containing only recovery_attempts
        # remain readable without inventing unavailable outcomes.
        recovery_outcome_fields = {
            "recovery_successes",
            "recovery_failures",
            "recovery_success_probability",
        }

        present_recovery_fields = (
            recovery_outcome_fields.intersection(row)
        )

        if present_recovery_fields:

            required_recovery_fields = (
                recovery_outcome_fields
                | {"recovery_attempts"}
            )

            if not required_recovery_fields.issubset(row):
                raise ValueError(
                    "Incomplete recovery outcome metric schema"
                )

            attempts = row["recovery_attempts"]
            successes = row["recovery_successes"]
            failures = row["recovery_failures"]
            probability = row["recovery_success_probability"]

            for recovery_field in (
                "recovery_attempts",
                "recovery_successes",
                "recovery_failures",
            ):

                count = row[recovery_field]

                if (
                    isinstance(count, bool)
                    or not isinstance(count, int)
                    or count < 0
                ):
                    raise ValueError(
                        "Invalid recovery count: {}".format(
                            recovery_field
                        )
                    )

            if attempts != successes + failures:
                raise ValueError(
                    "Inconsistent recovery outcome accounting"
                )

            if attempts == 0:

                if probability is not None:
                    raise ValueError(
                        "Recovery probability must be undefined "
                        "without initiated recovery attempts"
                    )

            else:

                if (
                    isinstance(probability, bool)
                    or not isinstance(probability, (int, float))
                    or not math.isfinite(probability)
                    or not 0.0 <= probability <= 1.0
                ):
                    raise ValueError(
                        "Invalid recovery success probability"
                    )

                if not math.isclose(
                    probability,
                    successes / attempts,
                    rel_tol=1e-12,
                    abs_tol=0.0,
                ):
                    raise ValueError(
                        "Inconsistent recovery success probability"
                    )

        # Validate byte-level observations when present.
        # Historical trial schemas without these fields remain readable.
        byte_fields = {
            "delivered_payload_bytes",
            "normalized_energy_per_delivered_byte",
        }

        present_byte_fields = byte_fields.intersection(row)

        if present_byte_fields:

            if present_byte_fields != byte_fields:
                raise ValueError(
                    "Incomplete delivered-byte metric schema"
                )

            packet_count = row["delivered_packets"]
            payload_size = row["payload_bytes"]
            byte_count = row["delivered_payload_bytes"]
            byte_efficiency = row[
                "normalized_energy_per_delivered_byte"
            ]

            if (
                isinstance(packet_count, bool)
                or not isinstance(packet_count, int)
                or packet_count < 0
            ):
                raise ValueError(
                    "Invalid delivered packet count"
                )

            if (
                isinstance(payload_size, bool)
                or not isinstance(payload_size, int)
                or payload_size <= 0
            ):
                raise ValueError(
                    "Invalid payload size"
                )

            if (
                isinstance(byte_count, bool)
                or not isinstance(byte_count, int)
                or byte_count != packet_count * payload_size
            ):
                raise ValueError(
                    "Inconsistent delivered payload byte count"
                )

            total_cost = row["normalized_energy_cost"]

            if (
                isinstance(total_cost, bool)
                or not isinstance(total_cost, (int, float))
                or not math.isfinite(total_cost)
                or total_cost < 0.0
            ):
                raise ValueError(
                    "Invalid normalized energy cost"
                )

            if byte_count == 0:

                if byte_efficiency is not None:
                    raise ValueError(
                        "Byte efficiency must be undefined "
                        "without successful delivery"
                    )

            else:

                if (
                    isinstance(byte_efficiency, bool)
                    or not isinstance(byte_efficiency, (int, float))
                    or not math.isfinite(byte_efficiency)
                    or byte_efficiency < 0.0
                ):
                    raise ValueError(
                        "Invalid energy per delivered byte"
                    )

                if not math.isclose(
                    byte_efficiency,
                    total_cost / byte_count,
                    rel_tol=1e-12,
                    abs_tol=0.0,
                ):
                    raise ValueError(
                        "Inconsistent energy per delivered byte"
                    )

        for field in metadata_fields - {"seed"}:

            if row[field] != rows[0][field]:

                raise ValueError(
                    "mixed experiment configurations: {}".format(
                        field
                    )
                )

    seeds = [row["seed"] for row in rows]

    if len(set(seeds)) != len(seeds):

        raise ValueError(
            "duplicate trial seeds"
        )

    if (
        isinstance(significance_level, bool)
        or not isinstance(significance_level, (int, float))
        or not math.isfinite(significance_level)
        or not 0.0 < significance_level < 1.0
    ):

        raise ValueError(
            "invalid significance level"
        )

    confidence_label = format(
        100.0 * (1.0 - significance_level),
        ".12g",
    ).replace(".", "_")

    metrics = sorted(
        field
        for field in expected_fields
        if field not in metadata_fields
        and (
            not field.startswith(
                ("high_mode_", "medium_mode_", "low_mode_")
            )
            or field.endswith("_mode_device_steps")
        )
    )

    output = []

    for field in metrics:

        selected_rows = []

        for row in rows:

            value = row[field]

            if field in optional_fields:

                if field == "recovery_success_probability":

                    expected_missing = (
                        row["recovery_attempts"] == 0
                    )

                else:

                    expected_missing = (
                        row["delivered_packets"] == 0
                    )

                if (value is None) != expected_missing:

                    raise ValueError(
                        "inconsistent conditional observation: {}".format(
                            field
                        )
                    )

                if expected_missing:
                    continue

            elif value is None:

                raise ValueError(
                    "undefined required metric: {}".format(
                        field
                    )
                )

            selected_rows.append(row)

        if selected_rows:

            values = summarize(
                selected_rows,
                (field,),
                significance_level=significance_level,
            )[field]

        else:

            values = {
                "mean": None,
                "standard_deviation": None,
                "standard_error": None,
                "ci_{}_lower".format(confidence_label): None,
                "ci_{}_upper".format(confidence_label): None,
            }

        output.append({
            "metric": field,
            "aggregation_scope": (
                "conditional_on_recovery_attempt"
                if field == "recovery_success_probability"
                else (
                    "conditional_on_packet_delivery"
                    if field in optional_fields
                    else "all_trials"
                )
            ),
            "total_trials": len(rows),
            "valid_trials": len(selected_rows),
            "excluded_trials": (
                len(rows) - len(selected_rows)
            ),
            **values,
        })

    return output


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Run reproducible IoT fleet Monte Carlo experiments."
        )
    )

    parser.add_argument(
        "--trials", type=int, default=None
    )

    parser.add_argument(
        "--steps", type=int, default=None
    )

    parser.add_argument(
        "--payload-bytes", type=int, default=128
    )

    parser.add_argument(
        "--offered-load", type=float, default=3.0
    )

    parser.add_argument(
        "--data-loss", type=float, default=0.1
    )

    parser.add_argument(
        "--ack-loss", type=float, default=0.1
    )

    parser.add_argument(
        "--initial-energy", type=float, default=None
    )

    parser.add_argument(
        "--energy-sensitivity",
        choices=(
            "low_cost",
            "nominal_cost",
            "high_cost",
        ),
        default="nominal_cost",
    )

    parser.add_argument(
        "--output-dir",
        default=None,
    )

    args = parser.parse_args()

    config = SimulationConfiguration()

    trials = (
        config.monte_carlo_trials
        if args.trials is None
        else args.trials
    )

    steps = (
        config.time_steps
        if args.steps is None
        else args.steps
    )

    if not 1 <= trials <= config.monte_carlo_trials:

        parser.error(
            "--trials must be between 1 and {}".format(
                config.monte_carlo_trials
            )
        )

    if not 1 <= steps <= config.time_steps:

        parser.error(
            "--steps must be between 1 and {}".format(
                config.time_steps
            )
        )

    if args.payload_bytes not in config.payload_sizes_bytes:

        parser.error(
            "payload size is not configured"
        )

    if args.offered_load not in config.offered_load_scenarios:

        parser.error(
            "offered load is not a configured scenario"
        )

    if args.data_loss not in config.packet_loss_probabilities:

        parser.error(
            "data loss is not a configured scenario"
        )

    if args.ack_loss not in config.ack_loss_probabilities:

        parser.error(
            "ACK loss is not a configured scenario"
        )

    initial_energy = (
        config.initial_energy
        if args.initial_energy is None
        else args.initial_energy
    )

    if not 0.0 <= initial_energy <= 1.0:

        parser.error(
            "--initial-energy must be in [0, 1]"
        )

    seeds = [
        config.seed_for_trial(index)
        for index in range(trials)
    ]

    if len(set(seeds)) != trials:

        raise RuntimeError(
            "trial seeds must be unique"
        )

    energy_model = NormalizedEnergyCostModel(
        sensitivity=args.energy_sensitivity,
        configuration=config,
    )

    project_root = Path(
        __file__
    ).resolve().parents[3]

    config_path = Path(config.path).resolve()

    # Record current source and configuration fingerprints.
    provenance_files = {}

    for directory in (
        project_root / "src",
        project_root / "config",
        project_root / "configs",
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

                provenance_files[
                    str(file.relative_to(project_root))
                ] = file_sha256(file)

    config_hash = file_sha256(config_path)

    try:

        output_dir = prepare_output_directory(
            args.output_dir
        )

    except (ValueError, FileExistsError) as exc:

        parser.error(str(exc))

    trial_path = (
        output_dir / "baseline_trial_results.csv"
    )

    summary_path = (
        output_dir / "baseline_summary.csv"
    )

    mode_summary_path = (
        output_dir / "baseline_mode_summary.csv"
    )

    metadata_path = (
        output_dir / "experiment_metadata.json"
    )

    status_path = (
        output_dir / "execution_status.json"
    )

    created_utc = utc_timestamp()

    metadata = {
        "schema_version": 1,
        "experiment": "proposed_reference_scenario",
        "created_utc": created_utc,
        "output_directory": str(output_dir),
        "devices": config.number_of_devices,
        "requested_trials": trials,
        "steps_per_trial": steps,
        "time_step_seconds": config.time_step_seconds,
        "controller_interval_steps": (
            config.controller_interval_steps
        ),
        "payload_bytes": args.payload_bytes,
        "offered_load_packets_per_second_per_device": (
            args.offered_load
        ),
        "data_loss_probability": args.data_loss,
        "ack_loss_probability": args.ack_loss,
        "initial_normalized_energy": initial_energy,
        "energy_sensitivity": args.energy_sensitivity,
        "energy_cost_multiplier": energy_model.sensitivity,
        "significance_level": config.significance_level,
        "confidence_level": (
            1.0 - config.significance_level
        ),
        "confidence_interval_method": (
            "two-sided Student t interval "
            "for independent trial-level means"
        ),
        "trial_seeds": seeds,
        "seed_start": seeds[0],
        "seed_end": seeds[-1],
        "counter_store_policy": (
            "fresh temporary SQLite database per trial"
        ),
        "mode_attribution": (
            "effective mode at beginning of device-step"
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
            "null; excluded from conditional aggregation"
        ),
        "energy_units": "normalized",
        "python_version": sys.version,
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "configuration_path": str(config_path),
        "configuration_sha256": config_hash,
        "configuration": config.data,
        "source_file_sha256": provenance_files,
        "monte_carlo_source_sha256": file_sha256(
            Path(__file__)
        ),
    }

    write_json_atomic(
        metadata_path,
        metadata,
    )

    status = {
        "state": "running",
        "created_utc": created_utc,
        "updated_utc": created_utc,
        "requested_trials": trials,
        "completed_trials": 0,
        "last_completed_seed": None,
        "error": None,
    }

    write_json_atomic(
        status_path,
        status,
    )

    rows = []

    print(
        "Output directory:",
        output_dir,
        flush=True,
    )

    try:

        for index, seed in enumerate(seeds):

            print(
                "Trial {}/{} | seed={}".format(
                    index + 1,
                    trials,
                    seed,
                ),
                flush=True,
            )

            with tempfile.TemporaryDirectory(
                prefix="iot-monte-carlo-trial-"
            ) as trial_state_dir:

                counter_database = (
                    Path(trial_state_dir)
                    / "bootstrap_counters.sqlite3"
                )

                counter_store = CheckpointVersionStore(
                    str(counter_database)
                )

                row = run_trial(
                    config=config,
                    seed=seed,
                    payload_bytes=args.payload_bytes,
                    offered_load=args.offered_load,
                    data_loss=args.data_loss,
                    ack_loss=args.ack_loss,
                    time_steps=steps,
                    initial_energy=initial_energy,
                    counter_store=counter_store,
                    energy_sensitivity=args.energy_sensitivity,
                )

            if row["seed"] != seed:

                raise RuntimeError(
                    "trial result seed mismatch"
                )

            append_trial_csv(
                trial_path,
                row,
            )

            rows.append(row)

            status["completed_trials"] = len(rows)
            status["last_completed_seed"] = seed
            status["updated_utc"] = utc_timestamp()

            write_json_atomic(
                status_path,
                status,
            )

            print(
                "Completed and persisted: {}/{}".format(
                    len(rows),
                    trials,
                ),
                flush=True,
            )

        summary_rows = summarize_fleet_metrics(
            rows,
            significance_level=config.significance_level,
        )

        mode_summary_rows = summarize_mode_conditioned(
            rows,
            significance_level=config.significance_level,
        )

        write_csv(
            summary_path,
            summary_rows,
        )

        write_csv(
            mode_summary_path,
            mode_summary_rows,
        )

        # Check that the recorded source and configuration
        # did not change during the experiment.
        if file_sha256(config_path) != config_hash:

            raise RuntimeError(
                "configuration changed during experiment"
            )

        for relative_path, expected_hash in (
            provenance_files.items()
        ):

            if file_sha256(
                project_root / relative_path
            ) != expected_hash:

                raise RuntimeError(
                    "source changed during experiment: {}".format(
                        relative_path
                    )
                )

        status["state"] = "completed"
        status["updated_utc"] = utc_timestamp()
        status["finished_utc"] = status["updated_utc"]

        status["output_sha256"] = {
            file.name: file_sha256(file)
            for file in (
                metadata_path,
                trial_path,
                summary_path,
                mode_summary_path,
            )
        }

        write_json_atomic(
            status_path,
            status,
        )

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

        write_json_atomic(
            status_path,
            status,
        )

        raise

    print("\nBaseline scenario")
    print("Devices:", config.number_of_devices)
    print("Completed trials:", len(rows))
    print("Steps per trial:", steps)
    print("Payload bytes:", args.payload_bytes)
    print("Offered load:", args.offered_load)
    print("Data loss:", args.data_loss)
    print("ACK loss:", args.ack_loss)
    print("Initial normalized energy:", initial_energy)
    print("Energy sensitivity:", args.energy_sensitivity)
    print("Energy cost multiplier:", energy_model.sensitivity)
    print("Trial results:", trial_path)
    print("Fleet summary:", summary_path)
    print("Mode summary:", mode_summary_path)
    print("Metadata:", metadata_path)
    print("Execution status:", status_path)




if __name__ == "__main__":
    main()
