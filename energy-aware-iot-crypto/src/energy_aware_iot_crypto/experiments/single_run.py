"""Run one deterministic, configuration-driven IoT fleet simulation.

This is a single-run experiment. It does not execute Monte Carlo trials,
security games, NIST randomness evaluation, or ESP32 hardware experiments.
"""

import argparse
import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from energy_aware_iot_crypto.device.checkpoint_store import (
    CheckpointVersionStore,
)
from energy_aware_iot_crypto.simulation.configuration import (
    SimulationConfiguration,
)
from energy_aware_iot_crypto.simulation.engine import FleetSimulationEngine


ENERGY_FIELDS = (
    "key_update",
    "aead",
    "transmission",
    "reception",
    "control",
    "partial_rekey",
    "recovery_authentication",
    "recovery_replay",
)

TRAFFIC_FIELDS = (
    "arrivals",
    "encrypted_packets",
    "delivered_packets",
    "application_drops",
    "queue_length",
)

TRANSPORT_FIELDS = (
    "data_transmissions",
    "data_receipts",
    "data_decryption_attempts",
    "ack_receipts",
    "ack_decryption_attempts",
    "acknowledged_packets",
    "ack_transmissions",
    "data_drops",
    "ack_drops",
    "ack_recovery_attempts",
    "retransmissions",
    "duplicate_suppressions",
    "recovery_attempts",
    "recovery_work",
)

FAILURE_REASON_FIELDS = {
    "retry_limit_exceeded": "failure_retry_limit_exceeded",
    "ack_recovery_exhausted": "failure_ack_recovery_exhausted",
    "receiver_ack_record_unavailable": (
        "failure_receiver_ack_record_unavailable"
    ),
    "ack_rejected": "failure_ack_rejected",
    "recovery_budget_exhausted": "failure_recovery_budget_exhausted",
    "recovery_depth_exceeded": "failure_recovery_depth_exceeded",
    "ack_timeout": "failure_ack_timeout",
    "data_delivery_timeout": "failure_data_delivery_timeout",
}
FAILURE_OTHER_FIELD = "failure_other"


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Run exactly one configured IoT fleet simulation."
    )
    parser.add_argument("--config", default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--payload-bytes", type=int, default=128)
    parser.add_argument("--offered-load", type=float, default=2.0)
    parser.add_argument("--data-loss", type=float, default=0.1)
    parser.add_argument("--ack-loss", type=float, default=0.1)
    parser.add_argument("--steps", type=int, default=None)
    parser.add_argument(
        "--output-dir",
        default="results/single_run",
        help="Parent directory for timestamped run outputs.",
    )
    return parser.parse_args()


def validate_scenario(args, config, parser):
    seed = config.seed_start if args.seed is None else args.seed
    steps = config.time_steps if args.steps is None else args.steps

    if not config.seed_start <= seed <= config.seed_end:
        parser.error(
            "seed must be within configured range {}..{}".format(
                config.seed_start, config.seed_end
            )
        )

    if args.payload_bytes not in config.payload_sizes_bytes:
        parser.error(
            "payload-bytes must be one of {}".format(
                config.payload_sizes_bytes
            )
        )

    if args.offered_load not in config.offered_load_scenarios:
        parser.error(
            "offered-load must be one of {}".format(
                config.offered_load_scenarios
            )
        )

    if args.data_loss not in config.packet_loss_probabilities:
        parser.error(
            "data-loss must be one of {}".format(
                config.packet_loss_probabilities
            )
        )

    if args.ack_loss not in config.ack_loss_probabilities:
        parser.error(
            "ack-loss must be one of {}".format(
                config.ack_loss_probabilities
            )
        )

    if not isinstance(steps, int) or steps <= 0:
        parser.error("steps must be a positive integer")

    return seed, steps


def new_device_totals():
    totals = {}
    for field in TRAFFIC_FIELDS + TRANSPORT_FIELDS + ENERGY_FIELDS:
        totals[field] = 0
    for field in FAILURE_REASON_FIELDS.values():
        totals[field] = 0
    totals[FAILURE_OTHER_FIELD] = 0
    totals["key_update_events"] = 0
    totals["partial_rekey_events"] = 0
    totals["normalized_energy_cost"] = 0.0
    totals["mode_high_steps"] = 0
    totals["mode_medium_steps"] = 0
    totals["mode_low_steps"] = 0
    return totals


def add_value(target, source, fields):
    for field in fields:
        target[field] += getattr(source, field)


def write_csv(path, rows):
    if not rows:
        return

    with path.open("w", newline="") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=list(rows[0].keys()),
        )
        writer.writeheader()
        writer.writerows(rows)


def append_csv(path, rows, write_header=False):
    if not rows:
        return

    with path.open("a", newline="") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=list(rows[0].keys()),
        )
        if write_header:
            writer.writeheader()
        writer.writerows(rows)
        csv_file.flush()


def run_single_simulation(args, config, seed, steps):
    device_ids = [
        "DEVICE_{:02d}".format(index)
        for index in range(1, config.number_of_devices + 1)
    ]

    # Each execution gets a new database and session namespace. This avoids
    # restoring checkpoints from a previous independent single-run execution.
    run_id = datetime.now(timezone.utc).strftime(
        "%Y%m%dT%H%M%S_%fZ"
    )
    run_directory = Path(args.output_dir).expanduser().resolve() / (
        "run_{}".format(run_id)
    )
    run_directory.mkdir(parents=True, exist_ok=False)

    checkpoint_path = run_directory / "bootstrap_counters.sqlite3"
    counter_store = CheckpointVersionStore(str(checkpoint_path))

    print("=" * 65, flush=True)
    print("SINGLE-RUN SIMULATION STARTED", flush=True)
    print("=" * 65, flush=True)
    print("Run ID:", run_id, flush=True)
    print("Output directory:", run_directory, flush=True)
    print("Devices:", len(device_ids), flush=True)
    print("Simulation steps:", steps, flush=True)
    print("Seed:", seed, flush=True)
    print("Payload bytes:", args.payload_bytes, flush=True)
    print("Offered load/device:", args.offered_load, flush=True)
    print("Data loss:", args.data_loss, flush=True)
    print("ACK loss:", args.ack_loss, flush=True)
    print(
        "Initializing authenticated fleet...",
        flush=True,
    )

    initialization_started = time.monotonic()

    engine = FleetSimulationEngine(
        offered_loads={
            device_id: float(args.offered_load)
            for device_id in device_ids
        },
        seed=seed,
        packet_loss_probability=float(args.data_loss),
        ack_loss_probability=float(args.ack_loss),
        payload_bytes=args.payload_bytes,
        controller_interval_steps=config.controller_interval_steps,
        maximum_retransmissions_per_packet=config.maximum_retransmissions,
        initial_energy=config.initial_energy,
        configuration=config,
        counter_store=counter_store,
        session_namespace="single-run-{}".format(run_id),
    )

    initialization_elapsed = (
        time.monotonic() - initialization_started
    )

    print(
        "Fleet initialization completed in {:.1f}s".format(
            initialization_elapsed
        ),
        flush=True,
    )

    print(
        "Authenticated devices: {}".format(len(engine.devices)),
        flush=True,
    )

    per_device = {
        device_id: new_device_totals()
        for device_id in device_ids
    }

    mode_counts = {
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    # Exactly one pass through the configured simulation horizon.
    step_metrics_path = run_directory / "step_metrics.csv"
    simulation_started = time.monotonic()

    for step in range(1, steps + 1):
        step_started = time.monotonic()

        print(
            "Executing step {}/{}...".format(step, steps),
            flush=True,
        )

        step_rows = []
        active_modes = {}
        for device_id in device_ids:
            # Attribute the step to its starting runtime policy,
            # not to a pending authenticated configuration.
            mode = engine.energy.policies[device_id].mode.lower()
            active_modes[device_id] = mode
            if mode in mode_counts:
                mode_counts[mode] += 1
                per_device[device_id]["mode_{}_steps".format(mode)] += 1

        result = engine.advance(step)

        for device_id in device_ids:
            traffic = result.traffic[device_id]
            transport = result.transport_metrics[device_id]
            energy = result.energy[device_id]
            cost = energy.energy_cost

            device_total = per_device[device_id]

            device_total["arrivals"] += traffic.arrivals
            device_total["encrypted_packets"] += traffic.transmitted
            device_total["delivered_packets"] += traffic.delivered
            device_total["application_drops"] += traffic.dropped
            device_total["queue_length"] = traffic.queue_length

            add_value(device_total, transport, TRANSPORT_FIELDS)

            if transport.failure_reason:
                failure_field = FAILURE_REASON_FIELDS.get(
                    transport.failure_reason
                )
                if failure_field is None:
                    failure_field = FAILURE_OTHER_FIELD
                device_total[failure_field] += 1

            for field in ENERGY_FIELDS:
                value = getattr(cost, field)
                device_total[field] += value

            device_total["normalized_energy_cost"] += cost.total

            if result.key_update_events.get(device_id, False):
                device_total["key_update_events"] += 1

            partial_rekeys = result.partial_rekey_events.get(
                device_id, 0
            )
            device_total["partial_rekey_events"] += partial_rekeys

            step_row = {
                "step": step,
                "device_id": device_id,
                "operating_mode": active_modes[device_id],
                "arrivals": traffic.arrivals,
                "encrypted_packets": traffic.transmitted,
                "delivered_packets": traffic.delivered,
                "application_drops": traffic.dropped,
                "queue_length": traffic.queue_length,
                "data_transmissions": transport.data_transmissions,
                "data_receipts": transport.data_receipts,
                "data_decryption_attempts": transport.data_decryption_attempts,
                "ack_receipts": transport.ack_receipts,
                "ack_decryption_attempts": transport.ack_decryption_attempts,
                "acknowledged_packets": (
                    transport.acknowledged_packets
                ),
                "ack_transmissions": transport.ack_transmissions,
                "data_drops": transport.data_drops,
                "ack_drops": transport.ack_drops,
                "ack_recovery_attempts": (
                    transport.ack_recovery_attempts
                ),
                "retransmissions": transport.retransmissions,
                "duplicate_suppressions": (
                    transport.duplicate_suppressions
                ),
                "recovery_attempts": transport.recovery_attempts,
                "recovery_work": transport.recovery_work,
                "failure_reason": transport.failure_reason or "",
                "partial_rekey_events": partial_rekeys,
                "key_update_events": int(
                    result.key_update_events.get(
                        device_id, False
                    )
                ),
                "key_update_energy": cost.key_update,
                "aead_energy": cost.aead,
                "transmission_energy": cost.transmission,
                "reception_energy": cost.reception,
                "control_energy": cost.control,
                "partial_rekey_energy": cost.partial_rekey,
                "recovery_authentication_energy": (
                    cost.recovery_authentication
                ),
                "recovery_replay_energy": cost.recovery_replay,
                "total_normalized_energy_cost": cost.total,
                "energy_before": energy.energy_before,
                "energy_after": energy.energy_after,
            }
            step_rows.append(step_row)

        # Persist all device records for this completed step immediately.
        append_csv(
            step_metrics_path,
            step_rows,
            write_header=(step == 1),
        )

        elapsed = time.monotonic() - simulation_started
        step_elapsed = time.monotonic() - step_started
        mean_step_time = elapsed / step
        estimated_remaining = mean_step_time * (steps - step)

        print(
            (
                "Progress: {}/{} steps ({:.1f}%) | "
                "step: {:.1f}s | "
                "elapsed: {:.1f}s | "
                "estimated remaining: {:.1f} min"
            ).format(
                step,
                steps,
                100.0 * step / steps,
                step_elapsed,
                elapsed,
                estimated_remaining / 60.0,
            ),
            flush=True,
        )

    # Construct per-device output after the complete simulation.
    per_device_rows = []
    for device_id in device_ids:
        values = per_device[device_id]
        residual_energy = engine.energy.residual_energy[device_id]

        scheduled = values["encrypted_packets"]
        delivered = values["delivered_packets"]
        data_attempts = values["data_transmissions"]
        ack_attempts = values["ack_transmissions"]

        row = {
            "device_id": device_id,
            "seed": seed,
            "simulation_steps": steps,
            "payload_bytes": args.payload_bytes,
            "offered_load_packets_per_second": args.offered_load,
            "data_loss_probability": args.data_loss,
            "ack_loss_probability": args.ack_loss,
        }

        row.update(values)
        row["delivery_ratio"] = (
            delivered / float(values["arrivals"])
            if values["arrivals"] else 0.0
        )
        row["packet_ack_completion_ratio"] = (
            values["acknowledged_packets"] / float(scheduled)
            if scheduled else 0.0
        )
        row["data_frame_delivery_ratio"] = (
            (data_attempts - values["data_drops"])
            / float(data_attempts)
            if data_attempts else 0.0
        )
        row["ack_frame_delivery_ratio"] = (
            (ack_attempts - values["ack_drops"])
            / float(ack_attempts)
            if ack_attempts else 0.0
        )
        row["final_normalized_energy"] = residual_energy
        per_device_rows.append(row)

    # Fleet-level totals are sums over the 25 independent device records.
    fleet_totals = new_device_totals()
    for device_id in device_ids:
        for field in fleet_totals:
            fleet_totals[field] += per_device[device_id][field]

    scheduled = fleet_totals["encrypted_packets"]
    delivered = fleet_totals["delivered_packets"]
    data_attempts = fleet_totals["data_transmissions"]
    ack_attempts = fleet_totals["ack_transmissions"]

    residual_values = [
        engine.energy.residual_energy[device_id]
        for device_id in device_ids
    ]

    summary = {
        "experiment": "single_deterministic_fleet_simulation",
        "run_id": run_id,
        "scenario": {
            "devices": len(device_ids),
            "seed": seed,
            "simulation_steps": steps,
            "time_step_seconds": config.time_step_seconds,
            "simulation_duration_seconds": (
                steps * config.time_step_seconds
            ),
            "payload_bytes": args.payload_bytes,
            "offered_load_packets_per_second_per_device": (
                args.offered_load
            ),
            "data_loss_probability": args.data_loss,
            "ack_loss_probability": args.ack_loss,
            "initial_normalized_energy": config.initial_energy,
            "controller_interval_steps": (
                config.controller_interval_steps
            ),
            "maximum_retransmissions_per_packet": (
                config.maximum_retransmissions
            ),
            "maximum_ack_recovery_attempts": (
                config.maximum_ack_recovery_attempts
            ),
        },
        "fleet_metrics": {
            "arrivals": fleet_totals["arrivals"],
            "encrypted_packets": scheduled,
            "delivered_packets": delivered,
            "application_drops": fleet_totals["application_drops"],
            "delivery_ratio": (
                delivered / float(fleet_totals["arrivals"])
                if fleet_totals["arrivals"] else 0.0
            ),
            "data_transmissions": data_attempts,
            "data_receipts": fleet_totals["data_receipts"],
            "data_decryption_attempts": fleet_totals["data_decryption_attempts"],
            "ack_receipts": fleet_totals["ack_receipts"],
            "ack_decryption_attempts": fleet_totals["ack_decryption_attempts"],
            "data_drops": fleet_totals["data_drops"],
            "data_frame_delivery_ratio": (
                (data_attempts - fleet_totals["data_drops"])
                / float(data_attempts)
                if data_attempts else 0.0
            ),
            "ack_transmissions": ack_attempts,
            "acknowledged_packets": (
                fleet_totals["acknowledged_packets"]
            ),
            "ack_drops": fleet_totals["ack_drops"],
            "ack_recovery_attempts": (
                fleet_totals["ack_recovery_attempts"]
            ),
            "failure_reason_counts": dict(
                [
                    (reason, fleet_totals[field])
                    for reason, field in FAILURE_REASON_FIELDS.items()
                ] + [
                    ("other", fleet_totals[FAILURE_OTHER_FIELD])
                ]
            ),
            "packet_ack_completion_ratio": (
                fleet_totals["acknowledged_packets"]
                / float(scheduled)
                if scheduled else 0.0
            ),
            "ack_frame_delivery_ratio": (
                (ack_attempts - fleet_totals["ack_drops"])
                / float(ack_attempts)
                if ack_attempts else 0.0
            ),
            "retransmissions": fleet_totals["retransmissions"],
            "duplicate_suppressions": (
                fleet_totals["duplicate_suppressions"]
            ),
            "recovery_attempts": fleet_totals["recovery_attempts"],
            "recovery_work": fleet_totals["recovery_work"],
            "partial_rekey_events": (
                fleet_totals["partial_rekey_events"]
            ),
            "key_update_events": fleet_totals["key_update_events"],
            "operating_mode_device_steps": mode_counts,
            "energy_components": {
                field: fleet_totals[field]
                for field in ENERGY_FIELDS
            },
            "total_normalized_energy_cost": (
                fleet_totals["normalized_energy_cost"]
            ),
            "mean_final_normalized_energy": (
                sum(residual_values) / float(len(residual_values))
            ),
            "minimum_final_normalized_energy": min(residual_values),
            "maximum_final_normalized_energy": max(residual_values),
        },
        "outputs": {
            "per_device_csv": str(run_directory / "per_device.csv"),
            "step_metrics_csv": str(run_directory / "step_metrics.csv"),
            "summary_json": str(run_directory / "summary.json"),
            "checkpoint_database": str(checkpoint_path),
        },
        "per_device": per_device_rows,
        "energy_model_note": (
            "Energy values are normalized simulation costs based on "
            "the configured coefficients; they are not measured joules."
        ),
    }

    write_csv(run_directory / "per_device.csv", per_device_rows)

    with (run_directory / "summary.json").open("w") as json_file:
        json.dump(summary, json_file, indent=2, sort_keys=True)

    print("\n========== SINGLE-RUN SIMULATION COMPLETE ==========")
    print("Run ID: {}".format(run_id))
    print("Devices: {}".format(len(device_ids)))
    print("Simulation steps: {}".format(steps))
    print("Seed: {}".format(seed))
    print("Payload bytes: {}".format(args.payload_bytes))
    print("Offered load/device: {} packets/s".format(args.offered_load))
    print("Data loss: {}".format(args.data_loss))
    print("ACK loss: {}".format(args.ack_loss))
    print("Arrivals: {}".format(fleet_totals["arrivals"]))
    print("Encrypted packets: {}".format(scheduled))
    print("Delivered packets: {}".format(delivered))
    print(
        "Delivery ratio: {:.6f}".format(
            summary["fleet_metrics"]["delivery_ratio"]
        )
    )
    print("Data transmissions: {}".format(data_attempts))
    print("ACK transmissions: {}".format(ack_attempts))
    print("Retransmissions: {}".format(fleet_totals["retransmissions"]))
    print("Recovery attempts: {}".format(fleet_totals["recovery_attempts"]))
    print("Recovery work: {}".format(fleet_totals["recovery_work"]))
    print("Partial rekeys: {}".format(fleet_totals["partial_rekey_events"]))
    print("Key updates: {}".format(fleet_totals["key_update_events"]))
    print(
        "Total normalized energy cost: {:.10f}".format(
            fleet_totals["normalized_energy_cost"]
        )
    )
    print(
        "Mean final normalized energy: {:.10f}".format(
            summary["fleet_metrics"]["mean_final_normalized_energy"]
        )
    )
    print("\nOutput directory: {}".format(run_directory))
    print("=====================================================\n")

    return summary


def main():
    parser = argparse.ArgumentParser(
        description="Run exactly one configured IoT fleet simulation."
    )
    parser.add_argument("--config", default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--payload-bytes", type=int, default=128)
    parser.add_argument("--offered-load", type=float, default=2.0)
    parser.add_argument("--data-loss", type=float, default=0.1)
    parser.add_argument("--ack-loss", type=float, default=0.1)
    parser.add_argument("--steps", type=int, default=None)
    parser.add_argument(
        "--output-dir",
        default="results/single_run",
    )
    args = parser.parse_args()

    config = SimulationConfiguration(args.config)
    seed, steps = validate_scenario(args, config, parser)

    run_single_simulation(args, config, seed, steps)


if __name__ == "__main__":
    main()
