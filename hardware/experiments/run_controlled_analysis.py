#!/usr/bin/env python3
"""Regenerate controlled ESP32 experimental analysis."""

from pathlib import Path
from datetime import datetime, timezone
import argparse
import csv
import hashlib
import json
import platform
import subprocess
import warnings

import controlled_performance_analysis as analysis


ROOT = Path(__file__).resolve().parent

CASES = {
    "HIGH": "HIGH_COMPLETE_20261206_174131",
    "MEDIUM": "MEDIUM_COMPLETE_20261206_180215",
    "LOW": "LOW_COMPLETE_20261206_181835",
    "DYNAMIC": "DYNAMIC_COMPLETE_20261206_185109",
    "LOW_RECOVERY": "LOW_RECOVERY_20261206_200500"
}


def sha256(path):

    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def write_json(path, data):

    path.write_text(
        json.dumps(
            data,
            indent=2,
            sort_keys=True,
            allow_nan=False
        ) + "\n",
        encoding="utf-8"
    )


def write_csv(path, rows):

    fields = list(dict.fromkeys(
        field
        for row in rows
        for field in row
    ))

    with path.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as handle:

        writer = csv.DictWriter(
            handle,
            fieldnames=fields
        )

        writer.writeheader()
        writer.writerows(rows)


def main():

    parser = argparse.ArgumentParser(
        description=__doc__
    )

    parser.add_argument(
        "--input-root",
        type=Path,
        default=(
            ROOT.parent
            / "results/controlled_experiments"
        )
    )

    parser.add_argument(
        "--output",
        type=Path,
        required=True
    )

    args = parser.parse_args()

    input_root = args.input_root.resolve()
    output = args.output.resolve()

    if (
        output == input_root
        or input_root in output.parents
        or output in input_root.parents
    ):
        raise ValueError(
            "Output must be separate from input archives"
        )

    if output.exists():
        raise FileExistsError(str(output))

    protected = [
        Path(__file__).resolve(),
        Path(analysis.__file__).resolve()
    ]

    for directory in CASES.values():

        archive = input_root / directory

        subprocess.run(
            ["sha256sum", "--quiet", "-c", "SHA256SUMS"],
            cwd=str(archive),
            check=True
        )

        protected.extend([
            archive / "esp32_firmware.log",
            archive / "controlled_server_events.jsonl",
            archive / "server_experiment_manifest.json",
            archive / "SHA256SUMS"
        ])

    baseline = {
        path: sha256(path)
        for path in protected
    }

    output.mkdir(parents=True, exist_ok=False)

    write_json(
        output / "execution_status.json",
        {"status": "running"}
    )

    latency_all = []
    controller_all = []
    dynamic_summary = None

    try:

        for name, directory in CASES.items():

            archive = input_root / directory
            destination = output / name
            destination.mkdir()

            firmware_log = (
                archive / "esp32_firmware.log"
            )

            server_log = (
                archive / "controlled_server_events.jsonl"
            )

            manifest_path = (
                archive / "server_experiment_manifest.json"
            )

            with warnings.catch_warnings(
                record=True
            ) as captured:

                warnings.simplefilter("always")

                records, events, manifest, provenance = (
                    analysis.load_controlled_inputs(
                        firmware_log,
                        server_log,
                        manifest_path
                    )
                )


                # FINAL_CONTROLLED_APPLICATION_INTEGRATION
                application_summary, packet_observations, key_capture = (
                    analysis.summarize_controlled_application_metrics(
                        records,
                        server_log,
                        provenance
                    )
                )

                heap_records = records.get("controlled_heap", [])

                application_summary["heap_observation_count"] = len(
                    heap_records
                )

                application_summary["heap_measurement_scope"] = (
                    "controlled_firmware_heap_telemetry"
                )

                import csv as application_csv

                application_output = (
                    Path(__file__).resolve().parent.parent
                    / "results"
                    / "reproduced_application_metrics"
                    / provenance["campaign_id"]
                )

                application_output.mkdir(
                    parents=True,
                    exist_ok=True
                )

                for filename, rows in (
                    ("application_summary.csv", [application_summary]),
                    ("packet_observations.csv", packet_observations),
                    ("key_capture.csv", key_capture),
                    ("heap_observations.csv", heap_records),
                ):
                    if not rows:
                        continue

                    fields = list(dict.fromkeys(
                        field
                        for row in rows
                        for field in row
                    ))

                    with (application_output / filename).open(
                        "w",
                        encoding="utf-8",
                        newline=""
                    ) as handle:
                        writer = application_csv.DictWriter(
                            handle,
                            fieldnames=fields
                        )
                        writer.writeheader()
                        writer.writerows(rows)


            latency = (
                analysis.extract_controlled_operation_latencies(
                    records,
                    provenance
                )
            )

            latency_summary = (
                analysis.summarize_controlled_operation_latencies(
                    latency,
                    provenance
                )
            )

            decisions = (
                analysis.extract_controlled_controller_decisions(
                    server_log,
                    provenance
                )
            )

            applications, decision_status = (
                analysis.extract_controlled_controller_correspondence(
                    records,
                    decisions,
                    provenance
                )
            )

            controller_summary = (
                analysis.summarize_controlled_controller_correspondence(
                    applications,
                    decision_status,
                    provenance
                )
            )

            write_json(
                destination / "provenance.json",
                provenance
            )

            write_json(
                destination / "parser_warnings.json",
                [str(w.message) for w in captured]
            )

            write_csv(
                destination / "operation_latencies.csv",
                latency
            )

            write_csv(
                destination / "operation_latency_summary.csv",
                latency_summary
            )

            write_csv(
                destination / "controller_decisions.csv",
                decision_status
            )

            write_csv(
                destination / "configuration_applications.csv",
                applications
            )

            write_json(
                destination / "controller_summary.json",
                controller_summary
            )

            latency_all.extend([
                {"experiment": name, **row}
                for row in latency_summary
            ])

            controller_all.append({
                "experiment": name,
                **controller_summary
            })

            if name == "DYNAMIC":

                dynamic_summary, details = (
                    analysis.summarize_dynamic_stage_correspondence(
                        records,
                        decisions,
                        provenance
                    )
                )

                write_json(
                    destination / "dynamic_stage_summary.json",
                    dynamic_summary
                )

                write_csv(
                    destination / "dynamic_stage_details.csv",
                    details
                )

            print(
                name,
                "| latency observations:", len(latency),
                "| controller decisions:", len(decisions),
                "| configuration records:", len(applications)
            )

        write_csv(
            output / "combined_latency_summary.csv",
            latency_all
        )

        write_csv(
            output / "combined_controller_summary.csv",
            controller_all
        )

        changed = [
            str(path)
            for path, digest in baseline.items()
            if not path.is_file()
            or sha256(path) != digest
        ]

        if changed:
            raise RuntimeError(
                "Protected input changed: " + str(changed)
            )

        write_json(
            output / "execution_metadata.json",
            {
                "created_utc": datetime.now(
                    timezone.utc
                ).isoformat(),

                "python_version": platform.python_version(),
                "platform": platform.platform(),

                "experiment_archives": CASES,

                "source_sha256": {
                    Path(__file__).name:
                        sha256(Path(__file__)),

                    Path(analysis.__file__).name:
                        sha256(Path(analysis.__file__))
                },

                "input_sha256": {
                    str(path.relative_to(input_root)): digest
                    for path, digest in baseline.items()
                    if input_root in path.parents
                },

                "physical_energy_measurement_valid": 0,
                "complete_execution_capture_verified": 0,
                "final_experiment_accepted": 0
            }
        )

        write_json(
            output / "execution_status.json",
            {
                "status": "completed",
                "experiments_processed": len(CASES),
                "protected_files_changed": 0
            }
        )

        files = sorted(
            path
            for path in output.rglob("*")
            if path.is_file()
            and path.name != "SHA256SUMS"
        )

        (output / "SHA256SUMS").write_text(
            "".join(
                sha256(path)
                + "  "
                + path.relative_to(output).as_posix()
                + "\n"
                for path in files
            ),
            encoding="utf-8"
        )

        print("Output:", output)
        print("Experiments processed:", len(CASES))
        print("Original input integrity: PASS")
        print("Controlled analysis generation: COMPLETE")

    except Exception as error:

        write_json(
            output / "execution_status.json",
            {
                "status": "failed",
                "error": str(error)
            }
        )

        raise


if __name__ == "__main__":
    main()
