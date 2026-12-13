"""Controlled IV-B/IV-C randomness evaluation.

Exports the actual W_t output with whitening disabled
and enabled, using matched deterministic session inputs.

No operational protocol or persistent storage is modified.
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path

from energy_aware_iot_crypto.device.state_generator import (
    GenerationContext,
    StateGenerator,
)

from energy_aware_iot_crypto.experiments.nist_sequence_export import (
    DOMAIN,
    BITS_PER_SEQUENCE,
    BYTES_PER_SEQUENCE,
    write_ascii_bits,
)


BLOCK_BYTES = 32

RECORDED_EPOCHS = (
    BYTES_PER_SEQUENCE + BLOCK_BYTES - 1
) // BLOCK_BYTES

CONFIGURATIONS = (
    ("hybrid_without_whitening", 0.0),
    ("hybrid_with_whitening", 1.0),
)


def create_generator(sequence_seed):

    seed_bytes = int(sequence_seed).to_bytes(8, "big")

    seed_i = hashlib.sha256(
        DOMAIN + b"ENTROPY/" + seed_bytes
    ).digest()

    t_sess = hashlib.sha256(
        DOMAIN + b"SESSION/" + seed_bytes
    ).digest()

    context = GenerationContext(
        device_id="NIST_STS_SEQUENCE_{:04d}".format(
            sequence_seed
        ),
        session_id="NIST_STS_SESSION_{:04d}".format(
            sequence_seed
        ),
        transcript_hash=t_sess,
    )

    return StateGenerator(
        shared_secret=seed_i,
        context=context,
        initial_epoch=0,
    )


def generate_paired_sequences(sequence_seed):

    disabled = create_generator(sequence_seed)
    enabled = create_generator(sequence_seed)

    initial_disabled = disabled.generate(
        epoch=0,
        whitening_probability=0.0,
    )

    initial_enabled = enabled.generate(
        epoch=0,
        whitening_probability=0.0,
    )

    if initial_disabled != initial_enabled:
        raise RuntimeError(
            "Matched initialization failed"
        )

    if initial_disabled.whitening_applied:
        raise RuntimeError(
            "Unexpected epoch-zero whitening"
        )

    outputs = {
        "hybrid_without_whitening": bytearray(),
        "hybrid_with_whitening": bytearray(),
    }

    for epoch in range(1, RECORDED_EPOCHS + 1):

        off = disabled.generate(
            epoch=epoch,
            whitening_probability=0.0,
        )

        on = enabled.generate(
            epoch=epoch,
            whitening_probability=1.0,
        )

        if off.epoch != epoch or on.epoch != epoch:
            raise RuntimeError("Epoch mismatch")

        if off.drbg_output != on.drbg_output:
            raise RuntimeError("DRBG input mismatch")

        if off.auxiliary_output != on.auxiliary_output:
            raise RuntimeError("Auxiliary input mismatch")

        if off.conditioned_output != on.conditioned_output:
            raise RuntimeError("Conditioning input mismatch")

        if off.whitening_applied:
            raise RuntimeError(
                "Whitening unexpectedly enabled"
            )

        if not on.whitening_applied:
            raise RuntimeError(
                "Whitening unexpectedly disabled"
            )

        if off.whitened_output != off.conditioned_output:
            raise RuntimeError(
                "Disabled whitening changed the output"
            )

        if (
            len(off.whitened_output) != BLOCK_BYTES
            or len(on.whitened_output) != BLOCK_BYTES
        ):
            raise RuntimeError(
                "Incorrect generation block length"
            )

        outputs[
            "hybrid_without_whitening"
        ].extend(off.whitened_output)

        outputs[
            "hybrid_with_whitening"
        ].extend(on.whitened_output)

    result = {}

    for name, data in outputs.items():

        if len(data) != RECORDED_EPOCHS * BLOCK_BYTES:
            raise RuntimeError(
                "Incorrect accumulated output length"
            )

        result[name] = bytes(data[:BYTES_PER_SEQUENCE])

        if len(result[name]) != BYTES_PER_SEQUENCE:
            raise RuntimeError(
                "Incorrect final sequence length"
            )

    return result


def main():

    parser = argparse.ArgumentParser(
        description="Export paired IV-B/IV-C sequences."
    )

    parser.add_argument(
        "--seed-start", type=int, default=1001
    )

    parser.add_argument(
        "--seed-end", type=int, default=1300
    )

    parser.add_argument(
        "--output-dir", required=True
    )

    args = parser.parse_args()

    if not 1001 <= args.seed_start <= args.seed_end <= 1300:
        parser.error("Seed range must be within 1001-1300")

    root = Path(args.output_dir).resolve()

    root.mkdir(parents=True, exist_ok=False)

    fields = [
        "sequence_index",
        "sequence_seed",
        "generator",
        "whitening_probability",
        "output_variable",
        "sequence_bits",
        "sequence_bytes",
        "recorded_epochs",
        "whitening_events",
        "binary_file",
        "ascii_file",
        "sha256_binary",
    ]

    count = args.seed_end - args.seed_start + 1

    metadata = {
        "experiment": "IV-B/IV-C controlled whitening ablation",
        "output_variable": "whitened_output",
        "mathematical_output": "W_t",
        "sequence_bits": BITS_PER_SEQUENCE,
        "sequence_bytes": BYTES_PER_SEQUENCE,
        "seed_start": args.seed_start,
        "seed_end": args.seed_end,
        "sequences_per_configuration": count,
        "configurations": dict(CONFIGURATIONS),
        "generation_block_bytes": BLOCK_BYTES,
        "initialization_epoch": 0,
        "initialization_whitening_probability": 0.0,
        "initialization_output_recorded": False,
        "first_recorded_epoch": 1,
        "last_recorded_epoch": RECORDED_EPOCHS,
        "discarded_tail_bits": (
            RECORDED_EPOCHS * BLOCK_BYTES * 8
            - BITS_PER_SEQUENCE
        ),
        "significance_level": 0.01,
        "matched_initialization": True,
        "adaptive_controller_included": False,
        "temporary_material_included": False,
        "seed_source": (
            "Deterministic domain-separated test inputs"
        ),
    }

    with (root / "experiment_metadata.json").open("x") as f:
        json.dump(metadata, f, indent=2, sort_keys=True)
        f.write("\n")

    for name, probability in CONFIGURATIONS:

        directory = root / name

        (directory / "binary").mkdir(parents=True)
        (directory / "ascii").mkdir()

        with (
            directory / "sequence_manifest.csv"
        ).open("x", newline="") as f:

            csv.DictWriter(
                f, fieldnames=fields
            ).writeheader()

    for index, seed in enumerate(
        range(args.seed_start, args.seed_end + 1), 1
    ):

        sequences = generate_paired_sequences(seed)

        for name, probability in CONFIGURATIONS:

            directory = root / name
            data = sequences[name]

            stem = "sequence_{:04d}".format(seed)

            binary_path = (
                directory / "binary" / (stem + ".bin")
            )

            ascii_path = (
                directory / "ascii" / (stem + ".bits")
            )

            with binary_path.open("xb") as f:
                f.write(data)

            write_ascii_bits(data, ascii_path)

            digest = hashlib.sha256(data).hexdigest()

            row = {
                "sequence_index": index,
                "sequence_seed": seed,
                "generator": name,
                "whitening_probability": probability,
                "output_variable": "whitened_output",
                "sequence_bits": BITS_PER_SEQUENCE,
                "sequence_bytes": len(data),
                "recorded_epochs": RECORDED_EPOCHS,
                "whitening_events": (
                    RECORDED_EPOCHS
                    if probability == 1.0 else 0
                ),
                "binary_file": str(binary_path),
                "ascii_file": str(ascii_path),
                "sha256_binary": digest,
            }

            with (
                directory / "sequence_manifest.csv"
            ).open("a", newline="") as f:

                csv.DictWriter(
                    f, fieldnames=fields
                ).writerow(row)

        print(
            "[{}/{}] seed={} paired sequences exported"
            .format(index, count, seed),
            flush=True,
        )

    with (root / "EXPORT_COMPLETED.txt").open("x") as f:
        f.write(
            "Configurations: 2\n"
            "Sequences per configuration: {}\n"
            "Total sequences: {}\n"
            .format(count, 2 * count)
        )

    print("Hybrid sequence export completed.")
    print("Output directory:", root)


if __name__ == "__main__":
    main()
