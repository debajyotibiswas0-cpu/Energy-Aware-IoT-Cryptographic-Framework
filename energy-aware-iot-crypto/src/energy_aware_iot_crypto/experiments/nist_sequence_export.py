"""Generate reproducible HMAC-DRBG sequences for NIST SP 800-22.

This is a standalone statistical-evaluation input generator.
It does not modify the protocol bootstrap or persistent counter stores.
"""

import argparse
import csv
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from energy_aware_iot_crypto.crypto.hmac_drbg import HMACDRBG


BITS_PER_SEQUENCE = 1_000_000
BYTES_PER_SEQUENCE = BITS_PER_SEQUENCE // 8
MAX_REQUEST_BYTES = 65_536
DOMAIN = b"EA-IOT-v1/NIST-SP800-22/REPRODUCIBLE-SEQUENCE/"


def derive_sequence_inputs(sequence_seed):
    """Derive independent, deterministic DRBG instantiation inputs."""

    seed_bytes = int(sequence_seed).to_bytes(8, "big")

    seed_i = hashlib.sha256(
        DOMAIN + b"ENTROPY/" + seed_bytes
    ).digest()

    t_sess = hashlib.sha256(
        DOMAIN + b"SESSION/" + seed_bytes
    ).digest()

    device_id = (
        "NIST_STS_SEQUENCE_{:04d}".format(sequence_seed)
    ).encode("utf-8")

    n_drbg = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=t_sess,
        info=b"IV-A/" + device_id + b"/DRBG-NONCE",
    ).derive(seed_i)

    pers_i = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=t_sess,
        info=b"IV-A/" + device_id + b"/DRBG-PERSONAL",
    ).derive(seed_i)

    return seed_i, n_drbg, pers_i


def generate_sequence(sequence_seed):
    """Generate exactly one million bits from one DRBG instance."""

    seed_i, n_drbg, pers_i = derive_sequence_inputs(sequence_seed)

    drbg = HMACDRBG.instantiate(
        seed_i=seed_i,
        n_drbg=n_drbg,
        pers_i=pers_i,
    )

    first_length = min(BYTES_PER_SEQUENCE, MAX_REQUEST_BYTES)
    remaining_length = BYTES_PER_SEQUENCE - first_length

    output = bytearray(drbg.generate(first_length))

    while remaining_length:
        request_length = min(remaining_length, MAX_REQUEST_BYTES)
        output.extend(drbg.generate(request_length))
        remaining_length -= request_length

    if len(output) != BYTES_PER_SEQUENCE:
        raise RuntimeError("Incorrect generated sequence length")

    return bytes(output)


def write_ascii_bits(binary_data, output_path):
    """Write NIST STS-compatible ASCII 0/1 input."""

    lookup = [
        format(value, "08b").encode("ascii")
        for value in range(256)
    ]

    with output_path.open("wb") as handle:
        chunk_size = 4096

        for offset in range(0, len(binary_data), chunk_size):
            chunk = binary_data[offset:offset + chunk_size]
            handle.write(b"".join(lookup[value] for value in chunk))


def main():
    parser = argparse.ArgumentParser(
        description="Export reproducible HMAC-DRBG sequences for NIST STS."
    )

    parser.add_argument(
        "--seed-start",
        type=int,
        default=1001,
    )
    parser.add_argument(
        "--seed-end",
        type=int,
        default=1300,
    )
    parser.add_argument(
        "--output-dir",
        default="results/nist_sp800_22/sequences_seed1001_1300",
    )

    args = parser.parse_args()

    if args.seed_start < 1 or args.seed_end < args.seed_start:
        parser.error("Invalid seed range")

    output_dir = Path(args.output_dir)

    if output_dir.exists() and any(output_dir.iterdir()):
        raise SystemExit(
            "Refusing to overwrite non-empty output directory: {}".format(
                output_dir
            )
        )

    output_dir.mkdir(parents=True, exist_ok=True)

    binary_dir = output_dir / "binary"
    ascii_dir = output_dir / "ascii"

    binary_dir.mkdir()
    ascii_dir.mkdir()

    manifest_path = output_dir / "sequence_manifest.csv"

    with manifest_path.open("w", newline="") as manifest_file:
        writer = csv.DictWriter(
            manifest_file,
            fieldnames=[
                "sequence_index",
                "sequence_seed",
                "drbg",
                "hash",
                "sequence_bits",
                "sequence_bytes",
                "binary_file",
                "ascii_file",
                "sha256_binary",
            ],
        )

        writer.writeheader()

        for index, sequence_seed in enumerate(
            range(args.seed_start, args.seed_end + 1),
            start=1,
        ):
            data = generate_sequence(sequence_seed)

            binary_name = "sequence_{:04d}.bin".format(sequence_seed)
            ascii_name = "sequence_{:04d}.bits".format(sequence_seed)

            binary_path = binary_dir / binary_name
            ascii_path = ascii_dir / ascii_name

            binary_path.write_bytes(data)
            write_ascii_bits(data, ascii_path)

            digest = hashlib.sha256(data).hexdigest()

            writer.writerow({
                "sequence_index": index,
                "sequence_seed": sequence_seed,
                "drbg": "HMAC-DRBG",
                "hash": "SHA-256",
                "sequence_bits": BITS_PER_SEQUENCE,
                "sequence_bytes": len(data),
                "binary_file": str(binary_path),
                "ascii_file": str(ascii_path),
                "sha256_binary": digest,
            })

            print(
                "[{}/{}] seed={} bits={} sha256={}".format(
                    index,
                    args.seed_end - args.seed_start + 1,
                    sequence_seed,
                    BITS_PER_SEQUENCE,
                    digest,
                ),
                flush=True,
            )

    metadata_path = output_dir / "experiment_metadata.txt"

    metadata_path.write_text(
        "\n".join([
            "Experiment: NIST SP 800-22 input sequence generation",
            "Generator: HMAC-DRBG",
            "Hash: SHA-256",
            "Sequence bits: {}".format(BITS_PER_SEQUENCE),
            "Sequence bytes: {}".format(BYTES_PER_SEQUENCE),
            "Seed start: {}".format(args.seed_start),
            "Seed end: {}".format(args.seed_end),
            "Number of sequences: {}".format(
                args.seed_end - args.seed_start + 1
            ),
            "Instantiation: deterministic domain-separated test inputs",
            "Generation: consecutive requests from one DRBG instance",
            "Auxiliary generator: excluded",
            "AES-CTR whitening: excluded",
            "Purpose: statistical evaluation of raw HMAC-DRBG output",
            "",
        ]),
        encoding="utf-8",
    )

    print("\nSequence export completed.")
    print("Output directory: {}".format(output_dir.resolve()))
    print("Manifest: {}".format(manifest_path.resolve()))


if __name__ == "__main__":
    main()
