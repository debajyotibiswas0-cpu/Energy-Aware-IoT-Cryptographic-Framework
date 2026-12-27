# Energy-Aware IoT Cryptographic Framework

Research implementation of an energy-aware runtime
cryptographic framework for resource-constrained
Internet of Things (IoT) devices.

The framework integrates cryptographic state management,
authenticated communication, synchronization and recovery
with adaptive runtime control under constrained energy
and communication conditions.

## Framework components

The simulation implementation includes:

- Authenticated session establishment using X25519
  and HKDF-based key derivation.
- HMAC-DRBG-based synchronized state generation.
- Hybrid TinyMT-XORShift state generation with
  AES-CTR whitening.
- Epoch-dependent operational key evolution.
- Authenticated application-data and acknowledgment
  protection using AEAD.
- Bounded state reconstruction and replay handling.
- Authenticated partial rekeying.
- Energy-aware runtime adaptation through HIGH,
  MEDIUM and LOW operating modes.

The framework is evaluated through simulation,
empirical security-related experiments, statistical
randomness analysis and controlled ESP32 experiments.

## Repository structure

| Directory or file | Description |
|---|---|
| `energy-aware-iot-crypto/src/` | Simulation and cryptographic implementation |
| `energy-aware-iot-crypto/config/` | Simulation configurations |
| `energy-aware-iot-crypto/scripts/` | Experimental execution scripts |
| `energy-aware-iot-crypto/tests/` | Regression tests |
| `energy-aware-iot-crypto/tools/` | Statistical randomness tools |
| `energy-aware-iot-crypto/results/` | Archived simulation and security results |
| `formal_verification/validation/` | Tamarin models and verification evidence |
| `hardware/esp32_firmware/` | ESP32 firmware source |
| `hardware/desktop_server/` | Desktop communication and control server |
| `hardware/experiments/` | Hardware experimental analysis |
| `hardware/ina219_diagnostic/` | Standalone INA219 diagnostic firmware |
| `hardware/results/` | Archived hardware experimental evidence |
| `requirements.txt` | Reference Python dependencies |
| `requirements-dev.txt` | Development and testing dependencies |
| `reproducibility_environment.json` | Recorded reference environment |
| `REPRODUCIBILITY.md` | Experimental reproduction information |
| `ARTIFACT_PROVENANCE.md` | Artifact provenance and publication exclusions |
| `PUBLIC_SHA256SUMS.txt` | Public-distribution checksum inventory |

## Reference software environment

The historical reference environment includes:

- Ubuntu Linux, x86_64.
- Python 3.8.10.
- CMake 3.16.3.
- ESP-IDF v5.2.
- Xtensa GCC 13.2.0.

The Python dependency files record known direct
dependencies rather than a complete transitive
dependency lockfile.

The reference versions are retained for research
reproducibility. Python 3.8 is end-of-life.
These versions should not be interpreted as current
production-security recommendations.

## Python installation

From the repository root:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt

For regression testing, install the development
dependencies:

    python -m pip install -r requirements-dev.txt

## Simulation usage

From the repository root, with the Python
environment activated:

    cd energy-aware-iot-crypto
    export PYTHONPATH="$PWD/src"

Inspect the available single-run options:

    python -m energy_aware_iot_crypto.experiments.single_run --help

Inspect the Monte Carlo experiment options:

    python -m energy_aware_iot_crypto.experiments.monte_carlo --help

Run the regression test suite:

    python -m pytest tests/

The experiment-specific execution scripts are
located in `energy-aware-iot-crypto/scripts/`.

Use new output directories for future experiments.
Do not overwrite the archived experimental evidence.

## Experimental evaluation

### Simulation campaigns

The final performance evaluation comprises 110
experimental configurations and 3300 Monte Carlo
trials, with 30 trials per configuration.

| Campaign | Configurations | Trials |
|---|---:|---:|
| Offered-load sensitivity | 10 | 300 |
| Payload-size sensitivity | 7 | 210 |
| Runtime energy | 1 | 30 |
| Joint data and acknowledgment loss | 49 | 1470 |
| Controlled recovery | 30 | 900 |
| Initial-energy sensitivity | 10 | 300 |
| Energy-cost sensitivity | 3 | 90 |
| **Total** | **110** | **3300** |

The archived campaigns are available under
[`energy-aware-iot-crypto/results/monte_carlo/`](energy-aware-iot-crypto/results/monte_carlo/).

Simulation energy quantities follow the configured
energy-accounting model and must not be interpreted
as direct physical power measurements.

### Security-related evaluation

The archived security-game evaluation comprises
nine experimental series with 300 trials per series.

The results are available under
[`energy-aware-iot-crypto/results/security_games/`](energy-aware-iot-crypto/results/security_games/).

These experiments provide empirical evidence under
the implemented experimental conditions. They do
not constitute formal proofs of cryptographic security.

### Statistical randomness evaluation

The archived NIST SP 800-22 evaluation covers:

- HMAC-DRBG: 300 sequences.
- Hybrid generation with whitening: 300 sequences.
- Hybrid generation without whitening: 300 sequences.

The statistical reports, consolidated results,
sequence manifests and generation implementations
are retained.

See
[`energy-aware-iot-crypto/results/nist_sp800_22/`](energy-aware-iot-crypto/results/nist_sp800_22/)
and [ARTIFACT_PROVENANCE.md](ARTIFACT_PROVENANCE.md)
for artifact availability and regeneration limitations.

Statistical randomness testing does not establish
cryptographic unpredictability or formal security.

### Publication results

Archived figures and tables are available under:

- [`publication_figures/`](energy-aware-iot-crypto/results/publication_figures/)
- [`publication_tables/`](energy-aware-iot-crypto/results/publication_tables/)

Complete automated regeneration of every publication
figure and table has not been independently established.

## Hardware implementation

The hardware implementation contains ESP32 firmware,
a desktop communication and control server, hardware
analysis scripts and standalone INA219 diagnostic
firmware.

The reference ESP32 configuration uses:

- CPU frequency: 160 MHz.
- FreeRTOS tick frequency: 100 Hz.
- Firmware console baud rate: 460800.

The archived controlled hardware experiments include
HIGH, MEDIUM, LOW, DYNAMIC, IV-F computation and
LOW_RECOVERY campaigns.

The operational campaigns used one active physical
ESP32 device. Multiple provisioned device identities
must not be interpreted as simultaneous multi-device
hardware execution.

Controlled normalized residual-energy inputs are not
physical energy measurements.

The IV-F computation fixture comprises four campaigns
of 30 batches and 100 executions per batch, totaling
12000 computation executions.

The standalone INA219 diagnostic is distinct from
integrated cryptographic-operation energy measurement.

See [hardware/README.md](hardware/README.md) and
[REPRODUCIBILITY.md](REPRODUCIBILITY.md) for the
hardware environment and experimental scope.

## Reproducibility and artifact integrity

This repository is a sanitized public research
distribution. It retains implementation source,
experimental configurations, archived results and
available historical provenance records.

Original private provisioning information and
excluded firmware and generated sequence artifacts
are not restored to the public distribution.

Verify the public file inventory from the
repository root:

    sha256sum -c PUBLIC_SHA256SUMS.txt

Historical checksums describe original experimental
artifacts. They must not be confused with checksums
of the sanitized public distribution.

Further information is provided in:

- [Experimental reproducibility](REPRODUCIBILITY.md)
- [Artifact provenance](ARTIFACT_PROVENANCE.md)

## Secure provisioning and research scope

Sensitive deployment configuration values have
been removed or replaced in the public distribution.

Empty and all-zero credential values are
non-production placeholders.

Before hardware execution:

- Generate independent device credentials.
- Configure matching authorized device identities.
- Configure the local experimental network.
- Keep deployment credentials and runtime state private.
- Use an isolated or appropriately protected network.

Do not commit populated deployment configurations,
private keys, provisioning databases or sensitive
runtime state.

The framework is a research implementation.
The empirical experiments and publication checks
do not constitute a production-security certification.

Full independent reproduction, exact correspondence
with every historical firmware binary and deterministic
regeneration of all excluded sequence artifacts have
not been established.


## License and third-party attribution

The original software contributions are licensed
under the Apache License, Version 2.0.

See [LICENSE](LICENSE), [NOTICE](NOTICE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
for license scope and applicable third-party notices.

Third-party components retain their upstream terms.

## Software citation

If you use this research software, please cite:

    Biswas, D.
    Energy-Aware IoT Cryptographic Framework.
    Version 1.0.0. Research software.
    GitHub repository:
    https://github.com/debajyotibiswas0-cpu/Energy-Aware-IoT-Cryptographic-Framework

Machine-readable citation metadata is provided in
[CITATION.cff](CITATION.cff).

The software citation is distinct from the citation
of the associated research manuscript.

<!-- REVISED_VALIDATION_BEGIN -->
## Validation evidence

The framework includes:

- Six selected Tamarin models with 58 verified symbolic lemma instances.
- 444 passed Python regression tests.
- 480 applicable NIST HMAC-DRBG test vectors passed.
- 918 independent HKDF implementation comparisons.
- 3,300 simulation trials across 110 experimental configurations.
- 48,150 statistical numerical comparisons.
- 1,800 seconds of controlled hardware communication experiments.
- 12,000 successful hardware computation benchmark executions.
- 38 validated fresh hardware sessions.

Formal verification artifacts are available under
`formal_verification/validation/`.

Simulation energy expenditure represents normalized model-based
costs, not directly measured physical energy. The controlled
hardware experiments use configured energy inputs rather than
validated physical energy measurements.

Formal guarantees remain conditional on the symbolic models
and their assumptions.
<!-- REVISED_VALIDATION_END -->

<!-- FINAL_REVISION_NOTE_BEGIN -->
Historical experimental results retain their original implementation and configuration provenance.

### Sustained energy-exhaustion evaluation

The supplementary sustained energy-exhaustion evaluation
comprises 60 simulation runs (30 paired trials), with
200 seconds per run and 10-second control intervals.

| Metric | Normal operation | Sustained attack |
|---|---:|---:|
| Recovery attempts per trial | 20 | 100 |
| Recovery failures per trial | 0 | 100 |
| Recovery-budget utilization | 20% | 100% |
| Cumulative authentication expenditure | 0.0002 | 0.0010 |
| Authentication drain per second | 1e-6 | 5e-6 |
| Mean total energy expenditure | 0.114746 | 0.011516 |
| Mean remaining energy | 88.5254% | 98.8484% |
| Mean acknowledged packets | 597.1667 | 0 |
| Unauthorized partial rekeys | 0 | 0 |

All 600 attack intervals reached the recovery-budget limit.
All 3,000 invalid synchronization envelopes were rejected,
with no unauthorized reconstruction or partial rekeying.

Energy expenditure represents normalized simulation costs,
not physical energy measurements. Lower expenditure under
attack does not indicate improved service efficiency,
because acknowledged communication was suppressed.

These 60 supplementary runs are distinct from the
3,300 primary statistical simulation trials.

- [Numerical results](energy-aware-iot-crypto/results/python_verification/sustained_energy_exhaustion/final_simulation_statistics.csv)
- [Validation summary](energy-aware-iot-crypto/results/python_verification/sustained_energy_exhaustion/final_validation_summary.json)
- [Vector figure](energy-aware-iot-crypto/results/python_verification/sustained_energy_exhaustion/sustained_energy_exhaustion.pdf)
- [High-resolution figure](energy-aware-iot-crypto/results/python_verification/sustained_energy_exhaustion/sustained_energy_exhaustion.png)
