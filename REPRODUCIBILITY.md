# Experimental Reproducibility

## 1. Reference environment

- Operating system: Ubuntu Linux, x86_64.
- Python: 3.8.10.
- CMake: 3.16.3.
- ESP-IDF: v5.2.
- ESP-IDF commit:
  11eaf41b37267ad7709c0899c284e3683d2f0b5e
- Xtensa GCC: 13.2.0.
- Espressif toolchain: esp-13.2.0_20230928.
- ESP32 CPU frequency: 160 MHz.
- FreeRTOS tick frequency: 100 Hz.
- Firmware console baud rate: 460800.

## 2. Simulation experimental campaigns

The final performance evaluation comprises
110 configurations and 3300 Monte Carlo trials,
with 30 trials per configuration.

| Campaign | Configurations | Trials |
|---|---:|---:|
| Offered load | 10 | 300 |
| Payload size | 7 | 210 |
| Runtime energy | 1 | 30 |
| Joint packet and ACK loss | 49 | 1470 |
| Controlled recovery | 30 | 900 |
| Initial energy | 10 | 300 |
| Energy-cost sensitivity | 3 | 90 |

Final campaign directories under
energy-aware-iot-crypto/results/monte_carlo:

- offered_load_sensitivity/run_20261202T123157_090304Z
- payload_sensitivity/run_20261202T153748_481611Z
- runtime_energy/run_20261202T115711_422379Z
- loss_sensitivity/run_20261203T044000_951644Z
- recovery_energy/run_20261204T043634_317529Z
- initial_energy_sensitivity/run_20261204T045746_963789Z
- energy_cost_sensitivity/run_20261204T074010_375946Z

The corresponding execution scripts are retained in scripts/.
Campaign metadata records experimental parameters,
trial configuration and available source fingerprints.

Use new output directories for future executions.
Do not overwrite archived experimental evidence.

## 3. Security and randomness experiments

Security-game evaluation:

    results/security_games/run_20261202T060236Z

The campaign contains nine experimental series
with 300 trials per series.

These are empirical security-related evaluations,
not formal proofs of cryptographic security.

Statistical randomness evaluation:

    results/nist_sp800_22/hmac_drbg_full_300
    results/nist_sp800_22/hybrid_full_300
    results/nist_sp800_22/consolidated_randomness
    results/nist_sp800_22/entropy_autocorrelation

The historical NIST STS 2.1.2 source archive
is not included in the public distribution.
Its original relative location was:

    tools/nist_sts/sts-2_1_2.zip

Obtain NIST STS separately from the official
NIST statistical testing software distribution:

https://csrc.nist.gov/projects/random-bit-generation/documentation-and-software

The sequence-generation implementations,
sequence manifests, statistical reports and
consolidated results are retained.

The three sequence manifests describe 900
original sequences: 300 HMAC-DRBG sequences,
300 hybrid sequences with whitening and 300
hybrid sequences without whitening.

All original binary sequence hashes and their
corresponding ASCII bit representations were
verified during artifact preparation.

The generated individual binary and ASCII
sequence files and large combined bitstreams
are excluded from the public distribution.

Manifest paths are relative to their respective
manifest directories and describe the expected
artifact layout after regeneration.

The retained generation implementations are:

    energy-aware-iot-crypto/src/energy_aware_iot_crypto/experiments/nist_sequence_export.py
    energy-aware-iot-crypto/src/energy_aware_iot_crypto/experiments/nist_hybrid_sequence_export.py

Deterministic regeneration of all original
sequences from the sanitized public distribution
has not been independently established.

See ARTIFACT_PROVENANCE.md for the original
sequence verification and exclusion details.

## 4. ESP32 firmware

Firmware source:

    hardware/esp32_firmware

Standalone measurement diagnostic:

    hardware/ina219_diagnostic

For a future source build, activate the reference
ESP-IDF environment and enter the firmware directory:

    source ~/esp/esp-idf/export.sh
    cd hardware/esp32_firmware
    idf.py build

Use the appropriate sanitized configuration
as a reference for a future source build.

Before compilation or flashing, configure
independent device credentials, authorized
device identities and the local network in a
private working copy outside the public repository.

Empty and all-zero credential values are
non-production placeholders.

Available historical build metadata and checksum
records are retained with the public experimental
artifacts where available. The historical
preserved_build_artifacts directory is not included
in the public distribution.

Original firmware binaries are excluded from
the public distribution. Three historical
firmware references, corresponding to HIGH,
MEDIUM and LOW, remain unresolved.

A fresh firmware build must not be represented
as byte-identical to a historical experimental
binary without independent verification.

## 5. Desktop server

The desktop server implementation is located in:

    hardware/desktop_server

The server shares cryptographic implementation
components with the simulation source tree.

Configure the server and firmware with matching
authorized device identities and provisioning
credentials before any future hardware execution.

Do not reuse private experimental credentials
in publicly distributed packages.

Original provisioning databases and private
runtime state are excluded from this distribution.

Generate new credentials and initialize matching
authorized device identities before future
hardware experiments. Keep all populated
deployment configurations and runtime state
outside the public repository.

## 6. Hardware experimental evidence

Archived campaigns are retained under:

    hardware/results/controlled_experiments

The retained campaigns are:

- HIGH_COMPLETE_20261206_174131
- MEDIUM_COMPLETE_20261206_180215
- LOW_COMPLETE_20261206_181835
- DYNAMIC_COMPLETE_20261206_185109
- IV_F_COMPUTATION_20261206_194749
- LOW_RECOVERY_20261206_200500

The fixed operating-mode experiments use
controlled normalized residual-energy inputs.

The dynamic experiment uses normalized energy
inputs of 0.9, 0.5 and 0.2 for successive
300-second stages.

The operational experiments used one active
physical ESP32 device. Multiple provisioned
device identities do not establish simultaneous
multi-device hardware execution.

The controlled energy inputs are not physical
energy measurements.

## 7. Hardware analysis

Analysis source is located in:

    hardware/experiments

Principal analysis files:

- energy_analysis.py
- controlled_performance_analysis.py
- run_controlled_analysis.py

The controlled analysis includes latency,
controller correspondence, packet delivery,
throughput, key execution, whitening,
recovery observations and heap telemetry.

The final application-metric integration was
implemented but has not undergone subsequent
execution or validation.

Its presence in the source tree must not be
interpreted as experimentally validated
application-level performance evidence.

For future IV-F computation-only analysis:

    cd hardware/experiments

    python3 energy_analysis.py       --log ../results/controlled_experiments/IV_F_COMPUTATION_20261206_194749/esp32_firmware.log       --output ../results/new_iv_f_analysis

Use a new output directory.

The IV-F computation fixture comprises four
campaigns of 30 batches and 100 executions
per batch, totaling 12000 executions.

These measurements represent computation-only
fixtures, not complete network recovery latency
or physical energy consumption.

## 8. INA219 diagnostic

The standalone INA219 diagnostic implementation
and historical results are retained.

Reference hardware configuration:

- I2C address: 0x40.
- SDA: GPIO25.
- SCL: GPIO26.
- I2C frequency: 50 kHz.
- Shunt resistance: 0.1 ohm.

Standalone diagnostic measurements must not
be interpreted as integrated cryptographic
operation energy measurements.

## 9. Historical provenance

Accepted simulation snapshots and selected
historical experimental result archives are
retained in the public distribution.

Original private records, historical backups,
generated build directories, duplicate
installations and superseded campaigns are
maintained outside the public repository.

Selected configuration files and historical
logs have undergone metadata sanitization.
Experimental numerical results have not been
intentionally altered during public packaging.

Historical checksum manifests are preserved
as records of original experimental artifacts.

Across the original-artifact verification
stages, 757 of 760 historical checksum entries
were verified. Three historical firmware
references remain unresolved.

Historical checksums are not expected to
validate every sanitized or excluded public
artifact.

See ARTIFACT_PROVENANCE.md for the distinction
between original experimental provenance and
public-distribution integrity.

## 10. Reproducibility limitations

The final package is prepared for reproducibility,
but full independent reproduction has not been
established.

Known limitations:

- Final application-analysis integration is untested.
- Exact source-to-binary correspondence for every
  historical firmware campaign is not established.
- Historical HIGH, MEDIUM and LOW firmware binaries
  were not recovered during the inventory.
- Complete automated regeneration of every
  publication figure and table is not established.
- The Python dependency list is not a complete
  transitive dependency lockfile.
- Integrated physical-energy measurement was not
  established for the controlled operational campaigns.
- Deterministic regeneration of the excluded NIST
  sequence artifacts has not been independently tested.
- Original firmware binaries and private provisioning
  databases are excluded from the public distribution.
- The public metadata audit was targeted and
  pattern-based, not a formal security certification.

No additional tests, experimental executions,
firmware builds or flashing operations were
performed during final packaging.

## 11. Public distribution integrity

From the repository root, verify the public
file inventory:

    sha256sum -c PUBLIC_SHA256SUMS.txt

This inventory describes the sanitized public
distribution and excludes the checksum file itself.

Historical checksum manifests describe original
experimental artifacts and serve a separate
provenance purpose.

Future experiments must use new output directories
and must not overwrite archived evidence.

See [ARTIFACT_PROVENANCE.md](ARTIFACT_PROVENANCE.md)
for artifact exclusions, historical verification
coverage and regeneration limitations.

The historical reference software versions are
retained for research reproducibility and are not
current production-security recommendations.

<!-- REVISED_VALIDATION_BEGIN -->
## Validation and reproducibility scope

The revised public repository includes six selected formal models,
their associated proof evidence, an additional persistent-counter
concurrency regression test, and consolidated simulation and
controlled hardware validation summaries.

### Formal verification

| Model | Verified lemma instances |
|---|---:|
| Authenticated handshake | 23 |
| Bootstrap storage | 8 |
| HKDF key separation | 12 |
| Authenticated synchronization | 6 |
| Authenticated partial rekey | 8 |
| Independent partial-rekey authentication | 1 |
| Total | 58 |

The HKDF audit includes twelve individual proof logs.
The symbolic results do not independently establish complete
implementation security.

### Revised simulation evidence

The primary statistical evaluation comprises 3,300 trials,
5,190 summary records and 48,150 numerical comparisons.
Simulation energy quantities are normalized costs.

### Revised hardware evidence

The controlled hardware evaluation comprises 1,800 seconds
of communication experiments, 12,000 successful computation
benchmark executions and 38 validated fresh sessions.

Physical energy consumption was not validated in these controlled
experiments. Independent hardware replications were not established.
Heap measurements represent sampled utilization.

The consolidated summaries document accepted validation outcomes.
They do not constitute the complete underlying experimental archives.

Historical results remain associated with their original
experimental configurations and must not be attributed
automatically to the framework implementation.
<!-- REVISED_VALIDATION_END -->

### Sustained energy-exhaustion evaluation

The supplementary evaluation contains 30 paired trials
(60 simulation runs), 12,000 stepwise records and
1,200 control-interval records. Statistical summaries
use sample standard deviations and 95% Student-t
confidence intervals across 30 trials per scenario.

The consolidated numerical evidence, analytical bounds,
and manuscript figures are available under
`energy-aware-iot-crypto/results/python_verification/sustained_energy_exhaustion/`.

The experiment evaluates controlled invalid synchronization
authentication for a single simulated device per run.
The analytical bounds concern modeled computational
expenditure, not total physical energy consumption.
