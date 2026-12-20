# Hardware Implementation

This directory contains the ESP32-based research
implementation, desktop coordination server,
experimental analysis utilities and archived
hardware experimental evidence associated with
the energy-aware IoT cryptographic framework.

## Hardware architecture

The implementation comprises:

- An ESP32-based IoT device executing cryptographic
  state management and authenticated communication.
- A Python-based desktop coordination server.
- Wi-Fi communication between the device and server.
- Experimental runtime configuration and
  energy-aware operating-mode adaptation.
- An INA219 measurement interface and standalone
  diagnostic firmware.

The server supports multiple provisioned device
identities. The existence of four device identities
in the provisioning template does not establish
simultaneous execution on four physical ESP32 devices.

## Directory structure

| Directory | Description |
|---|---|
| `esp32_firmware/` | ESP32 firmware and supporting source |
| `desktop_server/` | Desktop coordination server |
| `experiments/` | Hardware experimental analysis |
| `ina219_diagnostic/` | Standalone INA219 diagnostic firmware |
| `results/` | Archived hardware experimental evidence |

## Cryptographic implementation

The hardware source contains components for:

- X25519 session establishment and HKDF-SHA256
  key derivation.
- HMAC-based deterministic state generation.
- TinyMT-XORShift auxiliary generation.
- AES-CTR whitening.
- Epoch-dependent operational key evolution.
- Authenticated data and acknowledgment protection.
- Retransmission and synchronization.
- Recovery candidate reconstruction and rollback.
- Authenticated partial rekeying.
- Runtime configuration and freshness verification.
- Experimental UDP communication.
- Operation-level measurement and telemetry.

Source-level implementation presence does not
independently establish complete protocol correctness
or experimental validation of every component.

## Reference hardware configuration

| Parameter | Main firmware |
|---|---|
| Target | ESP32 |
| CPU frequency | 160 MHz |
| Flash frequency | 40 MHz |
| Flash size | 2 MB |
| FreeRTOS tick frequency | 100 Hz |
| Console baud rate | 460800 |

The standalone INA219 diagnostic configuration
uses a console baud rate of 115200.

## Archived experimental campaigns

The following directories under
`results/controlled_experiments/` contain selected
historical experimental evidence.

| Campaign directory | Experimental scope |
|---|---|
| `HIGH_COMPLETE_20261206_174131` | Fixed HIGH operating mode |
| `MEDIUM_COMPLETE_20261206_180215` | Fixed MEDIUM operating mode |
| `LOW_COMPLETE_20261206_181835` | Fixed LOW operating mode |
| `DYNAMIC_COMPLETE_20261206_185109` | Controlled dynamic energy input |
| `IV_F_COMPUTATION_20261206_194749` | Computation-only evaluation |
| `LOW_RECOVERY_20261206_200500` | Recovery-related observations |

Additional historical diagnostic and intermediate
campaign records are retained where available.
Their presence does not establish successful
completion of every intermediate experiment.

## INA219 measurement interface

The reference diagnostic configuration uses:

| Parameter | Value |
|---|---|
| I2C address | 0x40 |
| SDA | GPIO25 |
| SCL | GPIO26 |
| I2C frequency | 50 kHz |
| Shunt resistance | 0.1 ohm |

Standalone INA219 diagnostic evidence must be
distinguished from integrated physical-energy
measurement of the complete operational framework.

Integrated physical-energy measurement was not
established for the controlled operational campaigns.

Controlled energy inputs, computation measurements
and measured physical energy must not be interpreted
as interchangeable quantities.

## Deployment and reproduction

Use an independent private working copy for
hardware deployment and experimentation.

Configure new device credentials, matching
authorized device identities and local network
parameters before building or running the system.

Original deployment credentials, private provisioning
databases and original firmware binaries are excluded
from the public distribution.

Do not overwrite archived experimental evidence
when conducting new experiments.

See:

- [Desktop server documentation](desktop_server/README.md)
- [ESP32 firmware documentation](esp32_firmware/README.md)
- [Reproducibility information](../REPRODUCIBILITY.md)
- [Artifact provenance](../ARTIFACT_PROVENANCE.md)

## Public configuration references

Sanitized configuration references are retained as:

- `esp32_firmware/sdkconfig.public`
- `ina219_diagnostic/sdkconfig.public`

The corresponding active `sdkconfig` files are
excluded from Git. In a private working copy,
copy the appropriate public reference to
`sdkconfig` and configure local deployment values.

<!-- REVISED_VALIDATION_BEGIN -->
## Revised controlled hardware validation

The revised hardware evaluation includes:

- Controlled HIGH, MEDIUM, LOW and dynamic operating modes.
- 1,800 seconds of controlled communication experiments.
- 12,000 successful computation benchmark executions.
- 27,000 reconstructed benchmark epochs.
- 38 validated fresh sessions.
- 19 reconstructed epochs in live bounded recovery.
- Three live partial-rekey invocations.

The controlled energy inputs are experimental configuration
values, not measurements of physical energy consumption.

Physical energy consumption remains outside the validated
scope of these controlled experiments.

Independent hardware replications were not established.
Reported processor-cycle measurements are nonexclusive,
and heap utilization is sampled.

The MEDIUM live-recovery firmware provenance is incomplete.

### Public configuration

Public firmware configurations use a documentation-only server
address, generic hostname and sanitized credential placeholders.

Users must supply their own network configuration and securely
provision their own cryptographic credentials before deployment.

Public placeholders must not be used as production credentials.
<!-- REVISED_VALIDATION_END -->
