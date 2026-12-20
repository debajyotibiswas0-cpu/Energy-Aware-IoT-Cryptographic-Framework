# ESP32 Firmware

This directory contains the ESP-IDF-based firmware
for the energy-aware IoT cryptographic framework.

The historical project identifier is
`esp32_four_device_firmware`.

This identifier refers to the original project
organization and does not establish simultaneous
experimental operation of four physical devices.

## Reference build environment

| Parameter | Reference value |
|---|---|
| ESP-IDF | v5.2 |
| Xtensa GCC | 13.2.0 |
| CMake | 3.16.3 |
| Target | ESP32 |
| CPU frequency | 160 MHz |
| Flash frequency | 40 MHz |
| Flash size | 2 MB |
| FreeRTOS tick frequency | 100 Hz |
| Console baud rate | 460800 |

These versions describe the historical reference
environment and are not current production-security
recommendations.

## Firmware organization

The application entry point is `app_main`
in `main/main.c`.

The project uses ESP-IDF CMake build declarations.

| Source files under `main/` | Responsibility |
|---|---|
| `main.c` | Application orchestration and experimental tasks |
| `initialization.c` | Persistent initialization and session state |
| `iv_a_x25519.c` | X25519 operations |
| `iv_a_kdf.c` | Key derivation |
| `iv_a_registration.c` | Registration protection |
| `state_generator.c` | HMAC-based deterministic state generation |
| `state_derivation.c` | Operational secret derivation |
| `auxiliary_generator.c` | TinyMT-XORShift generation |
| `conditioning.c` | State conditioning |
| `whitening.c` | AES-CTR whitening |
| `key_manager.c` | Epoch-dependent key management |
| `operational_state.c` | Operational state evolution |
| `secure_transport.c` | Authenticated packet protection |
| `data_plane.c` | Application data-plane management |
| `ack_manager.c` | Acknowledgment protection |
| `retransmission.c` | Retransmission management |
| `sync_protocol.c` | Synchronization protocol |
| `freshness_protocol.c` | Freshness verification |
| `recovery.c` | Recovery control |
| `recovery_candidate.c` | Candidate reconstruction and rollback |
| `recovery_observation.c` | Recovery observation protocol |
| `rekey.c` | Partial rekey state and derivation |
| `rekey_protocol.c` | Partial rekey protocol |
| `rekey_transaction.c` | Partial rekey transactions |
| `runtime_config.c` | Runtime configuration parsing |
| `energy_monitor.c` | INA219 measurement interface |
| `energy_batch.c` | Experimental measurement windows |
| `energy_batch_telemetry.c` | Measurement telemetry |

The source inventory includes experimental support
modules whose inclusion and execution depend on
the selected build configuration.

Source-level presence does not establish that
every module is linked, enabled or experimentally
validated in every firmware configuration.

## Firmware configuration

The configuration interface is defined in
`main/Kconfig.projbuild`.

Relevant configuration categories include:

- Operational and experimental execution modes.
- Wi-Fi and desktop server configuration.
- Device and coordinator identities.
- Device-specific credentials.
- Controlled energy inputs.
- Experimental UDP communication.
- Payload size and offered application load.
- Experimental packet-loss parameters.
- Recovery-related experiments.
- Computation-only evaluation.

The public `sdkconfig.public` and configuration
defaults are sanitized research references.

The active `sdkconfig` file is excluded from Git.
In an independent private working copy, initialize
the local configuration using:

    cp sdkconfig.public sdkconfig

Review and replace deployment placeholders before
building or running the firmware.

Empty and all-zero credential values are
non-production placeholders.

Configure independent credentials and matching
server provisioning in a private working copy
before compilation or deployment.

## Reference build procedure

After activating a compatible ESP-IDF environment,
navigate to the firmware directory in a private
working copy.

Review the target, existing configuration and
experimental mode before building.

Standard ESP-IDF configuration and build commands are:

    idf.py menuconfig
    idf.py build

These commands describe the reference build workflow.
A fresh build was not performed during public
artifact preparation.

Before flashing, independently verify the connected
device, serial interface, flash configuration and
selected experimental mode.

Do not flash the sanitized configuration directly
as a production or operational deployment.

## Experimental measurement

The firmware includes operation-level measurement,
batch execution and telemetry functionality.

The configuration interface exposes operational
execution and IV-A through IV-F experimental modes,
including an IV-F computation-only option.

The existence of these modes does not establish
successful completion of every experimental campaign.

The standalone INA219 diagnostic and controlled
operational experiments represent different
measurement contexts.

Integrated physical-energy measurement was not
established for the controlled operational campaigns.

## Historical firmware provenance

Original firmware binaries are excluded from
the public distribution.

Available historical build logs, configuration
records and checksum manifests are retained.

Three historical firmware references corresponding
to HIGH, MEDIUM and LOW remain unresolved.

A new firmware build must not be represented as
byte-identical to a historical experimental binary
without independent verification.

No firmware was rebuilt or flashed during public
artifact preparation.

See:

- [Hardware overview](../README.md)
- [Desktop server documentation](../desktop_server/README.md)
- [Reproducibility information](../../REPRODUCIBILITY.md)
- [Artifact provenance](../../ARTIFACT_PROVENANCE.md)

<!-- FINAL_REVISION_NOTE_BEGIN -->
## Revised firmware implementation

The revised firmware incorporates updates to:

- Cryptographic key derivation and key management.
- Auxiliary-generator processing.
- Authenticated session transcript processing.
- Secure data and acknowledgment processing.
- Runtime configuration and operational state.
- Synchronization recovery and authenticated partial rekeying.

The public configuration uses a documentation-only server
address, generic hostname and sanitized credential placeholders.

Configure a valid local server address and independently
generated credentials in a private working configuration.

The revised controlled hardware experiments use configured
energy inputs. These inputs are not measured physical energy.

Historical firmware snapshots and experimental results
remain associated with their original configurations.

See `../README.md` and `../../REPRODUCIBILITY.md`
for the revised validation scope.
<!-- FINAL_REVISION_NOTE_END -->
