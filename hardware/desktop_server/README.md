# Desktop Coordination Server

This directory contains the Python-based desktop
coordination server and supporting cryptographic
protocol implementations for the ESP32 research
framework.

## Server entry point

The primary executable module is `server.py`.

It contains asynchronous communication handling,
device registration, authenticated session processing,
runtime configuration and experimental coordination.

The implementation imports supporting modules from
the simulation and cryptographic Python package.

## Source components

| File | Source-level responsibility |
|---|---|
| `server.py` | Communication, session coordination and runtime control |
| `session_manager.py` | X25519 shared-secret and session derivation |
| `iv_a_session_server.py` | Authenticated session request processing |
| `iv_a_session_transcript.py` | Session transcript construction |
| `iv_a_transcript.py` | Registration transcript construction |
| `iv_b_state_generator.py` | HMAC-DRBG state generation |
| `secure_transport.py` | Authenticated data and acknowledgment protection |
| `iv_e_partial_rekey.py` | Partial rekey protocol processing |
| `recovery_observation.py` | Authenticated recovery observations |
| `devices.example.json` | Public provisioning template |

Recovery and rekey coordination are not necessarily
implemented in standalone modules bearing those names.
Relevant functionality is also present in `server.py`
and the protocol-specific modules.

## Runtime functionality

The server source contains functionality for:

- Device registration and session establishment.
- Epoch-dependent key derivation.
- Authenticated runtime configuration.
- Synchronization request processing.
- Recovery observations and checkpoint handling.
- Partial rekey transactions.
- Runtime freshness verification.
- Experimental UDP communication.
- Experimental packet-loss handling.
- Event logging and status reporting.

These descriptions identify source-level functionality
rather than independent validation of every execution path.

## Python environment

The reference Python version is 3.8.10.

Install the dependencies specified in the root
`requirements.txt` within a private working copy.

The server imports the `energy_aware_iot_crypto`
package from the accompanying Python implementation.

The package must be available in the Python import
environment before server execution.

## Device provisioning

The public `devices.example.json` file describes
four example device identities:

- DEVICE_01
- DEVICE_02
- DEVICE_03
- DEVICE_04

Each identity contains a `key_hex` field.

These are provisioning identities, not evidence of
four simultaneously operating physical devices.

Before deployment:

1. Prepare an independent private provisioning file.
2. Generate new device-specific credentials.
3. Configure matching credentials and identities
   in the corresponding ESP32 firmware.
4. Configure the authorized local network.
5. Initialize the required private runtime state.

Empty and all-zero credential values are
non-production placeholders.

Do not publish populated provisioning files,
device credentials or private runtime databases.

## Execution interface

The primary server module contains an executable
Python main guard.

The inspected implementation does not expose
an argparse-based command-line interface.

Server startup therefore requires reviewing its
actual configuration and runtime initialization
requirements before execution.

Do not assume that undocumented command-line
options are supported.

The server was not started during public
artifact preparation.

## Historical evidence

Archived server event records and experimental
manifests are retained under:

    ../results/controlled_experiments/

Selected deployment metadata in historical records
has been sanitized for publication.

New experiments must use separate output locations
and must not overwrite historical records.

See the root documentation for the reference
environment, experimental campaigns and
publication limitations:

- [Reproducibility information](../../REPRODUCIBILITY.md)
- [Artifact provenance](../../ARTIFACT_PROVENANCE.md)

<!-- FINAL_REVISION_NOTE_BEGIN -->
## Revised server implementation

The framework implementation incorporates updates to:

- Authenticated registration and session establishment.
- Master-key derivation and session transcript validation.
- Secure transport and session management.
- Runtime controller coordination.
- Authenticated partial-rekey processing.

Use independently generated deployment credentials and
private provisioning records. Configure the server and
ESP32 consistently before execution.

The revised controlled hardware validation summaries are
available under `../results/hardware_revalidation/`.

See `../../REPRODUCIBILITY.md` for validation scope
and experimental limitations.
<!-- FINAL_REVISION_NOTE_END -->
