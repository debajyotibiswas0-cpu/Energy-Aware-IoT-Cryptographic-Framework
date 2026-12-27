# Artifact Provenance

## Publication scope

This repository is a sanitized public distribution
of the Energy-Aware IoT Cryptographic Framework.

Original experimental records are retained privately.
Sensitive deployment information has been replaced
in selected public configuration files and logs.

## Historical checksums

Existing historical checksum manifests are retained
as provenance records. They describe original
experimental artifacts and are not expected to
validate every sanitized or excluded public file.

Across the original-artifact verification stages,
757 of 760 historical checksum entries were verified.

Three historical firmware references remain
unresolved: HIGH, MEDIUM, and LOW.

The corresponding historical firmware hashes are
preserved. No replacement binary is represented as
the original experimental firmware.

## Configuration sanitization

Seven original configuration files were verified
against their historical SHA256 checksums.

Six sdkconfig files contain sanitized device-key,
network, server, and Wi-Fi configuration values.

The historical Kconfig.projbuild copy contains
four expected default-value substitutions.

Original deployment credentials are not restored
to the public distribution.

Empty and all-zero credential values are
non-production placeholders.

Selected historical logs and structured event
records contain sanitized deployment metadata.
Personal home-directory prefixes and original
network identifiers have been replaced.

The numerical fields in the inspected structured
event records and non-path fields in the NIST
sequence manifests were preserved.

Synthetic network identifiers are publication
substitutions, not measurements of the original
experimental network.

## NIST randomness evaluation

The three sequence manifests contain 900 records:

- HMAC-DRBG: 300 sequences.
- Hybrid with whitening: 300 sequences.
- Hybrid without whitening: 300 sequences.

All 900 original binary sequence hashes were
verified. All 900 corresponding ASCII sequences
were verified against the binary representations
using MSB-first bit ordering.

The public manifests use paths relative to their
respective manifest directories.

These paths describe the expected artifact layout.
They do not imply that every generated sequence
file is included in the public repository.

Individual binary and ASCII sequence artifacts
occupy approximately 965.60 MiB in total.
Large combined bitstream files are also excluded
from ordinary Git storage.

The retained sequence generation implementations
are located at:

- [nist_sequence_export.py](energy-aware-iot-crypto/src/energy_aware_iot_crypto/experiments/nist_sequence_export.py)
- [nist_hybrid_sequence_export.py](energy-aware-iot-crypto/src/energy_aware_iot_crypto/experiments/nist_hybrid_sequence_export.py)

The archived statistical reports and consolidated
results describe the original evaluation.
No additional randomness experiments were
executed during public packaging.

Deterministic regeneration from the sanitized
public distribution must be independently tested
before claiming complete end-to-end reproducibility.

## Excluded artifacts

The following artifact categories are excluded
from the public distribution:

- Private provisioning databases and credentials.
- Original firmware binaries.
- Generated individual NIST sequence files.
- Large combined NIST bitstream files.
- Private backups and deployment runtime state.
- Generated firmware build directories.

The absence of an original binary limits
byte-for-byte verification of that firmware.

The public source and sanitized configurations
must not be represented as proven byte-identical
replacements for historical firmware binaries.

The retained standalone INA219 diagnostic log
was verified as byte-identical to its original
counterpart. Its original non-UTF-8 byte
representation has been preserved.

## Public-release integrity

PUBLIC_SHA256SUMS.txt describes the files in the
public staging distribution at checksum generation
time, excluding the checksum inventory itself.

Historical checksums and public-release checksums
serve different purposes and must not be confused.

Verify the public file inventory from the
repository root:

    sha256sum -c PUBLIC_SHA256SUMS.txt

The public checksum inventory must be regenerated
after subsequent publication-file modifications.

A successful checksum verification establishes
file correspondence with the recorded public
inventory. It does not establish experimental
correctness, cryptographic security or complete
independent reproducibility.

## Publication audit scope

The public preparation process included targeted
inspection of configuration assignments, personal
paths, network identifiers, credential-related
source expressions, publication figure metadata
and file integrity.

The inspected credential-related Python source
expressions were preserved without modification.

The metadata inspection was pattern-based and
does not constitute exhaustive secret detection,
formal source-code verification or production
security certification.

The publication figures and archived experimental
numerical results were not regenerated during
public preparation.

See [REPRODUCIBILITY.md](REPRODUCIBILITY.md)
for the reference environment, experimental
campaigns and known reproduction limitations.

## Public configuration filenames

The sanitized active configuration references were
renamed to `sdkconfig.public` for publication.
Their file contents were preserved byte-for-byte.
Active `sdkconfig` files remain excluded from Git
to reduce accidental deployment credential exposure.

Historical checksum manifests retain their original
filenames and recorded hashes. The public checksum
inventory records the actual distribution filenames.

Git attributes disable automatic content conversion
for the public research artifacts.

## Final publication attribution changes

The Python and ESP32 auxiliary generator files contain additional third-party licensing comments for public distribution. Their original source content is preserved after the added comments. Python AST equivalence was verified.

The public source hashes therefore differ from the original historical source hashes. Historical checksum records remain unchanged. No firmware rebuild or experiment rerun was performed to validate the comment-only changes.

<!-- REVISED_VALIDATION_BEGIN -->
## Revised artifact provenance and public sanitization

The revised public source incorporates the selected validated
implementation changes and formal verification artifacts.

Laboratory-specific network addresses, host identifiers,
personal filesystem paths and configuration credentials have
been sanitized in selected public copies.

The public checksum manifest describes the current public
artifact bytes, not the original private evidence archives.

Historical evidence containing sanitized metadata is a public
derivative of the original evidence. Original private archives
and their integrity manifests remain unchanged.

The revised experimental summaries are included without
publishing the complete private validation archives.

The privacy inspection is limited to the inspected artifacts
and detection rules; it does not constitute a comprehensive
security audit or removal of previously published information.
<!-- REVISED_VALIDATION_END -->

<!-- FINAL_REVISION_NOTE_BEGIN -->
### Historical source-equivalence statement

The previously reported auxiliary-generator source-equivalence
checks apply to the original public release.

The revised Python and ESP32 auxiliary-generator implementations
incorporate subsequent validated source changes. Consequently,
historical source-equivalence statements must not be interpreted
as byte-level equivalence between the original and revised releases.
<!-- FINAL_REVISION_NOTE_END -->

## Historical and Public Artifact Integrity

Historical checksum manifests are retained for experimental
provenance. Some original artifacts were sanitized or excluded
from the public distribution. Exact binary-level provenance
could not be verified for three historical fixed-mode firmware
experiments. The integrity of the current public artifacts can
be verified using `PUBLIC_SHA256SUMS.txt`.
