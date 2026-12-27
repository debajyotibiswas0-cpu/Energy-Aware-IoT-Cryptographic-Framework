# Third-Party Notices

## License scope

The original software contributions of the
Energy-Aware IoT Cryptographic Framework are licensed
under Apache License 2.0.

Third-party material retains its applicable upstream
copyright and licensing terms. The root LICENSE
does not supersede these terms.

No additional license grant is inferred for research
manuscripts, figures, datasets or experimental records
merely from their inclusion in this repository.

## TinyMT32

The auxiliary generator uses TinyMT32 transition,
tempering and period-certification operations.

Relevant implementation files are:

- `energy-aware-iot-crypto/src/energy_aware_iot_crypto/crypto/auxiliary_generator.py`
- `hardware/esp32_firmware/main/auxiliary_generator.c`

TinyMT was developed by Mutsuo Saito and
Makoto Matsumoto.

The exact historical source provenance of these
routines could not be established. Accordingly,
the original upstream BSD license and the applicable
RFC code-component notice are retained conservatively.

This attribution does not establish that either
implementation was copied from a particular upstream
revision.

References:

- https://github.com/MersenneTwister-Lab/TinyMT
- https://www.rfc-editor.org/rfc/rfc8682.html

License references:

- [TinyMT upstream license](LICENSES/TinyMT-BSD-3-Clause.txt)
- [RFC 8682 code license](LICENSES/RFC8682-Code-License.txt)

The framework-specific seed mapping and hybrid
integration differ from the standalone TinyMT32
reference implementation.

TinyMT32 is not a cryptographically secure
pseudorandom number generator.

## XORShift32

The auxiliary generator also uses XORShift32
operations with shift parameters 13, 17 and 5.

Algorithm reference:

George Marsaglia, "Xorshift RNGs",
Journal of Statistical Software, 8(14), 2003.

https://doi.org/10.18637/jss.v008.i14

This reference acknowledges the published algorithm
without asserting a particular source-code origin.

## External Python dependencies

The reference environment declares:

| Dependency | Reference version |
|---|---|
| cryptography | 36.0.2 |
| NumPy | 1.24.4 |
| SciPy | 1.10.1 |
| Matplotlib | 3.7.5 |
| PyYAML | 5.3.1 |
| pytest | 8.3.5 |

These packages are external dependencies rather than
original framework contributions.

Their applicable licenses and notices must be
obtained from their respective distributions.

## ESP-IDF and Mbed TLS

The ESP32 implementation uses ESP-IDF and
its supplied cryptographic dependencies, including
Mbed TLS.

These external components retain their respective
upstream licensing terms.

- https://github.com/espressif/esp-idf
- https://github.com/Mbed-TLS/mbedtls

## NIST Statistical Test Suite

NIST SP 800-22 Statistical Test Suite was used as
an external statistical evaluation tool.

The public repository retains historical execution
logs, statistical reports and associated manifests.

No bundled NIST STS software archive was identified
during the publication inventory inspection.

Reference:

https://csrc.nist.gov/projects/random-bit-generation/documentation-and-software

## Provenance limitations

The publication inspection examined source-level
license indicators, dependency declarations and
bundled archive filenames.

It was not an exhaustive source-origin investigation
or an independent legal ownership determination.

The software author has confirmed authority to
license the original framework contributions,
subject to applicable third-party rights.

Additional attribution or license corrections
should be incorporated if more precise upstream
provenance becomes available.

## RFC code-license clarification

The applicable IETF Trust code license is the Revised BSD (3-Clause) license. The IETF Trust corrected its earlier license naming in 2021.

Reference: https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/

Upstream notices have also been inserted as comments in the two auxiliary generator source files. Exact source provenance remains uncertain.
