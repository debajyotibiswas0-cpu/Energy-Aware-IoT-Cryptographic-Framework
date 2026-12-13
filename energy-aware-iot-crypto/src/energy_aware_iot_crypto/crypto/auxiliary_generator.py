# Third-party algorithm attribution:
# TinyMT32: Mutsuo Saito and Makoto Matsumoto.
# Reference: https://github.com/MersenneTwister-Lab/TinyMT
# Additional reference: RFC 8682.
# Exact historical source provenance is uncertain.
# The following upstream notices are retained as a precaution.
#
# Copyright (c) 2011, 2013 Mutsuo Saito, Makoto Matsumoto,
# Hiroshima University and The University of Tokyo.
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are
# met:
#
#     * Redistributions of source code must retain the above copyright
#       notice, this list of conditions and the following disclaimer.
#     * Redistributions in binary form must reproduce the above
#       copyright notice, this list of conditions and the following
#       disclaimer in the documentation and/or other materials provided
#       with the distribution.
#     * Neither the name of the Hiroshima University nor the names of
#       its contributors may be used to endorse or promote products
#       derived from this software without specific prior written
#       permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
# A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
# OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
# LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
# THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
#
# Copyright (c) 2020 IETF Trust and the persons
# identified as authors of the code. All rights reserved.
#
# Redistribution and use in source and binary forms,
# with or without modification, are permitted provided
# that the following conditions are met:
#
# 1. Redistributions of source code must retain the
#    above copyright notice, this list of conditions
#    and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the
#    above copyright notice, this list of conditions
#    and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# 3. Neither the name of Internet Society, IETF or
#    IETF Trust, nor the names of specific contributors,
#    may be used to endorse or promote products derived
#    from this software without specific prior written
#    permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS
# AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
# WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
# PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
# ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
# TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
# IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
# NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""TinyMT32-XorShift32 auxiliary generator.

The generator implements the TinyMT32 transition/output operations using
the parameter constants specified in the paper, together with XorShift32
shifts (13, 17, 5). Each auxiliary word is the XOR of their outputs.

The HKDF-derived auxiliary seed is mapped as follows: the first 16
bytes initialize the four TinyMT32 words in little-endian order; the
remaining 16 bytes are interpreted as four little-endian words and XORed
to initialize XorShift32. Eight TinyMT32 warm-up transitions and period
certification are then performed. This mapping is shared with the ESP32
implementation.

This auxiliary generator is not a CSPRNG and is never used as the sole
source of cryptographic key entropy.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple


_WORD_MASK = 0xFFFFFFFF
_TINYMT_MASK = 0x7FFFFFFF
_STATE_VERSION = 3

_TINYMT_MAT1 = 0x8F7011EE
_TINYMT_MAT2 = 0xFC78FF1F
_TINYMT_TMAT = 0x3793FDFF


def _expand_seed(seed: bytes) -> Tuple[Tuple[int, int, int, int], int]:
    """Map the 32-byte HKDF auxiliary seed exactly as the ESP32 does."""
    if not isinstance(seed, bytes) or len(seed) != 32:
        raise ValueError("seed must contain exactly 32 bytes")

    tiny_state = tuple(
        int.from_bytes(seed[index:index + 4], "little")
        for index in range(0, 16, 4)
    )

    xorshift_state = (
        int.from_bytes(seed[16:20], "little")
        ^ int.from_bytes(seed[20:24], "little")
        ^ int.from_bytes(seed[24:28], "little")
        ^ int.from_bytes(seed[28:32], "little")
    )

    if xorshift_state == 0:
        xorshift_state = 0x6D2B79F5

    return tiny_state, xorshift_state


@dataclass(frozen=True)
class AuxiliaryState:
    """Serializable state for both auxiliary-generator components."""

    version: int
    tinymt_state: Tuple[int, int, int, int]
    xorshift_state: int
    generated_bytes: int


class TinyMTXorShift:
    """TinyMT32-XorShift32 hybrid auxiliary generator."""

    def __init__(self, seed: bytes) -> None:
        tiny_state, xorshift_state = _expand_seed(seed)
        self._tinymt_state = list(tiny_state)
        self._xorshift_state = xorshift_state
        self._generated_bytes = 0

        # Match ESP32: eight TinyMT transitions, then period certification.
        for _ in range(8):
            self._next_tinymt_word()

        if (
            (self._tinymt_state[0] & _TINYMT_MASK) == 0
            and self._tinymt_state[1] == 0
            and self._tinymt_state[2] == 0
            and self._tinymt_state[3] == 0
        ):
            self._tinymt_state[:] = (
                ord("T"), ord("I"), ord("N"), ord("Y")
            )

    def _next_tinymt_word(self) -> int:
        """Advance TinyMT32 and return its tempered 32-bit output."""
        status = self._tinymt_state

        x = (
            (status[0] & _TINYMT_MASK)
            ^ status[1]
            ^ status[2]
        )
        x ^= (x << 1) & _WORD_MASK

        y = status[3]
        y ^= (y >> 1) ^ x

        status[0] = status[1]
        status[1] = status[2]
        status[2] = (x ^ ((y << 10) & _WORD_MASK)) & _WORD_MASK
        status[3] = y & _WORD_MASK

        if y & 1:
            status[1] ^= _TINYMT_MAT1
            status[2] ^= _TINYMT_MAT2

        t0 = status[3]
        t1 = (status[0] + (status[2] >> 8)) & _WORD_MASK
        t0 ^= t1

        if t1 & 1:
            t0 ^= _TINYMT_TMAT

        return t0 & _WORD_MASK

    def _next_xorshift_word(self) -> int:
        """Advance XorShift32 with shifts (13, 17, 5)."""
        value = self._xorshift_state
        value ^= (value << 13) & _WORD_MASK
        value ^= value >> 17
        value ^= (value << 5) & _WORD_MASK
        self._xorshift_state = value & _WORD_MASK
        return self._xorshift_state

    def _next_word(self) -> int:
        """Advance both generators and XOR their 32-bit outputs."""
        tiny_output = self._next_tinymt_word()
        xorshift_output = self._next_xorshift_word()
        return (tiny_output ^ xorshift_output) & _WORD_MASK

    def generate(self, num_bytes: int) -> bytes:
        """Return exactly num_bytes deterministic auxiliary bytes."""
        if not isinstance(num_bytes, int) or isinstance(num_bytes, bool):
            raise TypeError("num_bytes must be an integer")
        if not 0 <= num_bytes <= (1 << 16):
            raise ValueError("num_bytes must be between 0 and 65536")

        output = bytearray()
        while len(output) < num_bytes:
            output.extend(self._next_word().to_bytes(4, "little"))

        self._generated_bytes += num_bytes
        return bytes(output[:num_bytes])

    def export_state(self) -> AuxiliaryState:
        """Export both generator states for authenticated checkpointing."""
        return AuxiliaryState(
            version=_STATE_VERSION,
            tinymt_state=tuple(self._tinymt_state),
            xorshift_state=self._xorshift_state,
            generated_bytes=self._generated_bytes,
        )

    def import_state(self, state: AuxiliaryState) -> None:
        """Restore both generator states from an authenticated checkpoint."""
        if not isinstance(state, AuxiliaryState):
            raise TypeError("state must be an AuxiliaryState")

        if state.version != _STATE_VERSION:
            raise ValueError("unsupported auxiliary-state version")

        if (
            not isinstance(state.tinymt_state, tuple)
            or len(state.tinymt_state) != 4
            or any(
                not isinstance(word, int)
                or isinstance(word, bool)
                or not 0 <= word <= _WORD_MASK
                for word in state.tinymt_state
            )
        ):
            raise ValueError("invalid TinyMT32 checkpoint words")

        if (
            (state.tinymt_state[0] & _TINYMT_MASK) == 0
            and state.tinymt_state[1] == 0
            and state.tinymt_state[2] == 0
            and state.tinymt_state[3] == 0
        ):
            raise ValueError("all-zero TinyMT32 state is invalid")

        if (
            not isinstance(state.xorshift_state, int)
            or isinstance(state.xorshift_state, bool)
            or not 1 <= state.xorshift_state <= _WORD_MASK
        ):
            raise ValueError("invalid XorShift32 checkpoint word")

        if (
            not isinstance(state.generated_bytes, int)
            or isinstance(state.generated_bytes, bool)
            or not 0 <= state.generated_bytes <= (1 << 64) - 1
        ):
            raise ValueError("invalid generated-byte counter")

        self._tinymt_state = list(state.tinymt_state)
        self._xorshift_state = state.xorshift_state
        self._generated_bytes = state.generated_bytes
