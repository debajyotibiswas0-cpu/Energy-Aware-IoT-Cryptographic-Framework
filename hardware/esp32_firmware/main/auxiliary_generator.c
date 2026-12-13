/*
Third-party algorithm attribution:
TinyMT32: Mutsuo Saito and Makoto Matsumoto.
Reference: https://github.com/MersenneTwister-Lab/TinyMT
Additional reference: RFC 8682.
Exact historical source provenance is uncertain.
The following upstream notices are retained as a precaution.

Copyright (c) 2011, 2013 Mutsuo Saito, Makoto Matsumoto,
Hiroshima University and The University of Tokyo.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials provided
      with the distribution.
    * Neither the name of the Hiroshima University nor the names of
      its contributors may be used to endorse or promote products
      derived from this software without specific prior written
      permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Copyright (c) 2020 IETF Trust and the persons
identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms,
with or without modification, are permitted provided
that the following conditions are met:

1. Redistributions of source code must retain the
   above copyright notice, this list of conditions
   and the following disclaimer.

2. Redistributions in binary form must reproduce the
   above copyright notice, this list of conditions
   and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of Internet Society, IETF or
   IETF Trust, nor the names of specific contributors,
   may be used to endorse or promote products derived
   from this software without specific prior written
   permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS
AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
*/

#include "auxiliary_generator.h"

#include <string.h>

#include "mbedtls/platform_util.h"

/* Standard TinyMT32 parameters. */
#define TINYMT32_MAT1  0x8f7011eeU
#define TINYMT32_MAT2  0xfc78ff1fU
#define TINYMT32_TMAT  0x3793fdffU

#define TINYMT32_MASK  0x7fffffffU

static uint32_t load_u32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t xorshift32(uint32_t *state)
{
    uint32_t x = *state;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;

    *state = x;
    return x;
}

static void tinymt32_next_state(uint32_t status[4])
{
    uint32_t x;
    uint32_t y;

    status[0] &= TINYMT32_MASK;

    x = status[0] ^ status[1] ^ status[2];
    x ^= x << 1;

    y = status[3];
    y ^= (y >> 1) ^ x;

    status[0] = status[1];
    status[1] = status[2];
    status[2] = x ^ (y << 10);
    status[3] = y;

    if ((y & 1U) != 0U) {
        status[1] ^= TINYMT32_MAT1;
        status[2] ^= TINYMT32_MAT2;
    }
}

static uint32_t tinymt32_temper(const uint32_t status[4])
{
    uint32_t t0 = status[3];
    uint32_t t1 = status[0] + (status[2] >> 8);

    t0 ^= t1;

    if ((t1 & 1U) != 0U) {
        t0 ^= TINYMT32_TMAT;
    }

    return t0;
}

static void tinymt32_period_certification(uint32_t status[4])
{
    if ((status[0] & TINYMT32_MASK) == 0U &&
        status[1] == 0U &&
        status[2] == 0U &&
        status[3] == 0U) {
        status[0] = 'T';
        status[1] = 'I';
        status[2] = 'N';
        status[3] = 'Y';
    }
}

static void tinymt32_init(iv_a_auxiliary_t *ctx)
{
    for (unsigned int i = 0; i < 8; ++i) {
        tinymt32_next_state(ctx->status);
    }

    tinymt32_period_certification(ctx->status);
}

int iv_a_auxiliary_init(
    iv_a_auxiliary_t *ctx,
    const uint8_t seed[32])
{
    if (ctx == NULL || seed == NULL) {
        return -1;
    }

    mbedtls_platform_zeroize(ctx, sizeof(*ctx));

    ctx->status[0] = load_u32_le(seed);
    ctx->status[1] = load_u32_le(seed + 4);
    ctx->status[2] = load_u32_le(seed + 8);
    ctx->status[3] = load_u32_le(seed + 12);

    ctx->xorshift_state =
        load_u32_le(seed + 16) ^
        load_u32_le(seed + 20) ^
        load_u32_le(seed + 24) ^
        load_u32_le(seed + 28);

    if (ctx->xorshift_state == 0U) {
        ctx->xorshift_state = 0x6d2b79f5U;
    }

    tinymt32_init(ctx);

    ctx->epoch = 0;
    ctx->initialized = true;

    return 0;
}

int iv_a_auxiliary_generate(
    iv_a_auxiliary_t *ctx,
    uint8_t *output,
    size_t output_len)
{
    if (ctx == NULL || !ctx->initialized ||
        output == NULL || output_len == 0 ||
        output_len > 1024 ||
        ctx->epoch == UINT64_MAX) {
        return -1;
    }

    size_t offset = 0;

    while (offset < output_len) {
        tinymt32_next_state(ctx->status);

        uint32_t tiny = tinymt32_temper(ctx->status);
        uint32_t mixed = xorshift32(&ctx->xorshift_state);

        uint32_t value = tiny ^ mixed;

        for (unsigned int i = 0; i < 4 && offset < output_len; ++i) {
            output[offset++] = (uint8_t)(value & 0xffU);
            value >>= 8;
        }
    }

    ctx->epoch++;
    return 0;
}

void iv_a_auxiliary_clear(iv_a_auxiliary_t *ctx)
{
    if (ctx == NULL) {
        return;
    }

    mbedtls_platform_zeroize(ctx, sizeof(*ctx));
}
