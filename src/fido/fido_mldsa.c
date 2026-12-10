/*
 * This file is part of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "picokeys.h"
#include "fido_mldsa.h"
#include "ctap.h"

#ifdef ENABLE_PQC

#include <stdlib.h>
#include <string.h>
#include "random.h"
#include "mbedtls/platform_util.h"
#include "mldsa_native_all.h"

// mldsa-native asks for randomness to make each signature hedged (FIPS 204, 3.4).
// Weak, so a platform that already provides randombytes() keeps its own.
int randombytes(uint8_t *out, size_t outlen);
__attribute__((weak)) int randombytes(uint8_t *out, size_t outlen) {
    random_fill_buffer(BYTE_ARRAY(out, outlen));
    return 0;
}

typedef struct {
    int alg;
    const char *label;
    size_t pk_len, sk_len, sig_len;
} mldsa_params_t;

static const mldsa_params_t *params(int curve) {
    static const mldsa_params_t p44 = { FIDO2_ALG_MLDSA44, "Pico FIDO ML-DSA-44", MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES };
    static const mldsa_params_t p65 = { FIDO2_ALG_MLDSA65, "Pico FIDO ML-DSA-65", MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES };
    if (curve == FIDO2_CURVE_MLDSA44) {
        return &p44;
    }
    if (curve == FIDO2_CURVE_MLDSA65) {
        return &p65;
    }
    return NULL;
}

// The key pair is made again from the credential's seed each time, like the EC keys.
static int keypair(int curve, const uint8_t *cred_id, uint8_t *pk, uint8_t *sk) {
    uint8_t seed[32];
    int r = fido_load_seed(cred_id, params(curve)->label, seed);
    if (r == 0) {
        r = curve == FIDO2_CURVE_MLDSA44 ? mldsa44_keypair_internal(pk, sk, seed) : mldsa65_keypair_internal(pk, sk, seed);
    }
    mbedtls_platform_zeroize(seed, sizeof(seed));
    return r;
}

int fido_mldsa_cose_key(int curve, const uint8_t *cred_id, uint8_t *out, size_t out_size, size_t *out_len) {
    const mldsa_params_t *p = params(curve);
    if (!p) {
        return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
    }
    uint8_t *pk = calloc(1, p->pk_len), *sk = calloc(1, p->sk_len);
    int r = (pk && sk) ? keypair(curve, cred_id, pk, sk) : CTAP2_ERR_PROCESSING;
    if (sk) {
        mbedtls_platform_zeroize(sk, p->sk_len);
        free(sk);
    }
    if (r == 0) {
        CborEncoder encoder, mapEncoder;
        CborError error = CborNoError;
        cbor_encoder_init(&encoder, out, out_size, 0);
        CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, 3));
        CBOR_CHECK(cbor_encode_int(&mapEncoder, 1));
        CBOR_CHECK(cbor_encode_int(&mapEncoder, COSE_KTY_AKP));
        CBOR_CHECK(cbor_encode_int(&mapEncoder, 3));
        CBOR_CHECK(cbor_encode_int(&mapEncoder, p->alg));
        CBOR_CHECK(cbor_encode_int(&mapEncoder, -1));
        CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, pk, p->pk_len));
        CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
        *out_len = cbor_encoder_get_buffer_size(&encoder, out);
err:
        if (error != CborNoError) {
            r = CTAP2_ERR_PROCESSING;
        }
    }
    free(pk);
    return r;
}

int fido_mldsa_sign(int curve, const uint8_t *cred_id, const uint8_t *msg, size_t msg_len, uint8_t *sig, size_t *sig_len) {
    const mldsa_params_t *p = params(curve);
    if (!p) {
        return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
    }
    uint8_t *pk = calloc(1, p->pk_len), *sk = calloc(1, p->sk_len);
    int r = (pk && sk) ? keypair(curve, cred_id, pk, sk) : CTAP2_ERR_PROCESSING;
    if (r == 0) {
        // Pure ML-DSA with an empty context string, over authenticatorData || clientDataHash
        r = curve == FIDO2_CURVE_MLDSA44 ? mldsa44_signature(sig, sig_len, msg, msg_len, NULL, 0, sk)
                                         : mldsa65_signature(sig, sig_len, msg, msg_len, NULL, 0, sk);
    }
    if (sk) {
        mbedtls_platform_zeroize(sk, p->sk_len);
        free(sk);
    }
    free(pk);
    return r;
}

#else // !ENABLE_PQC: never called, fido_curve_is_mldsa() is false

int fido_mldsa_cose_key(int curve, const uint8_t *cred_id, uint8_t *out, size_t out_size, size_t *out_len) {
    (void)curve; (void)cred_id; (void)out; (void)out_size; (void)out_len;
    return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
}

int fido_mldsa_sign(int curve, const uint8_t *cred_id, const uint8_t *msg, size_t msg_len, uint8_t *sig, size_t *sig_len) {
    (void)curve; (void)cred_id; (void)msg; (void)msg_len; (void)sig; (void)sig_len;
    return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
}

#endif // ENABLE_PQC
