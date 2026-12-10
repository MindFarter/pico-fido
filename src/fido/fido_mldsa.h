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

// ML-DSA-44 and ML-DSA-65 (FIPS 204) passkeys, COSE algorithms -48 and -49 (RFC 9964).
// Built only with ENABLE_PQC, which also brings in mldsa-native through pico-keys-sdk.

#ifndef _FIDO_MLDSA_H_
#define _FIDO_MLDSA_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "fido.h"
#include "ctap2_cbor.h"

#define COSE_KTY_AKP            7      // RFC 9964 "Algorithm Key Pair"
#define FIDO_MLDSA_MAX_PK_LEN   1952   // ML-DSA-65 public key
#define FIDO_MLDSA_MAX_SIG_LEN  3309   // ML-DSA-65 signature
// COSE_Key {1: 7, 3: alg, -1: bstr(pk)} for the largest key, with room to spare
#define FIDO_MLDSA_MAX_COSE_LEN (FIDO_MLDSA_MAX_PK_LEN + 16)

#ifdef ENABLE_PQC
#define fido_curve_is_mldsa(curve) ((curve) == FIDO2_CURVE_MLDSA44 || (curve) == FIDO2_CURVE_MLDSA65)
#else
#define fido_curve_is_mldsa(curve) (false)
#endif

// Writes the credential's COSE public key into out (FIDO_MLDSA_MAX_COSE_LEN bytes).
extern int fido_mldsa_cose_key(int curve, const uint8_t *cred_id, uint8_t *out, size_t out_size, size_t *out_len);
// Signs msg with the credential's key. sig must hold FIDO_MLDSA_MAX_SIG_LEN bytes.
extern int fido_mldsa_sign(int curve, const uint8_t *cred_id, const uint8_t *msg, size_t msg_len, uint8_t *sig, size_t *sig_len);

#endif
