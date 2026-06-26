/*
 * combiner.h - KEM Combiner Functions for Hybrid Key Exchange
 *
 * A KEM combiner C takes shared secrets from independent KEMs
 * and produces a single combined shared secret:
 *   C: {0,1}^k1 x {0,1}^k2 -> {0,1}^k
 *
 * Security (L4 - Robust Combiner Theorem):
 *   The combined KEM is IND-CCA2 secure whenever at least
 *   one of the input KEMs is IND-CCA2 secure.
 *
 * Combiner types (L2, L5):
 *   1. XOR:       C(ss1, ss2) = ss1 XOR ss2
 *   2. HKDF:      C(ss1, ss2) = HKDF-Extract(ss1 || ss2, salt)
 *   3. Dual-PRF:  C(ss1, ss2) = PRF_{ss1}(ctx) XOR PRF_{ss2}(ctx)
 *   4. Concat:    C(ss1, ss2) = ss1 || ss2
 *   5. Cascade:   C(ss1, ss2) = PRF_{ss2}(PRF_{ss1}(ctx))
 *
 * Reference:
 *   Giacon, Heuer, Poettering "KEM Combiners" (PKC 2018)
 *   Bindel et al. "Hybrid KEMs" (PQCrypto 2018)
 *   NIST SP 800-56C Rev. 2, RFC 5869
 */

#ifndef COMBINER_H
#define COMBINER_H

#include "kem.h"
#include <stdlib.h>
#include <stdint.h>

typedef enum {
    COMBINER_NONE          = 0,
    COMBINER_XOR           = 1,
    COMBINER_HKDF_SHA256   = 2,
    COMBINER_HKDF_SHA512   = 3,
    COMBINER_DUAL_PRF      = 4,
    COMBINER_CONCATENATION = 5,
    COMBINER_CASCADE       = 6,
    COMBINER_TRIPLE_XOR    = 7
} Combiner_Type;

typedef struct {
    Combiner_Type type;
    int           output_len;
    uint8_t*      salt;
    int           salt_len;
    uint8_t*      info;
    int           info_len;
    uint8_t*      prf_key1;
    uint8_t*      prf_key2;
    int           initialized;
} Combiner_Context;

typedef int (*combiner_fn)(const uint8_t** inputs, const int* input_lens,
                            int num_inputs, uint8_t* output, int output_len,
                            const Combiner_Context* ctx);

/* Combiner Context API */
int  combiner_ctx_init(Combiner_Context* ctx, Combiner_Type type,
                        int output_len);
void combiner_ctx_set_salt(Combiner_Context* ctx, const uint8_t* salt,
                            int len);
void combiner_ctx_set_info(Combiner_Context* ctx, const uint8_t* info,
                            int len);
void combiner_ctx_free(Combiner_Context* ctx);

/* Individual Combiners */
int combiner_xor(const uint8_t** inputs, const int* input_lens,
                  int num_inputs, uint8_t* output, int output_len,
                  const Combiner_Context* ctx);

int combiner_hkdf(const uint8_t** inputs, const int* input_lens,
                   int num_inputs, uint8_t* output, int output_len,
                   const Combiner_Context* ctx);

int combiner_dual_prf(const uint8_t** inputs, const int* input_lens,
                       int num_inputs, uint8_t* output, int output_len,
                       const Combiner_Context* ctx);

int combiner_concatenation(const uint8_t** inputs, const int* input_lens,
                            int num_inputs, uint8_t* output, int output_len,
                            const Combiner_Context* ctx);

int combiner_cascade(const uint8_t** inputs, const int* input_lens,
                      int num_inputs, uint8_t* output, int output_len,
                      const Combiner_Context* ctx);

int combiner_triple_xor(const uint8_t** inputs, const int* input_lens,
                         int num_inputs, uint8_t* output, int output_len,
                         const Combiner_Context* ctx);

/* Dispatch */
combiner_fn  combiner_get_function(Combiner_Type type);
int          combiner_apply(Combiner_Type type,
                            const uint8_t** inputs, const int* input_lens,
                            int num_inputs, uint8_t* output, int output_len,
                            const Combiner_Context* ctx);

/* Security Analysis */
int          combiner_verify_robustness(Combiner_Type combiner_type,
                                        int output_len, int num_samples);
const char*  combiner_type_name(Combiner_Type type);
int          combiner_is_symmetric(Combiner_Type type);
double       combiner_entropy_bound(const double* entropies, int num_inputs);
int          combiner_compare_outputs(Combiner_Type type,
                                       const uint8_t* s1a, const uint8_t* s2a,
                                       const uint8_t* s1b, const uint8_t* s2b,
                                       int input_len, int output_len);
void         combiner_print_info(FILE* fp);

#endif /* COMBINER_H */
