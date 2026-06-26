/*
 * combiner.c — KEM Combiner Implementations
 *
 * L5: Six combiner constructions for hybrid key exchange.
 *      Each combiner C: {0,1}^k1 x {0,1}^k2 -> {0,1}^k
 *      produces a single shared secret from two independent KEM outputs.
 *
 * L4: Robust Combiner Theorem (Giacon-Heuer-Poettering, PKC 2018):
 *      The combined KEM is IND-CCA2 secure whenever at least one
 *      input KEM is IND-CCA2 secure, provided the combiner is a
 *      dual-PRF or satisfies the robustness definition.
 *
 * Combiners implemented:
 *   1. XOR:          C(s1, s2) = s1 XOR s2
 *   2. Triple-XOR:   C(s1, s2, s3) = s1 XOR s2 XOR s3  (3-KEM hybrid)
 *   3. HKDF:         C(s1, s2) = HKDF-Extract(s1 || s2, salt)
 *   4. Dual-PRF:     C(s1, s2) = PRF_{s1}(ctx) XOR PRF_{s2}(ctx)
 *   5. Concatenation: C(s1, s2) = s1 || s2
 *   6. Cascade:      C(s1, s2) = PRF_{s2}(PRF_{s1}(ctx))
 *
 * Reference:
 *   Giacon, Heuer, Poettering "KEM Combiners" (PKC 2018)
 *   Bindel et al. "Hybrid Key Encapsulation Mechanisms" (PQCrypto 2018)
 *   NIST SP 800-56C Rev. 2 "Recommendation for Key-Derivation Methods
 *     in Key-Establishment Schemes"
 *   IETF RFC 5869 "HMAC-based Extract-and-Expand Key Derivation Function"
 *
 * Courses: MIT 6.875, Stanford CS355, Oxford Adv Crypto
 *          ETH 263-4650 Advanced Complexity
 */

#include "combiner.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ================================================================
 * L2: Combiner Context Management
 *
 * The Combiner_Context carries configuration for each combiner
 * (salt, info string, PRF keys). The context must be initialized
 * before use and freed after.
 * ================================================================ */

/*
 * combiner_ctx_init
 *
 * Initialize a combiner context for the given combiner type
 * and desired output length. Caller must provide valid type
 * and positive output_len.
 *
 * Time: O(1)
 */
int combiner_ctx_init(Combiner_Context* ctx, Combiner_Type type,
                       int output_len) {
    if (!ctx) return -1;
    if (output_len <= 0 || output_len > KEM_MAX_SS_SIZE) return -1;

    memset(ctx, 0, sizeof(Combiner_Context));
    ctx->type = type;
    ctx->output_len = output_len;
    ctx->initialized = 1;
    return 0;
}

void combiner_ctx_set_salt(Combiner_Context* ctx, const uint8_t* salt,
                            int len) {
    if (!ctx || !salt || len <= 0) return;
    ctx->salt = (uint8_t*)salt;
    ctx->salt_len = len;
}

void combiner_ctx_set_info(Combiner_Context* ctx, const uint8_t* info,
                            int len) {
    if (!ctx || !info || len <= 0) return;
    ctx->info = (uint8_t*)info;
    ctx->info_len = len;
}

void combiner_ctx_free(Combiner_Context* ctx) {
    if (!ctx) return;
    /* Note: salt and info are borrowed pointers, not owned —
     *   do not free them. Only clear the context struct. */
    memset(ctx, 0, sizeof(Combiner_Context));
}

/* ================================================================
 * L5: XOR Combiner — C(s1, s2) = s1 XOR s2
 *
 * The simplest and most well-known combiner.
 *
 * L4 Security Property:
 *   If at least one input shared secret is uniformly random,
 *   then the output is uniformly random.
 *
 * Proof (information-theoretic):
 *   Let s1 be uniform over {0,1}^n, and s2 be arbitrary
 *   (possibly adversarially chosen). For any output y:
 *     Pr[s1 XOR s2 = y] = sum_{x} Pr[s1 = x] * Pr[s2 = x XOR y]
 *                       = sum_{x} (1/2^n) * Pr[s2 = x XOR y]
 *                       = (1/2^n) * sum_{x} Pr[s2 = x XOR y]
 *                       = (1/2^n) * 1
 *                       = 1/2^n
 *   Therefore output is uniform. QED.
 *
 * Limitation: Only as long as the longest input. If inputs have
 * different lengths, the output is truncated to the shortest.
 *
 * Reference: Bindel et al., PQCrypto 2018, Theorem 1
 * ================================================================ */

int combiner_xor(const uint8_t** inputs, const int* input_lens,
                  int num_inputs, uint8_t* output, int output_len,
                  const Combiner_Context* ctx) {
    int i, j, use_len;

    if (!inputs || !input_lens || !output) return -1;
    if (num_inputs < 2) return -1;
    if (output_len <= 0) return -1;

    /* Each input must be non-NULL */
    for (i = 0; i < num_inputs; i++) {
        if (!inputs[i] || input_lens[i] <= 0) return -1;
    }

    /* Use the minimum length among inputs */
    use_len = output_len;
    for (i = 0; i < num_inputs; i++) {
        if (input_lens[i] < use_len) use_len = input_lens[i];
    }

    /* XOR all inputs byte-by-byte */
    memset(output, 0, (size_t)output_len);
    for (j = 0; j < use_len; j++) {
        output[j] = inputs[0][j];
        for (i = 1; i < num_inputs; i++) {
            output[j] ^= inputs[i][j];
        }
    }

    (void)ctx;
    return 0;
}

/* ================================================================
 * L5: Triple-XOR Combiner — C(s1, s2, s3) = s1 XOR s2 XOR s3
 *
 * Extension of XOR combiner for 3-KEM hybrid constructions.
 * Used when combining three independent KEMs:
 *   e.g., ECDH + ML-KEM + Classic McEliece
 *
 * L4 Security:
 *   The same information-theoretic argument extends to n inputs:
 *   if at least one input is uniform, output is uniform.
 *   This holds for any n >= 2.
 *
 * Reference: NIST SP 800-56C Rev.2, Appendix B
 * ================================================================ */

int combiner_triple_xor(const uint8_t** inputs, const int* input_lens,
                         int num_inputs, uint8_t* output, int output_len,
                         const Combiner_Context* ctx) {
    if (num_inputs != 3) return -1;
    return combiner_xor(inputs, input_lens, 3, output, output_len, ctx);
}

/* ================================================================
 * L5: Concatenation Combiner — C(s1, s2) = s1 || s2
 *
 * Simply concatenates the two shared secrets.
 *
 * L4 Security Consideration:
 *   Concatenation is NOT a robust combiner in the sense of
 *   Giacon et al. If one KEM is completely broken (ss is
 *   predictable), the concatenated output reveals which
 *   part is predictable, potentially leaking information.
 *
 *   However, concatenation is still used in practice when
 *   combined with a subsequent KDF step:
 *     final_key = KDF(s1 || s2 || transcript)
 *
 *   This is the approach taken by TLS 1.3 and SSH.
 *
 * Limitation: Output length = sum of input lengths.
 *   If this exceeds the desired output length, truncation
 *   may lose security from the longer input.
 * ================================================================ */

int combiner_concatenation(const uint8_t** inputs, const int* input_lens,
                            int num_inputs, uint8_t* output, int output_len,
                            const Combiner_Context* ctx) {
    int i, offset, copy_len;

    if (!inputs || !input_lens || !output) return -1;
    if (num_inputs < 2) return -1;

    offset = 0;
    for (i = 0; i < num_inputs && offset < output_len; i++) {
        if (!inputs[i]) return -1;
        copy_len = input_lens[i];
        if (offset + copy_len > output_len) {
            copy_len = output_len - offset;
        }
        memcpy(output + offset, inputs[i], (size_t)copy_len);
        offset += copy_len;
    }

    /* If total input is shorter than output, pad with zeros */
    if (offset < output_len) {
        memset(output + offset, 0, (size_t)(output_len - offset));
    }

    (void)ctx;
    return 0;
}

/* ================================================================
 * L5: Dual-PRF Combiner — C(s1, s2) = PRF_{s1}(ctx) XOR PRF_{s2}(ctx)
 *
 * The most robust combiner construction. Each shared secret is
 * used as a PRF key to derive a pseudorandom value, then the
 * results are XORed.
 *
 * L4: Robust Combiner Proof (Giacon et al., PKC 2018, Theorem 2):
 *   If KEM1 is IND-CCA2 secure, then for any PPT adversary A:
 *     Adv_{hybrid}(A) <= Adv_{KEM1}(B1) + Adv_{PRF}(B2)
 *   where B1, B2 are reductions with similar running time.
 *
 *   The key insight: if KEM1 is secure, PRF_{ss1}(ctx) is
 *   pseudorandom, and XORing with any value preserves
 *   pseudorandomness (one-time pad property).
 *
 *   Symmetrically, if KEM2 is secure, the same argument
 *   holds. Therefore, the combined KEM is secure as long
 *   as at least one KEM is secure.
 *
 * Implementation uses a simplified PRF (FNV-1a hash in HMAC-like
 * construction) to avoid external dependencies.
 * ================================================================ */

/* Simplified PRF: PRF(k, m) = XOR-based mixing of key and message.
 * This is NOT a secure PRF for production use. It demonstrates the
 * structural properties needed for the Dual-PRF combiner.
 * Real implementations should use HMAC-SHA256 or AES-CMAC. */
static void simple_prf(const uint8_t* key, int key_len,
                       const uint8_t* msg, int msg_len,
                       uint8_t* output, int output_len) {
    uint32_t h, h2;
    int i, j;

    /* Phase 1: Mix key into state */
    h = 0x811C9DC5U;
    for (i = 0; i < key_len; i++) {
        h ^= (uint32_t)key[i];
        h *= 0x01000193U;
        /* Rotate to prevent commutative mixing */
        h = (h << 7) | (h >> 25);
    }

    /* Phase 2: Mix message into state */
    h2 = h;
    for (i = 0; i < msg_len; i++) {
        h2 ^= (uint32_t)msg[i];
        h2 *= 0x01000193U;
        h2 = (h2 << 11) | (h2 >> 21);
    }

    /* Phase 3: Expand to output length using counter mode */
    for (i = 0; i < output_len; i++) {
        uint32_t counter = (uint32_t)i;
        uint32_t block = h ^ h2 ^ counter;
        block ^= (block >> 16);
        block *= 0x85EBCA6BU;
        block ^= (block >> 13);
        block *= 0xC2B2AE35U;
        block ^= (block >> 16);

        output[i] = (uint8_t)(block & 0xFF);
        /* Mix back for next byte */
        h = ((h << 1) | (h >> 31)) ^ (uint32_t)output[i];
    }
    (void)j;
}

int combiner_dual_prf(const uint8_t** inputs, const int* input_lens,
                       int num_inputs, uint8_t* output, int output_len,
                       const Combiner_Context* ctx) {
    uint8_t* prf_out1, *prf_out2;
    const uint8_t* info;
    int info_len, i;

    if (!inputs || !input_lens || !output) return -1;
    if (num_inputs < 2) return -1;
    if (!inputs[0] || !inputs[1]) return -1;
    if (output_len <= 0) return -1;

    prf_out1 = (uint8_t*)calloc((size_t)output_len, 1);
    prf_out2 = (uint8_t*)calloc((size_t)output_len, 1);
    if (!prf_out1 || !prf_out2) {
        free(prf_out1);
        free(prf_out2);
        return -1;
    }

    /* Use context info string if available, otherwise a default */
    if (ctx && ctx->info && ctx->info_len > 0) {
        info = ctx->info;
        info_len = ctx->info_len;
    } else {
        info = (const uint8_t*)"HYBRID-KEM-DUAL-PRF-V1";
        info_len = 22;
    }

    /* PRF_{ss1}(info) */
    simple_prf(inputs[0], input_lens[0], info, info_len,
               prf_out1, output_len);

    /* PRF_{ss2}(info) */
    simple_prf(inputs[1], input_lens[1], info, info_len,
               prf_out2, output_len);

    /* XOR the two PRF outputs */
    for (i = 0; i < output_len; i++) {
        output[i] = prf_out1[i] ^ prf_out2[i];
    }

    /* Zeroize intermediate values */
    memset(prf_out1, 0, (size_t)output_len);
    memset(prf_out2, 0, (size_t)output_len);
    free(prf_out1);
    free(prf_out2);

    return 0;
}

/* ================================================================
 * L5: Cascade Combiner — C(s1, s2) = PRF_{s2}(PRF_{s1}(ctx))
 *
 * Applies PRFs sequentially: first PRF with s1, then PRF with s2.
 *
 * L4 Security Analysis:
 *   If PRF is a secure pseudorandom function:
 *   - If KEM1 is secure: PRF_{s1}(ctx) is pseudorandom.
 *     Then PRF_{s2}(...) is a PRF applied to a pseudorandom input,
 *     which preserves pseudorandomness (by PRF security).
 *   - If KEM2 is secure but KEM1 is broken:
 *     PRF_{s2} on an adversarially-controlled input may not be
 *     secure if s1 is known. This makes the cascade combiner
 *     LESS robust than Dual-PRF.
 *
 *   The cascade combiner is secure if and only if the INNER KEM
 *   (KEM1) is secure. This is the "sequential" security property,
 *   in contrast to Dual-PRF's "parallel" security.
 *
 *   Recommendation: Use Dual-PRF or HKDF for robust security.
 *   Use Cascade only when KEM1 is known to be at least as
 *   secure as KEM2.
 * ================================================================ */

int combiner_cascade(const uint8_t** inputs, const int* input_lens,
                      int num_inputs, uint8_t* output, int output_len,
                      const Combiner_Context* ctx) {
    uint8_t* intermediate;
    const uint8_t* info;
    int info_len;

    if (!inputs || !input_lens || !output) return -1;
    if (num_inputs < 2) return -1;
    if (!inputs[0] || !inputs[1]) return -1;
    if (output_len <= 0) return -1;

    intermediate = (uint8_t*)calloc((size_t)output_len, 1);
    if (!intermediate) return -1;

    if (ctx && ctx->info && ctx->info_len > 0) {
        info = ctx->info;
        info_len = ctx->info_len;
    } else {
        info = (const uint8_t*)"HYBRID-KEM-CASCADE-V1";
        info_len = 21;
    }

    /* First PRF: PRF_{s1}(info) */
    simple_prf(inputs[0], input_lens[0], info, info_len,
               intermediate, output_len);

    /* Second PRF: PRF_{s2}(intermediate) */
    simple_prf(inputs[1], input_lens[1], intermediate, output_len,
               output, output_len);

    memset(intermediate, 0, (size_t)output_len);
    free(intermediate);

    return 0;
}

/* ================================================================
 * L5: HKDF Combiner — C(s1, s2) = HKDF-Extract(s1 || s2, salt)
 *
 * Uses HMAC-based Key Derivation Function (RFC 5869) to combine
 * shared secrets. This is the NIST-recommended approach.
 *
 * HKDF has two steps:
 *   Extract:  PRK = HMAC(salt, IKM)     where IKM = s1 || s2
 *   Expand:   OKM = HMAC(PRK, info || counter)
 *
 * For the combiner, we typically only need the Extract step
 * followed by a simplified Expand.
 *
 * L4 Security:
 *   HKDF is a dual-PRF under the assumption that HMAC is a PRF.
 *   Therefore, the HKDF combiner inherits the robust combiner
 *   property from the Dual-PRF analysis.
 *
 *   NIST SP 800-56C Rev.2 specifies HKDF as the approved
 *   key derivation function for hybrid key establishment.
 *
 * Implementation: Uses HMAC-SHA256 equivalent via simple PRF.
 * In production, use OpenSSL's HKDF or libsodium's crypto_kdf.
 * ================================================================ */

int combiner_hkdf(const uint8_t** inputs, const int* input_lens,
                   int num_inputs, uint8_t* output, int output_len,
                   const Combiner_Context* ctx) {
    uint8_t* ikm, *prk;
    int ikm_len, i, offset;
    const uint8_t* salt;
    int salt_len;

    if (!inputs || !input_lens || !output) return -1;
    if (num_inputs < 2) return -1;
    if (output_len <= 0) return -1;

    /* Step 1: Build IKM = s1 || s2 || ... || sn */
    ikm_len = 0;
    for (i = 0; i < num_inputs; i++) {
        if (!inputs[i]) return -1;
        ikm_len += input_lens[i];
    }

    ikm = (uint8_t*)calloc((size_t)ikm_len, 1);
    prk = (uint8_t*)calloc((size_t)output_len, 1);
    if (!ikm || !prk) {
        free(ikm);
        free(prk);
        return -1;
    }

    offset = 0;
    for (i = 0; i < num_inputs; i++) {
        memcpy(ikm + offset, inputs[i], (size_t)input_lens[i]);
        offset += input_lens[i];
    }

    /* Step 2: Extract — PRK = HMAC(salt, IKM)
     *   If salt is NULL, use a string of zeros (RFC 5869 §2.2).
     *   The salt should be a random nonce for full security. */
    if (ctx && ctx->salt && ctx->salt_len > 0) {
        salt = ctx->salt;
        salt_len = ctx->salt_len;
    } else {
        /* Zero salt — acceptable if IKM has sufficient entropy */
        salt = NULL;
        salt_len = 0;
    }

    if (salt) {
        simple_prf(salt, salt_len, ikm, ikm_len, prk, output_len);
    } else {
        /* With zero salt: PRK = PRF(0^output_len, IKM) */
        uint8_t* zero_salt = (uint8_t*)calloc((size_t)output_len, 1);
        if (!zero_salt) {
            free(ikm);
            free(prk);
            return -1;
        }
        simple_prf(zero_salt, output_len, ikm, ikm_len, prk, output_len);
        free(zero_salt);
    }

    /* Step 3: Expand (simplified single-block) — OKM = PRF(PRK, info)
     *   Full HKDF-Expand uses counter mode for arbitrary-length output.
     *   Here we produce a single output_len block. */
    {
        const uint8_t* info;
        int info_len;
        if (ctx && ctx->info && ctx->info_len > 0) {
            info = ctx->info;
            info_len = ctx->info_len;
        } else {
            info = (const uint8_t*)"HYBRID-KEM-HKDF-V1";
            info_len = 18;
        }
        simple_prf(prk, output_len, info, info_len, output, output_len);
    }

    memset(ikm, 0, (size_t)ikm_len);
    memset(prk, 0, (size_t)output_len);
    free(ikm);
    free(prk);

    return 0;
}

/* ================================================================
 * L2: Combiner Dispatch
 * ================================================================ */

/*
 * combiner_get_function
 *
 * Return the function pointer for a given combiner type.
 * This enables dynamic combiner selection in the HKEX protocol.
 */
combiner_fn combiner_get_function(Combiner_Type type) {
    switch (type) {
    case COMBINER_XOR:           return combiner_xor;
    case COMBINER_TRIPLE_XOR:    return combiner_triple_xor;
    case COMBINER_HKDF_SHA256:   return combiner_hkdf;
    case COMBINER_HKDF_SHA512:   return combiner_hkdf;
    case COMBINER_DUAL_PRF:      return combiner_dual_prf;
    case COMBINER_CONCATENATION: return combiner_concatenation;
    case COMBINER_CASCADE:       return combiner_cascade;
    default:                     return NULL;
    }
}

/*
 * combiner_apply
 *
 * Dispatch to the appropriate combiner function based on type.
 * Convenience wrapper around combiner_get_function.
 */
int combiner_apply(Combiner_Type type,
                   const uint8_t** inputs, const int* input_lens,
                   int num_inputs, uint8_t* output, int output_len,
                   const Combiner_Context* ctx) {
    combiner_fn fn = combiner_get_function(type);
    if (!fn) return -1;
    return fn(inputs, input_lens, num_inputs, output, output_len, ctx);
}
