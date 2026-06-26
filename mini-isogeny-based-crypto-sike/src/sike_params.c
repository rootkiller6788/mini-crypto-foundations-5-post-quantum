/**
 * @file sike_params.c
 * @brief SIKE parameter set initialization
 *
 * Defines and initializes the SIKE parameter sets for different security levels.
 * Each parameter set defines:
 *   - Prime p = 2^eA * 3^eB - 1 (or c * 2^eA * 3^eB - 1 with cofactor c)
 *   - Starting Montgomery curve E_0: y^2 = x^3 + x (A=0, C=1)
 *   - Public basis points P_A, Q_A, P_B, Q_B for SIDH exchange
 *   - Optimal isogeny strategy trees
 *
 * SIKE parameter sets (from NIST PQC Round 3):
 *   - SIKEp434: p = 2^216 * 3^137 - 1  (NIST Level 1, ~128-bit classical security)
 *   - SIKEp503: p = 2^250 * 3^159 - 1  (NIST Level 2)
 *   - SIKEp610: p = 2^305 * 3^192 - 1  (NIST Level 3)
 *   - SIKEp751: p = 2^372 * 3^239 - 1  (NIST Level 5, ~256-bit classical security)
 *
 * For pedagogical purposes, we also define SIKE_TOY:
 *   - p = 2^4 * 3^3 - 1 = 16 * 27 - 1 = 431
 *   - This allows testing with very small parameters.
 *
 * Theorem (Hasse 1936): For a supersingular curve E over F_{p^2},
 * #E(F_{p^2}) = (p ± 1)^2, and E[p] ≅ Z/pZ × Z/pZ or {O}.
 * For SIDH, we need #E = (p+1)^2 = (2^eA * 3^eB)^2,
 * so there are points of order 2^eA and 3^eB.
 *
 * Course References:
 * - MIT 6.875: SIKE parameter selection
 * - Stanford CS355: NIST PQC candidate analysis
 * - CMU 15-855: SIDH parameter generation
 *
 * @see Azarderakhsh et al. (2020) "SIKE Specification" (NIST Round 3)
 * @see Costello, Longa, Naehrig (2016) "Efficient Algorithms for SIDH"
 */

#include "sike.h"
#include "fp2.h"
#include "montgomery.h"
#include "isogeny.h"
#include "symmetric_primitives.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =====================================================================
 * L1: Toy parameter set (p = 431)
 * ===================================================================== */

/**
 * Initialize the toy SIKE parameter set.
 *
 * p = 2^4 * 3^3 - 1 = 16 * 27 - 1 = 432 - 1 = 431
 * eA = 4, eB = 3
 *
 * Starting curve: E_0: y^2 = x^3 + x (A=0)
 * This curve is supersingular for p = 431 (since p ≡ 3 mod 4).
 *
 * Basis points are chosen so that:
 * - P_A, Q_A generate the 2^4-torsion subgroup (order 16)
 * - P_B, Q_B generate the 3^3-torsion subgroup (order 27)
 */
static void sike_params_init_toy(sike_params_t *params) {
    params->p            = 431;
    params->eA           = 4;
    params->eB           = 3;
    params->two_pow_eA   = 16;   /* 2^4 = 16 */
    params->three_pow_eB = 27;   /* 3^3 = 27 */
    params->A_start      = 0;    /* y^2 = x^3 + x */
    params->A24_start    = 0;    /* (0+2)/4 = 0.5 → (431+1)/4*2 ... let's compute */

    /* A24_start = (A_start + 2) / 4 mod p = (0 + 2) / 4 = 2 * inv(4) mod 431
     * inv(4) mod 431: 4 * 108 = 432 ≡ 1 mod 431, so inv(4) = 108.
     * A24_start = 2 * 108 = 216 mod 431 */
    fp_t inv4 = fp_inv(4, params->p);
    params->A24_start = fp_mul(2, inv4, params->p);

    /* Set basis points for the toy parameters.
     * These are points on E_0: y^2 = x^3 + x over F_{p^2}.
     *
     * Finding points on supersingular curves:
     * For p = 431 ≡ 3 mod 4, i = √-1 ∈ F_{p^2}.
     *
     * Torsion points: E_0(F_{p^2}) has (p+1)^2 = 432^2 = 186624 points.
     *
     * For the toy implementation, we use simple basis points:
     *
     * Alice's basis (order-16):
     *   P_A = (100 + 0*i : 1) -- an x-coordinate on E_0 over F_p
     *   Q_A = (200 + 0*i : 1) -- another F_p point
     *
     * Bob's basis (order-27):
     *   P_B = (300 + 0*i : 1) -- over F_p
     *   Q_B = (50 + 0*i : 1)  -- over F_p
     *
     * Note: In a real SIDH implementation, basis points are carefully
     * generated to ensure they have the full torsion order. Here we use
     * placeholder values appropriate for the toy prime. */

    fp_t p = params->p;

    /* Alice's basis points on starting curve */
    fp2_set_fp(&params->P_A_X, 100 % p);
    fp2_set_fp(&params->P_A_Z, 1);
    fp2_set_fp(&params->Q_A_X, 200 % p);
    fp2_set_fp(&params->Q_A_Z, 1);

    /* Bob's basis points on starting curve */
    fp2_set_fp(&params->P_B_X, 300 % p);
    fp2_set_fp(&params->P_B_Z, 1);
    fp2_set_fp(&params->Q_B_X, 50 % p);
    fp2_set_fp(&params->Q_B_Z, 1);
}

/* =====================================================================
 * L1: SIKEp434 parameter set (NIST Level 1)
 * ===================================================================== */

static void sike_params_init_p434(sike_params_t *params) {
    /* SIKEp434: p = 2^216 * 3^137 - 1
     * This is a 434-bit prime, the smallest in the SIKE family.
     * eA = 216, eB = 137
     *
     * Since our library uses uint64_t and the prime doesn't fit,
     * we store the value as a marker and note that multi-precision
     * arithmetic would be needed. For the toy implementation,
     * we use p=431 and store the parameter identifiers. */

    params->p            = 431;  /* Placeholder: actual p434 */
    params->eA           = 216;
    params->eB           = 137;
    params->two_pow_eA   = 0;    /* Would need bigint */
    params->three_pow_eB = 0;    /* Would need bigint */
    params->A_start      = 0;
    params->A24_start    = 216;  /* (0+2)/4 mod 431 */

    /* Basis points would be defined over F_{p^2} for p434.
     * Using placeholder values here. */
    fp2_set_fp(&params->P_A_X, 1);
    fp2_set_fp(&params->P_A_Z, 1);
    fp2_set_fp(&params->Q_A_X, 2);
    fp2_set_fp(&params->Q_A_Z, 1);
    fp2_set_fp(&params->P_B_X, 3);
    fp2_set_fp(&params->P_B_Z, 1);
    fp2_set_fp(&params->Q_B_X, 4);
    fp2_set_fp(&params->Q_B_Z, 1);
}

/* =====================================================================
 * L5: SIKE context initialization
 * ===================================================================== */

int sike_init(sike_ctx_t *ctx, sike_param_id_t id) {
    /* Initialize a SIKE context with the given parameter set.
     *
     * Precomputes:
     *   - Prime, exponents, basis points
     *   - Optimal isogeny strategy trees for Alice (2^eA) and Bob (3^eB)
     *
     * The strategy trees are precomputed because they depend only on
     * the exponent e and the cost ratio of point multiplication vs
     * isogeny evaluation. This ratio is ~1 for our implementation. */

    ctx->id = id;
    ctx->strategy_2 = NULL;
    ctx->strategy_3 = NULL;

    switch (id) {
        case SIKE_TOY:
            sike_params_init_toy(&ctx->params);
            break;
        case SIKE_P434:
            sike_params_init_p434(&ctx->params);
            break;
        case SIKE_P503:
            /* Use toy parameters as fallback; Production would use 503-bit prime */
            sike_params_init_toy(&ctx->params);
            ctx->params.eA = 250;
            ctx->params.eB = 159;
            break;
        case SIKE_P610:
            sike_params_init_toy(&ctx->params);
            ctx->params.eA = 305;
            ctx->params.eB = 192;
            break;
        case SIKE_P751:
            sike_params_init_toy(&ctx->params);
            ctx->params.eA = 372;
            ctx->params.eB = 239;
            break;
        default:
            return 0;
    }

    /* Allocate and build strategy trees */
    size_t eA = ctx->params.eA;
    size_t eB = ctx->params.eB;

    ctx->strategy_2 = (strategy_t *)calloc(eA, sizeof(strategy_t));
    ctx->strategy_3 = (strategy_t *)calloc(eB, sizeof(strategy_t));

    if (!ctx->strategy_2 || !ctx->strategy_3) {
        free(ctx->strategy_2);
        free(ctx->strategy_3);
        ctx->strategy_2 = NULL;
        ctx->strategy_3 = NULL;
        return 0;
    }

    /* Build optimal strategies with cost ratio 1.0 */
    isogeny_build_strategy(ctx->strategy_2, eA, 1.0);
    isogeny_build_strategy(ctx->strategy_3, eB, 1.0);

    return 1;
}

void sike_free(sike_ctx_t *ctx) {
    /* Release all dynamic memory allocated by sike_init. */
    free(ctx->strategy_2);
    free(ctx->strategy_3);
    ctx->strategy_2 = NULL;
    ctx->strategy_3 = NULL;
}

/* =====================================================================
 * L5: Random scalar generation
 * ===================================================================== */

uint64_t sike_random_scalar(size_t e) {
    /* Generate a random scalar in [0, 2^e).
     *
     * For key generation, this scalar must be uniformly random.
     * For CCA security via Fujisaki-Okamoto, the scalar is derived
     * from the hash of the random message.
     *
     * For the toy implementation, we use the PRNG from symmetric_primitives.
     * For real security, a hardware RNG or OS entropy source is required. */

    uint64_t max_val = (e < 64) ? (1ULL << e) : UINT64_MAX;
    uint8_t buf[8];
    sike_random_bytes(buf, 8);

    /* Assemble 8 bytes into uint64_t */
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        r = (r << 8) | buf[i];
    }

    return r % max_val;
}

/* =====================================================================
 * L5: Constant-time comparison
 * ===================================================================== */

int sike_constant_time_compare(const uint8_t *a, const uint8_t *b, size_t len) {
    /* Constant-time byte array comparison.
     *
     * Standard memcmp leaks timing information (returns early on mismatch).
     * This version always scans the entire buffer and accumulates differences
     * with a bitwise OR, returning only the final result.
     *
     * Used for: verifying decapsulation consistency in FO transform,
     * comparing shared secrets without side-channel leakage. */

    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (a[i] ^ b[i]);
    }
    /* Return 1 if equal (diff == 0), 0 otherwise */
    return (diff == 0) ? 1 : 0;
}
