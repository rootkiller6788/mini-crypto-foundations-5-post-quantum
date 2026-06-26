/*
 * oil_vinegar.h — (Unbalanced) Oil-and-Vinegar Signature Scheme
 *
 * Oil-and-Vinegar is the simplest and oldest surviving multivariate
 * signature scheme. It exemplifies the "trapdoor" construction central
 * to all MQ-based crypto.
 *
 * L1 Definition:
 *   Oil-and-Vinegar splits n variables into o "oil" variables and
 *   v "vinegar" variables (n = o + v). The central map F is constructed
 *   so that:
 *     - Quadratic terms: vinegar×vinegar OR vinegar×oil  (oil×oil = 0)
 *     - Linear terms: both oil and vinegar allowed
 *   This ensures that fixing vinegar variables → linear system in oil vars.
 *
 * L2 Core Concept — Trapdoor:
 *   Public key: P = T ∘ F ∘ S   (looks random, hard to invert)
 *   Private key: (F, S, T)      (easy to invert using F's structure)
 *
 *   Signing:
 *     1. Hash message to target h
 *     2. Compute h' = T^{-1}(h)
 *     3. Choose random vinegar values v_1,...,v_v
 *     4. Solve linear system for oil values o_1,...,o_o
 *     5. If singular, retry with new vinegar (step 3)
 *     6. Compute s = S^{-1}(v||o)
 *
 *   Verification:
 *     1. Compute P(s) and compare with hash(message)
 *
 * L3 Mathematical Structure:
 *   Each polynomial in F has the form:
 *     f_k(x) = Σ_{i=1..v, j=1..v} α_{ij}^{(k)} x_i x_j
 *            + Σ_{i=1..v, j=v+1..n} β_{ij}^{(k)} x_i x_j
 *            + Σ_{i=1..n} γ_i^{(k)} x_i + δ^{(k)}
 *
 *   Fixing vinegar variables x_1..x_v makes f_k linear in x_{v+1}..x_n.
 *
 * L4 Security:
 *   - Original OV (o=v): broken by Kipnis-Shamir (1998) using invariant subspaces
 *   - UOV (v > o): Kipnis-Patarin-Goubin (1999) proved KS attack fails for v > o
 *   - Recommended: v = 2o or v = 3o for security
 *   - Direct attacks: Gröbner basis complexity O(q^{o})
 *   - UOV-R attack: try to reconstruct the oil subspace
 *
 * L5 Algorithms (KeyGen, Sign, Verify):
 *   KeyGen:
 *     1. Choose o, v parameters (e.g., o=80, v=160)
 *     2. Generate central map F with OV structure (m = o equations)
 *     3. Generate random affine bijections S (n×n), T (m×m)
 *     4. Compute public key P = T ∘ F ∘ S
 *     5. Output: pk = P, sk = (F, S, T)
 *
 * L6 Canonical Problem:
 *   UOV signature forgery = MQ problem on the public key P.
 *
 * L7 Applications:
 *   UOV is the basis for the MAYO signature scheme in NIST PQC Round 4.
 *
 * L9 Research Frontiers:
 *   - Beullens (2021) "Improved Cryptanalysis of UOV and Rainbow"
 *   - MAYO: "Whipping the MAYO Signature Scheme" (Beullens et al. 2024)
 *
 * Reference: Kipnis, Patarin & Goubin (Eurocrypt 1999)
 *            "Unbalanced Oil and Vinegar Signature Schemes"
 *            Beullens (Crypto 2021) "Breaking Rainbow..."
 * Courses: MIT 6.875 §13.4, Stanford CS355 §12
 */

#ifndef OIL_VINEGAR_H
#define OIL_VINEGAR_H

#include "gf256.h"
#include "multivariate_poly.h"
#include <stddef.h>
#include <stdint.h>

/* ── UOV Parameters (L3) ───────────────────────────────── */

typedef struct {
    size_t o;    /* number of oil variables */
    size_t v;    /* number of vinegar variables */
    size_t m;    /* number of equations (= o typically) */
    /* n = o + v */
} uov_params_t;

#define uov_n(p)  ((p).o + (p).v)

/* ── UOV Central Map (L2, L3) ──────────────────────────── */

/* Central map F: GF^{n} → GF^{m} with OV structure */
typedef struct {
    mq_map_t*   F;       /* the central map (m equations, o+v vars) */
    uov_params_t params;
} uov_central_map_t;

/* Allocate central map with OV structure.
 * Random nonzero coeffs are placed in:
 *   - V×V positions: quadratic terms with both vinegar vars
 *   - V×O positions: quadratic terms with one vinegar, one oil var
 * All O×O quadratic coefficients remain zero by construction. */
uov_central_map_t* uov_central_map_random(const uov_params_t* p);
void               uov_central_map_free(uov_central_map_t* cm);

/* ── UOV Key Pair (L1, L5) ─────────────────────────────── */

typedef struct {
    mq_map_t*           P;    /* public key: P = T ∘ F ∘ S */
    uov_central_map_t*  F;    /* central map (private) */
    affine_transform_t* S;    /* input affine transform (private) */
    affine_transform_t* T;    /* output affine transform (private) */
    uov_params_t        params;
} uov_keypair_t;

/* Generate UOV key pair.
 * Security level:
 *   o=80, v=160 → classical 128-bit
 *   o=96, v=192 → classical 192-bit
 *   o=128, v=256 → classical 256-bit
 */
uov_keypair_t* uov_keygen(const uov_params_t* params);
void           uov_keypair_free(uov_keypair_t* kp);

/* ── Sign (L5) ──────────────────────────────────────────── */

/* Sign a message hash (m bytes, interpreted as GF(256) values).
 * Returns signature (n bytes). On failure (singular system),
 * retries up to max_retries times with different vinegar values.
 * Returns NULL on persistent failure. */
gf256* uov_sign(const uov_keypair_t* kp,
                const gf256* message_hash,
                int max_retries);

/* ── Verify (L5) ────────────────────────────────────────── */

/* Verify signature: check P(sig) == message_hash.
 * Returns 1 if valid, 0 if invalid. */
int uov_verify(const uov_keypair_t* kp,
               const gf256* message_hash,
               const gf256* signature);

/* ── Oil-Vinegar Structure Detection (L4, L8) ──────────── */

/* Try to detect OV structure from public key (attack helper).
 * Returns confidence score [0.0, 1.0]. */
double uov_detect_structure(const mq_map_t* P, size_t guessed_o, size_t guessed_v);

/* ── Parameter Recommendations (L7) ────────────────────── */

/* NIST security level → recommended (o,v) */
void uov_nist_params(int security_bits, uov_params_t* out);

/* Estimate key sizes (bytes) */
size_t uov_public_key_size(const uov_params_t* p);
size_t uov_private_key_size(const uov_params_t* p);
size_t uov_signature_size(const uov_params_t* p);

#endif /* OIL_VINEGAR_H */
