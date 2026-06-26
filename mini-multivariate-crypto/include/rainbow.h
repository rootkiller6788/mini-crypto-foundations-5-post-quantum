/*
 * rainbow.h — Rainbow Multivariate Signature Scheme
 *
 * Rainbow (Ding-Schmidt, PKC 2005) extends UOV by stacking multiple
 * Oil-and-Vinegar layers. Each layer's vinegar variables include
 * all variables from previous layers, creating a "rainbow" of layers.
 *
 * L1 Definition:
 *   Rainbow has u layers. Layer k (1 ≤ k ≤ u) has:
 *     - v_k vinegar variables (v_1 chosen, v_{k+1} = v_k + o_k)
 *     - o_k oil variables
 *     - m_k = o_k equations
 *   Total variables: n = v_1 + o_1 + o_2 + ... + o_u
 *   Total equations: m = o_1 + o_2 + ... + o_u
 *
 * L2 Core Concept - Layered Trapdoor:
 *   Layer 1: fix v_1 vinegar → solve for o_1 oil (linear system)
 *   Layer 2: fix v_2 = v_1 ∪ o_1 vinegar → solve for o_2 oil
 *   ...
 *   Layer u: fix v_u vinegar → solve for o_u oil
 *
 *   This creates a triangular structure where each layer's
 *   oil variables never appear as vinegar in earlier layers.
 *
 * L3 Mathematical Structure (2-layer Rainbow):
 *   Central map F = (F^{(1)}, F^{(2)}) where:
 *   F^{(1)}: o_1 equations, vinegar=v_1, oil=o_1
 *     f_k^{(1)}(x) = Σ_{i,j∈V_1} α_{ij} x_i x_j
 *                  + Σ_{i∈V_1, j∈O_1} β_{ij} x_i x_j
 *                  + Σ_i γ_i x_i + δ
 *   F^{(2)}: o_2 equations, vinegar=V_1∪O_1, oil=O_2
 *     f_k^{(2)}(x) = Σ_{i,j∈V_1∪O_1} α_{ij} x_i x_j
 *                  + Σ_{i∈V_1∪O_1, j∈O_2} β_{ij} x_i x_j
 *     (no O_2×O_2 or O_1×O_1 terms)
 *
 * L4 Security Status:
 *   - Rainbow Round 3 finalist in NIST PQC
 *   - Broken by Beullens (Crypto 2021, "Breaking Rainbow takes a Weekend
 *     on a Laptop"): rank attacks recover the oil subspace efficiently
 *   - The attack exploits the layered structure to build a sequence of
 *     invariant subspaces that reveal the secret key
 *   - Despite being broken, Rainbow's construction is an important
 *     case study in multivariate trapdoor design
 *
 * L9 Research:
 *   - Beullens attack complexity: O(q^{o_1}) ≈ 2^{64} for SL1 parameters
 *   - Active research: can the layer structure be randomized to resist?
 *   - MAYO: UOV variant with "whipped" structure to compress public key
 *
 * Reference: Ding & Schmidt (PKC 2005) "Rainbow, a New Multivariable
 *            Polynomial Signature Scheme"
 *            Beullens (Crypto 2021) "Breaking Rainbow Takes a Weekend
 *            on a Laptop"
 * Courses: MIT 6.875 §13.5, Stanford CS355 §12.4
 */

#ifndef RAINBOW_H
#define RAINBOW_H

#include "gf256.h"
#include "multivariate_poly.h"
#include "oil_vinegar.h"
#include <stddef.h>
#include <stdint.h>

/* ── Rainbow Parameters (L3) ───────────────────────────── */

typedef struct {
    size_t   u;        /* number of layers (typically 2) */
    size_t*  o;        /* o[0..u-1] oil counts per layer */
    size_t*  v;        /* v[0..u-1] vinegar counts per layer */
    /* v[k] = v[0] + sum_{j<k} o[j] for k>0 */
} rainbow_params_t;

/* Derived quantities */
size_t rainbow_n_vars(const rainbow_params_t* p);       /* total variables */
size_t rainbow_n_eqns(const rainbow_params_t* p);        /* total equations */
void   rainbow_params_default(rainbow_params_t* p);      /* SL1: u=2, o1=68, v1=100, o2=48 */

/* ── Rainbow Central Map (L2, L3) ──────────────────────── */

typedef struct {
    mq_map_t*         F;       /* central map with layer structure */
    rainbow_params_t  params;
} rainbow_central_t;

rainbow_central_t* rainbow_central_random(const rainbow_params_t* p);
void               rainbow_central_free(rainbow_central_t* cm);

/* ── Rainbow Key Pair (L1, L5) ─────────────────────────── */

typedef struct {
    mq_map_t*           P;      /* public key: P = T ∘ F ∘ S */
    rainbow_central_t*  F;      /* central map (private) */
    affine_transform_t* S;      /* input affine transform (private) */
    affine_transform_t* T;      /* output affine transform (private) */
    rainbow_params_t    params;
} rainbow_keypair_t;

/* Generate Rainbow key pair. For 2-layer:
 *   Layer 1: v_1 vinegar, o_1 oil, m_1=o_1 equations
 *   Layer 2: v_1+o_1 vinegar, o_2 oil, m_2=o_2 equations
 */
rainbow_keypair_t* rainbow_keygen(const rainbow_params_t* params);
void               rainbow_keypair_free(rainbow_keypair_t* kp);

/* ── Sign (L5) ──────────────────────────────────────────── */

/* Sign a message hash using layered OV inversion:
 *   Layer 1: random vinegar → solve for o_1 (retry if singular)
 *   Layer 2: use (v_1, o_1) as vinegar → solve for o_2
 *   ...
 *   Combine all layers → full preimage
 * Returns sig (length n), or NULL on failure after retries. */
gf256* rainbow_sign(const rainbow_keypair_t* kp,
                    const gf256* message_hash,
                    int max_retries);

/* ── Verify (L5) ────────────────────────────────────────── */

int rainbow_verify(const rainbow_keypair_t* kp,
                   const gf256* message_hash,
                   const gf256* signature);

/* ── Beullens Attack Simulation (L8, L9) ──────────────── */

/* Simulate the rank attack that broke Rainbow.
 * Tries to find linear combinations of public polynomials that
 * reveal the oil subspace at each layer.
 * Returns 1 if attack succeeds, 0 if it fails. */
int rainbow_beullens_attack(const rainbow_keypair_t* kp,
                             affine_transform_t** recovered_S);

/* ── Parameter Analysis (L7, L8) ───────────────────────── */

/* Estimate security level against known attacks */
int rainbow_security_bits(const rainbow_params_t* p);

/* Key sizes */
size_t rainbow_public_key_bytes(const rainbow_params_t* p);
size_t rainbow_signature_bytes(const rainbow_params_t* p);

#endif /* RAINBOW_H */
