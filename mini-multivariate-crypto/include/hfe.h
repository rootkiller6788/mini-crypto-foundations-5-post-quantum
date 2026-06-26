/*
 * hfe.h — Hidden Field Equations (HFE)
 *
 * HFE (Patarin, Eurocrypt 1996) is the foundational multivariate encryption
 * scheme. It constructs a trapdoor using the isomorphism between:
 *   - The n-dimensional vector space GF(q)^n
 *   - The degree-n extension field GF(q^n)
 *
 * L1 Definition:
 *   HFE uses a univariate polynomial Q(X) over the extension field E = GF(q^n):
 *     Q(X) = Σ_{i=0}^{D-1} Σ_{j=i}^{D-1} A_{i,j} X^{q^i + q^j}
 *          + Σ_{i=0}^{D-1} B_i X^{q^i} + C
 *   where A_{i,j}, B_i, C ∈ E, and D is a small degree bound (typically ≤ 513).
 *
 *   The public key is derived by:
 *     1. Represent Q as n multivariate polynomials over GF(q) via φ⁻¹
 *     2. Compose with secret affine maps S and T
 *   → P = T ∘ φ⁻¹ ∘ Q ∘ φ ∘ S
 *
 * L2 Core Concepts:
 *   - Extension field isomorphism φ: GF(q)^n ↔ GF(q^n)
 *   - The Q(X) polynomial has low degree in X but high degree in the Frobenius
 *     automorphisms X → X^{q^i}
 *   - Inversion uses Berlekamp's algorithm to find roots of Q(X) - y = 0
 *
 * L3 Mathematical Structure:
 *   - φ is defined by choosing a basis (β_1,...,β_n) of E over GF(q)
 *   - φ(x_1,...,x_n) = Σ x_i β_i
 *   - The Frobenius map σ: a → a^q is GF(q)-linear
 *   - This is what makes Q(X) produce quadratic multivariate polynomials
 *
 * L4 Security:
 *   - Original HFE broken for small D by Kipnis-Shamir (1999) using relinearization
 *   - HFE-: remove some public polynomials (makes inversion harder for attacker)
 *   - HFE/v: add vinegar variables (mixes UOV + HFE)
 *   HFE- and HFE/v+ are the basis of QUARTZ and GeMSS (NIST candidates)
 *
 * L5 Inversion Algorithm:
 *   Given y ∈ GF(q)^m and private key (S, T, Q, φ):
 *     1. y' = T^{-1}(y)
 *     2. Y = φ(y')  [embed into E]
 *     3. Find roots of Q(X) - Y = 0 in E  [Berlekamp or Cantor-Zassenhaus]
 *     4. For each root X, compute x' = φ^{-1}(X)
 *     5. x = S^{-1}(x')
 *     6. Verify: use redundancy to select correct preimage
 *
 * Reference: Patarin (Eurocrypt 1996) "Hidden Fields Equations (HFE) and
 *            Isomorphisms of Polynomials (IP): Two New Families of
 *            Asymmetric Algorithms"
 *            Kipnis & Shamir (Crypto 1999) "Cryptanalysis of the HFE
 *            Public Key Cryptosystem"
 *            Ding, Gower & Schmidt (2006) "Multivariate Public Key
 *            Cryptosystems" §3
 * Courses: MIT 6.875 §13, Princeton COS 522 §10
 */

#ifndef HFE_H
#define HFE_H

#include "gf256.h"
#include "multivariate_poly.h"
#include <stddef.h>
#include <stdint.h>

/* ── Extension Field Representation (L3) ───────────────── */

/* E = GF(q^n) represented as GF(q)[x] / (irreducible polynomial of degree n)
 * Here q = 256, so E = GF(256^n) ≅ GF(2^(8n)).
 * We represent E elements as length-n vectors over GF(256). */
typedef struct {
    gf256*       coeffs;      /* length n, coeffs[i] ∈ GF(256) */
    size_t       n;           /* extension degree */
    gf256_poly*  modulus;     /* irreducible degree-n polynomial over GF(256) */
} ext_field_t;

ext_field_t* ext_field_alloc(size_t n);
void         ext_field_free(ext_field_t* f);

/* Arithmetic in extension field */
void ext_field_add(gf256* dst, const gf256* a, const gf256* b, const ext_field_t* E);
void ext_field_sub(gf256* dst, const gf256* a, const gf256* b, const ext_field_t* E);
void ext_field_mul(gf256* dst, const gf256* a, const gf256* b, const ext_field_t* E);
void ext_field_inv(gf256* dst, const gf256* a, const ext_field_t* E);
/* Frobenius: a → a^q, i.e., raise to the 256th power */
void ext_field_frobenius(gf256* dst, const gf256* a, const ext_field_t* E);
/* Power: dst = a^k where k is a large integer */
void ext_field_pow(gf256* dst, const gf256* a, const uint64_t* k,
                    const ext_field_t* E);
/* Evaluate univariate poly Q(X) over extension field */
void ext_field_poly_eval(gf256* dst, const gf256_poly* Q,
                          const gf256* X, const ext_field_t* E);

/* ── HFE Core Polynomial (L1, L3) ──────────────────────── */

/* HFE secret polynomial Q(X) = Σ_{i≤j<D} A_{ij} X^{q^i+q^j} + Σ_i B_i X^{q^i} + C
 * Stored as coefficients for each (i,j) pair and linear part. */

typedef struct {
    gf256*  coeff_quad;     /* length D*(D+1)/2: quadratic coeff A_{i,j} ∈ E */
    gf256*  coeff_lin;      /* length D: linear coeff B_i ∈ E */
    gf256   coeff_const;    /* constant term C ∈ E (mod GF(256) embedding) */
    size_t  D;              /* degree bound */
    size_t  n;              /* extension degree */
    ext_field_t* E;         /* the extension field */
} hfe_core_t;

hfe_core_t* hfe_core_random(size_t n, size_t D);
void        hfe_core_free(hfe_core_t* core);

/* Evaluate Q(X) over E: Y = Q(X) */
void hfe_core_eval(gf256* Y, const hfe_core_t* core, const gf256* X);

/* ── HFE Key Pair (L1, L5) ─────────────────────────────── */

typedef struct {
    mq_map_t*           P;      /* public key: m equations in n variables */
    hfe_core_t*         Q;      /* secret HFE polynomial (private) */
    affine_transform_t* S;      /* input affine transform (private) */
    affine_transform_t* T;      /* output affine transform (private) */
    size_t              n;      /* number of variables */
    size_t              m;      /* number of equations */
    size_t              D;      /* degree bound */
    /* For HFE-: r = n - m polynomials are removed from public key */
    int                 minus_variant;
    size_t              r;      /* number of removed polynomials */
} hfe_keypair_t;

/* Generate HFE key pair (full, not minus) */
hfe_keypair_t* hfe_keygen(size_t n, size_t D);
/* Generate HFE- key pair (r public polynomials removed) */
hfe_keypair_t* hfe_minus_keygen(size_t n, size_t D, size_t r);
void           hfe_keypair_free(hfe_keypair_t* kp);

/* ── HFE Encryption (L5) ────────────────────────────────── */

/* Encrypt: c = P(x) where x is random plaintext of length n.
 * Typically uses redundancy (first k bytes of x are fixed) for
 * unambiguous decryption. */
void hfe_encrypt(gf256* ciphertext, const hfe_keypair_t* kp,
                 const gf256* plaintext);

/* ── HFE Decryption (L5) ────────────────────────────────── */

/* Decrypt: find x s.t. P(x) = c using the trapdoor.
 * Steps: T^{-1} → Q^{-1} via root-finding → S^{-1} → verify redundancy.
 * Returns 1 if successful, 0 if no valid preimage found. */
int hfe_decrypt(gf256* plaintext, const hfe_keypair_t* kp,
                const gf256* ciphertext);

/* ── Root Finding over Extension Field (L5) ─────────────── */

/* Find all roots of polynomial R(X) = Q(X) - Y over E.
 * Uses Berlekamp's algorithm for small characteristic.
 * Returns number of roots found, stores in roots (must be preallocated
 * to at least degree(Q) elements). */
size_t hfe_find_roots(gf256* roots, const hfe_core_t* Q,
                       const gf256* Y);

/* ── Basis Conversion (L3) ──────────────────────────────── */

/* Embed vector v ∈ GF(q)^n into extension field E */
void hfe_vector_to_field(gf256* elem, const gf256* v,
                          const gf256_matrix* basis, const ext_field_t* E);

/* Extract vector from extension field element */
void hfe_field_to_vector(gf256* v, const gf256* elem,
                          const gf256_matrix* basis, const ext_field_t* E);

/* ── QUARTZ / GeMSS-style Parameters (L7) ───────────────── */

/* GeMSS-128 parameters from NIST submission */
void hfe_gemss_128_params(size_t* n, size_t* D, size_t* r);

#endif /* HFE_H */
