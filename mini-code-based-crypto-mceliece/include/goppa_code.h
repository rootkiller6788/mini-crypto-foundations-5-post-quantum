/**
 * goppa_code.h ? Binary Goppa Codes for McEliece Cryptosystem
 *
 * Goppa codes are a class of linear error-correcting codes defined
 * by a Goppa polynomial g(x) over GF(2^m). They are the core
 * algebraic structure enabling the McEliece cryptosystem's trapdoor.
 *
 * Definition (Binary Goppa Code ?(L, g)):
 *   Let g(x) ? GF(2^m)[x] be a monic polynomial of degree t with
 *   no repeated roots. Let L = {?_0, ..., ?_{n-1}} ? GF(2^m) be a
 *   set of n distinct elements such that g(?_i) ? 0 for all i.
 *
 *   The binary Goppa code ?(L, g) is:
 *     c = (c_0, ..., c_{n-1}) ? F_2^n : ?_{i=0}^{n-1} c_i/(x - ?_i) ? 0 mod g(x)
 *
 *   Equivalently, c ? ?(L,g) iff ? c_i ? 1/(x-?_i) ? 0 (mod g(x)).
 *
 * Properties:
 *   - Parameters: [n, k ? n - mt, d ? 2t+1]
 *   - Capable of correcting up to t errors (Patterson's algorithm)
 *   - The parity-check matrix H has entries h_{i,j} = (?_j)^i / g(?_j)
 *   - H can be expressed as H = V ? D where V is a Vandermonde-like
 *     matrix and D is diagonal
 *
 * Trapdoor: Given g(x) and L, decoding is polynomial-time (Patterson).
 *           Without them, decoding is NP-complete (syndrome decoding).
 *
 * Reference: Goppa, V.D. "A new class of linear correcting codes",
 *   Problems of Information Transmission, 6(3):207-212, 1970.
 *   McEliece, R.J. "A Public-Key Cryptosystem Based on Algebraic
 *   Coding Theory", DSN Progress Report 42-44:114-116, 1978.
 *   Berlekamp, E.R. "Goppa codes", IEEE Trans. IT, 19(5):590-592, 1973.
 *
 * Knowledge coverage:
 *   L1: Goppa code definition, Goppa polynomial, support set
 *   L2: Trapdoor one-way function, decoding as hidden structure
 *   L3: GF(2^m) polynomial ring, rational function field, H = V?D
 *   L4: Patterson (1975): O(nt) decoding algorithm correctness
 *   L5: Patterson's algorithm implementation
 */

#ifndef GOPPA_CODE_H
#define GOPPA_CODE_H

#include "gf2.h"
#include "gf2m.h"
#include "linear_code.h"

/* L1: Support set L ? the evaluation points for the Goppa code.
 * Each L[i] must be a distinct element of GF(2^m) and g(L[i]) != 0. */
typedef struct {
    int      n;          /* size of support set */
    gf2m_t  *elements;   /* array of n GF(2^m) elements */
} goppa_support_t;

/* L1: Goppa polynomial g(x) ? GF(2^m)[x], monic, degree t.
 * Must be squarefree: gcd(g, g') = 1. */
typedef struct {
    int            t;    /* degree of Goppa polynomial (error capacity) */
    gf2m_poly_t   *poly; /* the polynomial g(x) */
} goppa_polynomial_t;

/* L1: Binary Goppa Code complete descriptor */
typedef struct {
    int                  m;       /* extension degree: GF(2^m) */
    int                  n;       /* code length */
    int                  k;       /* code dimension */
    int                  t;       /* error correction capacity */
    goppa_support_t     *L;       /* support set {?_0, ..., ?_{n-1}} */
    goppa_polynomial_t  *g;       /* Goppa polynomial g(x) */
    gf2m_field_t        *field;   /* underlying GF(2^m) field */
    linear_code_t       *code;    /* the binary linear code [n,k,>=2t+1] */
} goppa_code_t;

/* ===================================================================
 * L2-L3: Goppa Code Construction
 * =================================================================== */

/**
 * goppa_support_create ? Create a support set from an array of GF(2^m) elements.
 *
 * Verifies that all elements are distinct and not roots of g(x).
 * Complexity: O(n?) for distinctness check.
 */
goppa_support_t* goppa_support_create(int n, const gf2m_t *elements);

void goppa_support_free(goppa_support_t *L);

/**
 * goppa_polynomial_create ? Create a Goppa polynomial.
 *
 * g(x) must be monic, degree t, squarefree over GF(2^m).
 * Verifies gcd(g, g') = 1 (squarefree condition).
 */
goppa_polynomial_t* goppa_polynomial_create(const gf2m_field_t *field,
                                            const gf2m_poly_t *poly);
void goppa_polynomial_free(goppa_polynomial_t *gp);

/**
 * goppa_code_create ? Construct a binary Goppa code ?(L, g).
 *
 * Algorithm:
 *   1. Compute parity-check matrix H_{t?n} over GF(2^m):
 *        H_{i,j} = (L[j])^i / g(L[j])   for i=0..t-1, j=0..n-1
 *   2. Convert H to binary matrix: each GF(2^m) entry ? m rows (m?t rows total)
 *      using GF(2)-basis expansion. The binary H is (mt)?n.
 *   3. Compute G from H in systematic form.
 *   4. Resulting code has parameters [n, k>=n-mt, d>=2t+1].
 *
 * Theorem (Goppa, 1970): ?(L,g) is an [n, k>=n-mt, d>=2t+1] binary linear code
 * capable of correcting up to t errors.
 *
 * Complexity: O(n ? t + mt ? n?) for G computation.
 *
 * Reference: MacWilliams & Sloane (1977), Chapter 12, ?3.
 */
goppa_code_t* goppa_code_create(const gf2m_field_t *field,
                                const goppa_support_t *L,
                                const goppa_polynomial_t *g);

void goppa_code_free(goppa_code_t *gc);

/**
 * goppa_build_parity_check ? Build the parity-check matrix H over GF(2^m).
 *
 * H is a t?n matrix over GF(2^m):
 *   H_{i,j} = (?_j)^i / g(?_j)  where ?_j = L->elements[j]
 *
 * This matrix is the Vandermonde ? Diagonal form:
 *   H = V ? D
 *   V_{i,j} = (?_j)^i  (Vandermonde, rows i=0..t-1)
 *   D_{j,j} = 1 / g(?_j)  (diagonal)
 *
 * Complexity: O(t ? n). Reference: MacWilliams & Sloane, ?12.3.
 */
gf2mat_t* goppa_build_parity_check_gf2m(const goppa_code_t *gc);

/**
 * goppa_compute_syndrome ? Compute syndrome polynomial S(x) from received y.
 *
 * S(x) = ?_{i=0}^{n-1} y_i / (x - ?_i)  mod g(x)
 *
 * where y ? F_2^n is the received word. The syndrome polynomial
 * is the input to Patterson's decoding algorithm.
 *
 * Complexity: O(n ? t).
 */
gf2m_poly_t* goppa_compute_syndrome_poly(const goppa_code_t *gc,
                                          const gf2vec_t *y);

/**
 * goppa_get_params ? Return [n,k,t] parameters.
 */
void goppa_get_params(const goppa_code_t *gc, int *n, int *k, int *t);

/**
 * goppa_patterson_decode ? Decode received word using Patterson's algorithm.
 *
 * Patterson's algorithm (1975) solves the key equation over GF(2^m)[x]
 * to find the error locator polynomial sigma(x), whose roots identify
 * error positions. For binary Goppa codes, sigma(x) = a(x)^2 + x*b(x)^2
 * is found via extended GCD with the Goppa polynomial g(x).
 *
 * Complexity: O(n*t + t^2).
 * Reference: Patterson, N.J. "The algebraic decoding of Goppa codes",
 *   IEEE Trans. IT, 21(2):203-207, 1975.
 *
 * Returns: corrected codeword, or NULL if decoding fails.
 */
gf2vec_t* goppa_patterson_decode(const goppa_code_t *gc, const gf2vec_t *y);

/**
 * goppa_print ? Print Goppa code description.
 */
void goppa_print(const goppa_code_t *gc);

#endif /* GOPPA_CODE_H */
