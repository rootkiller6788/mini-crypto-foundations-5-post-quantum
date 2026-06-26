/*
 * example_grobner.c — Gröbner Basis and XL Algorithm Example
 *
 * Demonstrates Buchberger's algorithm for computing Gröbner bases,
 * F4-style computation, ideal membership testing, and XL algorithm.
 *
 * L5: Buchberger's algorithm, F4, XL
 * L8: Degree of regularity, Hilbert series, Hybrid approach
 *
 * Reference: Faugère (JSC 1999), Courtois-Klimov-Patarin-Youssef (2000)
 */

#include "xl_grobner.h"
#include "gf256.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("╔══════════════════════════════════════════╗\n");
    printf("║  Gröbner Basis & XL Algorithm Demo       ║\n");
    printf("╚══════════════════════════════════════════╝\n\n");

    /* Part 1: Gröbner basis computation */
    printf("── Part 1: Buchberger's Algorithm ──\n");

    /* System: x1 + x2 = 1, x1*x2 = 0 over GF(256) */
    sparse_poly_t* f1 = sparse_poly_alloc(2, MONO_GRLEX);
    size_t e10[2] = {1, 0}; sparse_poly_add_term(f1, 1, e10);
    size_t e01[2] = {0, 1}; sparse_poly_add_term(f1, 1, e01);
    size_t e00[2] = {0, 0}; sparse_poly_add_term(f1, 1, e00);

    sparse_poly_t* f2 = sparse_poly_alloc(2, MONO_GRLEX);
    size_t e11[2] = {1, 1}; sparse_poly_add_term(f2, 1, e11);

    printf("System:\n");
    printf("  f1 = "); sparse_poly_print(f1);
    printf("  f2 = "); sparse_poly_print(f2);

    /* Compute Gröbner basis */
    sparse_poly_t* generators[2] = {f1, f2};
    size_t basis_size = 0;
    sparse_poly_t** basis = grobner_buchberger(generators, 2, 2,
                                                MONO_GRLEX, &basis_size);

    printf("\nGröbner basis (%zu elements):\n", basis_size);
    for (size_t i = 0; i < basis_size; i++) {
        printf("  g%zu = ", i);
        sparse_poly_print(basis[i]);
    }

    /* Test ideal membership */
    printf("\nIdeal membership tests:\n");
    int f1_in = grobner_ideal_membership(f1, basis, basis_size);
    printf("  f1 ∈ ⟨basis⟩: %s\n", f1_in ? "YES" : "NO");
    int f2_in = grobner_ideal_membership(f2, basis, basis_size);
    printf("  f2 ∈ ⟨basis⟩: %s\n", f2_in ? "YES" : "NO");

    /* Clean up basis */
    for (size_t i = 0; i < basis_size; i++) sparse_poly_free(basis[i]);
    free(basis);
    sparse_poly_free(f1);
    sparse_poly_free(f2);

    /* Part 2: F4-style computation */
    printf("\n── Part 2: F4-style Gröbner Basis ──\n");
    sparse_poly_t* g1 = sparse_poly_alloc(2, MONO_GREVLEX);
    size_t ea[2] = {1, 0}; sparse_poly_add_term(g1, 1, ea);
    size_t eb[2] = {0, 1}; sparse_poly_add_term(g1, 1, eb);

    sparse_poly_t* g2 = sparse_poly_alloc(2, MONO_GREVLEX);
    size_t ec[2] = {1, 1}; sparse_poly_add_term(g2, 1, ec);

    sparse_poly_t* gens_f4[2] = {g1, g2};
    size_t f4_size = 0;
    sparse_poly_t** basis_f4 = grobner_f4(gens_f4, 2, 2,
                                           MONO_GREVLEX, &f4_size);

    printf("F4 basis (%zu elements):\n", f4_size);
    for (size_t i = 0; i < f4_size; i++) {
        printf("  g%zu = ", i);
        sparse_poly_print(basis_f4[i]);
    }

    for (size_t i = 0; i < f4_size; i++) sparse_poly_free(basis_f4[i]);
    free(basis_f4);
    sparse_poly_free(g1);
    sparse_poly_free(g2);

    /* Part 3: Degree of Regularity and Complexity */
    printf("\n── Part 3: Complexity Analysis ──\n");

    printf("Degree of regularity:\n");
    printf("  m=n=10:     d_reg = %zu\n",
           degree_of_regularity(10, 10));
    printf("  m=12, n=10: d_reg = %zu\n",
           degree_of_regularity(10, 12));
    printf("  m=15, n=10: d_reg = %zu\n",
           degree_of_regularity(10, 15));

    double hs_coeff;
    hilbert_series_coeff(10, 10, 3, &hs_coeff);
    printf("\nHilbert series coeff (n=10, m=10, d=3): %.2f\n",
           hs_coeff);

    printf("Hybrid optimal k:\n");
    printf("  k_opt(n=20, m=20) = %zu\n",
           hybrid_optimal_k(20, 20));
    printf("  k_opt(n=20, m=40) = %zu\n",
           hybrid_optimal_k(20, 40));

    printf("\n✅ Gröbner basis demo complete.\n");
    return 0;
}
