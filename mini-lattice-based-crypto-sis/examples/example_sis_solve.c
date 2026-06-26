/**
 * example_sis_solve.c ? Demonstrate SIS problem setup and solution verification.
 *
 * This example shows:
 *   1. Parameter selection for a basic SIS instance
 *   2. Creating a random SIS instance (matrix A in Z_q^{n x m})
 *   3. Attempting to find (via brute force for small params) short solutions
 *   4. Verifying found solutions
 *   5. Computing expected solution counts and security estimates
 *
 * The parameters are kept intentionally small for demonstration.
 * Real-world SIS uses n >= 256, m >= 2048, q ~ 2^16.
 */

#include "lattice.h"
#include "sis.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

int main(void)
{
    printf("=== SIS Problem Solver Demo ===\n\n");

    /* 1. Set up SIS parameters (toy parameters for demo) */
    sis_params_t params;
    params.n = 4;
    params.m = 20;
    params.q = 17;
    params.beta = 8;
    params.beta_l2 = 8.0;

    printf("SIS Parameters:\n");
    printf("  n     = %zu (security rows)\n", params.n);
    printf("  m     = %zu (sample columns)\n", params.m);
    printf("  q     = %lld (modulus)\n", (long long)params.q);
    printf("  beta  = %lld (norm bound)\n", (long long)params.beta);

    bool valid = sis_params_validate(&params);
    printf("  Valid = %s\n\n", valid ? "YES" : "NO");

    /* 2. Create SIS instance with random A */
    printf("Generating random SIS instance A in Z_%lld^{%d x %d}...\n",
           (long long)params.q, (int)params.n, (int)params.m);

    sis_instance_t *inst = sis_instance_create(&params);
    if (!inst) {
        printf("Error: Could not create SIS instance.\n");
        return 1;
    }
    printf("Instance created successfully.\n\n");

    /* 3. Display the matrix A */
    printf("Matrix A (%d x %d) mod %d:\n", (int)inst->lattice->n,
           (int)inst->lattice->m, (int)inst->lattice->q);
    for (size_t i = 0; i < inst->lattice->n; i++) {
        printf("  Row %zu: [", i);
        for (size_t j = 0; j < inst->lattice->m && j < 10; j++) {
            printf(" %2lld", (long long)inst->lattice->A[i][j]);
        }
        if (inst->lattice->m > 10) printf(" ...");
        printf(" ]\n");
    }
    printf("\n");

    /* 4. Estimate security and expected solution count */
    double sec_bits = sis_estimate_security_bits(&params);
    double exp_count = sis_expected_solution_count(&params);
    double lambda1 = lattice_gaussian_heuristic_lambda1(inst->lattice);

    printf("Analysis:\n");
    printf("  Estimated security         = %.1f bits\n", sec_bits);
    printf("  Expected solution count    = %.6g\n", exp_count);
    printf("  Gaussian heuristic lambda1 = %.3f\n", lambda1);
    printf("  Ajtai reduction applies    = %s\n",
           sis_ajtai_reduction_applies(&params) ? "YES" : "NO");
    printf("  SIVP approximation factor  = %.1f\n\n",
           sis_ajtai_sivp_factor(&params));

    /* 5. Attempt brute-force solution search (very small params only) */
    printf("Searching for SIS solutions (toy brute-force)...\n");
    int found = 0;
    lattice_vector_t *x = lattice_vector_alloc(params.m);

    /* Try small ternary vectors {-1, 0, 1}^m */
    #define MAX_SEARCH 100000
    int coeffs[3] = {-1, 0, 1};

    for (int trial = 0; trial < MAX_SEARCH && found < 3; trial++) {
        for (size_t j = 0; j < params.m; j++) {
            x->coeffs[j] = coeffs[rand() % 3];
        }

        if (lattice_check_membership(inst->lattice, x)) {
            found++;
            double norm = lattice_vector_norm_l2(x);
            printf("  Solution #%d: ||x|| = %.3f, Linf = %lld\n",
                   found, norm, (long long)lattice_vector_norm_linf(x));
            printf("    x = [");
            for (size_t j = 0; j < params.m && j < 8; j++) {
                printf(" %2lld", (long long)x->coeffs[j]);
            }
            if (params.m > 8) printf(" ...");
            printf(" ]\n");
        }
    }
    if (found == 0) {
        printf("  No short solution found in %d brute-force trials.\n", MAX_SEARCH);
        printf("  (This is expected ? SIS is hard even for small parameters.)\n");
    }

    /* 6. Try a specific solution for A where we know the answer */
    printf("\nConstructing a known SIS solution...\n");

    /* For a simple case: try x = (q, 0, 0, ..., 0) which gives A*x = A_col0 * q = 0 mod q */
    lattice_vector_t *known_x = lattice_vector_alloc(params.m);
    known_x->coeffs[0] = params.q; /* q * A_col0 = 0 mod q */
    bool is_solution = lattice_check_membership(inst->lattice, known_x);
    printf("  x = (q, 0, ...) valid: %s\n", is_solution ? "YES" : "NO");
    if (is_solution) {
        printf("  ||x|| = %.1f (but this is NOT short ? beta = %lld)\n",
               lattice_vector_norm_l2(known_x), (long long)params.beta);
        printf("  This illustrates the non-triviality requirement: ||x|| <= beta.\n");
    }
    lattice_vector_free(known_x);

    /* 7. Demonstrate ISIS */
    printf("\n--- Inhomogeneous SIS (ISIS) ---\n");
    isis_instance_t *isis = isis_instance_create(&params);
    printf("ISIS target u = [");
    for (size_t i = 0; i < params.n && i < 8; i++) {
        printf(" %lld", (long long)isis->target->coeffs[i]);
    }
    printf(" ]\n");

    sis_solution_t sol;
    sol.x = lattice_vector_alloc(params.m);
    sol.x->coeffs[0] = 1;
    sol.norm_l2 = 1.0;
    sol.norm_linf = 1;
    bool isis_ok = isis_verify_solution(isis, &sol);
    printf("Random vector valid ISIS sol: %s\n", isis_ok ? "YES" : "NO");
    lattice_vector_free(sol.x);
    isis_instance_free(isis);

    /* 8. Ring-SIS check */
    printf("\n--- Ring-SIS ---\n");
    printf("Ring-SIS suitable (n=4, q=17): %s\n",
           sis_is_ring_suitable(4, 17) ? "YES" : "NO");
    printf("Ring-SIS storage improvement for n=256: %.0fx\n",
           sis_ring_storage_improvement(256));

    /* Cleanup */
    lattice_vector_free(x);
    sis_instance_free(inst);

    printf("\n=== Demo Complete ===\n");
    return 0;
}
