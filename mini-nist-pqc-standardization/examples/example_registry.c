/**
 * example_registry.c - NIST PQC Algorithm Registry Demo
 *
 * Demonstrates: creating a registry, populating default algorithms,
 * querying by family/round, and printing a summary.
 */

#include <stdio.h>
#include <stdlib.h>
#include "../include/nist_pqc.h"

int main(void) {
    printf("=== NIST PQC Algorithm Registry Demo ===\n\n");

    /* Create and populate the default registry */
    NistAlgorithmRegistry *reg = nist_registry_populate_default();
    if (!reg) {
        fprintf(stderr, "Failed to create registry\n");
        return 1;
    }

    printf("Registry populated with %zu algorithms.\n\n", reg->count);

    /* Query by family */
    printf("Algorithms by Family:\n");
    for (int f = 0; f < FAMILY_COUNT; f++) {
        size_t n = nist_registry_count_by_family(reg, (AlgorithmFamily)f);
        printf("  %-18s: %zu\n",
               nist_algorithm_family_name((AlgorithmFamily)f), n);
    }

    /* Query by round */
    printf("\nAlgorithms by Status:\n");
    size_t std = nist_registry_count_by_round(reg, NIST_PQC_STANDARDIZED);
    size_t r4  = nist_registry_count_by_round(reg, NIST_PQC_ROUND_4);
    size_t r3  = nist_registry_count_by_round(reg, NIST_PQC_ROUND_3);
    size_t wd  = nist_registry_count_by_round(reg, NIST_PQC_WITHDRAWN);
    printf("  Standardized (FIPS): %zu\n", std);
    printf("  Round 4 (ongoing):   %zu\n", r4);
    printf("  Round 3:             %zu\n", r3);
    printf("  Withdrawn/Broken:    %zu\n", wd);

    /* Standardized algorithms */
    printf("\nStandardized NIST PQC Algorithms:\n");
    NistAlgorithmId ids[16];
    size_t n_std = nist_registry_get_standardized(reg, ids, 16);
    for (size_t i = 0; i < n_std; i++) {
        const NistAlgorithmDescriptor *a = nist_registry_find(reg, ids[i]);
        if (a) {
            printf("  %-25s  ->  %s\n", a->name, a->fips_designation);
            printf("    Family: %s  |  Security: %s\n",
                   nist_algorithm_family_name(a->family),
                   nist_security_category_name(a->security_category));
            printf("    pk=%zub  sk=%zub  %s=%zub  ss=%zub\n",
                   a->public_key_size, a->secret_key_size,
                   a->primitive == PRIMITIVE_KEM ? "ct" : "sig",
                   a->primitive == PRIMITIVE_KEM
                       ? a->ciphertext_size : a->signature_size,
                   a->shared_secret_size);
        }
    }

    /* Look up a specific algorithm */
    printf("\nLookup: NIST_ALG_SIKE\n");
    const NistAlgorithmDescriptor *sike = nist_registry_find(reg, NIST_ALG_SIKE);
    if (sike) {
        printf("  Name:       %s\n", sike->name);
        printf("  Family:     %s\n", nist_algorithm_family_name(sike->family));
        printf("  Status:     %s\n", nist_round_name(sike->current_round));
        printf("  Assumption: %s\n", sike->hardness_assumption);
        printf("  Note: SIKE was broken by Castryck-Decru (2022).\n");
    }

    /* Print full summary */
    printf("\n");
    nist_registry_print_summary(reg);

    /* Cleanup */
    nist_registry_destroy(reg);
    printf("\n=== Registry Demo Complete ===\n");
    return 0;
}
