/**
 * security_levels.c - NIST Security Level Framework Implementation
 *
 * Implements the quantitative mapping between classical and quantum
 * bit-strength under NIST PQC security categories 1-5 using the
 * Grover algorithm speedup model and the Mosca migration framework.
 *
 * Core Concepts:
 *   Classical security: log2(gate count) to break via best known attack
 *   Quantum security:   classical / Grover factor (square-root speedup)
 *   Mosca model:        x < y + z implies urgent migration needed
 *
 * Knowledge Coverage:
 *   L2: Grover quantum speedup model for symmetric cryptography
 *   L4: Mosca theorem on key migration timing
 *   L7: Practical security lifetime planning (data protection)
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "../include/security_levels.h"

/* ============================================================
 * Precomputed Security Level Table
 *
 * Each NIST category is bound to an equivalent classical hardness
 * level (AES or SHA) with well-known gate-count estimates.
 * ============================================================ */

static const NistSecurityLevelDescriptor security_levels[] = {
    {
        .category = NIST_SECURITY_CAT_1,
        .category_name = "Category 1",
        .classical_equivalent = "AES-128 key search",
        .classical_bit_strength = CLASSICAL_AES128_GATES,
        .quantum_bit_strength = QUANTUM_AES128_SECURITY,
        .min_public_key_bytes = 800,
        .min_ciphertext_bytes = 768,
        .min_signature_bytes = 2420,
        .requires_side_channel_protection = false
    },
    {
        .category = NIST_SECURITY_CAT_2,
        .category_name = "Category 2",
        .classical_equivalent = "SHA-256 collision",
        .classical_bit_strength = CLASSICAL_SHA256_GATES,
        .quantum_bit_strength = QUANTUM_SHA256_SECURITY,
        .min_public_key_bytes = 1312,
        .min_ciphertext_bytes = 768,
        .min_signature_bytes = 2420,
        .requires_side_channel_protection = false
    },
    {
        .category = NIST_SECURITY_CAT_3,
        .category_name = "Category 3",
        .classical_equivalent = "AES-192 key search",
        .classical_bit_strength = CLASSICAL_AES192_GATES,
        .quantum_bit_strength = QUANTUM_AES192_SECURITY,
        .min_public_key_bytes = 1184,
        .min_ciphertext_bytes = 1088,
        .min_signature_bytes = 3293,
        .requires_side_channel_protection = true
    },
    {
        .category = NIST_SECURITY_CAT_4,
        .category_name = "Category 4",
        .classical_equivalent = "SHA-384 collision",
        .classical_bit_strength = CLASSICAL_SHA384_GATES,
        .quantum_bit_strength = QUANTUM_SHA384_SECURITY,
        .min_public_key_bytes = 1568,
        .min_ciphertext_bytes = 1568,
        .min_signature_bytes = 4595,
        .requires_side_channel_protection = true
    },
    {
        .category = NIST_SECURITY_CAT_5,
        .category_name = "Category 5",
        .classical_equivalent = "AES-256 key search",
        .classical_bit_strength = CLASSICAL_AES256_GATES,
        .quantum_bit_strength = QUANTUM_AES256_SECURITY,
        .min_public_key_bytes = 1568,
        .min_ciphertext_bytes = 1568,
        .min_signature_bytes = 4595,
        .requires_side_channel_protection = true
    },
};

#define NUM_CATEGORIES (sizeof(security_levels) / sizeof(security_levels[0]))

/* ============================================================
 * Security Level Lookup
 * ============================================================ */

const NistSecurityLevelDescriptor *security_level_get(NistSecurityCategory cat) {
    for (size_t i = 0; i < NUM_CATEGORIES; i++) {
        if (security_levels[i].category == cat)
            return &security_levels[i];
    }
    return NULL;
}

double security_level_classical_strength(NistSecurityCategory cat) {
    const NistSecurityLevelDescriptor *desc = security_level_get(cat);
    return desc ? desc->classical_bit_strength : 0.0;
}

double security_level_quantum_strength(NistSecurityCategory cat) {
    const NistSecurityLevelDescriptor *desc = security_level_get(cat);
    return desc ? desc->quantum_bit_strength : 0.0;
}

/* ============================================================
 * Security Comparison
 *
 * Compares two NIST categories by their quantum bit-strength.
 * Uses the Grover-adjusted quantum cost model.
 * ============================================================ */

SecurityComparison security_level_compare_categories(
    NistSecurityCategory cat_a, NistSecurityCategory cat_b)
{
    SecurityComparison cmp;
    memset(&cmp, 0, sizeof(cmp));
    cmp.cat_a = cat_a;
    cmp.cat_b = cat_b;
    cmp.quantum_strength_a = security_level_quantum_strength(cat_a);
    cmp.quantum_strength_b = security_level_quantum_strength(cat_b);

    if (cmp.quantum_strength_a == 0.0 || cmp.quantum_strength_b == 0.0) {
        cmp.a_is_stronger = false;
        cmp.strength_difference = 0.0;
        return cmp;
    }

    cmp.a_is_stronger = (cmp.quantum_strength_a > cmp.quantum_strength_b);
    /* log2 ratio: difference of log2 values = log2(ratio) */
    cmp.strength_difference =
        cmp.quantum_strength_a - cmp.quantum_strength_b;
    if (cmp.strength_difference < 0)
        cmp.strength_difference = -cmp.strength_difference;
    return cmp;
}

/* ============================================================
 * Security Margin Analysis
 *
 * Evaluates whether an algorithm's claimed quantum security
 * meets or exceeds its target NIST category requirement.
 *
 * Assessment thresholds:
 *   margin >= 10 bits: "comfortable"
 *   0 <= margin < 10:  "adequate"
 *   -10 <= margin < 0: "marginal"
 *   margin < -10:      "insufficient"
 * ============================================================ */

SecurityMarginAnalysis security_level_analyze_margin(
    NistAlgorithmId algorithm,
    NistSecurityCategory claimed_category,
    double claimed_quantum_strength)
{
    SecurityMarginAnalysis analysis;
    memset(&analysis, 0, sizeof(analysis));
    analysis.algorithm = algorithm;
    analysis.claimed_category = claimed_category;
    analysis.claimed_quantum_strength = claimed_quantum_strength;
    analysis.category_required_strength =
        security_level_quantum_strength(claimed_category);

    analysis.security_margin =
        claimed_quantum_strength - analysis.category_required_strength;
    analysis.meets_category = (analysis.security_margin >= 0.0);

    if (analysis.security_margin >= 10.0)
        analysis.assessment = "comfortable";
    else if (analysis.security_margin >= 0.0)
        analysis.assessment = "adequate";
    else if (analysis.security_margin >= -10.0)
        analysis.assessment = "marginal";
    else
        analysis.assessment = "insufficient";

    return analysis;
}

/* ============================================================
 * Security Sufficiency Check
 * ============================================================ */

bool security_level_is_sufficient(double claimed_quantum_strength,
                                   NistSecurityCategory target_category) {
    double required = security_level_quantum_strength(target_category);
    return claimed_quantum_strength >= required;
}

/* ============================================================
 * Mosca Model for Key Migration Timing
 *
 * Michele Mosca (2013, 2015): "If the probability of a
 * large-scale quantum computer existing within x years is
 * non-negligible, and the sum of data lifetime y and migration
 * time z exceeds x, then we must migrate now."
 *
 * Decision rule:
 *   If (data_lifetime + migration_time) > quantum_arrival_time
 *      then recommend HIGHER category (more conservative)
 *   Otherwise, the standard recommendation suffices.
 *
 * For planning, we add a 5-year buffer:
 *   effective_years = data_lifetime + migration_time + 5
 *
 * Recommendations:
 *   effective_years <= 10: Category 1
 *   effective_years <= 20: Category 3
 *   effective_years <= 50: Category 5
 *   effective_years > 50:  Category 5 (max available)
 * ============================================================ */

NistSecurityCategory security_level_recommend_for_lifetime(
    int data_lifetime_years,
    int estimated_quantum_arrival_years,
    int migration_time_years)
{
    /* Mosca condition: urgent if x <= y + z */
    int sum_lifetime_migration = data_lifetime_years + migration_time_years;
    bool urgent = (sum_lifetime_migration >= estimated_quantum_arrival_years);

    /* Effective horizon: how long must the crypto last? */
    int effective_years = data_lifetime_years + migration_time_years;

    /* Add a 5-year buffer for safety margin */
    effective_years += 5;

    if (urgent) {
        /* Urgent migration: recommend strongest available */
        return NIST_SECURITY_CAT_5;
    }

    /* Graduated recommendation based on protection horizon */
    if (effective_years <= 10)
        return NIST_SECURITY_CAT_1;
    else if (effective_years <= 20)
        return NIST_SECURITY_CAT_3;
    else
        return NIST_SECURITY_CAT_5;
}

/* ============================================================
 * Security Comparison Table Printer
 *
 * Produces a formatted table of all NIST security categories
 * with their classical and quantum bit-strength estimates.
 * ============================================================ */

void security_level_print_comparison_table(void) {
    printf("===== NIST PQC Security Categories =====\n\n");
    printf("%-12s %-20s %12s %12s %12s\n",
           "Category", "Equivalent To", "Classical", "Quantum",
           "Margin");
    printf("%-12s %-20s %12s %12s %12s\n",
           "--------", "-------------", "---------", "-------",
           "------");

    for (size_t i = 0; i < NUM_CATEGORIES; i++) {
        const NistSecurityLevelDescriptor *sl = &security_levels[i];
        double margin = sl->classical_bit_strength -
                        sl->quantum_bit_strength;
        printf("Cat %-6d %-20s %9.1f bits %9.1f bits %9.1f bits\n",
               sl->category,
               sl->classical_equivalent,
               sl->classical_bit_strength,
               sl->quantum_bit_strength,
               margin);
    }

    printf("\nGrover speedup factor: %.1fx (square-root of search space)\n",
           GROVER_SPEEDUP_FACTOR);
    printf("Quantum security = Classical security / Grover factor\n");

    /* Show side-channel recommendations */
    printf("\nSide-Channel Protection Recommendations:\n");
    for (size_t i = 0; i < NUM_CATEGORIES; i++) {
        const NistSecurityLevelDescriptor *sl = &security_levels[i];
        printf("  Cat %d: %s\n", sl->category,
               sl->requires_side_channel_protection
                   ? "Recommended" : "Optional");
    }
}
