/**
 * algorithm_family.c - PQC Algorithm Family Classification & Hardness
 *
 * Implements classification of post-quantum algorithms by their
 * underlying mathematical hardness assumptions, family status
 * reports, and the LWE hardness estimator using the Core-SVP
 * BKZ cost model.
 *
 * The five NIST PQC families:
 *   1. Lattice-Based: Module-LWE, Ring-LWE, NTRU, Module-SIS
 *   2. Code-Based:    Syndrome decoding (Goppa, QC-MDPC, QC-LDPC)
 *   3. Hash-Based:    Second-preimage resistance of hash functions
 *   4. Multivariate:  MQ Problem (solving quadratic equations)
 *   5. Isogeny-Based: Supersingular Isogeny Problem (SSI)
 *
 * Knowledge Coverage:
 *   L1: Hardness assumption descriptors, family taxonomy
 *   L2: Quantum vs classical hardness models
 *   L3: LWE parameter space, BKZ cost model
 *   L4: Core-SVP formula, worst-case to average-case reductions
 *   L5: LWE hardness estimation algorithm
 *   L8: BKZ lattice reduction cost modeling (advanced)
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include "../include/algorithm_family.h"
#include "../include/security_levels.h"

/* ============================================================
 * Algorithm-to-Family Mapping
 *
 * Each NIST PQC algorithm is assigned to exactly one family.
 * ============================================================ */

typedef struct {
    NistAlgorithmId algorithm_id;
    AlgorithmFamily family;
    const char *hardness_assumption;
} AlgorithmFamilyEntry;

static const AlgorithmFamilyEntry family_map[] = {
    {NIST_ALG_KYBER,     FAMILY_LATTICE_BASED, "Module-LWE + Module-SIS"},
    {NIST_ALG_DILITHIUM, FAMILY_LATTICE_BASED, "Module-LWE + Module-SIS"},
    {NIST_ALG_FALCON,    FAMILY_LATTICE_BASED, "NTRU + Gaussian sampling"},
    {NIST_ALG_NTRU,      FAMILY_LATTICE_BASED, "NTRU problem"},
    {NIST_ALG_SABER,     FAMILY_LATTICE_BASED, "Module-LWR"},
    {NIST_ALG_SPHINCS_PLUS, FAMILY_HASH_BASED,
     "Second-preimage resistance of SHA-256/SHAKE256"},
    {NIST_ALG_CLASSIC_MCELIECE, FAMILY_CODE_BASED,
     "Syndrome decoding of Goppa codes"},
    {NIST_ALG_BIKE,      FAMILY_CODE_BASED, "QC-MDPC syndrome decoding"},
    {NIST_ALG_HQC,       FAMILY_CODE_BASED, "QC-LDPC syndrome decoding"},
    {NIST_ALG_SIKE,      FAMILY_ISOGENY_BASED,
     "Supersingular Isogeny Problem"},
};

#define FAMILY_MAP_COUNT (sizeof(family_map) / sizeof(family_map[0]))

/* ============================================================
 * Hardness Assumption Descriptors
 *
 * Each hardness assumption is described with its mathematical
 * domain, worst-case connection, known attacks, and quantum
 * resistance status.
 * ============================================================ */

static const HardnessAssumptionDescriptor hardness_descriptors[] = {
    {
        .assumption_name = "Module-LWE",
        .problem_family = "Learning With Errors",
        .mathematical_domain = "R_q^k where R_q = Z_q[x]/(x^256+1)",
        .worst_case_connection =
            "Reduces from Module-SIVP on module lattices",
        .is_quantum_hard = true,
        .has_classical_reduction = true,
        .problem_dimension = 768,
        .best_known_attack = "BKZ lattice reduction with Core-SVP model",
        .best_attack_complexity = 143.0
    },
    {
        .assumption_name = "Module-SIS",
        .problem_family = "Short Integer Solution",
        .mathematical_domain = "R_q^k module lattices",
        .worst_case_connection =
            "Reduces from Module-SIVP with polynomial approximation",
        .is_quantum_hard = true,
        .has_classical_reduction = true,
        .problem_dimension = 768,
        .best_known_attack = "BKZ lattice reduction",
        .best_attack_complexity = 143.0
    },
    {
        .assumption_name = "NTRU",
        .problem_family = "NTRU Lattice Problem",
        .mathematical_domain =
            "Polynomial rings Z_q[x]/(x^N+1) with N prime",
        .worst_case_connection =
            "Related to approx-SVP on ideal lattices",
        .is_quantum_hard = true,
        .has_classical_reduction = false,
        .problem_dimension = 701,
        .best_known_attack =
            "BKZ lattice reduction on NTRU lattice",
        .best_attack_complexity = 143.0
    },
    {
        .assumption_name = "Module-LWR",
        .problem_family = "Learning With Rounding",
        .mathematical_domain = "R_q with deterministic rounding",
        .worst_case_connection =
            "Reduces from Module-LWE (derandomized variant)",
        .is_quantum_hard = true,
        .has_classical_reduction = true,
        .problem_dimension = 768,
        .best_known_attack =
            "BKZ lattice reduction via LWE reduction",
        .best_attack_complexity = 143.0
    },
    {
        .assumption_name = "Syndrome Decoding (Goppa)",
        .problem_family = "Syndrome Decoding",
        .mathematical_domain =
            "Binary Goppa codes [n=6960, k=5412, t=119]",
        .worst_case_connection =
            "Average-case = random binary linear codes",
        .is_quantum_hard = true,
        .has_classical_reduction = false,
        .problem_dimension = 6960,
        .best_known_attack = "Information Set Decoding (ISD)",
        .best_attack_complexity = 143.0
    },
    {
        .assumption_name = "QC-MDPC Syndrome Decoding",
        .problem_family = "Syndrome Decoding",
        .mathematical_domain =
            "Quasi-cyclic moderate density parity-check codes",
        .worst_case_connection = "Related to random QC codes",
        .is_quantum_hard = true,
        .has_classical_reduction = false,
        .problem_dimension = 24646,
        .best_known_attack = "ISD with QC speedup",
        .best_attack_complexity = 128.0
    },
    {
        .assumption_name = "QC-LDPC Syndrome Decoding",
        .problem_family = "Syndrome Decoding",
        .mathematical_domain =
            "Quasi-cyclic low density parity-check codes",
        .worst_case_connection = "Related to random QC codes",
        .is_quantum_hard = true,
        .has_classical_reduction = false,
        .problem_dimension = 57658,
        .best_known_attack = "ISD with QC speedup",
        .best_attack_complexity = 143.0
    },
    {
        .assumption_name = "Second-preimage resistance",
        .problem_family = "Hash Function Security",
        .mathematical_domain =
            "SHA-256/SHAKE256 cryptographic hash functions",
        .worst_case_connection =
            "No worst-case reduction; security from random oracle",
        .is_quantum_hard = true,
        .has_classical_reduction = false,
        .problem_dimension = 0,
        .best_known_attack = "Grover's algorithm (quantum)",
        .best_attack_complexity = 128.0
    },
    {
        .assumption_name = "Supersingular Isogeny Problem",
        .problem_family = "Isogeny Computation",
        .mathematical_domain =
            "Supersingular elliptic curves over F_{p^2}",
        .worst_case_connection = "No known reduction",
        .is_quantum_hard = false,
        .has_classical_reduction = false,
        .problem_dimension = 0,
        .best_known_attack =
            "Castryck-Decru (2022): polynomial-time key recovery",
        .best_attack_complexity = 0.0
    },
};

#define HARDNESS_COUNT \
    (sizeof(hardness_descriptors) / sizeof(hardness_descriptors[0]))

/* ============================================================
 * Algorithm-to-Family Lookup
 * ============================================================ */

AlgorithmFamily algorithm_get_family(NistAlgorithmId id) {
    for (size_t i = 0; i < FAMILY_MAP_COUNT; i++) {
        if (family_map[i].algorithm_id == id)
            return family_map[i].family;
    }
    /* Default: unknown algorithms return LATTICE (unreachable normally) */
    return FAMILY_LATTICE_BASED;
}

const char *algorithm_get_hardness_assumption(NistAlgorithmId id) {
    for (size_t i = 0; i < FAMILY_MAP_COUNT; i++) {
        if (family_map[i].algorithm_id == id)
            return family_map[i].hardness_assumption;
    }
    return "Unknown";
}

/* ============================================================
 * Hardness Assumption Lookup
 * ============================================================ */

const HardnessAssumptionDescriptor *hardness_assumption_lookup(
    const char *assumption_name) {
    if (!assumption_name) return NULL;
    for (size_t i = 0; i < HARDNESS_COUNT; i++) {
        if (strcmp(hardness_descriptors[i].assumption_name,
                   assumption_name) == 0)
            return &hardness_descriptors[i];
    }
    return NULL;
}

/* ============================================================
 * Algorithm Family Report Generation
 *
 * Computes aggregate statistics about a family based on the
 * algorithm registry: how many candidates, how many standardized,
 * how many broken, etc.
 * ============================================================ */

AlgorithmFamilyReport algorithm_family_generate_report(
    AlgorithmFamily family,
    const NistAlgorithmRegistry *registry) {
    AlgorithmFamilyReport report;
    memset(&report, 0, sizeof(report));
    report.family = family;
    report.family_name = "Unknown";

    switch (family) {
        case FAMILY_LATTICE_BASED:
            report.family_name = "Lattice-Based";
            report.primary_assumption = "Module-LWE + Module-SIS";
            report.typical_pk_size = "800-1568 bytes";
            report.typical_sig_size = "1312-4595 bytes";
            report.dominant_family = true;
            report.nist_assessment =
                "Strongest confidence; standardized for both KEM and SIG";
            break;
        case FAMILY_CODE_BASED:
            report.family_name = "Code-Based";
            report.primary_assumption = "Syndrome Decoding";
            report.typical_pk_size = "1541-261120 bytes";
            report.typical_sig_size = "N/A";
            report.dominant_family = false;
            report.nist_assessment =
                "Conservative choice; large public keys but long-studied";
            break;
        case FAMILY_HASH_BASED:
            report.family_name = "Hash-Based";
            report.primary_assumption = "Second-preimage resistance";
            report.typical_pk_size = "32-64 bytes";
            report.typical_sig_size = "7856-29792 bytes";
            report.dominant_family = false;
            report.nist_assessment =
                "Minimal assumptions; large signatures but very small keys";
            break;
        case FAMILY_MULTIVARIATE:
            report.family_name = "Multivariate";
            report.primary_assumption = "MQ Problem";
            report.typical_pk_size = "158000-352188 bytes";
            report.typical_sig_size = "32-66 bytes";
            report.dominant_family = false;
            report.nist_assessment =
                "All candidates broken (Beullens 2022); not recommended";
            break;
        case FAMILY_ISOGENY_BASED:
            report.family_name = "Isogeny-Based";
            report.primary_assumption = "Supersingular Isogeny Problem";
            report.typical_pk_size = "330 bytes";
            report.typical_sig_size = "N/A";
            report.dominant_family = false;
            report.nist_assessment =
                "SIKE broken (Castryck-Decru 2022); future uncertain";
            break;
        default: break;
    }

    if (registry) {
        for (size_t i = 0; i < registry->count; i++) {
            const NistAlgorithmDescriptor *a = &registry->algorithms[i];
            if (a->family != family) continue;

            report.total_submissions++;
            if (a->current_round == NIST_PQC_ROUND_3 ||
                a->current_round == NIST_PQC_ROUND_4)
                report.round_3_finalists++;
            if (a->is_standardized)
                report.standardized_count++;
            if (a->current_round == NIST_PQC_ROUND_4)
                report.round_4_count++;
            if (a->is_withdrawn)
                report.broken_count++;
        }
    }

    return report;
}

/* ============================================================
 * LWE Hardness Estimator (Core-SVP Model)
 *
 * Estimates the concrete hardness of an LWE instance given
 * dimension n, modulus q (in log2), and error standard deviation.
 *
 * BKZ Cost Model (Albrecht et al., 2015; Alkim et al., 2016):
 *
 * The Core-SVP model estimates the cost of BKZ lattice reduction
 * as a function of the BKZ blocksize beta:
 *
 *   Classical Core-SVP:  log2(cost) = 0.292 * beta + 16.4
 *   Quantum Core-SVP:    log2(cost) = 0.265 * beta + 16.4
 *
 * The blocksize beta is estimated from LWE parameters using
 * the LWE-Estimator methodology. For a given (n, q, sigma),
 * we estimate the required BKZ blocksize:
 *
 *   beta ? sqrt(n * log2(q) / log2(sigma))
 *
 * This is a simplified model adequate for comparative analysis.
 * Full LWE estimation requires more sophisticated methods
 * (dual attack, primal attack, etc.).
 * ============================================================ */

LweHardnessEstimate lwe_estimate_hardness(
    size_t dimension_n,
    size_t modulus_q_bits,
    double error_stddev) {
    LweHardnessEstimate est;
    memset(&est, 0, sizeof(est));

    est.dimension_n = dimension_n;
    est.modulus_q_bits = modulus_q_bits;
    est.error_stddev = error_stddev;

    /* Guard against invalid inputs */
    if (dimension_n == 0 || modulus_q_bits == 0 || error_stddev <= 0.0) {
        return est;
    }

    /* Estimate BKZ blocksize beta using simplified formula */
    /* beta ? sqrt(n * log(q) / log(sigma)) ? heuristic */
    double log_q = (double)modulus_q_bits * 0.693147; /* ln(2) */
    double log_sigma = log(error_stddev);
    if (log_sigma <= 0.0) log_sigma = 1.0;

    double raw_beta = sqrt((double)dimension_n * log_q / log_sigma);

    /* Clamp beta to reasonable range: [50, min(n, 500)] */
    if (raw_beta < 50.0) raw_beta = 50.0;
    if (raw_beta > (double)dimension_n) raw_beta = (double)dimension_n;
    if (raw_beta > 500.0) raw_beta = 500.0;

    est.bkz_blocksize_estimate = raw_beta;

    /* Core-SVP classical cost: 2^{0.292*beta + 16.4} */
    est.classical_security_bits = 0.292 * raw_beta + 16.4;

    /* Core-SVP quantum cost: 2^{0.265*beta + 16.4} */
    est.quantum_security_bits = 0.265 * raw_beta + 16.4;

    /* Check against NIST categories */
    est.meets_nist_category_1 = (est.classical_security_bits >=
        CLASSICAL_AES128_GATES);
    est.meets_nist_category_3 = (est.classical_security_bits >=
        CLASSICAL_AES192_GATES);
    est.meets_nist_category_5 = (est.classical_security_bits >=
        CLASSICAL_AES256_GATES);

    return est;
}

/* ============================================================
 * Family NIST Recommendation Check
 *
 * A family is recommended if it has any algorithms that have
 * reached Round 3 or beyond in the NIST PQC process.
 * As of 2024:
 *   - Lattice: Yes (standardized)
 *   - Hash:    Yes (standardized)
 *   - Code:    Yes (Round 4, still under evaluation)
 *   - Multivariate: No (all broken)
 *   - Isogeny: No (SIKE broken, no other candidates)
 * ============================================================ */

bool algorithm_family_is_nist_recommended(AlgorithmFamily family) {
    switch (family) {
        case FAMILY_LATTICE_BASED:
        case FAMILY_HASH_BASED:
        case FAMILY_CODE_BASED:
            return true;
        case FAMILY_MULTIVARIATE:
        case FAMILY_ISOGENY_BASED:
            return false;
        default:
            return false;
    }
}

/* ============================================================
 * Typical Public Key Size Query
 *
 * Returns a human-readable string describing the typical
 * public key size range for a given family.
 * ============================================================ */

const char *algorithm_family_typical_pk_size(AlgorithmFamily family) {
    switch (family) {
        case FAMILY_LATTICE_BASED:  return "800-2592 bytes";
        case FAMILY_CODE_BASED:     return "1.5 KB - 255 KB";
        case FAMILY_HASH_BASED:     return "32-64 bytes";
        case FAMILY_MULTIVARIATE:   return "154-344 KB (prohibitively large)";
        case FAMILY_ISOGENY_BASED:  return "330 bytes (SIKE)";
        default: return "Unknown";
    }
}

/* ============================================================
 * Family Status Printer
 *
 * Prints a formatted status report for a given algorithm family,
 * including statistics from the algorithm registry.
 * ============================================================ */

void algorithm_family_print_status(AlgorithmFamily family,
                                    const NistAlgorithmRegistry *registry) {
    AlgorithmFamilyReport report =
        algorithm_family_generate_report(family, registry);

    printf("===== %s Family Status =====\n\n", report.family_name);
    printf("  Primary Assumption:   %s\n", report.primary_assumption);
    printf("  Typical PK Size:      %s\n", report.typical_pk_size);
    printf("  Typical Sig Size:     %s\n", report.typical_sig_size);
    printf("  Dominant Family:      %s\n",
           report.dominant_family ? "Yes" : "No");
    printf("  Total Submissions:    %zu\n", report.total_submissions);
    printf("  Round 3 Finalists:    %zu\n", report.round_3_finalists);
    printf("  Standardized:         %zu\n", report.standardized_count);
    printf("  Round 4 (ongoing):    %zu\n", report.round_4_count);
    printf("  Broken/Withdrawn:     %zu\n", report.broken_count);
    printf("  NIST Recommended:     %s\n",
           algorithm_family_is_nist_recommended(family) ? "Yes" : "No");
    printf("  NIST Assessment:      %s\n", report.nist_assessment);

    /* Print hardness assumptions for this family */
    printf("\n  Hardness Assumptions:\n");
    for (size_t i = 0; i < HARDNESS_COUNT; i++) {
        const HardnessAssumptionDescriptor *h = &hardness_descriptors[i];
        /* Check if this assumption is associated with this family */
        bool matches_family = false;
        switch (family) {
            case FAMILY_LATTICE_BASED:
                matches_family = (strstr(h->assumption_name, "LWE") ||
                                  strstr(h->assumption_name, "SIS") ||
                                  strstr(h->assumption_name, "NTRU") ||
                                  strstr(h->assumption_name, "LWR"));
                break;
            case FAMILY_CODE_BASED:
                matches_family = (strstr(h->assumption_name, "Syndrome") ||
                                  strstr(h->assumption_name, "MDCP") ||
                                  strstr(h->assumption_name, "LDPC"));
                break;
            case FAMILY_HASH_BASED:
                matches_family = strstr(h->assumption_name, "preimage");
                break;
            case FAMILY_ISOGENY_BASED:
                matches_family = strstr(h->assumption_name, "Isogeny");
                break;
            default: break;
        }
        if (matches_family) {
            printf("    - %s (quantum-hard: %s, best attack: ~2^%.1f)\n",
                   h->assumption_name,
                   h->is_quantum_hard ? "yes" : "NO",
                   h->best_attack_complexity);
        }
    }
}
