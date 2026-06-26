/*
 * key_analysis.c — Post-Quantum Key Size Analysis & Migration Planning
 *
 * Implements: NIST security level classification, key size recommendations
 * for classical and PQ primitives, migration timeline generation, crypto
 * agility scoring, and side-by-side comparison of primitives.
 *
 * NIST Post-Quantum Cryptography Standardization (2016-2024):
 *   Selected algorithms:
 *     ML-KEM (Kyber):     Key encapsulation  — FIPS 203
 *     ML-DSA (Dilithium): Digital signatures — FIPS 204
 *     SLH-DSA (SPHINCS+): Hash-based signatures — FIPS 205
 *     FN-DSA (Falcon):    Alternative signatures — likely future FIPS
 *
 * Reference: NIST SP 800-208, NIST SP 800-57 Part 1 Rev 5
 * Courses: Princeton COS 551, CMU 15-855
 */

#include "key_analysis.h"
#include <string.h>
#include <math.h>

/* ========================================================================
 * NIST Security Level Names
 * ======================================================================== */

const char* nist_level_name(NISTSecurityLevel level) {
    switch (level) {
        case NIST_LEVEL_1: return "Level 1 (>= 128-bit)";
        case NIST_LEVEL_2: return "Level 2 (>= 128-bit, stricter)";
        case NIST_LEVEL_3: return "Level 3 (>= 192-bit)";
        case NIST_LEVEL_4: return "Level 4 (>= 256-bit)";
        case NIST_LEVEL_5: return "Level 5 (>= 256-bit, stricter)";
        default: return "Unknown Level";
    }
}

const char* nist_level_description(NISTSecurityLevel level) {
    switch (level) {
        case NIST_LEVEL_1:
            return "Security at least as strong as AES-128 against quantum attack. "
                   "Suitable for general use with medium-term secrets.";
        case NIST_LEVEL_2:
            return "Security >= AES-128, with additional margin. Suitable for "
                   "longer-lived secrets and high-value targets.";
        case NIST_LEVEL_3:
            return "Security >= AES-192 against quantum. Suitable for highly "
                   "sensitive data with decades-long confidentiality.";
        case NIST_LEVEL_4:
            return "Security >= AES-256 against quantum. Recommended for "
                   "top-secret and indefinite-lifetime data.";
        case NIST_LEVEL_5:
            return "Security >= AES-256 with extra margin. Maximum security "
                   "for the most sensitive government/military applications.";
        default: return "Unknown";
    }
}

/* ========================================================================
 * Key Size Recommendations (L7, L8)
 *
 * Comprehensive table of cryptographic primitive parameters and their
 * post-quantum security posture. Based on NIST standards and published
 * cryptanalysis.
 *
 * Post-quantum key sizes are significantly larger than classical:
 *   Kyber-512:   800 B public key, 1632 B ciphertext
 *   Kyber-768:  1184 B public key, 2400 B ciphertext
 *   Kyber-1024: 1568 B public key, 3168 B ciphertext
 *   Dilithium-2: 1312 B public key, 2420 B signature
 *   Dilithium-3: 1952 B public key, 3293 B signature
 *   Dilithium-5: 2592 B public key, 4595 B signature
 *   SPHINCS+-128s: 32 B public key, 7856 B signature
 *
 * This is a 10-100x increase over RSA/ECC key sizes, presenting
 * bandwidth and storage challenges for constrained environments.
 * ======================================================================== */

KeySizeRecommendation recommend_key_size(CryptoPrimitive prim,
                                          NISTSecurityLevel level) {
    KeySizeRecommendation rec;
    rec.primitive = prim;
    rec.security_level = level;

    switch (prim) {
        case PRIM_KYBER:
            strcpy(rec.name, "ML-KEM (Kyber)");
            rec.quantum_safe = 1;
            rec.nist_standardized = 1;
            if (level <= NIST_LEVEL_2) {
                rec.public_key_bytes = 800;
                rec.private_key_bytes = 1632;
                rec.ciphertext_bytes = 768;
                rec.shared_secret_bytes = 32;
            } else if (level <= NIST_LEVEL_3) {
                rec.public_key_bytes = 1184;
                rec.private_key_bytes = 2400;
                rec.ciphertext_bytes = 1088;
                rec.shared_secret_bytes = 32;
            } else {
                rec.public_key_bytes = 1568;
                rec.private_key_bytes = 3168;
                rec.ciphertext_bytes = 1568;
                rec.shared_secret_bytes = 32;
            }
            rec.signature_bytes = 0;
            rec.estimated_ops_quantum_break = 256.0; /* lattice security */
            break;

        case PRIM_DILITHIUM:
            strcpy(rec.name, "ML-DSA (Dilithium)");
            rec.quantum_safe = 1;
            rec.nist_standardized = 1;
            if (level <= NIST_LEVEL_2) {
                rec.public_key_bytes = 1312;
                rec.private_key_bytes = 2528;
                rec.signature_bytes = 2420;
            } else if (level <= NIST_LEVEL_3) {
                rec.public_key_bytes = 1952;
                rec.private_key_bytes = 4000;
                rec.signature_bytes = 3293;
            } else {
                rec.public_key_bytes = 2592;
                rec.private_key_bytes = 4864;
                rec.signature_bytes = 4595;
            }
            rec.ciphertext_bytes = 0;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 256.0;
            break;

        case PRIM_SPHINCS:
            strcpy(rec.name, "SLH-DSA (SPHINCS+)");
            rec.quantum_safe = 1;
            rec.nist_standardized = 1;
            /* SPHINCS+ has small public keys but large signatures */
            rec.public_key_bytes = 32;
            rec.private_key_bytes = 64;
            rec.signature_bytes = (level <= NIST_LEVEL_2) ? 7856 : 29760;
            rec.ciphertext_bytes = 0;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 256.0; /* hash-based */
            break;

        case PRIM_RSA:
            strcpy(rec.name, "RSA");
            rec.quantum_safe = 0;
            rec.nist_standardized = 0;
            rec.public_key_bytes = 256;  /* 2048-bit modulus */
            rec.private_key_bytes = 256;
            rec.signature_bytes = 256;
            rec.ciphertext_bytes = 256;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 0.0; /* broken by Shor */
            break;

        case PRIM_ECDSA:
            strcpy(rec.name, "ECDSA");
            rec.quantum_safe = 0;
            rec.nist_standardized = 0;
            rec.public_key_bytes = 64;   /* P-256 */
            rec.private_key_bytes = 32;
            rec.signature_bytes = 64;
            rec.ciphertext_bytes = 0;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 0.0; /* broken by Shor */
            break;

        case PRIM_ECDH:
            strcpy(rec.name, "ECDH");
            rec.quantum_safe = 0;
            rec.nist_standardized = 0;
            rec.public_key_bytes = 64;
            rec.private_key_bytes = 32;
            rec.signature_bytes = 0;
            rec.ciphertext_bytes = 0;
            rec.shared_secret_bytes = 32;
            rec.estimated_ops_quantum_break = 0.0;
            break;

        case PRIM_AES:
            strcpy(rec.name, "AES");
            rec.quantum_safe = 1; /* Grover: halved, but AES-256 safe */
            rec.nist_standardized = 1;
            rec.public_key_bytes = 0;
            rec.private_key_bytes = 32; /* AES-256 */
            rec.signature_bytes = 0;
            rec.ciphertext_bytes = 16;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 128.0; /* Grover: 2^128 */
            break;

        case PRIM_SHA2:
            strcpy(rec.name, "SHA-2");
            rec.quantum_safe = 1; /* SHA-512: 256-bit quantum preimage */
            rec.nist_standardized = 1;
            rec.public_key_bytes = 0;
            rec.private_key_bytes = 0;
            rec.signature_bytes = 0;
            rec.ciphertext_bytes = 0;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 256.0;
            break;

        default:
            strcpy(rec.name, "Unknown");
            rec.quantum_safe = 0;
            rec.nist_standardized = 0;
            rec.public_key_bytes = 0;
            rec.private_key_bytes = 0;
            rec.signature_bytes = 0;
            rec.ciphertext_bytes = 0;
            rec.shared_secret_bytes = 0;
            rec.estimated_ops_quantum_break = 0.0;
            break;
    }
    return rec;
}

void print_recommendation(FILE* fp, const KeySizeRecommendation* rec) {
    fprintf(fp, "  Primitive:       %s\n", rec->name);
    fprintf(fp, "  Quantum Safe:    %s\n", rec->quantum_safe ? "YES" : "NO (Shor-vulnerable)");
    fprintf(fp, "  NIST Standard:   %s\n", rec->nist_standardized ? "FIPS approved" : "Not standardized");
    fprintf(fp, "  Security Level:  %s\n", nist_level_name(rec->security_level));
    fprintf(fp, "  Public Key:      %llu bytes\n",
            (unsigned long long)rec->public_key_bytes);
    fprintf(fp, "  Private Key:     %llu bytes\n",
            (unsigned long long)rec->private_key_bytes);
    if (rec->signature_bytes > 0)
        fprintf(fp, "  Signature:       %llu bytes\n",
                (unsigned long long)rec->signature_bytes);
    if (rec->ciphertext_bytes > 0)
        fprintf(fp, "  Ciphertext:      %llu bytes\n",
                (unsigned long long)rec->ciphertext_bytes);
    fprintf(fp, "  Quantum Break:   %.1f log2 ops\n",
            rec->estimated_ops_quantum_break);
}

/* ========================================================================
 * Migration Plan Generation (L7: Real-world deployment)
 *
 * Generates a phased migration timeline based on organization size
 * and data sensitivity. Follows NIST and NSA guidance.
 *
 * NIST timeline (SP 800-208, 2024):
 *   2024-2026: Inventory & assessment
 *   2026-2030: Initial deployment (hybrid mode)
 *   2030-2033: Full migration, deprecation of classical-only systems
 *   2033+:      Only PQ algorithms in new systems
 *
 * NSA CNSA Suite 2.0 timeline (2022):
 *   2025: Software/firmware signing transition begins
 *   2026: Web browser/server PKI transition
 *   2027: Networking equipment transition
 *   2030: CNSA 1.0 algorithms deprecated
 *   2033: All NSS systems must use CNSA 2.0
 * ======================================================================== */

MigrationPlan* migration_plan_create(int org_size, int data_sensitivity) {
    MigrationPlan* plan = (MigrationPlan*)malloc(sizeof(MigrationPlan));
    if (!plan) return NULL;
    plan->n_milestones = 0;
    plan->cap_milestones = 16;
    plan->milestones = (MigrationMilestone*)malloc(
        sizeof(MigrationMilestone) * (size_t)plan->cap_milestones);
    if (!plan->milestones) {
        free(plan);
        return NULL;
    }
    plan->organization_size = org_size;
    plan->data_sensitivity = data_sensitivity;
    plan->report[0] = '\0';
    return plan;
}

void migration_plan_free(MigrationPlan* plan) {
    if (plan) {
        free(plan->milestones);
        free(plan);
    }
}

int migration_plan_add_milestone(MigrationPlan* plan, int year,
                                  const char* milestone,
                                  const char* action, int urgency) {
    if (!plan || plan->n_milestones >= plan->cap_milestones) return -1;
    if (plan->n_milestones >= plan->cap_milestones) {
        plan->cap_milestones *= 2;
        MigrationMilestone* nm = (MigrationMilestone*)realloc(
            plan->milestones,
            sizeof(MigrationMilestone) * (size_t)plan->cap_milestones);
        if (!nm) return -1;
        plan->milestones = nm;
    }
    MigrationMilestone* m = &plan->milestones[plan->n_milestones++];
    m->year = year;
    strncpy(m->milestone, milestone, sizeof(m->milestone) - 1);
    m->milestone[sizeof(m->milestone) - 1] = '\0';
    strncpy(m->action_required, action, sizeof(m->action_required) - 1);
    m->action_required[sizeof(m->action_required) - 1] = '\0';
    m->urgency = urgency;
    return plan->n_milestones - 1;
}

/*
 * Auto-generate milestones based on organization profile.
 * Smaller orgs, less sensitive data → longer timeline.
 * Government/military → accelerated timeline.
 */
void migration_plan_generate(MigrationPlan* plan) {
    if (!plan) return;

    /* Base timeline shifts based on size/sensitivity */
    int year_offset = 0;
    if (plan->organization_size <= 1) year_offset = 2;  /* small org */
    if (plan->data_sensitivity >= 3) year_offset = -1;  /* classified: faster */

    migration_plan_add_milestone(plan, 2025 + year_offset,
        "Crypto Inventory", "Audit all cryptographic assets. Identify "
        "RSA, ECDSA, DH usage in TLS, SSH, VPN, code signing.", 1);

    migration_plan_add_milestone(plan, 2026 + year_offset,
        "Vendor Assessment", "Contact vendors for PQC roadmap. "
        "Ensure procurement requires quantum-safe options.", 1);

    migration_plan_add_milestone(plan, 2027 + year_offset,
        "Test Environment", "Deploy PQC algorithms (Kyber, Dilithium) in "
        "non-production environments. Measure performance impact.", 1);

    migration_plan_add_milestone(plan, 2028 + year_offset,
        "Hybrid Deployment", "Deploy hybrid classical+PQ solutions. "
        "TLS with hybrid key exchange. Dual certificates.", 2);

    migration_plan_add_milestone(plan, 2029 + year_offset,
        "Internal Migration", "All internal systems use PQ. "
        "Classical-only systems restricted to isolated networks.", 2);

    migration_plan_add_milestone(plan, 2030 + year_offset,
        "External Migration", "External-facing services PQ-only. "
        "Classical fallback removed for most systems.", 2);

    migration_plan_add_milestone(plan, 2033 + year_offset,
        "Compliance Deadline", "All cryptographic systems must be PQ-only. "
        "Classical algorithms fully deprecated. Audit complete.", 3);
}

void migration_plan_print(FILE* fp, const MigrationPlan* plan) {
    fprintf(fp, "=== PQ MIGRATION PLAN ===\n");
    fprintf(fp, "Organization size: %d, Data sensitivity: %d\n\n",
            plan->organization_size, plan->data_sensitivity);
    for (int i = 0; i < plan->n_milestones; i++) {
        MigrationMilestone* m = &plan->milestones[i];
        const char* urg[] = {"Planning", "Prepare", "Act", "EMERGENCY"};
        fprintf(fp, "  [%d] %s | Urgency: %s\n", m->year,
                m->milestone, urg[m->urgency]);
        fprintf(fp, "      Action: %s\n\n", m->action_required);
    }
}

/* ========================================================================
 * Comparison Table (L7: Side-by-side primitive evaluation)
 * ======================================================================== */

ComparisonTable* comparison_table_create(void) {
    ComparisonTable* ct = (ComparisonTable*)malloc(sizeof(ComparisonTable));
    if (!ct) return NULL;
    ct->n_comparisons = 0;
    ct->cap_comparisons = 16;
    ct->comparisons = (PrimitiveComparison*)malloc(
        sizeof(PrimitiveComparison) * (size_t)ct->cap_comparisons);
    if (!ct->comparisons) {
        free(ct);
        return NULL;
    }
    return ct;
}

void comparison_table_free(ComparisonTable* ct) {
    if (ct) {
        free(ct->comparisons);
        free(ct);
    }
}

int comparison_table_add(ComparisonTable* ct, CryptoPrimitive prim,
                          uint64_t classical_bits, uint64_t pq_bits,
                          const char* recommended_pq) {
    if (!ct || ct->n_comparisons >= ct->cap_comparisons) return -1;
    PrimitiveComparison* pc = &ct->comparisons[ct->n_comparisons++];
    pc->prim = prim;
    pc->classical_key_bits = classical_bits;
    pc->pq_key_bits = pq_bits;
    strncpy(pc->recommended_pq_primitive, recommended_pq,
            sizeof(pc->recommended_pq_primitive) - 1);
    pc->recommended_pq_primitive[sizeof(pc->recommended_pq_primitive) - 1] = '\0';
    pc->viable_pq_replacement = (pq_bits > 0) ? 1 : 0;
    return ct->n_comparisons - 1;
}

void comparison_table_print(FILE* fp, const ComparisonTable* ct) {
    fprintf(fp, "=== CLASSICAL vs POST-QUANTUM COMPARISON ===\n\n");
    fprintf(fp, "%-20s %-12s %-12s %-20s\n",
            "Primitive", "Cl. Bits", "PQ Bits", "Recommendation");
    fprintf(fp, "------------------------------------------------------------\n");
    for (int i = 0; i < ct->n_comparisons; i++) {
        PrimitiveComparison* pc = &ct->comparisons[i];
        const char* name = "Unknown";
        switch (pc->prim) {
            case PRIM_RSA: name = "RSA"; break;
            case PRIM_ECDSA: name = "ECDSA"; break;
            case PRIM_ECDH: name = "ECDH"; break;
            case PRIM_KYBER: name = "Kyber"; break;
            case PRIM_DILITHIUM: name = "Dilithium"; break;
            default: break;
        }
        fprintf(fp, "%-20s %-12llu %-12llu %-20s\n",
                name,
                (unsigned long long)pc->classical_key_bits,
                (unsigned long long)pc->pq_key_bits,
                pc->recommended_pq_primitive);
    }
    fprintf(fp, "\n");
}

/* ========================================================================
 * Crypto Agility Score (L7: Organizational readiness)
 * ======================================================================== */

/*
 * Assess organizational readiness for cryptographic migration.
 * Score 0-100 based on:
 *   - Algorithm diversity (using multiple algorithms = easier to swap one)
 *   - Key rotation infrastructure (automated rotation = agile)
 *   - Hybrid mode support (can run classical+PQ simultaneously)
 *   - PQ library integration (liboqs/OpenSSL PQ fork readiness)
 *
 * >80: Highly agile — can migrate within months
 * 50-80: Moderately agile — need 1-2 years
 * 30-50: Low agility — need 3-5 years
 * <30: Bricked — essentially starting from scratch
 *
 * Reference: NIST IR 8441, "Crypto Agility" (2022)
 *   ETSI TR 103 619, "Quantum-Safe Virtual Private Networks"
 */
CryptoAgilityScore assess_crypto_agility(int algo_diversity,
                                          int key_rotation,
                                          int hybrid_support,
                                          int pq_lib) {
    CryptoAgilityScore score;
    score.algorithm_diversity = algo_diversity;
    score.key_rotation_ready = key_rotation;
    score.hybrid_mode_support = hybrid_support;
    score.pq_library_integrated = pq_lib;

    /* Score: each factor 0-25 points */
    score.agility_score = algo_diversity * 5;     /* 0-5 → 0-25 */
    score.agility_score += key_rotation * 5;
    score.agility_score += hybrid_support * 8;     /* hybrid is more impactful */
    score.agility_score += pq_lib * 10;            /* PQ lib most impactful */
    if (score.agility_score > 100) score.agility_score = 100;

    if (score.agility_score >= 80)
        snprintf(score.assessment, sizeof(score.assessment),
                 "HIGHLY AGILE (score %d): Migration feasible within months. "
                 "Organization has PQ libraries integrated and hybrid support.",
                 score.agility_score);
    else if (score.agility_score >= 50)
        snprintf(score.assessment, sizeof(score.assessment),
                 "MODERATELY AGILE (score %d): Migration needs 1-2 years. "
                 "Begin integrating PQ libraries now.",
                 score.agility_score);
    else if (score.agility_score >= 30)
        snprintf(score.assessment, sizeof(score.assessment),
                 "LOW AGILITY (score %d): Migration will take 3-5 years. "
                 "Urgent action needed on crypto inventory and library updates.",
                 score.agility_score);
    else
        snprintf(score.assessment, sizeof(score.assessment),
                 "CRITICALLY LOW (score %d): Starting from near-zero. "
                 "Requires complete crypto infrastructure rebuild.",
                 score.agility_score);

    return score;
}
