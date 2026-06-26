/* test_crypto.c -- Tests for crypto inventory, key analysis, and compliance */
#include "crypto_inventory.h"
#include "key_analysis.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    printf("=== test_crypto ===\n");

    /* L7: Crypto inventory management */
    {
        CryptoInventory* inv = crypto_inventory_create("TestOrg", 2026);
        assert(inv != NULL);
        assert(inv->n_assets == 0);

        /* Add assets */
        int id1 = crypto_inventory_add(inv, "web.example.com", "RSA",
                                        "RSA-2048", 2048, 2028, "PII", 10, 1);
        int id2 = crypto_inventory_add(inv, "vpn-gateway", "ECDH",
                                        "P-256", 256, 2027, "internal", 5, 1);
        int id3 = crypto_inventory_add(inv, "backup-storage", "AES",
                                        "AES-256", 256, 2030, "financial", 15, 0);
        assert(id1 == 0 && id2 == 1 && id3 == 2);
        assert(inv->n_assets == 3);

        /* Assess risks */
        crypto_inventory_assess_risks(inv);

        /* RSA asset should be highest risk */
        assert(inv->assets[0].quantum_risk_score > 0);

        /* Sort by risk */
        crypto_inventory_prioritize(inv);
        /* After prioritization, highest risk first */

        crypto_inventory_free(inv);
        printf("  Crypto inventory: PASS\n");
    }

    /* L7: Risk matrix computation */
    {
        RiskMatrixEntry r = compute_risk(5, 5, 2);
        /* likelihood=5, impact=5, timeframe=2 years → high risk */
        assert(r.likelihood == 5);
        assert(r.impact == 5);
        assert(r.risk_score > 0);

        RiskMatrixEntry r2 = compute_risk(1, 1, 20);
        /* likelihood=1, impact=1, timeframe=20 years → low risk */
        assert(r2.risk_score < r.risk_score);
        printf("  Risk matrix: PASS\n");
    }

    /* L7: Protocol threat assessment */
    {
        ProtocolThreat pt = assess_protocol_threat(PROTO_TLS13);
        assert(strcmp(pt.name, "TLS 1.3") == 0);
        assert(pt.uses_asymmetric == 1);
        assert(pt.quantum_broken == 1);

        pt = assess_protocol_threat(PROTO_BITCOIN);
        assert(pt.uses_asymmetric == 1);
        assert(pt.quantum_broken == 1);
        assert(pt.migration_complexity == 5);
        printf("  Protocol threat: PASS\n");
    }

    /* L7: Compliance requirements */
    {
        ComplianceRequirement cr = get_compliance_requirement("NIST SP 800-53");
        assert(cr.requires_pq == 1);
        assert(cr.deadline_year > 0);

        cr = get_compliance_requirement("HIPAA");
        assert(cr.requires_pq == 0); /* HIPAA has no explicit PQC mandate yet */
        printf("  Compliance: PASS\n");
    }

    /* L7: NIST security levels */
    {
        const char* name = nist_level_name(NIST_LEVEL_3);
        assert(name != NULL);
        assert(strlen(name) > 0);

        KeySizeRecommendation rec = recommend_key_size(PRIM_KYBER, NIST_LEVEL_3);
        assert(rec.quantum_safe == 1);
        assert(rec.public_key_bytes > 0);
        printf("  NIST levels: PASS\n");
    }

    /* L7: Migration plan */
    {
        MigrationPlan* plan = migration_plan_create(2, 3);
        assert(plan != NULL);
        assert(plan->n_milestones == 0);

        migration_plan_generate(plan);
        assert(plan->n_milestones > 0);
        /* First milestone should be early */
        assert(plan->milestones[0].year >= 2024);

        migration_plan_free(plan);
        printf("  Migration plan: PASS\n");
    }

    /* L7: Comparison table */
    {
        ComparisonTable* ct = comparison_table_create();
        assert(ct != NULL);
        comparison_table_add(ct, PRIM_RSA, 2048, 0, "Kyber-512");
        comparison_table_add(ct, PRIM_ECDSA, 256, 0, "Dilithium-2");
        assert(ct->n_comparisons == 2);
        comparison_table_free(ct);
        printf("  Comparison table: PASS\n");
    }

    /* L7: Crypto agility score */
    {
        CryptoAgilityScore score = assess_crypto_agility(4, 3, 2, 1);
        assert(score.agility_score > 0);
        assert(strlen(score.assessment) > 0);

        /* Low agility: no PQ library, no hybrid, no rotation */
        CryptoAgilityScore low = assess_crypto_agility(1, 0, 0, 0);
        assert(low.agility_score < 30);
        printf("  Crypto agility: PASS\n");
    }

    printf("\nAll crypto management tests PASSED.\n");
    return 0;
}
