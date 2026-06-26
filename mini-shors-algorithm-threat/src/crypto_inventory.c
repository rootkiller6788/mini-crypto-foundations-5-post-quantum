/*
 * crypto_inventory.c — Cryptographic System Inventory & Risk Assessment
 *
 * Implements: enterprise cryptographic asset inventory, quantum risk scoring,
 * protocol threat analysis, migration prioritization, and compliance mapping.
 *
 * Core concept: Before migrating to post-quantum cryptography, an organization
 * must know what cryptography it uses, where, and for what purpose. This is
 * the "crypto inventory" — a prerequisite for any migration plan.
 *
 * Risk formula: quantum_risk_score = f(algorithm_vulnerability,
 *                                        data_shelf_life,
 *                                        criticality,
 *                                        quantum_timeline)
 *
 * Reference: NIST Cybersecurity Framework, ETSI TR 103 619,
 *   NSA CNSA Suite 2.0, BSI TR-02102-1
 * Courses: Princeton COS 551, CMU 15-855
 */

#include "crypto_inventory.h"
#include <string.h>
#include <math.h>

/* ========================================================================
 * Crypto Inventory Management
 * ======================================================================== */

CryptoInventory* crypto_inventory_create(const char* org_name, int year) {
    CryptoInventory* inv = (CryptoInventory*)malloc(sizeof(CryptoInventory));
    if (!inv) return NULL;
    inv->assets = NULL;
    inv->n_assets = 0;
    inv->cap_assets = 0;
    strncpy(inv->organization, org_name, sizeof(inv->organization) - 1);
    inv->organization[sizeof(inv->organization) - 1] = '\0';
    inv->assessment_year = year;
    return inv;
}

void crypto_inventory_free(CryptoInventory* inv) {
    if (inv) {
        free(inv->assets);
        free(inv);
    }
}

/*
 * Add a cryptographic asset to the inventory.
 * Each asset represents one use of cryptography in the organization:
 * a TLS certificate, an SSH key, a file encryption key, etc.
 *
 * Real-world examples of what to inventory:
 *   - "web.example.com" using "RSA-2048" TLS cert (expires 2025)
 *   - "db-backup" using "AES-256" for at-rest encryption
 *   - "vpn-gateway" using "ECDH-P256" for key exchange
 *   - "code-signing" using "RSA-4096" for software signatures
 *   - "Bitcoin-wallet" using "secp256k1" for transaction signing
 */
int crypto_inventory_add(CryptoInventory* inv,
                          const char* system, const char* algo,
                          const char* key_type, int bits,
                          int expiry, const char* data_type,
                          int shelf_life, int critical) {
    if (!inv) return -1;

    if (inv->n_assets >= inv->cap_assets) {
        int new_cap = (inv->cap_assets == 0) ? 16 : inv->cap_assets * 2;
        CryptoAsset* na = (CryptoAsset*)realloc(inv->assets,
            sizeof(CryptoAsset) * (size_t)new_cap);
        if (!na) return -1;
        inv->assets = na;
        inv->cap_assets = new_cap;
    }

    CryptoAsset* a = &inv->assets[inv->n_assets];
    a->asset_id = inv->n_assets;
    strncpy(a->system_name, system, sizeof(a->system_name) - 1);
    a->system_name[sizeof(a->system_name) - 1] = '\0';
    strncpy(a->algorithm, algo, sizeof(a->algorithm) - 1);
    a->algorithm[sizeof(a->algorithm) - 1] = '\0';
    strncpy(a->key_type, key_type, sizeof(a->key_type) - 1);
    a->key_type[sizeof(a->key_type) - 1] = '\0';
    a->key_bits = bits;
    a->cert_expiry_year = expiry;
    strncpy(a->protects_data_type, data_type, sizeof(a->protects_data_type) - 1);
    a->protects_data_type[sizeof(a->protects_data_type) - 1] = '\0';
    a->data_shelf_life_years = shelf_life;
    a->is_critical = critical;
    a->quantum_risk_score = 0.0;
    strcpy(a->migration_priority, "UNASSESSED");

    return inv->n_assets++;
}

/* ========================================================================
 * Quantum Risk Scoring (L7: Risk assessment methodology)
 *
 * Computes a quantum risk score for each asset.
 *
 * Factors:
 *   1. Algorithm vulnerability (0-1): Shor-vulnerable = 1.0, Grover-halved = 0.5,
 *      quantum-safe = 0.0
 *   2. Data shelf life: assets protecting data with lifetime beyond quantum
 *      timeline are at highest risk (Harvest-Now-Decrypt-Later)
 *   3. System criticality: essential services at higher risk
 *   4. Key size adequacy: smaller keys = higher risk
 *
 * Formula:
 *   risk = algo_vuln * lifetime_factor * criticality_factor
 *   Normalized to 0-100 scale.
 *
 * Quantum break timeline assumption:
 *   2030: RSA-1024, ECC-160
 *   2035: RSA-2048, ECC-224/256
 *   2040: RSA-4096, ECC-384
 */

static double compute_quantum_risk(CryptoAsset* a) {
    /* Algorithm vulnerability to quantum attacks */
    double algo_vuln = 0.0;
    if (strstr(a->algorithm, "RSA") || strstr(a->algorithm, "rsa"))
        algo_vuln = 1.0;  /* Shor: polynomial break */
    else if (strstr(a->algorithm, "ECDSA") || strstr(a->algorithm, "ECDH")
             || strstr(a->algorithm, "EdDSA") || strstr(a->algorithm, "DH")
             || strstr(a->algorithm, "DSA"))
        algo_vuln = 1.0;  /* Shor: HSP break */
    else if (strstr(a->algorithm, "AES") || strstr(a->algorithm, "ChaCha"))
        algo_vuln = 0.3;  /* Grover: quadratic speedup only */
    else if (strstr(a->algorithm, "SHA"))
        algo_vuln = 0.2;  /* Grover: quadratic, BHT collision O(2^{n/3}) */
    else if (strstr(a->algorithm, "Kyber") || strstr(a->algorithm, "Dilithium")
             || strstr(a->algorithm, "SPHINCS") || strstr(a->algorithm, "Falcon"))
        algo_vuln = 0.0;  /* Post-quantum: believed secure */
    else
        algo_vuln = 0.5;  /* Unknown: assume moderate risk */

    /* Data shelf life factor: data still valuable after quantum break?
     * Assume quantum break at 2035 for most systems.
     * If data shelf life extends past ~2035, risk increases.
     */
    double quantum_break_year = 2035.0;
    int data_until = 2026 + a->data_shelf_life_years;
    double lifetime_factor = (data_until > (int)quantum_break_year) ? 1.0 : 0.3;

    /* Criticality factor */
    double criticality_factor = a->is_critical ? 1.5 : 1.0;

    /* Key size factor: smaller keys are more vulnerable */
    double key_factor = 1.0;
    if (a->key_bits < 128) key_factor = 2.0;
    else if (a->key_bits < 256) key_factor = 1.5;
    else if (a->key_bits < 2048) key_factor = 1.2;
    else key_factor = 0.8; /* Very large keys are more resistant (but RSA still falls) */

    double raw_risk = algo_vuln * lifetime_factor * criticality_factor * key_factor;
    double risk = raw_risk * 33.33; /* Scale to approximate 0-100 */
    if (risk > 100.0) risk = 100.0;
    if (risk < 0.0) risk = 0.0;
    return risk;
}

/*
 * Assess risks for all assets in the inventory.
 * Assigns quantum_risk_score and migration_priority to each asset.
 */
void crypto_inventory_assess_risks(CryptoInventory* inv) {
    if (!inv) return;
    for (int i = 0; i < inv->n_assets; i++) {
        CryptoAsset* a = &inv->assets[i];
        a->quantum_risk_score = compute_quantum_risk(a);

        /* Assign migration priority */
        if (a->quantum_risk_score >= 70.0)
            strcpy(a->migration_priority, "CRITICAL");
        else if (a->quantum_risk_score >= 40.0)
            strcpy(a->migration_priority, "HIGH");
        else if (a->quantum_risk_score >= 15.0)
            strcpy(a->migration_priority, "MEDIUM");
        else
            strcpy(a->migration_priority, "LOW");
    }
}

/*
 * Sort assets by quantum risk score (descending) for prioritization.
 * Uses simple insertion sort (O(n²)) — acceptable for inventories < 10000 assets.
 */
void crypto_inventory_prioritize(CryptoInventory* inv) {
    if (!inv || inv->n_assets <= 1) return;
    /* Stable sort by decreasing risk score */
    for (int i = 1; i < inv->n_assets; i++) {
        CryptoAsset key = inv->assets[i];
        int j = i - 1;
        while (j >= 0 && inv->assets[j].quantum_risk_score < key.quantum_risk_score) {
            inv->assets[j + 1] = inv->assets[j];
            j--;
        }
        inv->assets[j + 1] = key;
    }
}

/*
 * Print a comprehensive inventory report.
 */
void crypto_inventory_print_report(FILE* fp, const CryptoInventory* inv) {
    if (!inv) return;
    fprintf(fp, "═══════════════════════════════════════════════════════\n");
    fprintf(fp, "  CRYPTOGRAPHIC INVENTORY REPORT\n");
    fprintf(fp, "  Organization: %s\n", inv->organization);
    fprintf(fp, "  Assessment Year: %d\n", inv->assessment_year);
    fprintf(fp, "  Total Assets: %d\n", inv->n_assets);
    fprintf(fp, "═══════════════════════════════════════════════════════\n\n");

    fprintf(fp, "%-4s %-20s %-12s %-16s %-6s %-10s %-10s\n",
            "ID", "System", "Algorithm", "Protects", "Risk", "Priority", "Expiry");
    fprintf(fp, "──────────────────────────────────────────────────────────────\n");

    for (int i = 0; i < inv->n_assets; i++) {
        CryptoAsset* a = &inv->assets[i];
        fprintf(fp, "%-4d %-20s %-12s %-16s %-6.1f %-10s %-10d\n",
                a->asset_id, a->system_name, a->algorithm,
                a->protects_data_type, a->quantum_risk_score,
                a->migration_priority, a->cert_expiry_year);
    }

    /* Summary statistics */
    int critical_cnt = 0, high_cnt = 0, med_cnt = 0, low_cnt = 0;
    for (int i = 0; i < inv->n_assets; i++) {
        if (strcmp(inv->assets[i].migration_priority, "CRITICAL") == 0)
            critical_cnt++;
        else if (strcmp(inv->assets[i].migration_priority, "HIGH") == 0)
            high_cnt++;
        else if (strcmp(inv->assets[i].migration_priority, "MEDIUM") == 0)
            med_cnt++;
        else
            low_cnt++;
    }

    fprintf(fp, "\n  Summary: %d CRITICAL | %d HIGH | %d MEDIUM | %d LOW\n",
            critical_cnt, high_cnt, med_cnt, low_cnt);
    fprintf(fp, "\n  Recommendation: Prioritize CRITICAL assets first.\n");
    fprintf(fp, "  Target: migrate CRITICAL + HIGH within 2 years.\n\n");
}

/* ========================================================================
 * Risk Matrix Entry (L7: Formal risk assessment)
 * ======================================================================== */

/*
 * Compute a formal risk score from likelihood, impact, and timeframe.
 *
 * Risk = (likelihood × impact) / timeframe_factor
 *
 * likelihood:  1-5 (probability of quantum break in timeframe)
 * impact:      1-5 (severity of data compromise)
 * timeframe:   years until quantum threat materializes
 *
 * Risk score ≥ 15: CRITICAL
 *            10-14: HIGH
 *            5-9: MEDIUM
 *            1-4: LOW
 *            0: NEGLIGIBLE
 *
 * This follows the NIST SP 800-30 risk assessment framework,
 * adapted for quantum-specific threats.
 */
RiskMatrixEntry compute_risk(int likelihood, int impact, int timeframe_years) {
    RiskMatrixEntry entry;
    entry.likelihood = likelihood;
    entry.impact = impact;
    entry.timeframe_years = timeframe_years;

    /* Timeframe factor: shorter horizon = higher risk */
    double tf = (timeframe_years > 0) ? (double)timeframe_years : 1.0;
    entry.risk_score = ((double)likelihood * (double)impact) / (tf / 5.0);
    if (entry.risk_score > 25.0) entry.risk_score = 25.0;

    if (entry.risk_score >= 15.0)
        strcpy(entry.rating, "CRITICAL");
    else if (entry.risk_score >= 10.0)
        strcpy(entry.rating, "HIGH");
    else if (entry.risk_score >= 5.0)
        strcpy(entry.rating, "MEDIUM");
    else if (entry.risk_score >= 1.0)
        strcpy(entry.rating, "LOW");
    else
        strcpy(entry.rating, "NEGLIGIBLE");

    return entry;
}

/* ========================================================================
 * Protocol Threat Assessment (L7: Per-protocol quantum analysis)
 *
 * Analyzes common Internet protocols for quantum vulnerability.
 * Most protocols using asymmetric cryptography (key exchange, signatures)
 * are vulnerable to Shor's algorithm.
 * ======================================================================== */

ProtocolThreat assess_protocol_threat(ProtocolType proto) {
    ProtocolThreat pt;
    pt.protocol = proto;

    switch (proto) {
        case PROTO_TLS13:
            strcpy(pt.name, "TLS 1.3");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "ECDHE/RSA/DH");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "Hybrid PQ TLS");
            pt.pq_standardized = 1;
            pt.migration_complexity = 3; /* Moderate: software update */
            break;

        case PROTO_SSH:
            strcpy(pt.name, "SSH");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "ECDSA/Ed25519/DH");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ SSH (OpenSSH 9.0+)");
            pt.pq_standardized = 1;
            pt.migration_complexity = 2; /* Easy: server/client update */
            break;

        case PROTO_IPSEC:
            strcpy(pt.name, "IPsec");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "DH/ECDH");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ IKEv2");
            pt.pq_standardized = 1;
            pt.migration_complexity = 4; /* Hard: gateway firmware */
            break;

        case PROTO_PGP:
            strcpy(pt.name, "PGP/GPG");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "RSA/ECDSA");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ OpenPGP");
            pt.pq_standardized = 0;
            pt.migration_complexity = 5; /* Very hard: email ecosystem */
            break;

        case PROTO_BITCOIN:
            strcpy(pt.name, "Bitcoin");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "ECDSA secp256k1");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ signature soft fork");
            pt.pq_standardized = 0;
            pt.migration_complexity = 5; /* Very hard: consensus change */
            break;

        case PROTO_ETHEREUM:
            strcpy(pt.name, "Ethereum");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "ECDSA secp256k1");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ EVM upgrade");
            pt.pq_standardized = 0;
            pt.migration_complexity = 5; /* Very hard: EVM change */
            break;

        case PROTO_SIGNAL:
            strcpy(pt.name, "Signal Protocol");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "X25519/Ed25519");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQXDH (Signal PQ)");
            pt.pq_standardized = 0;
            pt.migration_complexity = 3;
            break;

        case PROTO_WIREGUARD:
            strcpy(pt.name, "WireGuard");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "Curve25519");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ WireGuard extension");
            pt.pq_standardized = 0;
            pt.migration_complexity = 3;
            break;

        case PROTO_DNSSEC:
            strcpy(pt.name, "DNSSEC");
            pt.uses_asymmetric = 1;
            strcpy(pt.vulnerable_algo, "RSA/ECDSA");
            pt.quantum_broken = 1;
            strcpy(pt.pq_alternative, "PQ DNSSEC (RFC draft)");
            pt.pq_standardized = 0;
            pt.migration_complexity = 4;
            break;

        default:
            strcpy(pt.name, "Unknown");
            pt.uses_asymmetric = 0;
            pt.quantum_broken = 0;
            strcpy(pt.pq_alternative, "N/A");
            pt.pq_standardized = 0;
            pt.migration_complexity = 0;
            break;
    }
    return pt;
}

void print_protocol_threat_table(FILE* fp) {
    fprintf(fp, "=== PROTOCOL QUANTUM THREAT TABLE ===\n\n");
    fprintf(fp, "%-15s %-12s %-20s %-15s %-12s\n",
            "Protocol", "Asymmetric?", "Vulnerable Algo", "PQ Alternative", "Complexity");
    fprintf(fp, "-------------------------------------------------------------------\n");

    ProtocolType protos[] = {PROTO_TLS13, PROTO_SSH, PROTO_IPSEC,
                             PROTO_PGP, PROTO_BITCOIN, PROTO_SIGNAL,
                             PROTO_WIREGUARD, PROTO_DNSSEC};
    int n = sizeof(protos) / sizeof(protos[0]);

    for (int i = 0; i < n; i++) {
        ProtocolThreat pt = assess_protocol_threat(protos[i]);
        const char* complexity[] = {"N/A","Easy","Moderate","Hard","V.Hard","Max"};
        fprintf(fp, "%-15s %-12s %-20s %-15s %-12s\n",
                pt.name,
                pt.uses_asymmetric ? "YES" : "NO",
                pt.vulnerable_algo,
                pt.pq_alternative,
                complexity[pt.migration_complexity]);
    }
    fprintf(fp, "\n  All asymmetric crypto protocols are Shor-vulnerable.\n");
    fprintf(fp, "  Migration complexity varies from easy (SSH) to extremely\n");
    fprintf(fp, "  difficult (Bitcoin/Ethereum consensus changes).\n\n");
}

/* ========================================================================
 * Compliance Requirement Mapping (L7: Regulatory landscape)
 *
 * Maps security standards to their post-quantum requirements.
 * Many compliance frameworks are being updated to mandate PQC.
 *
 * Key standards and PQC deadlines:
 *   NIST SP 800-53 Rev 5: "Prepare for quantum-resistant crypto" (2020)
 *   FIPS 140-3: Module validation now supports PQC algorithms (2024+)
 *   ISO/IEC 27001:2022: Requires crypto agility (A.8.24)
 *   NSA CNSA 2.0: Mandates PQC for NSS by 2033
 *   PCI DSS 4.0: "Maintain cryptographic agility" (2025+)
 *   HIPAA: No specific PQC mandate yet, but "reasonable safeguards"
 *   GDPR Art. 32: "State of the art" → PQC eventually required
 * ======================================================================== */

ComplianceRequirement get_compliance_requirement(const char* standard) {
    ComplianceRequirement cr;
    strncpy(cr.standard, standard, sizeof(cr.standard) - 1);
    cr.standard[sizeof(cr.standard) - 1] = '\0';

    if (strstr(standard, "NIST SP 800-53")) {
        cr.requires_pq = 1;
        cr.deadline_year = 2033;
        strcpy(cr.note, "NIST requires preparation. CNSA 2.0 mandates by 2033.");
    } else if (strstr(standard, "FIPS 140")) {
        cr.requires_pq = 1;
        cr.deadline_year = 2030;
        strcpy(cr.note, "FIPS 140-3 supports PQC modules. Transition by 2030.");
    } else if (strstr(standard, "ISO 27001")) {
        cr.requires_pq = 1;
        cr.deadline_year = 2028;
        strcpy(cr.note, "ISO 27001:2022 A.8.24 requires crypto agility.");
    } else if (strstr(standard, "PCI DSS")) {
        cr.requires_pq = 1;
        cr.deadline_year = 2030;
        strcpy(cr.note, "PCI DSS 4.0 requires crypto agility maintenance.");
    } else if (strstr(standard, "GDPR")) {
        cr.requires_pq = 1;
        cr.deadline_year = 2030;
        strcpy(cr.note, "Art. 32 requires state-of-the-art crypto. PQC = future state.");
    } else if (strstr(standard, "HIPAA")) {
        cr.requires_pq = 0;
        cr.deadline_year = 2035;
        strcpy(cr.note, "No explicit PQC mandate. General security rule applies.");
    } else {
        cr.requires_pq = 0;
        cr.deadline_year = 0;
        strcpy(cr.note, "Unknown standard. Check current guidance.");
    }
    return cr;
}

void print_compliance_summary(FILE* fp) {
    fprintf(fp, "=== COMPLIANCE REQUIREMENTS FOR PQC ===\n\n");
    const char* standards[] = {"NIST SP 800-53", "FIPS 140",
                                "ISO 27001", "PCI DSS", "GDPR", "HIPAA", NULL};
    for (int i = 0; standards[i]; i++) {
        ComplianceRequirement cr = get_compliance_requirement(standards[i]);
        fprintf(fp, "  %-20s | PQ Req: %s | Deadline: %d | %s\n",
                cr.standard,
                cr.requires_pq ? "YES" : "NO ",
                cr.deadline_year,
                cr.note);
    }
    fprintf(fp, "\n  Note: Deadlines are projected based on current guidance.\n");
    fprintf(fp, "  Monitor NIST, ENISA, and national cybersecurity agencies for updates.\n\n");
}
