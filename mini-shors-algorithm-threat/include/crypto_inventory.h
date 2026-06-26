/*
 * crypto_inventory.h — Cryptographic System Inventory & Risk
 *
 * L7 Applications:
 *   Enterprise cryptographic inventory: catalog all uses of
 *   asymmetric cryptography in an organization, assess quantum
 *   vulnerability, and prioritize migration.
 *
 *   Real-world risk scenarios:
 *     - TLS 1.3 certificate chains using RSA-2048
 *     - SSH host keys using ECDSA P-256
 *     - VPN gateways using DH key exchange
 *     - Code signing certificates with RSA-4096
 *     - Blockchain wallets using secp256k1
 *
 * L2 Core Concepts:
 *   Crypto inventory: what algorithms, where, protecting what data.
 *   Risk = likelihood × impact × quantum timeline factor.
 *   Prioritization: highest-value / longest-shelf-life data first.
 *
 * Reference: NIST Cybersecurity Framework, ETSI TR 103 619,
 *   NSA CNSA Suite 2.0, BSI TR-02102-1
 * Courses: Princeton COS 551, CMU 15-855
 */

#ifndef CRYPTO_INVENTORY_H
#define CRYPTO_INVENTORY_H

#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>

/* ── Cryptographic Asset ───────────────────────────────────── */
typedef struct {
    int    asset_id;
    char   system_name[64];
    char   algorithm[32];
    char   key_type[32];        /* "RSA-2048", "ECDSA-P256", etc. */
    int    key_bits;
    int    cert_expiry_year;
    char   protects_data_type[64]; /* "PII", "financial", "health", "secrets" */
    int    data_shelf_life_years;
    int    is_critical;         /* 1 if essential service depends on it */
    double quantum_risk_score;  /* 0-100 */
    char   migration_priority[16]; /* "CRITICAL", "HIGH", "MEDIUM", "LOW" */
} CryptoAsset;

/* ── Cryptographic Inventory ─────────────────────────────── */
typedef struct {
    CryptoAsset* assets;
    int          n_assets;
    int          cap_assets;
    char         organization[64];
    int          assessment_year;
} CryptoInventory;

/* ── Risk Matrix ───────────────────────────────────────────── */
typedef struct {
    int     likelihood;       /* 1-5: probability quantum break in timeframe */
    int     impact;           /* 1-5: severity of compromise */
    int     timeframe_years;  /* expected years until quantum threat materializes */
    double  risk_score;       /* likelihood × impact / timeframe_factor */
    char    rating[16];       /* "CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE" */
} RiskMatrixEntry;

/* ── Protocol Threat ──────────────────────────────────────── */
typedef enum {
    PROTO_TLS13,
    PROTO_SSH,
    PROTO_IPSEC,
    PROTO_PGP,
    PROTO_SMIME,
    PROTO_DNSSEC,
    PROTO_BITCOIN,
    PROTO_ETHEREUM,
    PROTO_SIGNAL,
    PROTO_WIREGUARD
} ProtocolType;

typedef struct {
    ProtocolType protocol;
    char         name[32];
    int          uses_asymmetric;     /* 1=yes, 0=no */
    char         vulnerable_algo[32]; /* "RSA", "ECDSA", "DH", etc. */
    int          quantum_broken;
    char         pq_alternative[32];
    int          pq_standardized;
    int          migration_complexity; /* 1=trivial to 5=very hard */
} ProtocolThreat;

/* ── API ───────────────────────────────────────────────────── */
CryptoInventory* crypto_inventory_create(const char* org_name, int year);
void             crypto_inventory_free(CryptoInventory* inv);
int              crypto_inventory_add(CryptoInventory* inv,
                                       const char* system, const char* algo,
                                       const char* key_type, int bits,
                                       int expiry, const char* data_type,
                                       int shelf_life, int critical);
void             crypto_inventory_assess_risks(CryptoInventory* inv);
void             crypto_inventory_print_report(FILE* fp,
                                                const CryptoInventory* inv);
void             crypto_inventory_prioritize(CryptoInventory* inv);

/* ── Risk Assessment ──────────────────────────────────────── */
RiskMatrixEntry compute_risk(int likelihood, int impact, int timeframe_years);
ProtocolThreat   assess_protocol_threat(ProtocolType proto);
void             print_protocol_threat_table(FILE* fp);

/* ── Compliance Mapping ────────────────────────────────────── */
typedef struct {
    char standard[64];    /* "NIST SP 800-53", "FIPS 140-3", "ISO 27001" */
    int  requires_pq;     /* 1 if post-quantum required by this standard */
    int  deadline_year;   /* year when compliance requires PQC */
    char note[256];
} ComplianceRequirement;

ComplianceRequirement get_compliance_requirement(const char* standard);
void                  print_compliance_summary(FILE* fp);

#endif /* CRYPTO_INVENTORY_H */
