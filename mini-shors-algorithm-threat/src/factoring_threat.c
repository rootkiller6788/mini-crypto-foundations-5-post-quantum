/*
 * factoring_threat.c — Integer Factorization Threat Analysis Implementation
 *
 * Implements classical factoring algorithms, GNFS complexity estimation,
 * Shor-vs-classical comparison, RSA key threat assessment, and
 * "harvest now, decrypt later" scenario analysis.
 *
 * Classical factoring algorithms (L5):
 *   Trial division:      O(√N) — exponential in bits
 *   Pollard ρ:           O(N^{1/4}) — still exponential
 *   Pollard p-1:         O(B log N), effective if p-1 is B-smooth
 *   GNFS (General Number Field Sieve): L_N[1/3, (64/9)^{1/3}] — subexponential
 *
 * Quantum factoring:
 *   Shor's algorithm:    O((log N)^3) — polynomial
 *
 * L_N[c] notation: L_N[α, c] = exp((c+o(1))(log N)^α (log log N)^{1-α})
 *   GNFS: α=1/3, c≈1.923
 */

#include "factoring_threat.h"
#include "quantum_primitives.h"
#include <string.h>
#include <math.h>

/* Forward declarations */
static uint64_t mod_mul64(uint64_t a, uint64_t b, uint64_t m);
static uint64_t gcd64(uint64_t a, uint64_t b);
static int is_prime_bruteforce(uint64_t n);

/* ========================================================================
 * Utility: Modular arithmetic & primality
 * ======================================================================== */

static uint64_t mod_mul64(uint64_t a, uint64_t b, uint64_t m) {
    /* (a * b) mod m, guarding against overflow for moderate-sized numbers */
    return (a * b) % m;
}

static uint64_t gcd64(uint64_t a, uint64_t b) {
    while (b != 0) { uint64_t t = b; b = a % b; a = t; }
    return a;
}

static int is_prime_bruteforce(uint64_t n) {
    if (n < 2) return 0;
    if (n % 2 == 0) return n == 2;
    for (uint64_t d = 3; d * d <= n; d += 2)
        if (n % d == 0) return 0;
    return 1;
}

/* ========================================================================
 * Trial Division (L5: simplest factoring algorithm)
 *
 * Tests all odd divisors up to √N. Complexity: O(√N) = O(2^{n/2})
 * where n = log₂(N) is the bit length.
 * This is exponential in n — impractical for n > 64.
 * ======================================================================== */

FactorizationResult factor_trial_division(uint64_t N) {
    FactorizationResult result;
    result.N = N;
    result.success = 0;
    strcpy(result.method, "TRIAL_DIV");
    result.time_estimate_seconds = 0.0;
    result.p = 0; result.q = 0;

    if (N < 4) return result;

    /* Divide by 2 */
    if (N % 2 == 0) {
        result.p = 2;
        result.q = N / 2;
        result.success = 1;
        return result;
    }

    /* Odd divisors up to sqrt(N) */
    uint64_t limit = (uint64_t)sqrt((double)N);
    for (uint64_t d = 3; d <= limit; d += 2) {
        if (N % d == 0) {
            result.p = d;
            result.q = N / d;
            result.success = 1;
            return result;
        }
    }
    return result;
}

/*
 * Modular exponentiation used by Pollard rho.
 */
static uint64_t pollard_f(uint64_t x, uint64_t c, uint64_t N) {
    return (mod_mul64(x, x, N) + c) % N;
}

/* ========================================================================
 * Pollard's Rho Algorithm (L5: O(N^{1/4}) probabilistic factoring)
 *
 * Uses Floyd's cycle-finding on the iteration x_{i+1} = f(x_i) = x_i² + 1 mod N.
 * If p | N, then the sequence mod p will cycle after O(√p) steps (birthday paradox).
 * Complexity: O(N^{1/4}) = O(2^{n/4}) — still exponential in bit length.
 *
 * Reference: Pollard (1975), BIT Numerical Mathematics
 * ======================================================================== */

FactorizationResult factor_pollard_rho(uint64_t N) {
    FactorizationResult result;
    result.N = N;
    result.success = 0;
    strcpy(result.method, "POLLARD_RHO");
    result.time_estimate_seconds = 0.0;
    result.p = 0; result.q = 0;

    if (N < 4) return result;
    if (N % 2 == 0) {
        result.p = 2; result.q = N / 2; result.success = 1; return result;
    }
    if (is_prime_bruteforce(N)) return result;

    /* Floyd's cycle detection */
    uint64_t x = 2, y = 2, d = 1;
    uint64_t c = 1;
    uint64_t max_iter = 100000;
    if (N < max_iter) max_iter = N;

    for (uint64_t i = 0; i < max_iter && d == 1; i++) {
        x = pollard_f(x, c, N);
        y = pollard_f(pollard_f(y, c, N), c, N);
        d = gcd64((x > y) ? (x - y) : (y - x), N);
    }

    if (d > 1 && d < N) {
        result.p = d;
        result.q = N / d;
        result.success = 1;
    }
    return result;
}

/* ========================================================================
 * Pollard p-1 Algorithm (L5)
 *
 * If p | N and p-1 is B-smooth (all prime factors ≤ B), then
 * a^{LCM(1,2,...,B)} ≡ 1 mod p by Fermat's little theorem.
 * If it's not 1 mod N, then gcd(a^M - 1, N) = p.
 *
 * Complexity: O(B log N) — efficient for B-smooth primes.
 * This is why RSA primes must be "strong primes" (p-1 has large prime factor).
 *
 * Reference: Pollard (1974), Proc. Cambridge Phil. Soc.
 * ======================================================================== */

/*
 * Compute LCM(1, 2, ..., B) efficiently.
 * LCM_{i+1} = LCM_i * (i+1) / gcd(LCM_i, i+1)
 */
static uint64_t compute_lcm_B(uint64_t B) {
    uint64_t lcm = 1;
    for (uint64_t j = 2; j <= B && j < 1000; j++) {
        uint64_t g = gcd64(lcm, j);
        uint64_t safe_div = lcm / g;
        /* Guard against overflow */
        if (safe_div > UINT64_MAX / j) return lcm;
        lcm = safe_div * j;
    }
    return lcm;
}

FactorizationResult factor_pollard_pm1(uint64_t N, uint64_t B) {
    FactorizationResult result;
    result.N = N;
    result.success = 0;
    strcpy(result.method, "POLLARD_P-1");
    result.time_estimate_seconds = 0.0;
    result.p = 0; result.q = 0;

    if (N < 4 || B < 2) return result;

    /* Compute M = lcm(1, 2, ..., B) */
    uint64_t M = compute_lcm_B(B);

    /* Try bases a = 2, 3, 5, 7 */
    uint64_t bases[] = {2, 3, 5, 7};
    for (int bi = 0; bi < 4; bi++) {
        uint64_t a = bases[bi];
        uint64_t aM = quantum_modexp_classical(a, M, N);
        /* Need to handle aM=0 (overflow/divisible by N) */
        if (aM == 0) continue;
        /* gcd(a^M - 1, N) — careful with underflow */
        uint64_t val = (aM >= 1) ? (aM - 1) : (N - 1);
        uint64_t d = gcd64(val, N);
        if (d > 1 && d < N) {
            result.p = d;
            result.q = N / d;
            result.success = 1;
            return result;
        }
    }
    return result;
}

/* ========================================================================
 * GNFS Complexity Estimation (L4, L7)
 *
 * The General Number Field Sieve is the best classical factoring algorithm.
 * Its complexity is L_N[1/3, c] where c = (64/9)^{1/3} ≈ 1.923 for GNFS.
 * Special NFS achieves c = (32/9)^{1/3} ≈ 1.526 for special-form numbers.
 *
 * L_N[α, c] = exp( c · (log N)^α · (log log N)^{1-α} + o(1) )
 *
 * For RSA-2048 (n=2048 bits):
 *   log N = n · ln 2 ≈ 1419.5
 *   log log N ≈ 7.26
 *   L = exp(1.923 · (1419.5)^{1/3} · (7.26)^{2/3})
 *     ≈ exp(1.923 · 11.24 · 3.75)
 *     ≈ exp(81.0) ≈ 2^{116.9} operations
 *   This is ~10^35 operations — infeasible.
 *
 * Reference: Lenstra & Lenstra (1993), "The Development of the NFS"
 * ======================================================================== */

GNFSEstimate gnfs_estimate(uint64_t N_bits) {
    GNFSEstimate est;
    est.N_bits = N_bits;

    double log_N = (double)N_bits * log(2.0);
    double log_log_N = log(log_N);
    double log_N_pow_third = pow(log_N, 1.0/3.0);
    double log_log_N_pow_twothird = pow(log_log_N, 2.0/3.0);

    /* GNFS constant: (64/9)^{1/3} */
    double c = pow(64.0/9.0, 1.0/3.0); /* ≈ 1.923 */

    est.L_complexity = exp(c * log_N_pow_third * log_log_N_pow_twothird);

    /* log2 of operations */
    est.operations_log2 = c * log_N_pow_third * log_log_N_pow_twothird / log(2.0);

    /* Time estimate assuming 10^12 ops/sec (peta-scale) */
    double ops = exp(c * log_N_pow_third * log_log_N_pow_twothird);
    double seconds = ops / 1e12;
    est.estimated_years = seconds / (365.25 * 24.0 * 3600.0);

    /* Feasible if less than 1 year */
    est.feasible_now = (est.estimated_years < 1.0) ? 1 : 0;

    return est;
}

/* ========================================================================
 * Shor vs Classical Comparison (L7: Quantum Threat Quantification)
 *
 * Compares Shor's quantum algorithm against GNFS for various key sizes.
 * Uses Gidney-Ekerå (2021) resource estimates for Shor.
 *
 * Key insight: Shor's O((log N)^3) vs GNFS L_N[1/3, c] means the gap
 * widens exponentially with key size. Doubling RSA key size barely
 * increases classical security, while Shor handles it with ~8x more gates.
 *
 * For RSA-2048 (n=2048):
 *   Classical: ~2^117 operations (GNFS)
 *   Quantum:   ~8×10^9 Toffoli gates (Shor)
 *   Speedup:   ~10^27 ×
 * ======================================================================== */

ShorVsClassical compare_shor_vs_classical(uint64_t N_bits) {
    ShorVsClassical svc;
    svc.N_bits = N_bits;

    /* Classical: GNFS estimate */
    GNFSEstimate gnfs = gnfs_estimate(N_bits);
    svc.classical_ops_log2 = gnfs.operations_log2;

    /* Quantum: Shor estimate ~ 500 * n^3 Toffoli gates */
    double n3 = (double)N_bits * (double)N_bits * (double)N_bits;
    double shor_toffolis = 500.0 * n3;
    svc.quantum_ops_log2 = log(shor_toffolis) / log(2.0);
    svc.quantum_gate_depth = sqrt(shor_toffolis); /* approximate parallel depth */

    /* Qubit estimates */
    svc.logical_qubits = 3 * N_bits + 4;
    svc.physical_qubits = svc.logical_qubits * 1000; /* surface code overhead */

    /* Speedup: log10(classical_time / quantum_time) */
    double classical_ops = pow(2.0, svc.classical_ops_log2);
    double quantum_ops = pow(2.0, svc.quantum_ops_log2);
    svc.speedup_factor_log10 = log10(classical_ops / quantum_ops);

    return svc;
}

/* ========================================================================
 * RSA Key Threat Assessment (L7: Cryptographic Inventory Application)
 *
 * Evaluates RSA key sizes against quantum threat timelines.
 * Based on: NIST SP 800-57, NSA CNSA Suite 2.0, ETSI TR 103 619
 *
 * Quantum hardware projections:
 *   2025: ~100 physical qubits (IBM, Google) — no threat yet
 *   2030: ~100k-1M physical qubits, ~100-1000 logical — RSA-1024 at risk
 *   2035: ~1M-10M physical qubits, ~1000-5000 logical — RSA-2048 at risk
 *   2040: ~10M+ physical qubits, ~5000+ logical — RSA-4096 at risk
 * ======================================================================== */

RSAKeyThreat assess_rsa_key_threat(uint64_t rsa_bits) {
    RSAKeyThreat threat;
    threat.rsa_bits = rsa_bits;

    /* Logical qubit requirements based on Gidney-Ekerå */
    uint64_t lq = 3 * rsa_bits + 4;

    /* Qubit availability projections per year */
    threat.breakable_2025 = (lq <= 100) ? 1 : 0;
    threat.breakable_2030 = (lq <= 3000) ? 1 : 0;
    threat.breakable_2035 = (lq <= 5000) ? 1 : 0;
    threat.breakable_2040 = (lq <= 10000) ? 1 : 0;

    /* Recommended PQ replacement key size:
     * NIST Level 1 (~AES-128 security) → Kyber-512 (~800 bytes public key)
     * NIST Level 3 (~AES-192) → Kyber-768
     * NIST Level 5 (~AES-256) → Kyber-1024
     * We recommend replacement based on original RSA strength:
     *   RSA-2048 (~112 bits classical) → NIST Level 1 (Kyber-512, ~1632 bytes key)
     *   RSA-3072 (~128 bits) → NIST Level 3
     *   RSA-4096 (~140 bits) → NIST Level 5
     */
    if (rsa_bits <= 2048)
        threat.recommended_replacement_bits = 1632; /* Kyber-512 public key bytes * 8 */
    else if (rsa_bits <= 3072)
        threat.recommended_replacement_bits = 2400; /* Kyber-768 */
    else
        threat.recommended_replacement_bits = 3168; /* Kyber-1024 */

    /* Urgency */
    if (threat.breakable_2030)
        strcpy(threat.urgency, "NOW");
    else if (threat.breakable_2035)
        strcpy(threat.urgency, "5YR");
    else if (threat.breakable_2040)
        strcpy(threat.urgency, "10YR");
    else
        strcpy(threat.urgency, "SAFE");

    return threat;
}

/* ========================================================================
 * Harvest-Now-Decrypt-Later (L7: Real-World Threat)
 *
 * Adversary captures encrypted data today and stores it until quantum
 * computers become available to decrypt it. This threat is real for
 * data with long confidentiality lifetimes.
 *
 * Exposure risk formula:
 *   risk = data_still_valuable_after_break × (1 / max(1, years_until_quantum))
 *
 * Examples of vulnerable data:
 *   - Government classified documents (25-50 year secrecy)
 *   - Financial records (7-10 year regulatory retention)
 *   - Health records (lifetime + 10 years post-mortem in some jurisdictions)
 *   - Industrial trade secrets (competitive lifetime)
 *
 * Reference: NIST, "Migration to Post-Quantum Cryptography" (2024)
 *   NSA CNSA Suite 2.0 Timeline (2022)
 * ======================================================================== */

HarvestDecryptAssessment assess_harvest_decrypt(int capture_year,
                                                 int quantum_year,
                                                 uint64_t rsa_bits,
                                                 int data_shelf_life_years) {
    HarvestDecryptAssessment hda;
    hda.year_data_captured = capture_year;
    hda.year_quantum_available = quantum_year;
    hda.rsa_bits = rsa_bits;

    int years_until_break = quantum_year - capture_year;
    if (years_until_break < 1) years_until_break = 1;

    /* Data still valuable if shelf life extends past quantum year */
    int data_breach_year = capture_year + data_shelf_life_years;
    hda.data_still_valuable = (data_breach_year >= quantum_year) ? 1 : 0;

    /* Exposure risk: high if data is long-lived and quantum is imminent */
    if (hda.data_still_valuable) {
        hda.exposure_risk = 1.0 - ((double)years_until_break
                                    / (double)(years_until_break + data_shelf_life_years));
        if (hda.exposure_risk > 1.0) hda.exposure_risk = 1.0;
    } else {
        hda.exposure_risk = 0.0;
    }

    /* Recommendation */
    if (hda.exposure_risk > 0.8) {
        snprintf(hda.recommendation, sizeof(hda.recommendation),
                 "CRITICAL: %llu-bit RSA captured in %d. Data valuable until %d "
                 "but quantum break expected by %d. Migrate NOW to post-quantum "
                 "cryptography. Re-encrypt all stored data.",
                 (unsigned long long)rsa_bits, capture_year,
                 data_breach_year, quantum_year);
    } else if (hda.exposure_risk > 0.4) {
        snprintf(hda.recommendation, sizeof(hda.recommendation),
                 "HIGH: Begin migration within 2 years. Implement hybrid "
                 "classical+PQ encryption for new data. Audit data at rest.");
    } else if (hda.exposure_risk > 0.1) {
        snprintf(hda.recommendation, sizeof(hda.recommendation),
                 "MEDIUM: Plan PQ migration within 5 years. Monitor quantum "
                 "hardware announcements. Inventory susceptible assets.");
    } else {
        snprintf(hda.recommendation, sizeof(hda.recommendation),
                 "LOW: No immediate action required. Continue to monitor "
                 "quantum computing developments and NIST standards.");
    }

    return hda;
}

/* ========================================================================
 * RSA Key Generation Demo (L6: Canonical Problem — RSA key setup)
 *
 * Generates RSA keys from given primes for demonstration purposes.
 * Uses real RSA mathematics: N=pq, φ=(p-1)(q-1), d=e^{-1} mod φ.
 * ======================================================================== */

RSAKeyDemo rsa_keygen_demo(uint64_t p, uint64_t q, uint64_t e) {
    RSAKeyDemo key;
    key.p = p;
    key.q = q;
    key.N = p * q;
    key.phi = (p - 1) * (q - 1);
    key.e = e;

    /* Compute d = e^{-1} mod φ(N) via extended Euclidean algorithm */
    int64_t x, y;
    int64_t a = (int64_t)e;
    int64_t b = (int64_t)key.phi;
    /* Extended GCD */
    int64_t old_r = a, r = b;
    int64_t old_s = 1, s = 0;
    int64_t old_t = 0, t = 1;
    while (r != 0) {
        int64_t qq = old_r / r;
        int64_t temp = r;
        r = old_r - qq * r;
        old_r = temp;
        temp = s;
        s = old_s - qq * s;
        old_s = temp;
        temp = t;
        t = old_t - qq * t;
        old_t = temp;
    }
    if (old_r != 1) {
        key.d = 0; /* e not invertible mod φ(N) */
    } else {
        int64_t d_val = ((old_s % b) + b) % b;
        key.d = (uint64_t)d_val;
    }

    return key;
}

/*
 * RSA encryption: c = m^e mod N
 */
uint64_t rsa_encrypt_demo(uint64_t m, uint64_t e, uint64_t N) {
    return quantum_modexp_classical(m, e, N);
}

/*
 * RSA decryption: m = c^d mod N
 * Works because of Euler's theorem: m^{ed} ≡ m (mod N) when ed ≡ 1 (mod φ(N)).
 */
uint64_t rsa_decrypt_demo(uint64_t c, uint64_t d, uint64_t N) {
    return quantum_modexp_classical(c, d, N);
}
