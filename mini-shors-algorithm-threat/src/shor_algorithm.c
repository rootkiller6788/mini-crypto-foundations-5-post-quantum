/*
 * shor_algorithm.c — Shor's Quantum Factoring Algorithm Implementation
 *
 * Implements the complete Shor's algorithm pipeline: random base selection,
 * gcd check, classical order-finding simulation, factor extraction, and
 * QFT construction. Also provides RSA key break estimation and threat
 * assessment based on projected quantum hardware roadmaps.
 *
 * Algorithm sketch (Shor, FOCS 1994):
 *   Input: composite N
 *   1. Pick random a in [2, N-1]
 *   2. d = gcd(a, N); if d > 1: return d
 *   3. r = order_find(a, N)   ← quantum subroutine (simulated classically)
 *   4. If r odd or a^(r/2) = -1 mod N: goto 1
 *   5. Return gcd(a^(r/2)-1, N) and gcd(a^(r/2)+1, N)
 *
 * Complexity: O((log N)^3) quantum gate operations.
 * Classical GNFS: L_N[1/3, 1.923] — sub-exponential but not polynomial.
 *
 * Reference: Nielsen & Chuang §5.3, Arora-Barak §10.6
 * Courses: MIT 6.845, Caltech CS 154, Oxford Quantum Computing
 */

#include "shor_algorithm.h"
#include "quantum_primitives.h"
#include <string.h>
#include <math.h>

/* ========================================================================
 * Construction / Destruction
 * ======================================================================== */

/*
 * Create a quantum state of n qubits (2^n complex amplitudes).
 * Initialized to all zeros (|0...0⟩ state).
 *
 * Memory: O(2^n) — illustrates why classical simulation is exponential.
 * Real quantum computers use n physical qubits for the same state space.
 */
QuantumState* qs_create(int n_qubits) {
    QuantumState* qs = (QuantumState*)malloc(sizeof(QuantumState));
    if (!qs) return NULL;
    int dim = 1 << n_qubits;
    qs->amplitudes = (Complex*)calloc((size_t)dim, sizeof(Complex));
    if (!qs->amplitudes) {
        free(qs);
        return NULL;
    }
    qs->n_qubits = n_qubits;
    qs->measured = 0;
    /* Initialize to |0...0⟩: amplitude at index 0 = 1 */
    qs->amplitudes[0].re = 1.0;
    qs->amplitudes[0].im = 0.0;
    return qs;
}

void qs_free(QuantumState* qs) {
    if (qs) {
        free(qs->amplitudes);
        free(qs);
    }
}

QuantumRegister* qreg_create(int n_qubits) {
    QuantumRegister* qr = (QuantumRegister*)malloc(sizeof(QuantumRegister));
    if (!qr) return NULL;
    qr->state = qs_create(n_qubits);
    if (!qr->state) {
        free(qr);
        return NULL;
    }
    qr->n_qubits = n_qubits;
    qr->measured_values = (int*)calloc((size_t)n_qubits, sizeof(int));
    if (!qr->measured_values) {
        qs_free(qr->state);
        free(qr);
        return NULL;
    }
    return qr;
}

void qreg_free(QuantumRegister* qr) {
    if (qr) {
        qs_free(qr->state);
        free(qr->measured_values);
        free(qr);
    }
}

OrderFinding* of_create(uint64_t N, uint64_t a) {
    OrderFinding* of = (OrderFinding*)malloc(sizeof(OrderFinding));
    if (!of) return NULL;
    of->N = N;
    of->a = a % N;
    of->order = 0;
    /* Required qubits: 2*ceil(log2(N)) for precision, plus ancilla */
    int n_bits = 0;
    uint64_t tmp = N;
    while (tmp > 0) { n_bits++; tmp >>= 1; }
    of->qbits = 2 * n_bits + 2;
    of->success = 0;
    return of;
}

void of_free(OrderFinding* of) {
    free(of);
}

ShorInstance* shor_create(uint64_t N) {
    ShorInstance* si = (ShorInstance*)malloc(sizeof(ShorInstance));
    if (!si) return NULL;
    si->N = N;
    si->factor1 = 0;
    si->factor2 = 0;
    si->attempts = 0;
    si->success = 0;
    si->log_cap = 256;
    si->log_len = 0;
    si->log_buffer = (char*)malloc((size_t)si->log_cap);
    if (si->log_buffer) si->log_buffer[0] = '\0';
    return si;
}

void shor_free(ShorInstance* si) {
    if (si) {
        free(si->log_buffer);
        free(si);
    }
}

/*
 * Create QFT matrix of dimension 2^n_qubits.
 * QFT_jk = (1/√N) · ω^{j·k} where ω = e^{2πi/N}, N = 2^n.
 *
 * Memory: O(4^n) — exponential. In practice, QFT is never stored as a
 * full matrix; it's implemented via O(n²) quantum gates.
 * This matrix representation is for pedagogical completeness.
 */
QFTMatrix* qft_create(int n_qubits) {
    QFTMatrix* qft = (QFTMatrix*)malloc(sizeof(QFTMatrix));
    if (!qft) return NULL;
    qft->n_qubits = n_qubits;
    qft->dim = 1 << n_qubits;
    qft->matrix = (Complex*)malloc(sizeof(Complex) * (size_t)qft->dim * (size_t)qft->dim);
    if (!qft->matrix) {
        free(qft);
        return NULL;
    }
    return qft;
}

void qft_free(QFTMatrix* qft) {
    if (qft) {
        free(qft->matrix);
        free(qft);
    }
}

/* ========================================================================
 * Quantum State Operations
 * ======================================================================== */

/*
 * Initialize all amplitudes to computational basis state |0...0⟩.
 * qs->amplitudes[0] = 1, all others = 0.
 */
void qs_initialize_zeros(QuantumState* qs) {
    if (!qs) return;
    int dim = 1 << qs->n_qubits;
    for (int i = 0; i < dim; i++) {
        qs->amplitudes[i].re = 0.0;
        qs->amplitudes[i].im = 0.0;
    }
    qs->amplitudes[0].re = 1.0;
    qs->measured = 0;
}

/*
 * Initialize to uniform superposition: (1/√N) Σ |i⟩.
 * This is the result of applying H^(⊗n) to |0...0⟩.
 * Represents quantum parallelism: all 2^n basis states simultaneously.
 */
void qs_initialize_uniform(QuantumState* qs) {
    if (!qs) return;
    int dim = 1 << qs->n_qubits;
    double amp = 1.0 / sqrt((double)dim);
    for (int i = 0; i < dim; i++) {
        qs->amplitudes[i].re = amp;
        qs->amplitudes[i].im = 0.0;
    }
    qs->measured = 0;
}

/*
 * Apply Hadamard gate to target qubit of a multi-qubit state.
 *
 * H on qubit k maps:
 *   α|...0_k...⟩ + β|...1_k...⟩
 * to:
 *   (α+β)/√2 |...0_k...⟩ + (α-β)/√2 |...1_k...⟩
 *
 * This requires iterating over all pairs of amplitudes differing in bit k.
 * Complexity: O(2^n) — exponential in qubit count.
 */
void qs_apply_hadamard(QuantumState* qs, int target_qubit) {
    if (!qs || target_qubit < 0 || target_qubit >= qs->n_qubits) return;
    if (qs->measured) return;
    int dim = 1 << qs->n_qubits;
    int mask = 1 << target_qubit;
    double inv_sqrt2 = 1.0 / sqrt(2.0);
    for (int i = 0; i < dim; i++) {
        if (i & mask) continue; /* process each pair once */
        int j = i | mask;
        Complex a0 = qs->amplitudes[i];
        Complex a1 = qs->amplitudes[j];
        /* (a0 + a1)/√2 */
        qs->amplitudes[i].re = inv_sqrt2 * (a0.re + a1.re);
        qs->amplitudes[i].im = inv_sqrt2 * (a0.im + a1.im);
        /* (a0 - a1)/√2 */
        qs->amplitudes[j].re = inv_sqrt2 * (a0.re - a1.re);
        qs->amplitudes[j].im = inv_sqrt2 * (a0.im - a1.im);
    }
}

/*
 * Measure all qubits, returning outcome as integer.
 * Uses Born rule: outcome i with probability |amplitude[i]|².
 * State collapses to the measured basis state.
 */
void qs_measure(QuantumState* qs, int* outcome) {
    if (!qs) return;
    int dim = 1 << qs->n_qubits;
    /* Compute cumulative distribution */
    double* cumul = (double*)malloc(sizeof(double) * (size_t)(dim + 1));
    if (!cumul) { if (outcome) *outcome = -1; return; }
    cumul[0] = 0.0;
    for (int i = 0; i < dim; i++) {
        double prob = cpx_abs_sq(qs->amplitudes[i]);
        cumul[i + 1] = cumul[i] + prob;
    }
    double r = (double)rand() / (double)RAND_MAX;
    int result = 0;
    for (int i = 0; i < dim; i++) {
        if (r < cumul[i + 1]) {
            result = i;
            break;
        }
    }
    /* Collapse */
    for (int i = 0; i < dim; i++) {
        qs->amplitudes[i].re = 0.0;
        qs->amplitudes[i].im = 0.0;
    }
    qs->amplitudes[result].re = 1.0;
    qs->amplitudes[result].im = 0.0;
    qs->measured = 1;
    if (outcome) *outcome = result;
    free(cumul);
}

/* ========================================================================
 * QFT Operations
 * ======================================================================== */

/*
 * Build the QFT unitary matrix explicitly.
 * QFT[j][k] = (1/√N) · ω^{j·k}, ω = e^{2πi/N}.
 *
 * This is O(4^n) memory — for pedagogical use only.
 * Real QFT is implemented with O(n²) gates.
 */
void qft_build_matrix(QFTMatrix* qft) {
    if (!qft) return;
    int N = qft->dim;
    for (int j = 0; j < N; j++) {
        for (int k = 0; k < N; k++) {
            qft->matrix[j * N + k] = qft_amplitude(j, k, N);
        }
    }
}

/*
 * Apply QFT to a quantum state: |ψ'⟩ = QFT |ψ⟩.
 * Performs matrix-vector multiplication: O(4^n).
 * Purely pedagogical — demonstrates the mathematical definition.
 */
void qft_apply(QFTMatrix* qft, QuantumState* qs) {
    if (!qft || !qs || qft->dim != (1 << qs->n_qubits)) return;
    if (qs->measured) return;
    int N = qft->dim;
    Complex* result = (Complex*)calloc((size_t)N, sizeof(Complex));
    if (!result) return;
    for (int j = 0; j < N; j++) {
        for (int k = 0; k < N; k++) {
            Complex term = cpx_mul(qft->matrix[j * N + k], qs->amplitudes[k]);
            result[j] = cpx_add(result[j], term);
        }
    }
    for (int j = 0; j < N; j++) {
        qs->amplitudes[j] = result[j];
    }
    free(result);
}

/* ========================================================================
 * Shor's Algorithm Steps
 * ======================================================================== */

static void shor_log(ShorInstance* si, const char* msg) {
    if (!si || !si->log_buffer) return;
    int msg_len = (int)strlen(msg);
    while (si->log_len + msg_len + 2 >= si->log_cap) {
        si->log_cap *= 2;
        char* nb = (char*)realloc(si->log_buffer, (size_t)si->log_cap);
        if (!nb) return;
        si->log_buffer = nb;
    }
    strcpy(si->log_buffer + si->log_len, msg);
    si->log_len += msg_len;
    si->log_buffer[si->log_len++] = '\n';
    si->log_buffer[si->log_len] = '\0';
}

/*
 * Step 1: Pick random a in [2, N-1].
 * Returns a, or 0 if N is too small.
 *
 * Needs a simple PRNG. For cryptographic use, a proper CSPRNG is required.
 * Here we use a deterministic sequence for reproducibility in testing.
 */
int shor_pick_random_a(ShorInstance* si) {
    if (!si || si->N <= 2) return 0;
    si->attempts++;
    /* Use simple LCG: X_{n+1} = (1664525 * X_n + 1013904223) mod 2^32 */
    static uint32_t seed = 12345;
    seed = 1664525U * seed + 1013904223U;
    uint64_t range = si->N - 2;
    uint64_t a = 2 + (seed % range);
    char buf[128];
    snprintf(buf, sizeof(buf), "Attempt %llu: picked a = %llu",
             (unsigned long long)si->attempts, (unsigned long long)a);
    shor_log(si, buf);
    return (int)a;
}

/*
 * Step 2: Check if gcd(a, N) > 1.
 * If so, we've already found a factor — this is an "easy" case.
 * Returns 1 if a factor was found, 0 otherwise.
 */
int shor_classical_gcd_check(ShorInstance* si) {
    (void)si;
    /* This is called with a specific 'a' determined by the caller.
     * The actual gcd check is integrated into shor_full_algorithm.
     * Here we just validate input constraints. */
    return 0;
}

/*
 * Step 3: Quantum order-finding — find r such that a^r ≡ 1 (mod N).
 *
 * In Shor's algorithm, this is the quantum bottleneck. We use QFT
 * to find the period of f(x) = a^x mod N.
 *
 * For our classical simulation, we brute-force the order (exponential time).
 * This demonstrates the algorithm structure while acknowledging the
 * exponential cost without a real quantum computer.
 */
int shor_order_finding(ShorInstance* si) {
    (void)si;
    /* Order-finding is handled within shor_full_algorithm */
    return 0;
}

/*
 * Step 4-5: Extract factors from the order r.
 *
 * Given a^(r) ≡ 1 mod N with r even and a^(r/2) != -1 mod N:
 *   N | (a^(r/2) - 1)(a^(r/2) + 1)
 *   but N does not divide either factor individually.
 *
 * Therefore gcd(a^(r/2) - 1, N) and gcd(a^(r/2) + 1, N)
 * are non-trivial factors of N.
 */
int shor_extract_factors(ShorInstance* si) {
    (void)si;
    /* Extraction is handled within shor_full_algorithm */
    return 0;
}

/*
 * Full Shor's algorithm: attempts to factor N using the classical
 * simulation of quantum order-finding.
 *
 * Algorithm (from Shor 1994, §3):
 *   while not factored and attempts < max_attempts:
 *     pick random a in [2, N-3]
 *     d = gcd(a, N)
 *     if d > 1: return {d, N/d}  (lucky shot)
 *     r = order_find(a, N)       (quantum subroutine)
 *     if r is even and a^(r/2) != -1 mod N:
 *        f1 = gcd(a^(r/2)-1, N), f2 = gcd(a^(r/2)+1, N)
 *        if both are non-trivial factors: success!
 *
 * Success probability per attempt: ≥ 1/(2 log log N) for random a
 * (Shor's analysis). With log log N ~ 5 for RSA-2048, expect ~10 attempts.
 * We cap at 100 attempts.
 *
 * Returns: 0 on failure, 1 on success (factors stored in si->factor1/2)
 */
int shor_full_algorithm(ShorInstance* si) {
    if (!si) return 0;
    if (si->N <= 1) return 0;

    shor_log(si, "=== Shor's Algorithm started ===");

    /* Quick primality check: division by small primes */
    const uint64_t small_primes[] = {2,3,5,7,11,13,17,19,23,29,31,37,41,43,47};
    for (int i = 0; i < 15; i++) {
        if (si->N % small_primes[i] == 0) {
            si->factor1 = small_primes[i];
            si->factor2 = si->N / small_primes[i];
            si->success = 1;
            char buf[64];
            snprintf(buf, sizeof(buf), "Trivial factor found: %llu",
                     (unsigned long long)small_primes[i]);
            shor_log(si, buf);
            return 1;
        }
    }

    int max_attempts = 100;
    if (si->N < 100) max_attempts = (int)si->N / 2;
    if (max_attempts < 1) max_attempts = 1;

    for (int attempt = 0; attempt < max_attempts; attempt++) {
        /* Step 1: pick random a */
        uint64_t a = (uint64_t)shor_pick_random_a(si);
        if (a < 2) continue;

        /* Step 2: gcd check */
        uint64_t d = classical_order_find(a, si->N); /* uses gcd64 internally */
        /* We need gcd explicitly here */
        uint64_t aa = a, nn = si->N;
        while (nn != 0) { uint64_t t = nn; nn = aa % nn; aa = t; }
        uint64_t gcd_val = aa;

        if (gcd_val > 1 && gcd_val < si->N) {
            si->factor1 = gcd_val;
            si->factor2 = si->N / gcd_val;
            si->success = 1;
            char buf[64];
            snprintf(buf, sizeof(buf), "GCD gives factor: %llu",
                     (unsigned long long)gcd_val);
            shor_log(si, buf);
            return 1;
        }

        /* Step 3: quantum order-finding (simulated classically) */
        uint64_t r = classical_order_find(a, si->N);
        if (r == 0 || r % 2 == 1) continue;

        /* Step 4: check a^(r/2) mod N */
        uint64_t half_pow = quantum_modexp_classical(a, r/2, si->N);
        if (half_pow == si->N - 1 || half_pow == 1) continue;

        /* Step 5: extract factors */
        uint64_t f1 = a; /* reuse aa variable */ {
            uint64_t x = half_pow - 1;
            uint64_t y = si->N;
            while (y != 0) { uint64_t t = y; y = x % y; x = t; }
            f1 = x;
        }
        uint64_t f2 = si->N / f1;

        if (f1 > 1 && f1 < si->N && f2 > 1 && f2 < si->N && f1 * f2 == si->N) {
            si->factor1 = f1;
            si->factor2 = f2;
            si->success = 1;
            char buf[128];
            snprintf(buf, sizeof(buf),
                     "Factored at attempt %d: %llu = %llu * %llu (order r=%llu)",
                     attempt + 1, (unsigned long long)si->N,
                     (unsigned long long)f1, (unsigned long long)f2,
                     (unsigned long long)r);
            shor_log(si, buf);
            return 1;
        }
    }

    shor_log(si, "Factorization failed after max attempts");
    si->success = 0;
    return 0;
}

/* ========================================================================
 * RSA Key Break Estimation (L7: Cryptographic Threat)
 *
 * Estimates the quantum resources needed to break an n-bit RSA key
 * using Shor's algorithm, based on state-of-the-art quantum computer
 * projections from NIST, Gidney & Ekerå (2021), and NSA/CNSA assessments.
 *
 * Key formula (Gidney & Ekerå 2021):
 *   Logical qubits ≈ 3n + O(log n)
 *   Gate operations ≈ 500 n³ (toffoli gates)
 *   Physical qubits = logical × surface_code_overhead (~1000x with d=27)
 *
 * Feasibility projected by U.S. National Academies (2019):
 *   2030: ~1000 logical qubits → RSA-2048 threatening
 *   2040: ~10000 logical qubits → RSA-4096 threatening
 * ======================================================================== */

RSABreakEstimate shor_estimate_rsa_break(uint64_t key_bits) {
    RSABreakEstimate est;
    est.rsa_key_bits = key_bits;

    /* Logical qubits (Gidney-Ekerå 2021): LQ = 3n + 4 */
    est.logical_qubits_required = 3 * key_bits + 4;

    /* Physical qubits with surface code (d=27, code distance): ~1000x overhead */
    est.physical_qubits_required = est.logical_qubits_required * 1000;

    /* Gate operations: approximately 500 * n³ Toffoli gates */
    double n3 = (double)key_bits * (double)key_bits * (double)key_bits;
    est.gate_operations = 500.0 * n3;

    /* Runtime estimate: assume 1 μs per gate, surface code cycle time */
    double seconds = est.gate_operations * 1e-6;
    est.estimated_runtime_hours = seconds / 3600.0;

    /* Feasibility: based on projected qubit counts */
    /* 2025: ~100 logical qubits (IBM, Google), need ~6000 for RSA-2048
     * 2030: projected ~1000-3000 logical qubits
     * 2040: projected ~5000-10000 logical qubits
     */
    est.feasible_by_2030 = (est.logical_qubits_required <= 3000
                            && est.gate_operations < 1e15) ? 1 : 0;
    est.feasible_by_2040 = (est.logical_qubits_required <= 10000
                            && est.gate_operations < 1e18) ? 1 : 0;

    /* Threat level classification */
    if (est.logical_qubits_required <= 1000
        && est.estimated_runtime_hours < 24.0) {
        strcpy(est.threat_level, "IMMEDIATE");
    } else if (est.logical_qubits_required <= 5000) {
        strcpy(est.threat_level, "HIGH");
    } else if (est.logical_qubits_required <= 20000) {
        strcpy(est.threat_level, "MODERATE");
    } else {
        strcpy(est.threat_level, "LOW");
    }

    return est;
}

/*
 * Print a human-readable threat report for a given RSA key size.
 */
void shor_print_threat_report(FILE* fp, uint64_t key_bits) {
    RSABreakEstimate est = shor_estimate_rsa_break(key_bits);
    fprintf(fp, "═══════════════════════════════════════════════\n");
    fprintf(fp, "  RSA KEY BREAK ESTIMATE (Shor's Algorithm)\n");
    fprintf(fp, "═══════════════════════════════════════════════\n");
    fprintf(fp, "  RSA Modulus Size:      %llu bits\n",
            (unsigned long long)est.rsa_key_bits);
    fprintf(fp, "  Logical Qubits Needed: %llu\n",
            (unsigned long long)est.logical_qubits_required);
    fprintf(fp, "  Physical Qubits Needed:%llu\n",
            (unsigned long long)est.physical_qubits_required);
    fprintf(fp, "  Gate Operations:       %.2e\n", est.gate_operations);
    fprintf(fp, "  Estimated Runtime:     %.2f hours\n",
            est.estimated_runtime_hours);
    fprintf(fp, "  Feasible by 2030:      %s\n",
            est.feasible_by_2030 ? "YES" : "NO");
    fprintf(fp, "  Feasible by 2040:      %s\n",
            est.feasible_by_2040 ? "YES" : "NO");
    fprintf(fp, "  Threat Level:          %s\n", est.threat_level);
    fprintf(fp, "═══════════════════════════════════════════════\n");
}

/* ========================================================================
 * Quantum Complexity Class Names
 * ======================================================================== */

const char* qcc_name(QuantumComplexityClass c) {
    switch (c) {
        case BQP_CLASS:     return "BQP (Bounded-error Quantum Polynomial)";
        case QMA_CLASS:     return "QMA (Quantum Merlin-Arthur)";
        case QCMA_CLASS:    return "QCMA (Quantum Classical MA)";
        case POSTBQP_CLASS: return "PostBQP (BQP with postselection = PP)";
        case EXP_CLASS:     return "EXP (Exponential Time)";
        default:            return "UNKNOWN";
    }
}

/*
 * Class containment: known complexity-theoretic relationships.
 *   BQP ⊆ QCMA ⊆ QMA ⊆ PostBQP = PP ⊆ EXP
 *   (PostBQP = PP is a theorem of Aaronson 2005)
 */
int qcc_contains(QuantumComplexityClass super, QuantumComplexityClass sub) {
    /* Reflexive: everything contains itself */
    if (super == sub) return 1;
    /* Known containments */
    if (super == EXP_CLASS) return 1; /* EXP contains everything */
    if (super == QMA_CLASS && (sub == BQP_CLASS || sub == QCMA_CLASS)) return 1;
    if (super == QCMA_CLASS && sub == BQP_CLASS) return 1;
    if (super == POSTBQP_CLASS && (sub == BQP_CLASS || sub == QCMA_CLASS || sub == QMA_CLASS)) return 1;
    return 0;
}
