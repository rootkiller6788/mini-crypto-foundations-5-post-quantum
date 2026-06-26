/*
 * grover_threat.c — Grover's Algorithm Threat to Symmetric Cryptography
 *
 * Implements: Grover's search simulation, symmetric crypto threat assessment,
 * hash function threat analysis (preimage + collision), amplitude amplification
 * analysis, security level translation, and multi-encryption quantum analysis.
 *
 * Grover's algorithm (1996) provides a quadratic speedup for unstructured
 * search: O(√N) quantum queries vs O(N) classical. For symmetric crypto:
 *   - AES-128: 2^128 classical → 2^64 quantum (~10^19 Grover iterations)
 *   - AES-256: 2^256 classical → 2^128 quantum (still infeasible)
 *
 * Key insight: double the key size to maintain pre-quantum security level.
 * AES-256 is considered quantum-safe against Grover's attack.
 *
 * Reference: Grover (STOC 1996), Nielsen & Chuang §6.1-6.2
 * Courses: MIT 6.845, Caltech CS 154
 */

#include "grover_threat.h"
#include "quantum_primitives.h"
#include <string.h>
#include <math.h>

/* ========================================================================
 * Grover Search Simulation (L5: Grover's Algorithm)
 *
 * Classical simulation of Grover's quantum search algorithm.
 * For an N=2^n search space with exactly one marked element |target⟩,
 * Grover's algorithm finds it with O(√N) oracle queries.
 *
 * Quantum circuit (per iteration):
 *   1. Oracle O: |x⟩ → (-1)^{f(x)} |x⟩  (phase flip on target)
 *   2. Diffusion D = 2|s⟩⟨s| - I  (inversion about mean)
 *   where |s⟩ = (1/√N) Σ |x⟩ is the uniform superposition.
 *
 * After ⌊π/4 · √N⌋ iterations, the amplitude of |target⟩ approaches 1.
 *
 * Theorem (Boyer-Brassard-Høyer-Tapp 1998):
 *   For t marked elements among N, optimal iterations = ⌊π/4 · √(N/t)⌋.
 *
 * In our classical simulation, we model the quantum state as a complex
 * vector and apply the Grover iteration analytically.
 * ======================================================================== */

GroverSearch grover_search_simulate(int n_bits, uint64_t target) {
    GroverSearch gs;
    gs.n_bits = n_bits;
    gs.N = (uint64_t)1 << n_bits;
    gs.target = target;

    /* Optimal Grover iterations for 1 target: floor(π/4 * √N) */
    gs.iterations = (uint64_t)(0.7853981633974483 * sqrt((double)gs.N));
    if (gs.iterations < 1) gs.iterations = 1;

    /* Classical simulation of Grover's algorithm:
     *   Start with uniform superposition: α_i = 1/√N for all i
     *   For each iteration:
     *     Oracle: flip sign of α_target
     *     Diffusion: α_i → 2·mean(α) - α_i
     *   After optimal iterations, measure (pick index with highest probability)
     *
     * This is a deterministic simulation of the quantum state evolution.
     */
    uint64_t N = gs.N;
    double* amplitudes = (double*)calloc((size_t)N, sizeof(double));
    if (!amplitudes) { gs.success = 0; gs.found_index = 0; return gs; }

    /* Initialize uniform superposition */
    double init_amp = 1.0 / sqrt((double)N);
    for (uint64_t i = 0; i < N; i++)
        amplitudes[i] = init_amp;

    /* Grover iterations */
    for (uint64_t iter = 0; iter < gs.iterations; iter++) {
        /* Oracle: flip sign of target */
        if (target < N)
            amplitudes[target] = -amplitudes[target];

        /* Diffusion: invert about the mean */
        double sum = 0.0;
        for (uint64_t i = 0; i < N; i++)
            sum += amplitudes[i];
        double mean = sum / (double)N;

        for (uint64_t i = 0; i < N; i++)
            amplitudes[i] = 2.0 * mean - amplitudes[i];
    }

    /* Find index with maximum probability (amplitude²) */
    double max_prob = 0.0;
    uint64_t best_idx = 0;
    for (uint64_t i = 0; i < N; i++) {
        double p = amplitudes[i] * amplitudes[i];
        if (p > max_prob) {
            max_prob = p;
            best_idx = i;
        }
    }

    gs.found_index = best_idx;
    gs.success = (best_idx == target) ? 1 : 0;
    free(amplitudes);
    return gs;
}

/* ========================================================================
 * Amplitude Amplification Analysis (L5, L8)
 *
 * Generalization of Grover: given a quantum algorithm A that produces
 * a "good" state with probability p, amplitude amplification can boost
 * this to near-certainty with O(1/√p) iterations of A + A^{-1}.
 *
 * This is the quantum analog of classical probability amplification
 * via repetition, but achieves quadratic speedup.
 *
 * Optimal iterations: ⌊π/4 · √(1/p)⌋ = ⌊π/4 · √(N/t)⌋
 * Final success probability: ≥ max(p, 1-p) ≥ 1/2 → amplified to near 1.
 *
 * Reference: Brassard-Høyer-Tapp (1998), "Quantum Counting"
 * ======================================================================== */

AmplitudeAmplification amp_amplify_analyze(int n_qubits, uint64_t n_good) {
    AmplitudeAmplification aa;
    aa.n_qubits = n_qubits;
    aa.n_total = (uint64_t)1 << n_qubits;
    aa.n_good = n_good;

    if (n_good == 0) {
        aa.initial_amplitude = 0.0;
        aa.amplified_amplitude = 0.0;
        aa.optimal_iterations = 0;
        return aa;
    }

    if (n_good > aa.n_total) n_good = aa.n_total;

    /* Initial amplitude of each good state in uniform superposition */
    aa.initial_amplitude = sqrt((double)n_good / (double)aa.n_total);

    /* After amplification, amplitude → sin((2k+1)θ) where sin(θ)=√(t/N) */
    double theta = asin(aa.initial_amplitude);
    aa.optimal_iterations = (uint64_t)(3.141592653589793 / (4.0 * theta));
    if (aa.optimal_iterations < 1 && n_good > 0) aa.optimal_iterations = 1;

    /* Final amplitude after optimal iterations ≈ sin((2k+1)θ) approaches 1 */
    double final_angle = (2.0 * (double)aa.optimal_iterations + 1.0) * theta;
    aa.amplified_amplitude = fabs(sin(final_angle));
    if (aa.amplified_amplitude > 1.0) aa.amplified_amplitude = 1.0;

    return aa;
}

/* ========================================================================
 * Symmetric Crypto Threat Assessment (L7)
 *
 * Assesses vulnerability of symmetric algorithms (AES family, etc.)
 * to quantum attacks via Grover's algorithm.
 *
 * Grover's impact on symmetric cryptography:
 *   - Halves the effective security level.
 *   - AES-128 → 64-bit security (vulnerable)
 *   - AES-192 → 96-bit security (borderline)
 *   - AES-256 → 128-bit security (quantum-safe)
 *
 * The BHT algorithm (Brassard-Høyer-Tapp) improves collision finding to
 * O(2^{n/3}) for hash functions, compared to O(2^{n/2}) classically.
 *
 * Reference: NIST SP 800-57 Part 1 Rev 5, ETSI TR 103 619
 * ======================================================================== */

SymmetricThreat assess_symmetric_threat(const char* algorithm) {
    SymmetricThreat st;
    strncpy(st.algorithm, algorithm, sizeof(st.algorithm) - 1);
    st.algorithm[sizeof(st.algorithm) - 1] = '\0';

    /* Parse key bits from algorithm name */
    if (strstr(algorithm, "256")) {
        st.key_bits = 256;
    } else if (strstr(algorithm, "192")) {
        st.key_bits = 192;
    } else if (strstr(algorithm, "128")) {
        st.key_bits = 128;
    } else if (strstr(algorithm, "64")) {
        st.key_bits = 64;
    } else {
        st.key_bits = 128; /* default */
    }

    /* Classical brute force: 2^{key_bits} */
    st.classical_brute_force_ops = (uint64_t)1 << (st.key_bits > 63 ? 63 : st.key_bits);
    if (st.key_bits > 63)
        st.classical_brute_force_ops = UINT64_MAX; /* overflow indicator */

    /* Grover iterations: ~2^{key_bits/2} */
    st.grover_iterations = (uint64_t)1 << (st.key_bits > 127 ? 63 : st.key_bits / 2);
    if (st.key_bits > 127)
        st.grover_iterations = UINT64_MAX;

    /* Security levels */
    st.classical_security_bits = (double)st.key_bits;
    st.quantum_security_bits = (double)st.key_bits / 2.0;

    /* Qubit estimate: ~2·key_bits for the key register */
    st.grover_qubits_required = 2 * (uint64_t)st.key_bits + 10;

    /* Quantum-broken if < 80 bits of security */
    st.quantum_broken = (st.quantum_security_bits < 80.0) ? 1 : 0;

    /* Recommend doubling for AES-128, AES-192 */
    st.doubling_recommended = (st.key_bits < 256) ? 1 : 0;

    return st;
}

/* ========================================================================
 * Hash Function Threat Assessment (L7)
 *
 * Quantum attacks on hash functions:
 *   Preimage resistance: Grover: O(2^{n/2})  (vs O(2^n) classical)
 *   Collision resistance: BHT: O(2^{n/3})   (vs O(2^{n/2}) classical)
 *
 * SHA-256 quantum assessment:
 *   Classical preimage: 2^256
 *   Grover preimage:    2^128
 *   Classical collision: 2^128 (birthday)
 *   BHT collision:      2^85
 *
 * SHA-512 quantum assessment:
 *   Grover preimage:    2^256 (quantum-safe)
 *   BHT collision:      2^170 (quantum-safe)
 *
 * Reference: Brassard-Høyer-Tapp (1998), Bernstein (2009)
 * ======================================================================== */

HashThreat assess_hash_threat(const char* hash_name) {
    HashThreat ht;
    strncpy(ht.hash_name, hash_name, sizeof(ht.hash_name) - 1);
    ht.hash_name[sizeof(ht.hash_name) - 1] = '\0';

    /* Parse output bits */
    if (strstr(hash_name, "512")) {
        ht.output_bits = 512;
    } else if (strstr(hash_name, "384")) {
        ht.output_bits = 384;
    } else if (strstr(hash_name, "256")) {
        ht.output_bits = 256;
    } else if (strstr(hash_name, "224")) {
        ht.output_bits = 224;
    } else if (strstr(hash_name, "160") || strstr(hash_name, "SHA1")) {
        ht.output_bits = 160;
    } else if (strstr(hash_name, "MD5")) {
        ht.output_bits = 128;
    } else {
        ht.output_bits = 256;
    }

    int n = ht.output_bits;

    /* Classical: 2^n preimage, 2^{n/2} collision (birthday) */
    ht.classical_preimage_ops = (uint64_t)1 << (n > 63 ? 63 : n);
    ht.classical_collision_ops = (uint64_t)1 << (n > 127 ? 63 : n/2);

    /* Quantum (Grover preimage): ~2^{n/2} */
    ht.grover_preimage_ops = (uint64_t)1 << (n > 127 ? 63 : n/2);

    /* Quantum collision (BHT): ~2^{n/3} */
    ht.quantum_collision_ops = (uint64_t)1 << (n > 191 ? 63 : n/3);

    /* Security levels */
    ht.classical_preimage_security = (double)n;
    ht.quantum_preimage_security = (double)n / 2.0;
    ht.quantum_collision_security = n / 3.0;

    return ht;
}

/* ========================================================================
 * Grover Threat Summary Printer
 * ======================================================================== */

void print_grover_threat_summary(FILE* fp) {
    fprintf(fp, "=== GROVER'S ALGORITHM THREAT SUMMARY ===\n\n");

    const char* algs[] = {"AES-128", "AES-192", "AES-256", NULL};
    for (int i = 0; algs[i]; i++) {
        SymmetricThreat st = assess_symmetric_threat(algs[i]);
        fprintf(fp, "  %s: Classical %.0f bits, Quantum %.0f bits [%s]\n",
                algs[i], st.classical_security_bits,
                st.quantum_security_bits,
                st.quantum_broken ? "BROKEN" : "SAFE");
    }

    fprintf(fp, "\n  Hash Preimage/2nd-preimage Threats:\n");
    const char* hashes[] = {"SHA-256", "SHA-512", NULL};
    for (int i = 0; hashes[i]; i++) {
        HashThreat ht = assess_hash_threat(hashes[i]);
        fprintf(fp, "    %s: preimage %.0f->%.0f, collision %.0f->%.0f\n",
                hashes[i],
                ht.classical_preimage_security,
                ht.quantum_preimage_security,
                (double)ht.output_bits / 2.0,
                ht.quantum_collision_security);
    }
    fprintf(fp, "\n  Recommendation: Use AES-256, SHA-512/SHA3-512.\n");
    fprintf(fp, "  AES-128 offers only 64-bit quantum security — insufficient.\n\n");
}

/* ========================================================================
 * Security Level Translation (L7: Migration guidance)
 *
 * Maps desired classical security level to recommended key sizes,
 * accounting for quantum attacks.
 * ======================================================================== */

SecurityTranslation translate_security_requirement(int target_bits) {
    SecurityTranslation st;
    st.target_classical_bits = target_bits;

    /* AES: double the key size to maintain quantum security */
    st.recommended_aes_bits = target_bits * 2;
    if (st.recommended_aes_bits < 128) st.recommended_aes_bits = 128;
    if (st.recommended_aes_bits > 256) st.recommended_aes_bits = 256;

    /* SHA: double the output size for preimage resistance */
    st.recommended_sha_bits = target_bits * 2;
    if (st.recommended_sha_bits < 256) st.recommended_sha_bits = 256;
    if (st.recommended_sha_bits > 512) st.recommended_sha_bits = 512;

    /* RSA and ECC are BROKEN by Shor — should not be used post-quantum */
    st.recommended_rsa_bits = 0;
    st.recommended_ecc_bits = 0;

    return st;
}

/* ========================================================================
 * Multi-Encryption Quantum Analysis (L8: Advanced topic)
 *
 * Analysis of N-key triple encryption (like 3DES) under quantum attack.
 *
 * Classically: N-key encryption with k bits each → 2^{Nk} security via
 *   meet-in-the-middle: 2^{(N-1)k} for N=3.
 *
 * Quantum (Grover's meet-in-the-middle): similar quadratic reduction.
 * The quantum security of N-key encryption is roughly 2^{Nk/2}.
 *
 * Reference: Kaplan et al. (2016), "Breaking Symmetric Cryptosystems
 *   using Quantum Period Finding" (Crypto 2016)
 * ======================================================================== */

MultiEncryptionThreat assess_multi_encryption(int n_keys, int key_bits_each) {
    MultiEncryptionThreat met;
    met.n_key = n_keys;

    /* Classical: exhaustive 2^{n·k} for brute force, but MITM reduces
     * 3-key 3DES to ~2^{112} from 2^{168} */
    double classical_log = (double)n_keys * (double)key_bits_each;
    if (n_keys == 3) classical_log = 112.0; /* MITM attack on 3DES */
    met.classical_security = (uint64_t)pow(2.0, classical_log);

    /* Quantum: Grover implies ~2^{(n·k)/2} */
    double quantum_log = (double)n_keys * (double)key_bits_each / 2.0;
    met.quantum_security = (uint64_t)pow(2.0, quantum_log);

    /* Quantum advantage log2 */
    met.quantum_advantage_log2 = classical_log - quantum_log;

    return met;
}
