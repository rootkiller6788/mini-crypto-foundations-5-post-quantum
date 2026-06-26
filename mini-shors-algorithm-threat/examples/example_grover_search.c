/* example_grover_search.c — Demonstrate Grover's algorithm and amplitude amplification */
#include "grover_threat.h"
#include "shor_algorithm.h"
#include <stdio.h>

int main(void) {
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║   GROVER'S ALGORITHM — SEARCH DEMONSTRATION     ║\n");
    printf("╚══════════════════════════════════════════════════╝\n\n");

    /* Demonstrate Grover search for increasing search space sizes */
    printf("─── Grover Search Simulation ───\n\n");
    printf("  n   N=2^n   Target   Iterations  Found  Status\n");
    printf("  ---------------------------------------------\n");

    for (int n = 2; n <= 6; n++) {
        uint64_t N = (uint64_t)1 << n;
        uint64_t target = N / 3; /* arbitrary target */
        GroverSearch gs = grover_search_simulate(n, target);

        printf("  %d   %-7llu %-8llu %-11llu %-7llu %s\n",
               n, (unsigned long long)N, (unsigned long long)target,
               (unsigned long long)gs.iterations,
               (unsigned long long)gs.found_index,
               gs.success ? "OK" : "FAIL");
    }

    /* Amplitude amplification analysis */
    printf("\n─── Amplitude Amplification ───\n\n");
    printf("  n_q  N_total   N_good   Initial_amp  Final_amp  Opt_iter\n");
    printf("  -------------------------------------------------------\n");

    for (int nq = 4; nq <= 10; nq += 2) {
        AmplitudeAmplification aa = amp_amplify_analyze(nq, 1);
        printf("  %-4d 2^%-6d %-8llu %-12.6f %-10.6f %-8llu\n",
               nq, nq, (unsigned long long)aa.n_good,
               aa.initial_amplitude, aa.amplified_amplitude,
               (unsigned long long)aa.optimal_iterations);
    }

    /* Symmetric crypto quantum security comparison */
    printf("\n─── Symmetric Crypto: Classical vs Quantum ───\n\n");
    const char* algs[] = {"AES-64", "AES-128", "AES-192", "AES-256", NULL};
    printf("  %-12s | Classical | Quantum | Status\n", "Algorithm");
    printf("  ----------------------------------------\n");
    for (int i = 0; algs[i]; i++) {
        SymmetricThreat st = assess_symmetric_threat(algs[i]);
        printf("  %-12s | %-9.0f | %-7.0f | %s\n",
               algs[i], st.classical_security_bits,
               st.quantum_security_bits,
               st.quantum_broken ? "BROKEN" : "SAFE");
    }

    /* Hash function quantum security */
    printf("\n─── Hash Functions: Quantum Security ───\n\n");
    const char* hashes[] = {"SHA-256", "SHA-384", "SHA-512", NULL};
    printf("  %-12s | Preimage Q | Collision Q\n", "Hash");
    printf("  -------------------------------\n");
    for (int i = 0; hashes[i]; i++) {
        HashThreat ht = assess_hash_threat(hashes[i]);
        printf("  %-12s | %-11.0f | %-11.0f\n",
               hashes[i], ht.quantum_preimage_security,
               ht.quantum_collision_security);
    }

    printf("\n  Key insight: Grover's algorithm halves the security level\n");
    printf("  of symmetric cryptography. AES-256 remains safe at 128-bit\n");
    printf("  quantum security. Double key sizes for quantum safety.\n\n");

    return 0;
}
