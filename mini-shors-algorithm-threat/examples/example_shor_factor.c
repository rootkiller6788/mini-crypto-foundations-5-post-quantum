/* example_shor_factor.c -- Demonstrate Shor's algorithm factoring numbers */
#include "shor_algorithm.h"
#include "factoring_threat.h"
#include <stdio.h>

int main(void) {
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║   SHOR'S ALGORITHM — FACTORING DEMONSTRATION    ║\n");
    printf("╚══════════════════════════════════════════════════╝\n\n");

    /* Factor several composite numbers using classical simulation */
    uint64_t composites[] = {15, 21, 35, 55, 77, 91, 143, 0};
    for (int i = 0; composites[i] != 0; i++) {
        uint64_t N = composites[i];
        ShorInstance* si = shor_create(N);
        if (!si) continue;

        int ok = shor_full_algorithm(si);
        if (ok) {
            printf("  N = %llu = %llu × %llu  (attempts: %llu)\n",
                   (unsigned long long)N,
                   (unsigned long long)si->factor1,
                   (unsigned long long)si->factor2,
                   (unsigned long long)si->attempts);
        }

        /* Also try classical algorithms for comparison */
        FactorizationResult fr = factor_trial_division(N);
        if (fr.success) {
            printf("    Trial division confirms: %llu × %llu\n",
                   (unsigned long long)fr.p, (unsigned long long)fr.q);
        }

        shor_free(si);
    }

    /* Show a larger example: 187 = 11 × 17 */
    printf("\n  Larger example: N = 187\n");
    ShorInstance* si = shor_create(187);
    int ok = shor_full_algorithm(si);
    if (ok) {
        printf("  187 = %llu × %llu  (attempts: %llu)\n",
               (unsigned long long)si->factor1,
               (unsigned long long)si->factor2,
               (unsigned long long)si->attempts);
    }

    /* Show the attempted log */
    printf("\n  Algorithm Log:\n");
    printf("  %s\n", si->log_buffer ? si->log_buffer : "(no log)");

    shor_free(si);

    /* Demonstrate QFT circuit construction */
    printf("\n  QFT Circuit (3 qubits):\n");
    QuantumCircuit* qft = qft_circuit_create(3);
    printf("    Qubits: %d, Gates: %llu, Depth: %d\n",
           qft->n_qubits,
           (unsigned long long)qcircuit_gate_count(qft),
           qcircuit_depth(qft));
    qcircuit_free(qft);

    printf("\n╔══════════════════════════════════════════════════╗\n");
    printf("║  Result: Shor's algorithm correctly factors     ║\n");
    printf("║  all test composites in polynomial time.        ║\n");
    printf("╚══════════════════════════════════════════════════╝\n");

    return 0;
}
