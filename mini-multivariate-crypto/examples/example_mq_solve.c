/*
 * example_mq_solve.c — MQ Problem Solving Example
 *
 * Demonstrates the MQ problem: constructing a system with a known
 * solution, brute-force search, and 3SAT-to-MQ reduction.
 *
 * L6: Canonical problem — MQ-Search (NP-complete)
 * L4: 3SAT → MQ reduction (Cook-Levin style for MQ)
 */

#include "mq_problem.h"
#include "gf256.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("╔══════════════════════════════════════════╗\n");
    printf("║  MQ Problem Demo                         ║\n");
    printf("╚══════════════════════════════════════════╝\n\n");

    /* Part 1: Create MQ system with known solution */
    printf("── Part 1: MQ System with Known Solution ──\n");
    size_t m = 2, n_vars = 2;
    gf256 known_solution[2] = {0x42, 0x13};

    mq_system_t* sys = mq_system_with_solution(m, n_vars, known_solution);
    printf("Created %zu equations in %zu variables\n", m, n_vars);
    printf("Known solution: x = [%02x, %02x]\n",
           known_solution[0], known_solution[1]);

    /* Verify known solution */
    int check = mq_system_verify(sys, known_solution);
    printf("Verification of known solution: %s\n",
           check ? "PASS" : "FAIL");

    /* Brute-force search */
    printf("\nBrute-force search (256^%zu = %d possibilities)... ",
           n_vars, 256 * 256);
    gf256 found[2];
    int bf = mq_search_bruteforce(found, sys);
    if (bf) {
        printf("FOUND solution: [%02x, %02x]\n", found[0], found[1]);
    } else {
        printf("NOT FOUND (may need larger search)\n");
    }

    /* Hardness analysis */
    printf("\n── Hardness Analysis ──\n");
    printf("Density:           %.2f\n", mq_system_density(sys));
    printf("Overdetermination: %.2f (m/n)\n",
           mq_system_overdetermination(sys));
    printf("Est. Gröbner bits: %.1f\n",
           mq_estimate_grobner_complexity(sys));
    printf("Est. XL bits:      %.1f\n",
           mq_estimate_xl_complexity(sys));

    mq_system_free(sys);

    /* Part 2: 3SAT → MQ reduction */
    printf("\n── Part 2: 3SAT to MQ Reduction ──\n");
    sat3_instance_t sat;
    sat.num_vars = 3;
    sat.num_clauses = 2;
    sat.clause_vars = (int*)malloc(6 * sizeof(int));
    /* Clause 1: (x1 ∨ ¬x2 ∨ x3) */
    sat.clause_vars[0] = 1;
    sat.clause_vars[1] = -2;
    sat.clause_vars[2] = 3;
    /* Clause 2: (¬x1 ∨ x2 ∨ ¬x3) */
    sat.clause_vars[3] = -1;
    sat.clause_vars[4] = 2;
    sat.clause_vars[5] = -3;

    printf("3SAT instance: %d variables, %d clauses\n",
           sat.num_vars, sat.num_clauses);
    printf("  C1: (x1 ∨ ¬x2 ∨ x3)\n");
    printf("  C2: (¬x1 ∨ x2 ∨ ¬x3)\n");

    mq_system_t* mq_from_sat = mq_from_3sat(&sat);
    printf("Reduced to MQ: %zu variables, %zu equations\n",
           mq_from_sat->n, mq_from_sat->m);

    /* Check satisfiability */
    int sat_decision = mq_decision_bruteforce(mq_from_sat);
    printf("MQ decision (SAT?): %s\n", sat_decision ? "YES" : "NO");

    /* Compute Jacobian rank at origin */
    gf256 origin[4] = {0, 0, 0, 0};
    size_t jrank = mq_jacobian_rank(mq_from_sat, origin);
    printf("Jacobian rank at (0,0,0,0): %zu\n", jrank);

    free(sat.clause_vars);
    mq_system_free(mq_from_sat);

    printf("\n✅ MQ Problem demo complete.\n");
    return 0;
}
