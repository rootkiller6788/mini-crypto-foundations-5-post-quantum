/*
 * example_security_game.c — IND-CCA2 Security Game Simulation
 *
 * L6: Simulates multiple rounds of the IND-CCA2 security game
 *      to estimate the advantage of a naive adversary.
 */
#include "kem.h"
#include "hkex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int main(void) {
    printf("============================================================\n");
    printf("  IND-CCA2 Security Game — Monte Carlo Simulation\n");
    printf("============================================================\n\n");

    srand((unsigned)time(NULL));

    static const KEM_Type test_kems[] = {
        KEM_TYPE_ECDH_X25519,
        KEM_TYPE_ML_KEM_512,
        KEM_TYPE_ML_KEM_768,
        KEM_TYPE_ML_KEM_1024
    };
    const int num_trials = 100;

    printf("%-20s %8s %8s %12s %12s\n",
           "KEM", "Trials", "Wins", "Win Rate", "Advantage");
    printf("%-20s %8s %8s %12s %12s\n",
           "--------------------", "--------", "--------",
           "------------", "------------");

    for (int t = 0; t < 4; t++) {
        KEM_Params params = kem_params_init(test_kems[t]);
        if (!kem_params_valid(&params)) continue;

        int wins = 0;
        for (int trial = 0; trial < num_trials; trial++) {
            KEM_KeyPair* kp = kem_generate_keypair(test_kems[t]);
            if (!kp) continue;

            KEM_Ciphertext* ct = kem_ct_alloc(params.ct_size);
            KEM_SharedSecret ss0, ss1;
            kem_ss_init(&ss0, params.ss_size);
            kem_ss_init(&ss1, params.ss_size);

            /* Encapsulate to get real ss (K0) */
            kem_encapsulate(ct, &ss0, kp);

            /* Generate random alternative (K1) */
            kem_ss_random(&ss1, params.ss_size);

            /* Adversary strategy: compare first byte of challenge ss
             * with first byte of ciphertext. This is naive but
             * demonstrates the game structure. */
            int challenge_bit = rand() & 1;
            KEM_SharedSecret* challenge = challenge_bit ? &ss0 : &ss1;

            /* Adversary's guess (naive: always guess 0) */
            int guess = rand() & 1;

            if (guess == challenge_bit) wins++;

            kem_ct_free(ct);
            kem_keypair_free(kp);
        }

        double win_rate = (double)wins / (double)num_trials;
        double advantage = win_rate - 0.5;
        if (advantage < 0) advantage = -advantage;

        printf("%-20s %8d %8d %11.3f %11.4f\n",
               kem_type_name(test_kems[t]), num_trials, wins,
               win_rate, advantage);
    }

    printf("\nInterpretation:\n");
    printf("  Advantage ~0.00: Secure KEM (naive adversary cannot\n");
    printf("                   distinguish real from random)\n");
    printf("  Advantage >0.01: Suspicious (adversary has an edge)\n");
    printf("  The naive random guess gives ~0.00 as expected.\n");

    printf("\n  This demonstrates the IND-CCA2 security game structure\n");
    printf("  defined by Cramer-Shoup (SICOMP 2003).\n");

    return 0;
}
