/*
 * kem_game.c — IND-CCA2 Security Game Implementation
 *
 * L4: IND-CCA2 security game for Key Encapsulation Mechanisms.
 *      This is the formal security definition that a KEM must satisfy
 *      to be considered secure against adaptive chosen-ciphertext attacks.
 *
 * Game definition (Cramer-Shoup, SICOMP 2003):
 *   1. Challenger generates (pk, sk) <- KeyGen(1^lambda)
 *   2. Adversary receives pk
 *   3. Adversary queries Decaps(sk, .) adaptively
 *   4. Adversary outputs challenge request
 *   5. Challenger picks b <-$ {0,1}
 *      - (ct*, K0*) <- Encaps(pk)
 *      - K1* <-$ {0,1}^kappa
 *      - Sends (ct*, Kb*) to adversary
 *   6. Adversary continues to query Decaps(sk, .) with ct != ct*
 *   7. Adversary outputs guess b'
 *   Advantage = |Pr[b' = b] - 1/2|
 *
 * Reference:
 *   Cramer-Shoup, "Design and Analysis of Practical Public-Key
 *     Encryption Schemes Secure against Adaptive Chosen Ciphertext
 *     Attack", SIAM Journal on Computing 33(1), 2003.
 *   Bellare-Desai-Pointcheval-Rogaway, "Relations Among Notions of
 *     Security for Public-Key Encryption Schemes", CRYPTO 1998.
 *
 * Courses: MIT 6.875 (Foundations of Cryptography)
 *          Stanford CS355 (Advanced Cryptography)
 *          Berkeley CS276 (Graduate Cryptography)
 */

#include "kem.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* ================================================================
 * L4: IND-CCA2 Game Initialization
 *
 * Initialize the IND-CCA2 game state:
 *   1. Generate a fresh keypair (pk, sk)
 *   2. Set up the decapsulation oracle (empty query list)
 *   3. Initialize phase tracking and counters
 *
 * The game operates in phases:
 *   Phase 0: Adversary receives pk, makes pre-challenge queries
 *   Phase 1: Challenge issued, challenge ct and K0/K1 generated
 *   Phase 2: Adversary makes post-challenge queries (ct != challenge_ct)
 *   Phase 3: Adversary outputs guess, game concluded
 *
 * The oracle tracks all queried ciphertexts to enforce the
 * restriction that the challenge ciphertext cannot be queried.
 * ================================================================ */

int kem_indcca2_game_init(KEM_INDCCA2_Game* game, const KEM_Interface* kem_if,
                           const KEM_Params* params) {
    if (!game || !kem_if || !params) return -1;
    if (!kem_params_valid(params)) return -1;

    memset(game, 0, sizeof(KEM_INDCCA2_Game));

    /* Generate challenge keypair:
     *   In a real security reduction, the challenger honestly
     *   generates the keypair. The reduction uses the adversary
     *   to break the underlying hard problem. */
    {
        KEM_KeyPair* kp = kem_generate_keypair(params->type);
        if (!kp) return -1;
        memcpy(&game->keypair, kp, sizeof(KEM_KeyPair));
        /* Take ownership of the allocated buffers */
        game->keypair.pk = kp->pk;
        game->keypair.sk = kp->sk;
        free(kp); /* free the wrapper, keep the buffers */
    }

    /* Initialize decapsulation oracle */
    game->oracle.keypair = &game->keypair;
    game->oracle.queried_cts = NULL;
    game->oracle.num_queries = 0;
    game->oracle.cap_queries = 1024;

    game->oracle.queried_cts =
        (KEM_Ciphertext*)calloc((size_t)game->oracle.cap_queries,
                                sizeof(KEM_Ciphertext));
    if (!game->oracle.queried_cts) {
        kem_keypair_free(&game->keypair);
        return -1;
    }

    /* Phase 0: Pre-challenge */
    game->phase = 0;
    game->queries_before_challenge = 0;
    game->queries_after_challenge = 0;
    game->challenge_bit = -1; /* not yet chosen */

    /* Generate the challenge bit proactively for statistical testing */
    game->challenge_bit = rand() & 1;

    return 0;
}

/*
 * kem_indcca2_game_challenge
 *
 * Execute the challenge phase:
 *   1. Run Encaps(pk) -> (ct*, K0*)
 *   2. Generate K1* <-$ {0,1}^kappa (uniform random)
 *   3. Store (ct*, K0*, K1*, b) in game state
 *
 * L4 Knowledge Point: Challenge Ciphertext Restriction
 *   The adversary CANNOT query Decaps(sk, ct*). If they could,
 *   they would trivially win by comparing Decaps(sk, ct*) with
 *   the two challenge keys. This restriction is enforced in
 *   kem_indcca2_game_decaps().
 *
 * Returns: 0 on success, -1 on error
 */
int kem_indcca2_game_challenge(KEM_INDCCA2_Game* game) {
    if (!game || game->phase != 0) return -1;

    game->phase = 1;

    /* Generate (ct*, K0*) = Encaps(pk)
     *   In a real game, this uses the actual KEM encapsulation.
     *   We use our simplified kem_encapsulate which preserves
     *   the structural properties needed for the game. */
    {
        KEM_Ciphertext* ct = kem_ct_alloc(game->keypair.params.ct_size);
        if (!ct) return -1;

        kem_ss_init(&game->k0, game->keypair.params.ss_size);

        if (kem_encapsulate(ct, &game->k0, &game->keypair) != 0) {
            kem_ct_free(ct);
            return -1;
        }

        memcpy(&game->challenge_ct, ct, sizeof(KEM_Ciphertext));
        game->challenge_ct.data = ct->data;
        free(ct);
    }

    /* Generate K1* <-$ {0,1}^kappa (uniform random) */
    kem_ss_init(&game->k1, game->keypair.params.ss_size);
    kem_ss_random(&game->k1, game->keypair.params.ss_size);

    return 0;
}

/*
 * kem_indcca2_game_decaps
 *
 * Decapsulation oracle query.
 * The adversary provides a ciphertext ct and receives ss = Decaps(sk, ct).
 *
 * L4 Security Restriction:
 *   The oracle MUST refuse to decapsulate the challenge ciphertext.
 *   If ct == challenge_ct, return -1 (query refused).
 *
 *   Otherwise, record the query and return the decapsulation result.
 *
 * L4 Knowledge Point: Oracle Recording
 *   Recording all queried ciphertexts is necessary for the
 *   security reduction. The reduction algorithm uses the query
 *   list to extract the solution to the hard problem from the
 *   adversary's behavior.
 *
 * Returns: 0 on success, -1 if query is invalid or refused
 */
int kem_indcca2_game_decaps(KEM_INDCCA2_Game* game, const KEM_Ciphertext* ct,
                             KEM_SharedSecret* ss) {
    if (!game || !ct || !ss) return -1;
    if (game->phase < 0 || game->phase > 2) return -1;

    /* Refuse to decapsulate the challenge ciphertext
     *   This is the critical restriction that prevents
     *   the trivial attack. The adversary must win by
     *   distinguishing K0* from K1* without direct
     *   decapsulation of ct*. */
    if (game->phase >= 1) {
        if (kem_ct_equal(ct, &game->challenge_ct)) {
            return -1; /* Query refused */
        }
    }

    /* Record the query */
    if (game->oracle.num_queries < game->oracle.cap_queries) {
        int idx = game->oracle.num_queries;
        game->oracle.queried_cts[idx].data =
            (uint8_t*)malloc((size_t)ct->len);
        if (game->oracle.queried_cts[idx].data) {
            memcpy(game->oracle.queried_cts[idx].data,
                   ct->data, (size_t)ct->len);
            game->oracle.queried_cts[idx].len = ct->len;
            game->oracle.num_queries++;
        }
    }

    /* Update phase counters */
    if (game->phase == 0) {
        game->queries_before_challenge++;
    } else {
        game->queries_after_challenge++;
    }

    /* Execute decapsulation */
    return kem_decapsulate(ss, ct, &game->keypair);
}

/*
 * kem_indcca2_game_guess
 *
 * Process the adversary's guess b' and determine if they won.
 * The game must be in phase 1 or 2 (challenge issued).
 *
 * Returns 1 if the guess is correct (b' == b), 0 otherwise.
 *
 * L4 Knowledge Point: Advantage Calculation
 *   The adversary's advantage is:
 *     Adv(A) = |Pr[guess returns 1] - 1/2|
 *   = |(correct_guesses / total_games) - 0.5|
 *
 *   If Adv(A) is negligible (<= 2^{-128}), the KEM is IND-CCA2 secure.
 */
int kem_indcca2_game_guess(const KEM_INDCCA2_Game* game, int guess) {
    if (!game || game->phase < 1 || game->challenge_bit < 0) return -1;
    return (guess == game->challenge_bit) ? 1 : 0;
}

/*
 * kem_indcca2_advantage
 *
 * Estimate the IND-CCA2 advantage of a KEM by running
 * multiple Monte Carlo trials of the security game.
 *
 * In each trial:
 *   1. Initialize game with fresh keypair
 *   2. Issue challenge
 *   3. Simulate a naive adversary (random guess)
 *   4. Record whether adversary won
 *
 * The estimated advantage:
 *   Adv_hat = |wins / trials - 0.5|
 *
 * L4 Knowledge Point: Monte Carlo Security Estimation
 *   Running many trials gives statistical confidence in
 *   the security level. For a truly secure KEM, the advantage
 *   should converge to 0 as trials -> infinity.
 *
 *   Note: This naive adversary always outputs a random guess,
 *   so the advantage should be ~0 (within statistical noise).
 *   A real adversary would use cryptanalysis to achieve
 *   non-negligible advantage.
 *
 * Returns: estimated advantage in [0, 0.5]
 */
double kem_indcca2_advantage(const KEM_Interface* kem_if,
                              const KEM_Params* params, int trials) {
    int wins, t, guess;
    KEM_INDCCA2_Game game;

    if (!kem_if || !params || trials <= 0) return -1.0;

    wins = 0;
    for (t = 0; t < trials; t++) {
        if (kem_indcca2_game_init(&game, kem_if, params) != 0) {
            continue;
        }
        if (kem_indcca2_game_challenge(&game) != 0) {
            kem_indcca2_game_cleanup(&game);
            continue;
        }

        /* Naive adversary: random guess (no cryptanalysis) */
        guess = rand() & 1;

        if (kem_indcca2_game_guess(&game, guess) == 1) {
            wins++;
        }

        kem_indcca2_game_cleanup(&game);
    }

    /* Compute empirical advantage */
    {
        double prob = (double)wins / (double)trials;
        double adv = prob - 0.5;
        if (adv < 0.0) adv = -adv;
        return adv;
    }
}

/*
 * kem_indcca2_game_cleanup
 *
 * Free all resources allocated for the security game.
 * Includes zeroizing the challenge keypair (security requirement).
 */
void kem_indcca2_game_cleanup(KEM_INDCCA2_Game* game) {
    int i;
    if (!game) return;

    /* Clean up oracle query list */
    if (game->oracle.queried_cts) {
        for (i = 0; i < game->oracle.num_queries; i++) {
            free(game->oracle.queried_cts[i].data);
        }
        free(game->oracle.queried_cts);
        game->oracle.queried_cts = NULL;
        game->oracle.num_queries = 0;
    }

    /* Clean up challenge keypair buffers (but NOT the struct itself —
     *   game->keypair is embedded, not heap-allocated, so we
     *   only zeroize and free the pk/sk buffers). */
    if (game->keypair.sk) {
        volatile uint8_t* sk_ptr = (volatile uint8_t*)game->keypair.sk;
        for (i = 0; i < game->keypair.sk_len; i++) {
            sk_ptr[i] = 0;
        }
        free(game->keypair.sk);
        game->keypair.sk = NULL;
    }
    free(game->keypair.pk);
    game->keypair.pk = NULL;

    /* Clean up challenge ciphertext */
    free(game->challenge_ct.data);
    game->challenge_ct.data = NULL;

    memset(game, 0, sizeof(KEM_INDCCA2_Game));
}

/*
 * kem_indcca2_game_print_summary
 *
 * Print a summary of the IND-CCA2 game results.
 * Used for educational output in examples.
 */
void kem_indcca2_game_print_summary(FILE* fp, const KEM_INDCCA2_Game* game) {
    if (!fp || !game) return;
    fprintf(fp, "=== IND-CCA2 Security Game Summary ===\n");
    fprintf(fp, "  KEM: %s\n", kem_type_name(game->keypair.params.type));
    fprintf(fp, "  Challenge bit (b): %d\n", game->challenge_bit);
    fprintf(fp, "  Pre-challenge queries:  %d\n",
            game->queries_before_challenge);
    fprintf(fp, "  Post-challenge queries: %d\n",
            game->queries_after_challenge);
    fprintf(fp, "  Total oracle queries:   %d\n",
            game->queries_before_challenge +
            game->queries_after_challenge);
    fprintf(fp, "  Phase: %d\n", game->phase);
    fprintf(fp, "  |ct*|: %d bytes, |ss|: %d bytes\n",
            game->challenge_ct.len, game->k0.len);
}
