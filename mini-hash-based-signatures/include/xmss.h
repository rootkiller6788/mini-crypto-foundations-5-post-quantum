/*
 * xmss.h — eXtended Merkle Signature Scheme (XMSS)
 *
 * L1 Definition:
 *   XMSS is a stateful hash-based signature scheme standardized in
 *   RFC 8391. It uses WOTS+ for OTS and a hyper-tree of Merkle trees
 *   for many-time signatures with forward security.
 *
 * L2 Core Concepts:
 *   - Hyper-tree: A tree of Merkle trees; leaves of upper trees
 *     sign the roots of lower trees
 *   - WOTS+ chains: Core OTS with XOR-based randomization
 *   - Forward security: Each leaf used exactly once, index incremented
 *   - Pseudorandom key generation: All WOTS+ keys derived from
 *     a single seed via PRF
 *   - Bitmask-based tree hashing: Different masks per tree level
 *     for multi-target mitigation
 *
 * L3 Mathematical Structures:
 *   XMSS parameters:
 *     n = 256 (security parameter in bits)
 *     h = total tree height (e.g., 10, 16, 20)
 *     d = number of layers (e.g., 1 for XMSS, >1 for XMSS^MT)
 *     w = 16 (Winternitz parameter)
 *
 *   KeyGen:
 *     SEED <-$ {0,1}^n
 *     For each leaf i (0..2^h-1):
 *       WOTS+ keys derived from PRF(SEED, i)
 *       Build Merkle tree on WOTS+ public keys
 *     pk = (root, SEED_pub)
 *     sk = (SEED, index=0)
 *
 *   Sign(msg, sk, index):
 *     Compute WOTS+ signature on msg using leaf index
 *     Compute auth path for leaf index
 *     sigma = (index, randomizer, wots_sig, auth_path)
 *     index++
 *
 *   Verify(sigma, msg, pk):
 *     Recover WOTS+ pk from signature
 *     Compute leaf hash = L-tree(WOTS+ pk)
 *     Verify auth path → root matches pk.root
 *
 * L4 Fundamental Law:
 *   Theorem (RFC 8391): XMSS is EU-CMA secure in the standard model
 *   under the assumption that the used hash function family is a
 *   second-preimage resistant undetectable function family.
 *
 * Reference:
 *   Hülsing et al. (2013–2018). RFC 8391.
 *   NIST SP 800-208: Recommendation for Stateful HBS (2020).
 *
 * Courses: MIT 6.875, Princeton COS 551, ETH 263-4660
 */

#ifndef XMSS_H
#define XMSS_H

#include "hbs_common.h"
#include "winternitz_ots.h"
#include "merkle_tree.h"

/* XMSS parameters (NIST Level I equivalent) */
#define XMSS_TOTAL_H    10      /* total tree height (2^10 = 1024 signatures) */
#define XMSS_LAYERS     1       /* single-tree XMSS (XMSS^MT uses d > 1) */
#define XMSS_NOM_LEAVES (1U << XMSS_TOTAL_H)

/**
 * XMSS public key — the root of the Merkle tree.
 *
 * In RFC 8391, pk also includes a public seed for message
 * randomization, but in our simplified version we just use root.
 */
typedef struct {
    uint8_t  root[HBS_N];              /* Merkle tree root */
    hbs_seed_t pub_seed;               /* public seed for randomization */
    wots_plus_rmask_t rmasks;          /* WOTS+ randomization masks (public) */
} xmss_pk_t;

/**
 * XMSS secret key — tracks state (index) and holds seeds.
 */
typedef struct {
    hbs_seed_t seed;                   /* master secret seed */
    uint32_t   index;                  /* next unused leaf index */
    int        tree_height;            /* tree height (set during keygen) */
    uint8_t    cache_valid;            /* whether auth path cache is populated */
    mt_auth_path_t cached_auth;        /* cached auth path for current index */
} xmss_sk_t;

/**
 * XMSS signature.
 */
typedef struct {
    uint32_t          index;            /* leaf index used */
    uint8_t           randomizer[HBS_N]; /* message randomizer (r) */
    wots_plus_sig_t   wots_sig;         /* WOTS+ signature on H(r || msg) */
    mt_auth_path_t    auth_path;        /* authentication path in tree */
} xmss_signature_t;

/* ==================================================================
 * XMSS API
 * ================================================================== */

/**
 * xmss_keygen — Generate XMSS key pair.
 *
 * Algorithm (RFC 8391 §6.1):
 *   1. Generate random SEED for secret key
 *   2. Generate public SEED_PUB and randomization masks
 *   3. For each leaf i = 0..2^h-1:
 *      a. Derive WOTS+ sk_i from PRF(SEED, addr(i))
 *      b. Compute WOTS+ pk_i by full chaining
 *      c. Set leaf_i = L-tree(WOTS+ pk_i)
 *   4. Build Merkle tree on leaves, get root
 *   5. pk = (root, SEED_PUB), sk = (SEED, index=0)
 *
 * @param pk       output public key
 * @param sk       output secret key
 * @param height   tree height (default XMSS_H=10)
 * @return 0 on success, -1 on error
 */
int xmss_keygen(xmss_pk_t *pk, xmss_sk_t *sk, int height);

/**
 * xmss_sign — Sign a message using XMSS.
 *
 * Algorithm (RFC 8391 §6.3):
 *   1. Generate randomizer r = PRF(SEED, H_msg(msg))
 *   2. Compute message digest D = H_msg(r || H_msg(msg) || index)
 *   3. Derive WOTS+ sk_key from PRF(SEED, addr(index))
 *   4. sigma_wots = WOTS+.Sign(D, sk_key)
 *   5. auth = Merkle authentication path for leaf index
 *   6. index++
 *
 * @param sig   output signature
 * @param sk    secret key (state mutated: index++)
 * @param pk    public key (provides rmasks)
 * @param msg   message
 * @param len   message length
 * @return 0 on success, -1 if all leaves exhausted
 */
int xmss_sign(xmss_signature_t *sig, xmss_sk_t *sk, const xmss_pk_t *pk,
              const uint8_t *msg, size_t len);

/**
 * xmss_verify — Verify an XMSS signature.
 *
 * Algorithm (RFC 8391 §6.4):
 *   1. Compute message digest D = H_msg(r || H_msg(msg) || index)
 *   2. Recover WOTS+ pk' from signature using WOTS+.pkFromSig
 *   3. Compute leaf' = L-tree(WOTS+ pk')
 *   4. Compute root' from leaf', index, auth_path
 *   5. Check root' == pk.root
 *
 * @param sig   signature
 * @param pk    public key
 * @param msg   message
 * @param len   message length
 * @return 1 if valid, 0 otherwise
 */
int xmss_verify(const xmss_signature_t *sig, const xmss_pk_t *pk,
                const uint8_t *msg, size_t len);

/**
 * xmss_remaining — Number of signatures remaining before key exhaustion.
 */
int xmss_remaining(const xmss_sk_t *sk, int height);

/**
 * xmss_advance_index — Manually advance the state index.
 *
 * WARNING: This is destructive! Skipping indices permanently loses
 * those signing opportunities and may compromise forward security
 * if not done correctly.
 *
 * @param sk       secret key
 * @param height   tree height
 * @param new_idx  new index (must be >= current index)
 * @return 0 on success, -1 if invalid
 */
int xmss_advance_index(xmss_sk_t *sk, int height, uint32_t new_idx);

#endif /* XMSS_H */
