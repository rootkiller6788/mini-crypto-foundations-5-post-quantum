/*
 * sphincs_plus.h — SPHINCS+ Stateless Hash-Based Signature
 *
 * L1 Definition:
 *   SPHINCS+ (Bernstein et al., 2019) is a stateless hash-based
 *   signature scheme. Unlike XMSS, it requires NO state tracking
 *   between signatures. It was selected by NIST for standardization
 *   as a post-quantum signature scheme.
 *
 * L2 Core Concepts:
 *   - Statelessness: No index counter to maintain
 *   - Hypertree: Multi-layer XMSS-like tree of WOTS+ instances
 *   - FORS: Forest of Random Subsets — few-time signature for
 *     signing the hypertree root, providing stateless operation
 *   - Randomized leaf selection: Choose hypertree leaf via
 *     pseudorandom index derived from message + private key
 *   - Goldreich-Levin-like structure for statelessness
 *
 * L3 Mathematical Structures:
 *   SPHINCS+ = Hypertree(FORS(root), WOTS+ layers)
 *
 *   Parameters (NIST Level I, 128-bit post-quantum security):
 *     n = 16 (hash output bytes, using Haraka-256 short output)
 *     h = 60 (hypertree total height)
 *     d = 10 (hypertree layers)
 *     h' = 6 (height per layer = 60/10)
 *     w = 16 (Winternitz parameter)
 *     k = 14 (FORS trees)
 *     t = 40 (FORS leaves per tree = 2^a/k conceptually)
 *     a = 12 (FORS address space bits, 2^a = 4096 leaves total)
 *
 *   Signing:
 *     1. Randomize message: M' = H(R || PK || msg)
 *     2. Split M' = (idx_tree, idx_leaf, FORS_input)
 *     3. FORS sign FORS_input → FORS_sig
 *     4. Hypertree sign FORS public key → HT_sig
 *     5. Output: (R, FORS_sig, HT_sig)
 *
 *   Verification:
 *     1. Recover FORS pk from FORS_sig
 *     2. Hypertree verify (FORS_pk, HT_sig) → root
 *     3. Rebuild M', recompute idx_tree, idx_leaf
 *     4. Check root matches PK
 *
 * L4 Fundamental Law:
 *   SPHINCS+ is EU-CMA secure in the quantum random oracle model
 *   (QROM) under assumptions about the hash function.
 *
 * Reference:
 *   Bernstein, Hopwood, Hülsing, Lange, Niederhagen, Papachristodoulou,
 *   Schneider, Schwabe, Wilcox-O'Hearn (2015). "SPHINCS: practical
 *   stateless hash-based signatures." EUROCRYPT 2015.
 *   Aumasson et al. (2019). "SPHINCS+ — Submission to NIST PQC."
 *
 * Courses: MIT 6.875, Stanford CS355, Princeton COS 551, ETH 263-4660
 */

#ifndef SPHINCS_PLUS_H
#define SPHINCS_PLUS_H

#include "hbs_common.h"
#include "winternitz_ots.h"
#include "merkle_tree.h"

/* SPHINCS+ parameters (simplified, for educational clarity) */
#define SPX_ADDR_BYTES    32

/**
 * FORS (Forest of Random Subsets) key pair for one FORS instance.
 *
 * FORS consists of k binary trees, each with t leaves.
 * Total leaves = k * t.
 */
typedef struct {
    uint8_t sk[HBS_N];              /* FORS secret key seed */
    uint8_t pk[HBS_N];              /* FORS public key (root of all roots) */
    int     k;                      /* number of trees */
    int     t;                      /* leaves per tree */
} fors_keypair_t;

/**
 * FORS signature.
 */
typedef struct {
    uint8_t **tree_roots;           /* k tree roots for verification */
    uint8_t **auth_paths;           /* k authentication paths */
    uint8_t **leaf_values;          /* k leaf values */
    int     k, t;
} fors_signature_t;

/**
 * Hypertree structure.
 *
 * A hypertree of total height h and d layers.
 * Each layer has h/d levels, and its leaves are WOTS+-signed roots
 * of the next layer.
 */
typedef struct {
    int     total_height;           /* h */
    int     num_layers;             /* d */
    int     height_per_layer;       /* h' = h/d */
    uint8_t root[HBS_N];            /* top-level root (overall public key) */
} hypertree_t;

/**
 * SPHINCS+ public key.
 */
typedef struct {
    uint8_t   root[HBS_N];          /* hypertree root */
    hbs_seed_t pub_seed;            /* public seed */
    wots_plus_rmask_t rmasks;       /* WOTS+ randomization masks (public) */
} spx_pk_t;

/**
 * SPHINCS+ secret key.
 */
typedef struct {
    hbs_seed_t sk_seed;             /* master secret seed */
    hbs_seed_t sk_prf;              /* PRF key for randomizer generation */
    uint8_t    pk_root[HBS_N];      /* cached public root */
} spx_sk_t;

/**
 * SPHINCS+ signature.
 */
typedef struct {
    uint8_t         randomizer[HBS_N];  /* R */
    fors_signature_t fors_sig;          /* FORS signature */
    /* Hypertree signature conceptually contains WOTS+ sigs + auth paths */
    /* For simplicity, we encode as raw byte array */
    uint8_t        *ht_sig;
    size_t          ht_sig_len;
} spx_signature_t;

/* ==================================================================
 * FORS API (Forest of Random Subsets)
 * ================================================================== */

/**
 * fors_keygen — Generate a FORS key pair.
 *
 * FORS has k binary trees, each with t leaves.
 * The secret key is produced from a master seed and the FORS address.
 *
 * @param fkp   output FORS key pair
 * @param seed  master seed
 * @param addr  FORS instance address
 * @param k     number of trees
 * @param t     leaves per tree
 */
void fors_keygen(fors_keypair_t *fkp, const hbs_seed_t *seed,
                 const hbs_address_t *addr, int k, int t);

/**
 * fors_sign — Sign a message using FORS.
 *
 * Split message into k indices, each selecting one leaf from
 * each of the k FORS trees. Reveal the selected leaf values
 * and their authentication paths.
 *
 * @param sig   output FORS signature
 * @param fkp   FORS key pair
 * @param msg   message (k * log2(t) bits extracted)
 * @param len   message length
 */
void fors_sign(fors_signature_t *sig, const fors_keypair_t *fkp,
               const uint8_t *msg, size_t len);

/**
 * fors_verify — Verify a FORS signature.
 *
 * Reconstruct the FORS public key from the revealed leaf values
 * and authentication paths, then check against fkp.pk.
 *
 * @param sig   FORS signature
 * @param pk    expected FORS public key
 * @param msg   message
 * @param len   message length
 * @param k, t  FORS parameters
 * @return 1 if valid, 0 otherwise
 */
int fors_verify(const fors_signature_t *sig, const uint8_t pk[HBS_N],
                const uint8_t *msg, size_t len, int k, int t);

/**
 * fors_free — Free memory associated with a FORS signature.
 */
void fors_free_signature(fors_signature_t *sig, int k);

/* ==================================================================
 * SPHINCS+ Full API
 * ================================================================== */

/**
 * spx_keygen — Generate SPHINCS+ key pair.
 *
 * Generates the hypertree and secret seeds.
 * This is a simplified implementation for educational purposes —
 * in real SPHINCS+, key generation is computationally intensive
 * (building the full hypertree).
 *
 * @param pk  output public key
 * @param sk  output secret key
 * @return 0 on success
 */
int spx_keygen(spx_pk_t *pk, spx_sk_t *sk);

/**
 * spx_sign — Sign a message using SPHINCS+.
 *
 * @param sig   output signature
 * @param sk    secret key
 * @param pk    public key
 * @param msg   message
 * @param len   message length
 * @return 0 on success
 */
int spx_sign(spx_signature_t *sig, const spx_sk_t *sk,
             const spx_pk_t *pk, const uint8_t *msg, size_t len);

/**
 * spx_verify — Verify a SPHINCS+ signature.
 *
 * @param sig   signature
 * @param pk    public key
 * @param msg   message
 * @param len   message length
 * @return 1 if valid, 0 otherwise
 */
int spx_verify(const spx_signature_t *sig, const spx_pk_t *pk,
               const uint8_t *msg, size_t len);

/**
 * spx_free_signature — Free a SPHINCS+ signature.
 */
void spx_free_signature(spx_signature_t *sig, int k);

#endif /* SPHINCS_PLUS_H */
