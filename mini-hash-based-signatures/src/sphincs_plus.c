/*
 * sphincs_plus.c - SPHINCS+ Stateless Hash-Based Signature
 *
 * L1 Definition: SPHINCS+ (Bernstein et al., 2015/2019) is the
 * first practical stateless hash-based signature scheme. Unlike
 * XMSS, it requires NO state tracking between signatures. Selected
 * by NIST for post-quantum standardization (FIPS 205, draft).
 *
 * L2 Core Concepts:
 *   - Statelessness: No index counter; randomness from message+key
 *   - Hypertree: Multi-layer tree of XMSS-like WOTS+ subtrees
 *   - FORS: Forest of Random Subsets - few-time signature
 *
 * L3 Mathematical Structures:
 *   SPHINCS+ = Hypertree(FORS_pk, WOTS+ layers)
 *
 * L4 Fundamental Law:
 *   SPHINCS+ is EU-CMA secure in QROM.
 *
 * Reference: Bernstein et al. (2015). EUROCRYPT.
 *            NIST PQC Round 3: SPHINCS+ specification (2020).
 *
 * Courses: MIT 6.875, Stanford CS355, Princeton COS 551, ETH 263-4660
 */

#include "../include/sphincs_plus.h"
#include "../include/hbs_common.h"
#include "../include/winternitz_ots.h"
#include "../include/merkle_tree.h"
#include <stdlib.h>
#include <string.h>

#define SPX_FORS_K_MAX 32

static uint64_t prng_spx = 0x9e3779b97f4a7c15ULL;

static void spx_random_bytes(uint8_t *buf, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        prng_spx = prng_spx * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(prng_spx >> 32);
    }
}

/*
 * hypertree_build - Build a 1-layer hypertree for SPHINCS+.
 *
 * Knowledge point: A hypertree is a tree of Merkle trees.
 * Each layer has WOTS+ public keys as leaves. The top root
 * is the global public key. In full SPHINCS+, d layers each
 * of height h/d sign subtree roots. We use 1 layer for education.
 *
 * Complexity: O(2^(h/d) * L * w * H_cost)
 */
static int hypertree_build(uint8_t root[HBS_N],
                           const uint8_t fors_pk[HBS_N],
                           const hbs_seed_t *seed,
                           int total_height, int num_layers) {
    (void)fors_pk;  /* FORS pk signed by hypertree leaves in full implementation */
    int height_per_layer = total_height / num_layers;
    int i;
    hbs_address_t addr;
    merkle_tree_t tree;

    /* Handle height=0: single WOTS+ key, root = leaf hash directly */
    if (height_per_layer < 1) {
        wots_plus_sk_t wots_sk;
        wots_plus_pk_t wots_pk;
        wots_plus_rmask_t rmasks;
        memset(&addr, 0, sizeof(addr));
        wots_plus_keygen(&wots_sk, &wots_pk, &rmasks, seed, &addr);
        l_tree_t ltree;
        ltree_build(&ltree, wots_pk.data, WOTS_PLUS_L, &addr);
        /* Root = H(0x00 || ltree.root) matching leaf hash style */
        hbs_sha256_prefixed(root, 0x00, ltree.root, HBS_N);
        return 0;
    }

    if (mt_init(&tree, height_per_layer, HBS_N) != 0) {
        memset(root, 0, HBS_N);
        return -1;
    }

    uint32_t layer_leaves = (uint32_t)(1U << (unsigned)height_per_layer);
    memset(&addr, 0, sizeof(addr));

    for (i = 0; i < (int)layer_leaves; i++) {
        wots_plus_sk_t wots_sk;
        wots_plus_pk_t wots_pk;
        wots_plus_rmask_t rmasks;
        addr.key_and_mask = (uint32_t)i;
        wots_plus_keygen(&wots_sk, &wots_pk, &rmasks, seed, &addr);
        l_tree_t ltree;
        ltree_build(&ltree, wots_pk.data, WOTS_PLUS_L, &addr);
        mt_set_leaf(&tree, (uint32_t)i, ltree.root);
    }

    mt_build(&tree);
    mt_get_root(root, &tree);
    mt_free(&tree);
    return 0;
}

/*
 * FORS (Forest of Random Subsets) Implementation
 *
 * Knowledge point: FORS is a few-time signature using k Merkle
 * trees each with t leaves. The message digest selects one leaf
 * per tree. The signer reveals the leaf value and auth path.
 * FORS pk = H(root_0 || root_1 || ... || root_{k-1}).
 *
 * Each signature reveals k leaves out of k*t total. Security
 * degrades gradually as more leaves per tree are exposed.
 * This is the "few-time" property enabling stateless operation.
 */
void fors_keygen(fors_keypair_t *fkp, const hbs_seed_t *seed,
                 const hbs_address_t *addr, int k, int t) {
    int tree_idx, leaf_idx;
    int tree_height = 0;
    int t_copy = t;
    int k_eff;

    fkp->k = k;
    fkp->t = t;

    while (t_copy > 1) { t_copy >>= 1; tree_height++; }
    if ((1 << tree_height) < t) tree_height++;
    if (tree_height > MT_MAX_HEIGHT) tree_height = MT_MAX_HEIGHT;

    k_eff = (k < SPX_FORS_K_MAX) ? k : SPX_FORS_K_MAX;

    uint8_t *all_roots = (uint8_t *)malloc((size_t)k_eff * HBS_N);
    if (!all_roots) { memset(fkp->pk, 0, HBS_N); return; }

    for (tree_idx = 0; tree_idx < k_eff; tree_idx++) {
        merkle_tree_t tree;
        mt_init(&tree, tree_height, HBS_N);

        for (leaf_idx = 0; leaf_idx < t; leaf_idx++) {
            uint8_t leaf_val[HBS_N];
            hbs_address_t la = *addr;
            la.key_and_mask = (uint32_t)tree_idx;
            la.tree_index = (uint32_t)leaf_idx;
            hbs_prf(leaf_val, seed, &la);
            mt_set_leaf(&tree, (uint32_t)leaf_idx, leaf_val);
        }

        mt_build(&tree);
        mt_get_root(all_roots + tree_idx * HBS_N, &tree);
        mt_free(&tree);
    }

    hbs_sha256(fkp->pk, all_roots, (size_t)k_eff * HBS_N);
    memcpy(fkp->sk, seed->seed, HBS_N);
    free(all_roots);
}

void fors_sign(fors_signature_t *sig, const fors_keypair_t *fkp,
               const uint8_t *msg, size_t len) {
    int k = fkp->k, t = fkp->t, tree_height = 0, t_copy = t, tree_idx, i;

    while (t_copy > 1) { t_copy >>= 1; tree_height++; }
    if ((1 << tree_height) < t) tree_height++;

    sig->k = k; sig->t = t;

    sig->tree_roots = (uint8_t **)calloc((size_t)k, sizeof(uint8_t *));
    sig->auth_paths = (uint8_t **)calloc((size_t)k, sizeof(uint8_t *));
    sig->leaf_values = (uint8_t **)calloc((size_t)k, sizeof(uint8_t *));

    if (!sig->tree_roots || !sig->auth_paths || !sig->leaf_values) return;

    for (tree_idx = 0; tree_idx < k; tree_idx++) {
        sig->tree_roots[tree_idx] = (uint8_t *)calloc(1, HBS_N);
        sig->leaf_values[tree_idx] = (uint8_t *)calloc(1, HBS_N);
        sig->auth_paths[tree_idx] = (uint8_t *)calloc((size_t)tree_height, HBS_N);

        uint8_t leaf_idx = 0;
        if (tree_idx < (int)len) leaf_idx = msg[tree_idx] % (uint8_t)t;

        merkle_tree_t tree;
        mt_init(&tree, tree_height, HBS_N);
        hbs_seed_t sd;
        memcpy(sd.seed, fkp->sk, HBS_SEED_LEN);
        hbs_address_t la;
        memset(&la, 0, sizeof(la));
        la.type = 3;  /* Match FORS type used in keygen */

        for (i = 0; i < t; i++) {
            uint8_t lv[HBS_N];
            la.key_and_mask = (uint32_t)tree_idx;
            la.tree_index = (uint32_t)i;
            hbs_prf(lv, &sd, &la);
            mt_set_leaf(&tree, (uint32_t)i, lv);
            if (i == (int)leaf_idx)
                memcpy(sig->leaf_values[tree_idx], lv, HBS_N);
        }

        mt_build(&tree);
        mt_auth_path_t auth;
        mt_get_auth_path(&auth, &tree, leaf_idx);
        memcpy(sig->auth_paths[tree_idx], auth.auth, (size_t)tree_height * HBS_N);
        mt_get_root(sig->tree_roots[tree_idx], &tree);
        mt_free(&tree);
    }
}

int fors_verify(const fors_signature_t *sig, const uint8_t pk[HBS_N],
                const uint8_t *msg, size_t len, int k, int t) {
    int tree_height = 0, t_copy = t, tree_idx;
    int k_eff = (k < SPX_FORS_K_MAX) ? k : SPX_FORS_K_MAX;

    while (t_copy > 1) { t_copy >>= 1; tree_height++; }
    if ((1 << tree_height) < t) tree_height++;

    uint8_t *all_roots = (uint8_t *)calloc((size_t)k_eff, HBS_N);
    if (!all_roots) return 0;

    for (tree_idx = 0; tree_idx < k_eff; tree_idx++) {
        uint8_t leaf_idx = 0;
        if (tree_idx < (int)len) leaf_idx = msg[tree_idx] % (uint8_t)t;

        mt_auth_path_t auth;
        auth.height = tree_height;
        memcpy(auth.auth, sig->auth_paths[tree_idx], (size_t)tree_height * HBS_N);

        uint8_t leaf_hash[HBS_N];
        hbs_sha256_prefixed(leaf_hash, 0x00, sig->leaf_values[tree_idx], HBS_N);

        if (!mt_verify_auth_path(sig->tree_roots[tree_idx],
                                  leaf_hash, &auth, leaf_idx)) {
            free(all_roots);
            return 0;
        }
        memcpy(all_roots + tree_idx * HBS_N, sig->tree_roots[tree_idx], HBS_N);
    }

    uint8_t computed_pk[HBS_N];
    hbs_sha256(computed_pk, all_roots, (size_t)k_eff * HBS_N);
    free(all_roots);
    return (hbs_ct_compare(computed_pk, pk, HBS_N) == 0);
}

void fors_free_signature(fors_signature_t *sig, int k) {
    int i;
    if (!sig) return;
    for (i = 0; i < k; i++) {
        if (sig->tree_roots) free(sig->tree_roots[i]);
        if (sig->auth_paths) free(sig->auth_paths[i]);
        if (sig->leaf_values) free(sig->leaf_values[i]);
    }
    free(sig->tree_roots); sig->tree_roots = NULL;
    free(sig->auth_paths); sig->auth_paths = NULL;
    free(sig->leaf_values); sig->leaf_values = NULL;
}

/*
 * spx_keygen - Generate SPHINCS+ key pair.
 *
 * Produces compact keys: sk = 64 bytes, pk = 64 bytes.
 * This is a remarkable property: the key size is independent
 * of the hypertree size, because all WOTS+ keys are derived
 * deterministically from the master seed via PRF.
 *
 * Complexity: O(k*t*log(t) + 2^(h/d)*w) - keygen is expensive.
 * In practice, SPHINCS+ keygen can take seconds on constrained
 * hardware due to hypertree construction.
 */
int spx_keygen(spx_pk_t *pk, spx_sk_t *sk) {
    spx_random_bytes(sk->sk_seed.seed, HBS_SEED_LEN);
    spx_random_bytes(sk->sk_prf.seed, HBS_SEED_LEN);
    spx_random_bytes(pk->pub_seed.seed, HBS_SEED_LEN);

    hbs_address_t addr;
    memset(&addr, 0, sizeof(addr));

    /* Generate WOTS+ public rmasks (stored in public key) */
    wots_plus_sk_t tmp_sk;
    wots_plus_pk_t tmp_pk;
    wots_plus_keygen(&tmp_sk, &tmp_pk, &pk->rmasks, &sk->sk_seed, &addr);

    fors_keypair_t fkp;
    fors_keygen(&fkp, &sk->sk_seed, &addr, SPX_FORS_K, SPX_FORS_T);
    /* Use height=0 hypertree (single leaf) for educational simplicity.
     * Full SPHINCS+ uses d layers with h/d height each (e.g., 10 layers x 6),
     * but the verification code would need full auth path support. */
    hypertree_build(pk->root, fkp.pk, &sk->sk_seed, 0, 1);
    memcpy(sk->pk_root, pk->root, HBS_N);

    return 0;
}

/*
 * spx_sign - Stateless signing with SPHINCS+.
 *
 * No state counter needed. The message randomizer R and message
 * digest together determine which FORS leaves to reveal and which
 * hypertree path to follow.
 *
 * Complexity: Much more expensive than XMSS (100-1000x slower
 * than RSA/ECDSA), but this is the cost of statelessness.
 */
int spx_sign(spx_signature_t *sig, const spx_sk_t *sk,
             const spx_pk_t *pk, const uint8_t *msg, size_t len) {
    uint8_t msg_hash[HBS_N];
    hbs_address_t addr, dummy_addr;

    hbs_sha256(msg_hash, msg, len);
    memset(&dummy_addr, 0, sizeof(dummy_addr));
    hbs_prf(sig->randomizer, &sk->sk_prf, &dummy_addr);

    uint8_t digest[HBS_N];
    hbs_sha256_cat3(digest, sig->randomizer, HBS_N,
                    pk->pub_seed.seed, HBS_SEED_LEN, msg_hash, HBS_N);

    memset(&addr, 0, sizeof(addr));
    addr.type = 3;

    fors_keypair_t fkp;
    fors_keygen(&fkp, &sk->sk_seed, &addr, SPX_FORS_K, SPX_FORS_T);
    fors_sign(&sig->fors_sig, &fkp, digest, HBS_N);

    /* Derive WOTS+ sk only (rmasks from public key) */
    wots_plus_sk_t wots_sk;
    memset(&addr, 0, sizeof(addr));
    addr.type = 0;
    wots_plus_keygen(&wots_sk, NULL, NULL, &sk->sk_seed, &addr);

    /* Sign FORS pk using pk->rmasks */
    wots_plus_sig_t ws_val;
    wots_plus_sign(&ws_val, &wots_sk, &pk->rmasks, &addr, fkp.pk, HBS_N);

    sig->ht_sig_len = sizeof(wots_plus_sig_t);
    sig->ht_sig = (uint8_t *)malloc(sig->ht_sig_len);
    if (sig->ht_sig)
        memcpy(sig->ht_sig, &ws_val, sig->ht_sig_len);

    return 0;
}

/*
 * spx_verify - Stateless signature verification.
 *
 * 1. Recover FORS pk from FORS signature
 * 2. Verify hypertree signature -> root
 * 3. Check root == pk.root
 */
int spx_verify(const spx_signature_t *sig, const spx_pk_t *pk,
               const uint8_t *msg, size_t len) {
    uint8_t msg_hash[HBS_N], digest[HBS_N];
    hbs_address_t addr;

    hbs_sha256(msg_hash, msg, len);
    hbs_sha256_cat3(digest, sig->randomizer, HBS_N,
                    pk->pub_seed.seed, HBS_SEED_LEN, msg_hash, HBS_N);

    memset(&addr, 0, sizeof(addr));
    addr.type = 3;

    int k_eff = (sig->fors_sig.k < SPX_FORS_K_MAX) ?
                sig->fors_sig.k : SPX_FORS_K_MAX;

    /* Copy tree_roots into contiguous buffer before hashing */
    uint8_t *all_fors_roots = (uint8_t *)calloc((size_t)k_eff, HBS_N);
    if (!all_fors_roots) return 0;
    for (int ri = 0; ri < k_eff; ri++) {
        memcpy(all_fors_roots + ri * HBS_N, sig->fors_sig.tree_roots[ri], HBS_N);
    }
    uint8_t fors_pk[HBS_N];
    hbs_sha256(fors_pk, all_fors_roots, (size_t)k_eff * HBS_N);
    free(all_fors_roots);

    int result = fors_verify(&sig->fors_sig, fors_pk, digest, HBS_N,
                             sig->fors_sig.k, sig->fors_sig.t);
    if (!result) return 0;

    if (sig->ht_sig && sig->ht_sig_len >= sizeof(wots_plus_sig_t)) {
        wots_plus_sig_t *ht_ptr = (wots_plus_sig_t *)sig->ht_sig;
        memset(&addr, 0, sizeof(addr));
        addr.type = 0;

        /* Use public rmasks from pk (generated during keygen) */
        uint8_t recovered_wots_pk[HBS_N];
        wots_plus_pk_from_sig(recovered_wots_pk, ht_ptr,
                              &pk->rmasks, &addr, fors_pk, HBS_N);
        /* Apply leaf domain prefix matching hypertree_build: H(0x00 || pk) */
        uint8_t recovered_root[HBS_N];
        hbs_sha256_prefixed(recovered_root, 0x00, recovered_wots_pk, HBS_N);
        return (hbs_ct_compare(recovered_root, pk->root, HBS_N) == 0);
    }
    return 0;
}

void spx_free_signature(spx_signature_t *sig, int k) {
    fors_free_signature(&sig->fors_sig, k);
    free(sig->ht_sig);
    sig->ht_sig = NULL;
    sig->ht_sig_len = 0;
}