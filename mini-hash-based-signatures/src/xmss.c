/*
 * xmss.c - eXtended Merkle Signature Scheme (XMSS)
 *
 * L1 Definition: XMSS (RFC 8391, NIST SP 800-208) is a stateful
 * hash-based signature scheme using WOTS+ for one-time signatures
 * and a Merkle tree for many-time conversion. It provides forward
 * security and post-quantum security.
 *
 * L2 Core Concepts:
 *   - WOTS+ chains: Core one-time signature primitive
 *   - Merkle tree: Converts OTS to many-time using auth paths
 *   - PRF-based key derivation: All WOTS+ keys from single seed
 *   - Forward security: Each leaf used once, index monotonic
 *   - State management: MUST track latest used index
 *
 * L3 Mathematical Structures:
 *   KeyGen(seed, h):
 *     For i = 0..2^h-1:
 *       sk_wots[i] = PRF(seed, addr(i))
 *       pk_wots[i] = WOTS+.full_chain(sk_wots[i])
 *       leaf[i] = L-tree(pk_wots[i])
 *     root = MerkleBuild(leaf[0..2^h-1])
 *     pk = root, sk = (seed, index=0)
 *
 *   Sign(msg, sk, index):
 *     r = PRF(seed, H_msg(msg))
 *     D = H_msg(r || H_msg(msg) || index)
 *     sigma_wots = WOTS+.Sign(D, sk_wots[index])
 *     auth = AuthPath(index)
 *     index++
 *     return (index, r, sigma_wots, auth)
 *
 *   Verify(sigma, pk, msg):
 *     pk_wots' = WOTS+.pkFromSig(sigma_wots, D)
 *     leaf' = L-tree(pk_wots')
 *     root' = AuthPathVerify(leaf', auth, index)
 *     return (root' == pk)
 *
 * L4 Fundamental Law:
 *   Theorem (RFC 8391): XMSS is EU-CMA secure in the standard model
 *   under the second-preimage resistance of the hash function family
 *   used as an undetectable function family.
 *
 * Reference: RFC 8391, NIST SP 800-208
 * Courses: MIT 6.875, Princeton COS 551, ETH 263-4660
 */

#include "../include/xmss.h"
#include "../include/hbs_common.h"
#include "../include/winternitz_ots.h"
#include "../include/merkle_tree.h"
#include <stdlib.h>
#include <string.h>

/* Deterministic PRNG for seed generation */
static uint64_t prng_xmss = 0x9e3779b97f4a7c15ULL;

static void get_random_bytes_xmss(uint8_t *buf, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        prng_xmss = prng_xmss * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(prng_xmss >> 32);
    }
}

/*
 * xmss_keygen - Generate XMSS key pair.
 *
 * 1. Generate master SEED (32 random bytes)
 * 2. Generate public SEED_PUB and WOTS+ randomization masks
 * 3. For each leaf i:
 *    a. Build WOTS+ address for leaf i
 *    b. Derive WOTS+ keys from PRF(SEED, addr)
 *    c. Compute WOTS+ pk by full chaining
 *    d. L-tree compress WOTS+ pk into leaf hash
 * 4. Build Merkle tree over leaf hashes
 * 5. pk = (root, SEED_PUB, rmasks)
 *    sk = (SEED, index=0)
 *
 * Complexity: O(2^h * L * w * H_cost) -- exponential in h.
 * Use h <= 10 for reasonable performance.
 */
int xmss_keygen(xmss_pk_t *pk, xmss_sk_t *sk, int height) {
    uint32_t num_leaves;
    uint32_t i;
    hbs_address_t addr;
    wots_plus_sk_t wots_sk;
    wots_plus_pk_t wots_pk;
    merkle_tree_t tree;
    int ret;

    if (height < 1 || height > MT_MAX_HEIGHT) return -1;

    num_leaves = (uint32_t)(1U << height);

    /* Step 1: Generate master seed */
    get_random_bytes_xmss(sk->seed.seed, HBS_SEED_LEN);

    /* Step 2: Generate public seed and masks */
    get_random_bytes_xmss(pk->pub_seed.seed, HBS_SEED_LEN);

    memset(&addr, 0, sizeof(addr));

    /* Generate WOTS+ randomization masks (public) */
    wots_plus_keygen(&wots_sk, &wots_pk, &pk->rmasks,
                     &sk->seed, &addr);

    /* Step 3-4: Build Merkle tree over WOTS+ public keys */
    ret = mt_init(&tree, height, HBS_N);
    if (ret != 0) return -1;

    for (i = 0; i < num_leaves; i++) {
        /* Build leaf address */
        addr.layer = 0;
        addr.tree = 0;
        addr.type = 0;   /* WOTS+ hash */
        addr.tree_index = i;  /* leaf index (preserved in keygen) */
        addr.key_and_mask = 0;  /* will be overwritten as chain index */

        /* Derive WOTS+ sk and pk for this leaf */
        wots_plus_keygen(&wots_sk, &wots_pk, &pk->rmasks,
                         &sk->seed, &addr);

        /* Compute leaf = L-tree(WOTS+ pk) */
        l_tree_t ltree;
        ltree_build(&ltree, wots_pk.data, WOTS_PLUS_L, &addr);
        mt_set_leaf(&tree, i, ltree.root);
    }

    /* Build Merkle tree */
    mt_build(&tree);
    mt_get_root(pk->root, &tree);

    /* Initialize state */
    sk->index = 0;
    sk->tree_height = height;
    sk->cache_valid = 0;

    mt_free(&tree);

    return 0;
}

/*
 * xmss_sign - Sign a message using XMSS.
 *
 * Algorithm (simplified from RFC 8391 Section 6.3):
 *   1. Randomize: r = PRF(seed, H_msg(msg))
 *   2. Digest: D = H_msg(r || H_msg(msg) || index)
 *   3. Derive WOTS+ sk for leaf 'index'
 *   4. sigma_wots = WOTS+.Sign(D)
 *   5. auth = Merkle authentication path for leaf 'index'
 *   6. index++
 *
 * Returns 0 on success, -1 if all leaves exhausted.
 */
int xmss_sign(xmss_signature_t *sig, xmss_sk_t *sk, const xmss_pk_t *pk,
              const uint8_t *msg, size_t len) {
    uint32_t max_leaves = (uint32_t)(1U << (unsigned)sk->tree_height);
    hbs_address_t addr;
    wots_plus_sk_t wots_sk;
    merkle_tree_t tree;
    uint32_t i;
    uint8_t msg_hash[HBS_N];
    int ret;

    if (sk->index >= max_leaves) return -1;

    sig->index = sk->index;

    /* Step 1: Message randomization */
    hbs_sha256(msg_hash, msg, len);
    hbs_address_t prf_addr;
    memset(&prf_addr, 0, sizeof(prf_addr));
    hbs_prf(sig->randomizer, &sk->seed, &prf_addr);

    /* Step 2: Build digest D = H(r || H(msg) || index) */
    uint8_t idx_bytes[4];
    hbs_uint32_to_bytes(idx_bytes, sk->index);
    uint8_t digest[HBS_N];
    hbs_sha256_cat3(digest, sig->randomizer, HBS_N,
                    msg_hash, HBS_N, idx_bytes, 4);

    /* Step 3-4: Build WOTS+ signature */
    memset(&addr, 0, sizeof(addr));
    addr.layer = 0;
    addr.tree = 0;
    addr.tree_index = sk->index;
    addr.key_and_mask = 0;

    /* Generate WOTS+ sk for this leaf (rmasks are global, from pk) */
    wots_plus_keygen(&wots_sk, NULL, NULL, &sk->seed, &addr);
    wots_plus_sign(&sig->wots_sig, &wots_sk, &pk->rmasks,
                   &addr, digest, HBS_N);

    /* Step 5: Compute Merkle auth path */
    /* Rebuild tree (simplified: for education, rebuild on each sign) */
    ret = mt_init(&tree, sk->tree_height, HBS_N);
    if (ret != 0) return -1;

    for (i = 0; i < max_leaves; i++) {
        hbs_address_t la;
        wots_plus_sk_t wsk;
        wots_plus_pk_t wpk;
        memset(&la, 0, sizeof(la));
        la.layer = 0;
        la.tree = 0;
        la.tree_index = i;
        la.key_and_mask = 0;
        wots_plus_keygen(&wsk, &wpk, NULL, &sk->seed, &la);
        l_tree_t ltree;
        ltree_build(&ltree, wpk.data, WOTS_PLUS_L, &la);
        mt_set_leaf(&tree, i, ltree.root);
    }
    mt_build(&tree);
    mt_get_auth_path(&sig->auth_path, &tree, sk->index);
    mt_free(&tree);

    sk->index++;

    return 0;
}

/*
 * xmss_verify - Verify an XMSS signature.
 *
 * 1. Recompute digest D
 * 2. Recover WOTS+ pk from signature
 * 3. Compute leaf = L-tree(WOTS+ pk)
 * 4. Verify auth path -> root
 *
 * Complexity: O(L * w * H_cost + h * H_cost)
 */
int xmss_verify(const xmss_signature_t *sig, const xmss_pk_t *pk,
                const uint8_t *msg, size_t len) {
    uint8_t msg_hash[HBS_N];
    uint8_t idx_bytes[4];
    uint8_t digest[HBS_N];
    uint8_t recovered_pk[HBS_N];
    uint8_t leaf_hash[HBS_N];
    hbs_address_t addr;

    /* Recompute digest */
    hbs_sha256(msg_hash, msg, len);
    hbs_uint32_to_bytes(idx_bytes, sig->index);
    hbs_sha256_cat3(digest, sig->randomizer, HBS_N,
                    msg_hash, HBS_N, idx_bytes, 4);

    /* Recover WOTS+ public key from signature */
    memset(&addr, 0, sizeof(addr));
    addr.layer = 0;
    addr.tree = 0;
    addr.tree_index = sig->index;
    addr.key_and_mask = 0;

    /* Recover pk using global rmasks from public key */
    wots_plus_pk_from_sig(recovered_pk, &sig->wots_sig,
                          &pk->rmasks, &addr, digest, HBS_N);

    /* Compute leaf hash = SHA-256(0x00 || L-tree(WOTS+ pk))
     * matching the mt_build leaf domain prefix. */
    hbs_sha256_prefixed(leaf_hash, 0x00, recovered_pk, HBS_N);

    /* Verify auth path */
    return mt_verify_auth_path(pk->root, leaf_hash,
                               &sig->auth_path, sig->index);
}

/*
 * xmss_remaining - Number of remaining signatures.
 */
int xmss_remaining(const xmss_sk_t *sk, int height) {
    int total = (int)(1U << (unsigned)height);
    return total - (int)sk->index;
}

/*
 * xmss_advance_index - Manually advance state index.
 *
 * Used for state synchronization after key backup/restore.
 * WARNING: Skipping indices loses those signing opportunities
 * permanently. Only advance to avoid replay, never to skip ahead
 * unless you are certain those indices will never be used.
 */
int xmss_advance_index(xmss_sk_t *sk, int height, uint32_t new_idx) {
    uint32_t max_leaves = (uint32_t)(1U << (unsigned)height);
    if (new_idx < sk->index) return -1;  /* Cannot go backward */
    if (new_idx >= max_leaves) return -1;
    sk->index = new_idx;
    sk->cache_valid = 0;
    return 0;
}