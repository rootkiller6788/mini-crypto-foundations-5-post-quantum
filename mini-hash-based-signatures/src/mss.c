/*
 * mss.c - Merkle Signature Scheme (MSS)
 *
 * L1 Definition: MSS (Merkle 1979) converts a one-time signature
 * into a many-time scheme by authenticating OTS public keys as
 * leaves of a Merkle tree. The global public key is the Merkle root.
 *
 * L2 Core Concepts:
 *   - OTS-to-many-time conversion: Each leaf = one OTS public key
 *   - Stateful: MUST track used leaf indices (state management)
 *   - Forward security: Compromising one leaf does not affect
 *     past or future leaves (each leaf is independent)
 *   - Sequential signing: Leaf i can only be used once
 *
 * L3 Mathematical Structures:
 *   KeyGen: For i in 0..2^h-1:
 *            (sk_ots[i], pk_ots[i]) = OTS.KeyGen()
 *            tree.leaf[i] = H(pk_ots[i])
 *          tree.root = MerkleBuild(tree.leaves)
 *          pk = tree.root
 *   Sign(m, state): sigma_ots = OTS.Sign(m, sk_ots[state.index])
 *                   auth = AuthPath(state.index)
 *                   return (state.index, sigma_ots, pk_ots, auth)
 *   Verify(m, sigma, root): Verify OTS signature
 *                           Verify auth path -> root
 *
 * L4 Fundamental Law:
 *   Theorem (Merkle 1979): If OTS is EU-CMA (1-query) and H is
 *   collision-resistant, then MSS is EU-CMA for up to 2^h queries.
 *
 * L6 Canonical Problem: Sign 2^20 ~ 1 million messages with a
 *   single 32-byte public key.
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551
 */

#include "../include/mss.h"
#include "../include/hbs_common.h"
#include <stdlib.h>
#include <string.h>
/*
 * mss_keygen - Generate MSS key pair.
 *
 * Generates 2^h Lamport OTS key pairs and builds the Merkle tree
 * over their public keys. For h=10, this is 1024 key pairs.
 * For h=20, this would be ~1M key pairs.
 *
 * Knowledge point: Full precomputation vs lazy evaluation.
 * In practice, XMSS uses PRF-based key derivation to avoid
 * storing millions of keys. This implementation does full
 * precomputation for educational clarity.
 *
 * Complexity: O(2^h * H_cost) - exponential in tree height.
 * Use h <= 10 for reasonable performance.
 */
int mss_keygen(mss_keypair_t *kp, int height) {
    uint32_t num_leaves;
    uint32_t i;
    lamport_sk_t *sks;
    lamport_pk_t *pks;
    int ret;

    if (height < 1 || height > MT_MAX_HEIGHT) return -1;

    num_leaves = (uint32_t)(1U << height);

    kp->config.tree_height = height;
    kp->config.ots_type = 0;   /* Lamport */
    kp->config.state_index = 0;

    /* Allocate OTS key arrays */
    sks = (lamport_sk_t *)calloc(num_leaves, sizeof(lamport_sk_t));
    pks = (lamport_pk_t *)calloc(num_leaves, sizeof(lamport_pk_t));
    if (!sks || !pks) {
        free(sks); free(pks);
        return -1;
    }
    kp->lamport_sks = sks;
    kp->lamport_pks = pks;

    /* Initialize Merkle tree */
    ret = mt_init(&kp->tree, height, HBS_N);
    if (ret != 0) {
        free(sks); free(pks);
        kp->lamport_sks = NULL;
        kp->lamport_pks = NULL;
        return -1;
    }

    /* Generate all OTS key pairs and set tree leaves */
    for (i = 0; i < num_leaves; i++) {
        lamport_keygen(&sks[i], &pks[i]);

        /* Leaf = H(pk_ots[i]) — hash the serialized public key */
        uint8_t leaf_hash[HBS_N];
        hbs_sha256(leaf_hash, (const uint8_t *)&pks[i], sizeof(lamport_pk_t));
        mt_set_leaf(&kp->tree, i, leaf_hash);
    }

    /* Build Merkle tree */
    mt_build(&kp->tree);
    mt_get_root(kp->root, &kp->tree);

    return 0;
}

/*
 * mss_free - Free all MSS key pair memory.
 *
 * Securely zeros all OTS secret key material before freeing.
 */
void mss_free(mss_keypair_t *kp) {
    if (kp->lamport_sks) {
        hbs_secure_zero(kp->lamport_sks,
            (1U << kp->config.tree_height) * sizeof(lamport_sk_t));
        free(kp->lamport_sks);
        kp->lamport_sks = NULL;
    }
    if (kp->lamport_pks) {
        free(kp->lamport_pks);
        kp->lamport_pks = NULL;
    }
    mt_free(&kp->tree);
}

/*
 * mss_sign - Sign a message using the current leaf index.
 *
 * 1. Sign message with the OTS key at current index
 * 2. Include the OTS public key (for verification)
 * 3. Include auth path proving pk_ots is in the tree
 * 4. Increment index
 *
 * CAUTION: Calling this function twice without proper state
 * tracking will produce two signatures from the same OTS key,
 * which completely breaks security.
 *
 * Returns 0 on success, -1 if all leaves exhausted.
 */
int mss_sign(mss_signature_t *sig, mss_keypair_t *kp,
             const uint8_t *msg, size_t len) {
    uint32_t idx;
    uint32_t max_leaves;

    max_leaves = (uint32_t)(1U << kp->config.tree_height);
    if (kp->config.state_index >= (int)max_leaves) return -1;

    idx = (uint32_t)kp->config.state_index;

    /* Sign with OTS key at current leaf */
    sig->leaf_index = idx;
    lamport_sign_message(&sig->ots_sig, &kp->lamport_sks[idx], msg, len);

    /* Include the OTS public key */
    memcpy(&sig->ots_pk, &kp->lamport_pks[idx], sizeof(lamport_pk_t));

    /* Compute Merkle auth path for this leaf */
    mt_get_auth_path(&sig->auth_path, &kp->tree, idx);

    kp->config.state_index++;

    return 0;
}

/*
 * mss_verify - Verify an MSS signature.
 *
 * 1. Verify the Lamport OTS signature on the message
 * 2. Compute leaf hash from the included OTS public key
 * 3. Verify the auth path leads to the root (public key)
 *
 * Complexity: O(n + h * H_cost) where n = 256 bit positions
 * and h = tree height.
 */
int mss_verify(const mss_signature_t *sig,
               const uint8_t root[HBS_N],
               const uint8_t *msg, size_t len) {
    uint8_t leaf_hash[HBS_N];
    int ots_ok;

    /* Step 1: Verify Lamport OTS signature */
    ots_ok = lamport_verify_message(&sig->ots_sig, &sig->ots_pk, msg, len);
    if (!ots_ok) return 0;

    /* Step 2: Recompute leaf hash matching mt_build (with 0x00 domain prefix) */
    uint8_t raw_hash[HBS_N];
    hbs_sha256(raw_hash, (const uint8_t *)&sig->ots_pk, sizeof(lamport_pk_t));
    hbs_sha256_prefixed(leaf_hash, 0x00, raw_hash, HBS_N);

    /* Step 3: Verify auth path -> root */
    return mt_verify_auth_path(root, leaf_hash,
                               &sig->auth_path, sig->leaf_index);
}

/*
 * mss_remaining - Return number of unused leaves.
 *
 * Allows the signer to check when key rotation is needed.
 */
int mss_remaining(const mss_keypair_t *kp) {
    int total = (int)(1U << kp->config.tree_height);
    return total - kp->config.state_index;
}

