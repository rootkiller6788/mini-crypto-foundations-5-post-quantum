/*
 * mss.h — Merkle Signature Scheme (MSS)
 *
 * L1 Definition:
 *   MSS (Merkle 1979) converts a one-time signature scheme into a
 *   many-time signature scheme using a Merkle tree. The public key
 *   is the Merkle root; each leaf authenticates an OTS public key.
 *
 * L2 Core Concepts:
 *   - OTS-to-many-time conversion via Merkle tree authentication
 *   - Stateful signing: MUST track which leaf was used (key state)
 *   - Leaf index management: sequential or pseudorandom
 *   - Forward security: past signatures remain valid even if
 *     current key is compromised (each leaf independent)
 *
 * L3 Mathematical Structures:
 *   KeyGen:
 *     For i = 0..2^h-1: (sk_ots[i], pk_ots[i]) = OTS.KeyGen()
 *     leaf[i] = H(pk_ots[i])
 *     root = MerkleTree(leaf[0..2^h-1])
 *     pk = root, sk = (all OTS keys, leaf index = 0)
 *   Sign(m, state):
 *     sigma_ots = OTS.Sign(m, sk_ots[state.index])
 *     auth_path = AuthPath(state.index)
 *     sigma = (sigma_ots, pk_ots[state.index], auth_path, state.index)
 *     state.index++
 *   Verify(m, sigma, root):
 *     Check OTS.Verify(m, sigma_ots, pk_ots[state.index])
 *     leaf_hash = H(pk_ots[state.index])
 *     Check auth_path verifies leaf_hash at index against root
 *
 * L4 Fundamental Law:
 *   Theorem: If OTS is EU-CMA (1-query) and H is collision-resistant,
 *   then MSS is EU-CMA for up to 2^h signing queries.
 *
 * L6 Canonical Problem: Use MSS to sign 2^20 ≈ 1 million messages
 *   with a single public key.
 *
 * Reference:
 *   Merkle, R. (1979). "A Certified Digital Signature."
 *   CRYPTO '89 proceedings.
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551
 */

#ifndef MSS_H
#define MSS_H

#include "hbs_common.h"
#include "lamport_ots.h"
#include "merkle_tree.h"

/* MSS configuration */
typedef struct {
    int tree_height;         /* h: 2^h one-time signatures */
    int ots_type;            /* 0 = Lamport, 1 = WOTS+ */
    int state_index;         /* current leaf index (0..2^h-1) */
} mss_config_t;

/**
 * MSS key pair.
 *
 * pk: Merkle tree root (32 bytes)
 * sk: All OTS secret keys + tree for auth path generation
 */
typedef struct {
    mss_config_t      config;
    uint8_t           root[HBS_N];
    merkle_tree_t     tree;
    lamport_sk_t      *lamport_sks;   /* if ots_type == 0 */
    lamport_pk_t      *lamport_pks;   /* if ots_type == 0 */
    /* WOTS+ keys would go here if ots_type == 1 */
} mss_keypair_t;

/**
 * MSS signature.
 */
typedef struct {
    uint32_t         leaf_index;
    lamport_sig_t    ots_sig;        /* the OTS signature */
    lamport_pk_t     ots_pk;         /* the OTS public key (for verification) */
    mt_auth_path_t   auth_path;      /* authentication path in Merkle tree */
} mss_signature_t;

/**
 * mss_keygen — Generate MSS key pair.
 *
 * Generates 2^h OTS key pairs and builds the Merkle tree.
 * WARNING: For h=20, this generates ~1M key pairs. In practice,
 * keys are generated lazily or via PRF. This implementation does
 * full precomputation for educational clarity.
 *
 * @param kp       output key pair (caller-allocated)
 * @param height   tree height (1..20)
 * @return 0 on success, -1 on memory error
 */
int mss_keygen(mss_keypair_t *kp, int height);

/**
 * mss_free — Free all memory in an MSS key pair.
 */
void mss_free(mss_keypair_t *kp);

/**
 * mss_sign — Sign a message.
 *
 * Uses the OTS key at current state_index, then increments.
 * CAUTION: Using same index twice compromises security.
 *
 * @param sig   output signature
 * @param kp    key pair (state is mutated: index++)
 * @param msg   message
 * @param len   message length
 * @return 0 on success, -1 if all leaves exhausted
 */
int mss_sign(mss_signature_t *sig, mss_keypair_t *kp,
             const uint8_t *msg, size_t len);

/**
 * mss_verify — Verify an MSS signature.
 *
 * 1. Verify Lamport signature on msg against ots_pk
 * 2. Compute leaf hash: H(ots_pk)
 * 3. Verify auth path from leaf_hash to root at leaf_index
 *
 * @param sig    signature
 * @param root   Merkle root (public key)
 * @param msg    message
 * @param len    message length
 * @return 1 if valid, 0 otherwise
 */
int mss_verify(const mss_signature_t *sig,
               const uint8_t root[HBS_N],
               const uint8_t *msg, size_t len);

/**
 * mss_remaining — Number of signatures remaining.
 */
int mss_remaining(const mss_keypair_t *kp);

#endif /* MSS_H */
