/*
 * merkle_tree.h — Merkle Hash Tree for Hash-Based Signatures
 *
 * L1 Definition:
 *   A Merkle tree is a complete binary tree where each leaf holds the
 *   hash of a data block, and each internal node holds the hash of
 *   the concatenation of its two children.
 *
 * L2 Core Concepts:
 *   - Root commitment: The root hash commits to all leaves
 *   - Authentication path: The siblings on the path from leaf to root
 *   - Binding property: Given root r, cannot find two different leaves
 *     with consistent authentication paths (collision resistance)
 *   - L-tree: Unbalanced Merkle tree for compressing WOTS+ public keys
 *
 * L3 Mathematical Structures:
 *   Binary tree of height h with 2^h leaves:
 *     leaf[i] = H(L_i)  for i in {0..2^h-1}
 *     node[lvl][pos] = H(node[lvl-1][2*pos] || node[lvl-1][2*pos+1])
 *     root = node[h][0]
 *
 * L4 Fundamental Law:
 *   Theorem: If H is collision-resistant, the Merkle tree root is a
 *   binding commitment to all leaves. An adversary who produces two
 *   different leaves with valid auth paths for the same root finds
 *   a hash collision.
 *
 * Reference:
 *   Merkle, R. (1979). "Secrecy, Authentication, and Public Key Systems."
 *   Ph.D. Thesis, Stanford University.
 *   RFC 6962: Certificate Transparency (Merkle trees).
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660
 */

#ifndef MERKLE_TREE_H
#define MERKLE_TREE_H

#include "hbs_common.h"

/* Maximum supported tree height */
#define MT_MAX_HEIGHT   20
#define MT_MAX_NODES    (1 << (MT_MAX_HEIGHT + 1))  /* total nodes in full tree */

/**
 * Merkle tree node value (n-byte hash).
 */
typedef struct {
    uint8_t hash[HBS_N];     /* node hash value */
    int     is_generated;    /* 1 if computed, 0 if not yet */
} mt_node_t;

/**
 * Merkle tree structure.
 *
 * Nodes stored in array-of-arrays format:
 *   level 0 (leaves):     nodes 0..2^h-1
 *   level 1:              nodes 2^h..2^h+2^(h-1)-1
 *   ...
 *   level h (root):       single node
 *
 * Actually, we use a flat 2D layout: nodes[lvl][pos]
 */
typedef struct {
    int       height;
    uint32_t  num_leaves;
    mt_node_t **nodes;      /* nodes[lvl][pos] for lvl=0..height, pos=0..2^(height-lvl)-1 */
    uint8_t   *leaf_data;   /* raw leaf data (before hashing), or NULL if virtual */
    size_t    leaf_size;    /* size of each leaf data element */
} merkle_tree_t;

/**
 * Authentication path: sibling hashes on path from leaf to root.
 * auth[lvl] = sibling of the node on the path at level lvl.
 */
typedef struct {
    int     height;
    uint8_t auth[MT_MAX_HEIGHT][HBS_N];  /* auth[lvl] for lvl=0..height-1 */
} mt_auth_path_t;

/**
 * L-tree: An unbalanced binary tree for compressing WOTS+ public keys.
 *
 * WOTS+ produces L = 67 public key elements. Instead of 67 leaves
 * being separate leaves in the main tree, we use an L-tree to compress
 * them into a single hash value that becomes one leaf.
 *
 * The L-tree builds a binary tree from the WOTS+ pk elements,
 * padding to a power of 2 if needed.
 */
typedef struct {
    int     num_leaves;          /* L = 67 for WOTS+ */
    uint8_t root[HBS_N];        /* compressed root hash */
} l_tree_t;

/* ==================================================================
 * Merkle Tree API
 * ================================================================== */

/**
 * mt_init — Allocate and initialize a Merkle tree.
 *
 * @param tree       pointer to tree struct (caller-allocated)
 * @param height     tree height h (2^h leaves)
 * @param leaf_size  size of each leaf data element in bytes
 * @return 0 on success, -1 on error
 */
int mt_init(merkle_tree_t *tree, int height, size_t leaf_size);

/**
 * mt_free — Free all memory associated with a Merkle tree.
 */
void mt_free(merkle_tree_t *tree);

/**
 * mt_set_leaf — Set the raw data for leaf i.
 *
 * Does NOT hash the leaf — hashing happens during mt_build().
 *
 * @param tree      tree
 * @param leaf_idx  leaf index (0..2^h-1)
 * @param data      leaf data
 */
void mt_set_leaf(merkle_tree_t *tree, uint32_t leaf_idx,
                 const uint8_t *data);

/**
 * mt_build — Compute all internal node hashes.
 *
 * Builds the tree bottom-up:
 *   1. Hash all leaf data: leaf_hash[i] = H(0x00 || leaf_data[i])
 *   2. For each level, hash pairs: H(0x01 || left || right)
 *
 * Domain separation: 0x00 = leaf, 0x01 = internal node.
 */
void mt_build(merkle_tree_t *tree);

/**
 * mt_get_root — Get the Merkle root hash.
 *
 * @param root  output buffer (HBS_N bytes)
 * @param tree  built tree
 */
void mt_get_root(uint8_t root[HBS_N], const merkle_tree_t *tree);

/**
 * mt_get_auth_path — Compute authentication path for a leaf.
 *
 * The authentication path at level lvl is the sibling node of the
 * node on the path from leaf_idx to the root.
 *
 * @param auth      output auth path
 * @param tree      built tree
 * @param leaf_idx  leaf index
 */
void mt_get_auth_path(mt_auth_path_t *auth, const merkle_tree_t *tree,
                      uint32_t leaf_idx);

/**
 * mt_verify_auth_path — Verify that a leaf is in the tree.
 *
 * Starting from leaf_hash, for each level:
 *   If leaf is left child:  current = H(0x01 || current || auth[lvl])
 *   If leaf is right child: current = H(0x01 || auth[lvl] || current)
 * At the end, check current == root.
 *
 * @param root       expected root hash
 * @param leaf_hash  hash of the leaf data
 * @param auth       authentication path
 * @param leaf_idx   leaf index
 * @return 1 if verified, 0 otherwise
 */
int mt_verify_auth_path(const uint8_t root[HBS_N],
                        const uint8_t leaf_hash[HBS_N],
                        const mt_auth_path_t *auth,
                        uint32_t leaf_idx);

/* ==================================================================
 * L-Tree API
 * ================================================================== */

/**
 * ltree_build — Build an L-tree from WOTS+ public key elements.
 *
 * Algorithm:
 *   1. Hash each pk element individually to form leaves
 *   2. Pair hashes: H(0x01 || left || right)
 *   3. For odd count, promote the last element
 *   4. Repeat until a single root remains
 *
 * @param ltree     output L-tree
 * @param pk_list   array of n-byte public key elements
 * @param count     number of elements (WOTS_PLUS_L = 67)
 * @param addr      address for domain separation
 */
void ltree_build(l_tree_t *ltree,
                 const uint8_t pk_list[][HBS_N],
                 int count,
                 const hbs_address_t *addr);

#endif /* MERKLE_TREE_H */
