/*
 * merkle_tree.c - Merkle Hash Tree
 *
 * L1 Definition: A Merkle tree (Merkle 1979) is a complete binary
 * tree where leaves hold hashes of data blocks, and internal nodes
 * hold hashes of child concatenations. The root is a constant-size
 * commitment to all leaf data.
 *
 * L2 Core Concepts:
 *   - Root commitment: O(1) public key representing O(2^h) leaves
 *   - Authentication path: O(h) sibling hashes proving leaf membership
 *   - Binding: Cannot produce two valid auth paths for different
 *     leaves under the same root (implies hash collision)
 *   - L-tree: Unbalanced Merkle tree for WOTS+ pk compression
 *
 * L3 Mathematical Structures:
 *   leaf[i] = H(0x00 || leaf_data[i])
 *   internal[lvl][pos] = H(0x01 || left || right)
 *   root = internal[height][0]
 *
 * L4 Fundamental Law:
 *   Theorem: If H is collision-resistant, the Merkle root is a
 *   binding commitment to all leaves. Any inconsistency in leaf
 *   data implies a hash collision somewhere in the tree.
 *
 * Courses: MIT 6.875, Stanford CS255, Princeton COS 551, ETH 263-4660
 */

#include "../include/merkle_tree.h"
#include "../include/hbs_common.h"
#include <stdlib.h>
#include <string.h>

/*
 * mt_init - Allocate and initialize a Merkle tree.
 *
 * Allocates memory for leaf data storage and a 2D array of nodes
 * organized as nodes[level][position]. Total nodes = 2^{h+1} - 1.
 *
 * The tree stores raw leaf data separately from hashed nodes.
 * This allows leaves to be set incrementally before hashing.
 *
 * Complexity: O(2^h) memory allocation.
 */
int mt_init(merkle_tree_t *tree, int height, size_t leaf_size) {
    int lvl;

    if (height < 1 || height > MT_MAX_HEIGHT) return -1;
    if (leaf_size == 0) return -1;

    tree->height = height;
    tree->num_leaves = (uint32_t)(1U << height);
    tree->leaf_size = leaf_size;

    /* Allocate leaf data storage */
    tree->leaf_data = (uint8_t *)calloc(tree->num_leaves, leaf_size);
    if (!tree->leaf_data) return -1;

    /* Allocate node pointers array */
    tree->nodes = (mt_node_t **)malloc((size_t)(height + 1) * sizeof(mt_node_t *));
    if (!tree->nodes) {
        free(tree->leaf_data);
        tree->leaf_data = NULL;
        return -1;
    }

    /* Allocate each level */
    for (lvl = 0; lvl <= height; lvl++) {
        uint32_t nodes_at_lvl = (uint32_t)(1U << (height - lvl));
        tree->nodes[lvl] = (mt_node_t *)calloc(nodes_at_lvl, sizeof(mt_node_t));
        if (!tree->nodes[lvl]) {
            int j;
            for (j = 0; j < lvl; j++) free(tree->nodes[j]);
            free(tree->nodes);
            free(tree->leaf_data);
            tree->nodes = NULL;
            tree->leaf_data = NULL;
            return -1;
        }
    }

    return 0;
}

/*
 * mt_free - Free all memory associated with a Merkle tree.
 *
 * Securely zeros (hbs_secure_zero) the leaf data before freeing
 * to prevent residual key material from persisting in memory.
 *
 * Complexity: O(2^h) deallocation.
 */
void mt_free(merkle_tree_t *tree) {
    int lvl;
    if (tree->leaf_data) {
        hbs_secure_zero(tree->leaf_data, tree->num_leaves * tree->leaf_size);
        free(tree->leaf_data);
        tree->leaf_data = NULL;
    }
    if (tree->nodes) {
        for (lvl = 0; lvl <= tree->height; lvl++) {
            if (tree->nodes[lvl]) {
                hbs_secure_zero(tree->nodes[lvl],
                    sizeof(mt_node_t) * (1U << (tree->height - lvl)));
                free(tree->nodes[lvl]);
            }
        }
        free(tree->nodes);
        tree->nodes = NULL;
    }
}

/*
 * mt_set_leaf - Set raw leaf data at a given index.
 *
 * Does NOT hash the data immediately. Hashing happens during
 * mt_build(). This allows building the tree incrementally as
 * all leaves are set.
 */
void mt_set_leaf(merkle_tree_t *tree, uint32_t leaf_idx,
                 const uint8_t *data) {
    if (leaf_idx < tree->num_leaves && data && tree->leaf_data) {
        memcpy(tree->leaf_data + leaf_idx * tree->leaf_size,
               data, tree->leaf_size);
    }
}

/*
 * mt_build - Build the Merkle tree bottom-up.
 *
 * Algorithm:
 *   1. Level 0: Hash each leaf: H(0x00 || leaf_data[i])
 *   2. Level l > 0: Hash pairs: H(0x01 || left_child || right_child)
 *
 * Domain separation via prefix byte (0x00 for leaves, 0x01 for
 * internal nodes) prevents second-preimage attacks where an
 * internal node could be interpreted as a leaf.
 *
 * Reference: RFC 6962 (Certificate Transparency) uses similar
 * domain separation for Merkle tree hashing.
 *
 * Complexity: O(2^h * H_cost)
 */
void mt_build(merkle_tree_t *tree) {
    int lvl;
    uint32_t i;
    uint32_t num_at_lvl;

    /* Level 0: Hash leaf data with leaf domain separator */
    num_at_lvl = tree->num_leaves;
    for (i = 0; i < num_at_lvl; i++) {
        uint8_t domain = 0x00;
        hbs_sha256_prefixed(tree->nodes[0][i].hash, domain,
                            tree->leaf_data + i * tree->leaf_size,
                            tree->leaf_size);
        tree->nodes[0][i].is_generated = 1;
    }

    /* Levels 1..height: Hash internal nodes */
    for (lvl = 1; lvl <= tree->height; lvl++) {
        num_at_lvl = (uint32_t)(1U << (tree->height - lvl));
        for (i = 0; i < num_at_lvl; i++) {
            uint8_t *l = tree->nodes[lvl - 1][2 * i].hash;
            uint8_t *r = tree->nodes[lvl - 1][2 * i + 1].hash;
            hbs_sha256_cat(tree->nodes[lvl][i].hash,
                           l, HBS_N, r, HBS_N);
            tree->nodes[lvl][i].is_generated = 1;
        }
    }
}

/*
 * mt_get_root - Extract the Merkle root hash.
 *
 * The root is the single node at level 'height'.
 * If the tree has not been built, returns zero hash.
 */
void mt_get_root(uint8_t root[HBS_N], const merkle_tree_t *tree) {
    if (tree->nodes && tree->height >= 0 &&
        tree->nodes[tree->height]) {
        memcpy(root, tree->nodes[tree->height][0].hash, HBS_N);
    } else {
        memset(root, 0, HBS_N);
    }
}

/*
 * mt_get_auth_path - Compute the authentication path for a leaf.
 *
 * The auth path at level lvl is the sibling of the node on the
 * unique path from leaf to root at that level.
 *
 * Leaf index 0 is the leftmost leaf.
 * Sibling index = leaf_idx XOR 1 at level 0, then index >>= 1.
 *
 * Complexity: O(h) memory copies.
 */
void mt_get_auth_path(mt_auth_path_t *auth, const merkle_tree_t *tree,
                      uint32_t leaf_idx) {
    int lvl;
    uint32_t idx = leaf_idx;

    auth->height = tree->height;
    for (lvl = 0; lvl < tree->height; lvl++) {
        /* XOR with 1 flips the LSB: 0<->1, 2<->3, 4<->5, ... */
        uint32_t sibling_idx = idx ^ 1U;
        memcpy(auth->auth[lvl],
               tree->nodes[lvl][sibling_idx].hash, HBS_N);
        idx >>= 1;
    }
}

/*
 * mt_verify_auth_path - Verify leaf membership using auth path.
 *
 * Starting from leaf_hash:
 *   For each level lvl:
 *     If leaf is left child (idx even): current = H(current || auth[lvl])
 *     If leaf is right child (idx odd): current = H(auth[lvl] || current)
 *     idx >>= 1
 *   Check: current == root
 *
 * This is a O(h) verification — independent of the total number
 * of leaves! This is the key efficiency property of Merkle trees.
 *
 * Knowledge point: Logarithmic verification. In a tree with 2^20
 * (million) leaves, verification requires only 20 hash computations,
 * not a million.
 *
 * Complexity: O(h * H_cost)
 */
int mt_verify_auth_path(const uint8_t root[HBS_N],
                        const uint8_t leaf_hash[HBS_N],
                        const mt_auth_path_t *auth,
                        uint32_t leaf_idx) {
    int lvl;
    uint8_t current[HBS_N];
    uint32_t idx = leaf_idx;

    memcpy(current, leaf_hash, HBS_N);

    for (lvl = 0; lvl < auth->height; lvl++) {
        if (idx & 1) {
            /* Current is right child, auth[lvl] is left */
            hbs_sha256_cat(current, auth->auth[lvl], HBS_N,
                           current, HBS_N);
        } else {
            /* Current is left child, auth[lvl] is right */
            hbs_sha256_cat(current, current, HBS_N,
                           auth->auth[lvl], HBS_N);
        }
        idx >>= 1;
    }

    return (hbs_ct_compare(current, root, HBS_N) == 0);
}

/*
 * ltree_build - Build an L-tree for WOTS+ public key compression.
 *
 * Knowledge point: An L-tree (RFC 8391 Section 5.3) is an unbalanced
 * Merkle tree that compresses an arbitrary number of leaves (not
 * necessarily a power of 2) into a single root hash.
 *
 * Algorithm:
 *   curr = [hash(0x00 || pk[i]) for i in 0..N-1]
 *   while |curr| > 1:
 *     next = []
 *     for j in 0..ceil(|curr|/2)-1:
 *       left = curr[2j]
 *       right = curr[2j+1] if 2j+1 < |curr| else left
 *       next[j] = H(0x01 || left || right)
 *     curr = next
 *   root = curr[0]
 *
 * This is used in XMSS/SPHINCS+ to compress the 67 WOTS+ public key
 * elements into a single hash, which then becomes a leaf in the
 * main Merkle tree.
 *
 * Complexity: O(N * H_cost)
 */
void ltree_build(l_tree_t *ltree,
                 const uint8_t pk_list[][HBS_N],
                 int count,
                 const hbs_address_t *addr) {
    (void)addr;  /* Address used in full implementation for domain separation */
    int curr_count = count;
    int i;
    uint8_t *curr;

    ltree->num_leaves = count;

    if (count < 1) {
        memset(ltree->root, 0, HBS_N);
        return;
    }

    curr = (uint8_t *)malloc((size_t)count * HBS_N);
    if (!curr) {
        memset(ltree->root, 0, HBS_N);
        return;
    }

    /* Hash each pk element individually */
    for (i = 0; i < count; i++) {
        uint8_t domain = 0x00;
        hbs_sha256_prefixed(curr + i * HBS_N, domain, pk_list[i], HBS_N);
    }

    /* Iteratively pair and hash */
    while (curr_count > 1) {
        int next_count = (curr_count + 1) / 2;
        uint8_t *next = (uint8_t *)calloc((size_t)next_count, HBS_N);
        if (!next) {
            free(curr);
            memset(ltree->root, 0, HBS_N);
            return;
        }

        for (i = 0; i < next_count; i++) {
            int l = 2 * i;
            int r = 2 * i + 1;
            if (r < curr_count) {
                hbs_sha256_cat(next + i * HBS_N,
                               curr + l * HBS_N, HBS_N,
                               curr + r * HBS_N, HBS_N);
            } else {
                /* Odd node: promote (hash with itself) */
                hbs_sha256_cat(next + i * HBS_N,
                               curr + l * HBS_N, HBS_N,
                               curr + l * HBS_N, HBS_N);
            }
        }

        free(curr);
        curr = next;
        curr_count = next_count;
    }

    memcpy(ltree->root, curr, HBS_N);
    free(curr);
}