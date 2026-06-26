# Course Tree - Hash-Based Signatures

## Prerequisites (What This Module Depends On)

```
cryptographic-hash-functions (SHA-2 family)
  |
  +-- one-way functions
  |     |
  |     +-- Lamport OTS
  |           |
  |           +-- Winternitz OTS (WOTS)
  |           |     |
  |           |     +-- WOTS+ (with XOR randomization)
  |           |
  |           +-- Merkle Hash Tree
  |           |     |
  |           |     +-- L-tree (unbalanced)
  |           |
  |           +-- MSS (Merkle Signature Scheme)
  |           |     |
  |           |     +-- XMSS (stateful, RFC 8391)
  |           |
  |           +-- FORS (Forest of Random Subsets)
  |                 |
  |                 +-- SPHINCS+ (stateless, NIST PQC)
  |
  +-- digital-signature-theory
  |     |
  |     +-- EU-CMA security model
  |     +-- post-quantum security (Grover's algorithm)
  |
  +-- data-structures
        |
        +-- binary trees
        +-- hash chains
```

## Dependency Graph (Bottom-Up)

```
Level 0: SHA-256, HMAC-SHA-256  (hbs_common.h, sha256.c)
  |
Level 1: One-way functions, PRF  (common.c: hbs_prf)
  |
Level 2: Lamport OTS             (lamport_ots.h/c)
  |       WOTS+ hash chains       (winternitz_ots.h/c)
  |       Merkle tree + L-tree    (merkle_tree.h/c)
  |
Level 3: MSS (uses Lamport)      (mss.h/c)
  |       XMSS (uses WOTS+)       (xmss.h/c)
  |
Level 4: FORS (uses Merkle tree)  (sphincs_plus.h/c)
  |       SPHINCS+ (uses all)     (sphincs_plus.h/c)
```

## Files and Their Dependencies

| File | Depends On |
|------|-----------|
| sha256.c | hbs_common.h (self-contained) |
| common.c | hbs_common.h, sha256.c (hbs_sha256_cat3) |
| lamport_ots.c | hbs_common.h, sha256.c |
| winternitz_ots.c | hbs_common.h, sha256.c, common.c, merkle_tree.h |
| merkle_tree.c | hbs_common.h, sha256.c |
| mss.c | hbs_common.h, sha256.c, lamport_ots.h/c, merkle_tree.h/c |
| xmss.c | hbs_common.h, sha256.c, winternitz_ots.h/c, merkle_tree.h/c |
| sphincs_plus.c | hbs_common.h, sha256.c, winternitz_ots.h/c, merkle_tree.h/c |
| test_all.c | All of the above |
| example_lamport.c | lamport_ots.h/c |
| example_mss.c | mss.h/c, lamport_ots.h/c, merkle_tree.h/c |
| example_xmss.c | xmss.h/c, winternitz_ots.h/c, merkle_tree.h/c |

## L9 Research Frontiers

| Topic | Status | Relationship |
|-------|--------|-------------|
| Quantum random oracle model | Documented | Extends L4 to quantum setting |
| SPHINCS+ parameter optimization | Documented | Active NIST standardization area |
| Hardware acceleration | Documented | GPU/ASIC for hash chain computation |
