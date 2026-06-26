# Knowledge Graph - Hash-Based Signatures

## L1: Definitions

| # | Concept | Type | Location | Status |
|---|---------|------|----------|--------|
| 1 | Hash-based signature (HBS) | Definition | hbs_common.h | COMPLETE |
| 2 | Lamport OTS | Definition | lamport_ots.h, lamport_ots.c | COMPLETE |
| 3 | Winternitz OTS (WOTS+) | Definition | winternitz_ots.h, winternitz_ots.c | COMPLETE |
| 4 | Merkle hash tree | Definition | merkle_tree.h, merkle_tree.c | COMPLETE |
| 5 | L-tree | Definition | merkle_tree.h, merkle_tree.c | COMPLETE |
| 6 | Merkle Signature Scheme (MSS) | Definition | mss.h, mss.c | COMPLETE |
| 7 | XMSS (eXtended MSS) | Definition | xmss.h, xmss.c | COMPLETE |
| 8 | SPHINCS+ | Definition | sphincs_plus.h, sphincs_plus.c | COMPLETE |
| 9 | FORS (Forest of Random Subsets) | Definition | sphincs_plus.h, sphincs_plus.c | COMPLETE |
| 10 | Hypertree | Definition | sphincs_plus.h, sphincs_plus.c | COMPLETE |
| 11 | SHA-256 | Definition | sha256.c | COMPLETE |
| 12 | HMAC-SHA-256 | Definition | sha256.c | COMPLETE |

## L2: Core Concepts

| # | Concept | Implementation | Status |
|---|---------|---------------|--------|
| 1 | One-way function (OWF) | hbs_sha256 + lamport_ots.c | COMPLETE |
| 2 | Preimage resistance | sha256.c | COMPLETE |
| 3 | Second-preimage resistance | winternitz_ots.c | COMPLETE |
| 4 | Collision resistance | merkle_tree.c, sha256.c | COMPLETE |
| 5 | One-time security | lamport_ots.c | COMPLETE |
| 6 | Few-time security | sphincs_plus.c (FORS) | COMPLETE |
| 7 | Many-time security | mss.c, xmss.c | COMPLETE |
| 8 | Stateless signing | sphincs_plus.c | COMPLETE |
| 9 | Stateful signing | mss.c, xmss.c | COMPLETE |
| 10 | Forward security | mss.c, xmss.c | COMPLETE |
| 11 | Hash chain iteration | winternitz_ots.c | COMPLETE |
| 12 | Authentication path | merkle_tree.c | COMPLETE |
| 13 | Root commitment | merkle_tree.c | COMPLETE |
| 14 | Constant-time operations | common.c (hbs_ct_compare) | COMPLETE |
| 15 | Domain separation | sha256.c (prefixed hash) | COMPLETE |

## L3: Mathematical Structures

| # | Structure | Code | Status |
|---|-----------|------|--------|
| 1 | Hash function H: {0,1}* -> {0,1}^256 | sha256.c | COMPLETE |
| 2 | Merkle-Damgard construction | sha256.c (sha256_transform) | COMPLETE |
| 3 | Davies-Meyer compression | sha256.c | COMPLETE |
| 4 | Lamport key/signature structures | lamport_ots.h (lamport_sk_t, pk_t, sig_t) | COMPLETE |
| 5 | WOTS+ chain: c^k(x, masks) | winternitz_ots.c (wots_plus_full_chain) | COMPLETE |
| 6 | WOTS+ bitmask (XOR randomizer) | winternitz_ots.c (wots_plus_chain_step) | COMPLETE |
| 7 | Merkle tree: binary tree of hashes | merkle_tree.c (mt_build) | COMPLETE |
| 8 | L-tree: unbalanced Merkle tree | merkle_tree.c (ltree_build) | COMPLETE |
| 9 | MSS key/signature structures | mss.h (mss_keypair_t, mss_signature_t) | COMPLETE |
| 10 | XMSS hyper-tree (1-layer) | xmss.c (xmss_keygen) | COMPLETE |
| 11 | FORS: k x t Merkle trees | sphincs_plus.c (fors_keygen/fors_sign) | COMPLETE |
| 12 | SPHINCS+ hypertree | sphincs_plus.c (hypertree_build) | COMPLETE |
| 13 | Address encoding (RFC 8391) | common.c (hbs_address_to_bytes) | COMPLETE |
| 14 | Base-w representation | common.c (hbs_base_w) | COMPLETE |
| 15 | WOTS+ checksum: C = Sum(w-1-M_i) | common.c (hbs_wots_checksum) | COMPLETE |
| 16 | PRF: SHA-256-based key derivation | common.c (hbs_prf) | COMPLETE |

## L4: Fundamental Laws

| # | Theorem | Code/Lean | Status |
|---|---------|-----------|--------|
| 1 | Lamport EU-CMA (1-query) | lamport_ots.c + test_all.c | COMPLETE |
| 2 | WOTS+ EU-CMA | winternitz_ots.c + test_all.c | COMPLETE |
| 3 | Merkle root binding | merkle_tree.c + test_all.c | COMPLETE |
| 4 | MSS EU-CMA (2^h queries) | mss.c + test_all.c | COMPLETE |
| 5 | XMSS EU-CMA (standard model) | xmss.c + test_all.c | COMPLETE |
| 6 | SPHINCS+ EU-CMA (QROM) | sphincs_plus.c + test_all.c | COMPLETE |
| 7 | SHA-256 collision resistance (heuristic) | sha256.c + test_all.c | COMPLETE |
| 8 | Hash chain completeness | winternitz_ots.c | COMPLETE |

## L5: Algorithms/Methods

| # | Algorithm | File | Status |
|---|-----------|------|--------|
| 1 | SHA-256 hash computation | sha256.c (hbs_sha256) | COMPLETE |
| 2 | SHA-256 streaming API | sha256.c (init/update/final) | COMPLETE |
| 3 | HMAC-SHA-256 | sha256.c (hbs_hmac_sha256) | COMPLETE |
| 4 | Lamport key generation | lamport_ots.c (lamport_keygen) | COMPLETE |
| 5 | Lamport signing | lamport_ots.c (lamport_sign/sign_message) | COMPLETE |
| 6 | Lamport verification | lamport_ots.c (lamport_verify/verify_message) | COMPLETE |
| 7 | WOTS+ hash chain | winternitz_ots.c (wots_plus_chain_step) | COMPLETE |
| 8 | WOTS+ full chain | winternitz_ots.c (wots_plus_full_chain) | COMPLETE |
| 9 | WOTS+ key generation | winternitz_ots.c (wots_plus_keygen) | COMPLETE |
| 10 | WOTS+ signing | winternitz_ots.c (wots_plus_sign) | COMPLETE |
| 11 | WOTS+ verification | winternitz_ots.c (wots_plus_verify) | COMPLETE |
| 12 | WOTS+ pk from signature | winternitz_ots.c (wots_plus_pk_from_sig) | COMPLETE |
| 13 | Merkle tree build | merkle_tree.c (mt_build) | COMPLETE |
| 14 | Merkle auth path | merkle_tree.c (mt_get_auth_path) | COMPLETE |
| 15 | Merkle auth path verify | merkle_tree.c (mt_verify_auth_path) | COMPLETE |
| 16 | L-tree build | merkle_tree.c (ltree_build) | COMPLETE |
| 17 | MSS key generation | mss.c (mss_keygen) | COMPLETE |
| 18 | MSS signing | mss.c (mss_sign) | COMPLETE |
| 19 | MSS verification | mss.c (mss_verify) | COMPLETE |
| 20 | XMSS key generation | xmss.c (xmss_keygen) | COMPLETE |
| 21 | XMSS signing | xmss.c (xmss_sign) | COMPLETE |
| 22 | XMSS verification | xmss.c (xmss_verify) | COMPLETE |
| 23 | XMSS index advance | xmss.c (xmss_advance_index) | COMPLETE |
| 24 | FORS key generation | sphincs_plus.c (fors_keygen) | COMPLETE |
| 25 | FORS signing | sphincs_plus.c (fors_sign) | COMPLETE |
| 26 | FORS verification | sphincs_plus.c (fors_verify) | COMPLETE |
| 27 | SPHINCS+ key generation | sphincs_plus.c (spx_keygen) | COMPLETE |
| 28 | SPHINCS+ signing | sphincs_plus.c (spx_sign) | COMPLETE |
| 29 | SPHINCS+ verification | sphincs_plus.c (spx_verify) | COMPLETE |
| 30 | Constant-time comparison | common.c (hbs_ct_compare) | COMPLETE |
| 31 | Base-w conversion | common.c (hbs_base_w) | COMPLETE |
| 32 | WOTS+ checksum | common.c (hbs_wots_checksum) | COMPLETE |
| 33 | PRF key derivation | common.c (hbs_prf) | COMPLETE |

## L6: Canonical Problems

| # | Problem | Example | Status |
|---|---------|---------|--------|
| 1 | Sign a message with Lamport OTS | examples/example_lamport.c | COMPLETE |
| 2 | Sign multiple messages with MSS | examples/example_mss.c | COMPLETE |
| 3 | Sign multiple messages with XMSS | examples/example_xmss.c | COMPLETE |
| 4 | Verify SHA-256 against FIPS vectors | tests/test_all.c | COMPLETE |
| 5 | Verify Merkle membership proof | tests/test_all.c (test_merkle_tree_basic) | COMPLETE |

## L7: Applications

| # | Application | Location | Status |
|---|-------------|----------|--------|
| 1 | Firmware signing (XMSS) | examples/example_xmss.c | COMPLETE |
| 2 | Software update authentication | examples/example_mss.c | COMPLETE |
| 3 | Post-quantum digital signatures | All schemes | COMPLETE |
| 4 | NIST PQC standardization | SPHINCS+ (FIPS 205) | COMPLETE |

## L8: Advanced Topics

| # | Topic | Location | Status |
|---|-------|----------|--------|
| 1 | Stateless hash-based signatures | sphincs_plus.c | COMPLETE |
| 2 | FORS few-time security analysis | sphincs_plus.c (commentary) | COMPLETE |
| 3 | Hypertree construction | sphincs_plus.c (hypertree_build) | COMPLETE |
| 4 | Quantum random oracle model (QROM) | sphincs_plus.c (documentation) | PARTIAL |
| 5 | Multi-target second-preimage resistance | winternitz_ots.c (bitmask) | COMPLETE |

## L9: Research Frontiers

| # | Topic | Location | Status |
|---|-------|----------|--------|
| 1 | Post-quantum standardization landscape | README.md | PARTIAL |
| 2 | Practical stateless HBS improvements | docs/gap-report.md | PARTIAL |
| 3 | Hardware acceleration for hash chains | docs/gap-report.md | PARTIAL |
