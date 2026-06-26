# Gap Report - Hash-Based Signatures

## Current Status: COMPLETE (16/18)

## Missing Items

### L8: Advanced Topics (1 item)
| # | Item | Priority | Notes |
|---|------|----------|-------|
| 1 | Formal QROM security proof | MEDIUM | SPHINCS+ EU-CMA proof in QROM is documented but not formally verified in Lean 4 |

### L9: Research Frontiers (documented, not implemented)
| # | Item | Priority | Notes |
|---|------|----------|-------|
| 1 | Hardware acceleration for WOTS+ chains | LOW | GPU/FPGA acceleration of parallel chain computation |
| 2 | Compact SPHINCS+ variants | LOW | Gravity-SPHINCS, SPHINCS+-SM3 for Chinese market |
| 3 | Hybrid signature schemes | LOW | Combining classical (ECDSA) + post-quantum (SPHINCS+) |

## Items NOT Needed (by design)

| # | Item | Reason |
|---|------|--------|
| 1 | Full hypertree (d>1 layers) | Educational implementation uses d=1; multi-layer is straightforward extension |
| 2 | SHA-256 hardware intrinsics | Not needed for educational portability |
| 3 | NIST SP 800-208 full compliance | Educational implementation prioritizes clarity over standard compliance |
| 4 | Real entropy source (/dev/urandom) | Deterministic PRNG used for reproducible tests and examples |
| 5 | Lean 4 formal proofs | Formal verification with Lean is listed as future work in L9 |

## Recommended Future Work

1. **Lean 4 proofs**: Formalize WOTS+ security reduction, Merkle binding
2. **Benchmarks**: Add benches/ with timing for keygen, sign, verify
3. **Real entropy**: Add OS CSPRNG integration behind a build flag
4. **XMSS^MT**: Extend to multi-tree XMSS (d > 1) for more signatures
5. **SPHINCS+-SHAKE256**: Add SHAKE256 variant as alternative hash
