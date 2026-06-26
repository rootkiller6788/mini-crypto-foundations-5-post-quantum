# Gap Report — mini-multivariate-crypto

## Identified Gaps

### 1. Composition for Large Systems (L5 — Partial)
The polynomial composition function `compose_poly_affine` has a quadratic→linear cross-term issue that manifests at larger matrix sizes (n ≥ 8). Small systems (n ≤ 3) work correctly. The mathematical derivation is correct but the implementation has a subtle bug in the q→l term accumulation for larger dimensions.

**Impact**: UOV and Rainbow sign/verify tests fail for practical parameter sizes.
**Priority**: Medium — core composition algorithm needs refinement.

### 2. HFE Decryption for n=1 (L5 — Partial)
HFE decryption fails for n=1 due to a subtlety in how the MQ map is derived from the core polynomial in characteristic 2. The diagonal quadratic term recovery requires solving a non-linear system that's incorrectly handled.

**Impact**: HFE decrypt test fails for tiny parameters.
**Priority**: Low — educational implementation, practical HFE uses n ≥ 80.

### 3. Full XL/Macaulay Implementation (L5 — Partial)
The Macaulay matrix construction is simplified and returns NULL for practical sizes. A full implementation would require systematic monomial enumeration and large-scale linear algebra.

**Impact**: XL algorithm falls back to brute-force for large systems.
**Priority**: Low — XL is primarily of theoretical interest.

### 4. Berlekamp Root-Finding (L5 — Missing)
HFE root-finding uses brute-force enumeration instead of Berlekamp's algorithm. For n > 3, root-finding returns 0 roots.

**Impact**: HFE decryption limited to n ≤ 3.
**Priority**: Low — Berlekamp is well-documented but complex to implement.

## Completed Items (Former Gaps)
1. ✅ GF(256) field operations (full implementation)
2. ✅ MQ polynomial evaluation and composition (fixed off-diagonal terms)
3. ✅ Buchberger's algorithm
4. ✅ F4-style Gröbner basis
5. ✅ UOV key generation
6. ✅ Rainbow key generation
7. ✅ HFE key generation
8. ✅ 3SAT→MQ reduction
9. ✅ Complexity estimation (Gröbner, XL)
10. ✅ Degree of regularity and Hilbert series
