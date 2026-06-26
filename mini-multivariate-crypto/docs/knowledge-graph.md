# Knowledge Graph — mini-multivariate-crypto

## L1: Definitions
- **GF(256)**: Finite field GF(2^8) with AES irreducible polynomial (gf256.h, gf256.c)
- **Multivariate Quadratic (MQ) Polynomial**: f(x) = x^T Q x + L^T x + c over GF(256) (multivariate_poly.h)
- **Polynomial Map**: F: GF^n → GF^m, system of m MQ polynomials (multivariate_poly.h)
- **MQ Problem (Search)**: Given m polynomials p_1..p_m in n vars over GF(q), find x s.t. p_i(x)=0 (mq_problem.h)
- **MQ Problem (Decision)**: Does ∃x: p_i(x)=0? (mq_problem.h)
- **Oil-and-Vinegar (UOV)**: Signature scheme splitting vars into oil (O) and vinegar (V) (oil_vinegar.h)
- **Rainbow**: Multi-layer UOV signature scheme (rainbow.h)
- **Hidden Field Equations (HFE)**: Encryption using GF(q^n) extension field isomorphism (hfe.h)
- **Gröbner Basis**: Canonical generating set of polynomial ideal (xl_grobner.h)
- **XL Algorithm**: eXtended Linearization for solving MQ systems (xl_grobner.h)

## L2: Core Concepts
- **MQ Trapdoor**: Hiding structured central map F behind random-looking P = T ∘ F ∘ S
- **Oil-Vinegar Structure**: O×O quadratic coefficients = 0, enabling inversion by fixing vinegar
- **Layered Trapdoor (Rainbow)**: Stacked OV layers, each using previous layers as vinegar
- **Extension Field Isomorphism**: φ: GF(q)^n ↔ GF(q^n), basis of HFE trapdoor
- **Gröbner Basis**: Buchberger's algorithm, S-polynomials, normal form reduction
- **XL Linearization**: Multiply equations by monomials, treat monomials as variables, solve linear system
- **Degree of Regularity**: First degree where Hilbert series coefficient becomes non-positive
- **Hybrid Approach**: Fix k variables (enumerate), solve remaining via Gröbner

## L3: Mathematical Structures
- **GF(256) Field**: (Z/2Z)^8 additive group, cyclic × group of order 255, Frobenius automorphism
- **MQ Polynomial Structure**: Upper-triangular Q (n×(n+1)/2 entries), L vector, c constant
- **Affine Transformation**: S(x) = A·x + b, A∈GL(n,GF(256)), b∈GF(256)^n
- **Polynomial Map**: Array of m MQ polynomials sharing n variables
- **Extension Field GF(256^n)**: Polynomials mod irreducible, Frobenius map a→a^256
- **Macaulay Matrix**: Rows = (equations × monomials), Cols = all monomials up to degree D
- **Sparse Polynomial**: List of (coefficient, monomial) terms with monomial ordering
- **Monomial Orderings**: LEX, GRLEX, GREVLEX

## L4: Fundamental Theorems
- **MQ is NP-complete**: Over any finite field GF(q), reduction from 3SAT (Garey-Johnson 1979, AN9)
- **Patarin-Goubin (1997)**: MQ remains NP-hard for q=2, degree=2
- **Kipnis-Shamir (1998)**: Original OV (o=v) broken via invariant subspaces
- **Kipnis-Patarin-Goubin (1999)**: UOV (v > o) resists KS attack
- **Beullens (2021)**: Rainbow broken by rank attacks — O(q^{o_1}) for SL1 parameters
- **Buchberger's Criterion**: S(f,g) reduces to 0 when LT(f) and LT(g) are coprime
- **Bardet-Faugère-Salvy (2004)**: Complexity formulas for F4/F5 on random MQ

## L5: Algorithms/Methods
- **GF(256) Arithmetic**: Table-based log/exp multiplication, Gaussian elimination
- **MQ Polynomial Evaluation**: Horner-style (nested loop over UT quadratic form)
- **Polynomial Composition**: A^T Q A for input affine, linear combination for output affine
- **Brute-Force MQ Search**: Enumeration over GF(q)^n (feasible for n ≤ 3)
- **3SAT→MQ Reduction**: Clause encoding with auxiliary variables, 2n equations per clause
- **UOV KeyGen**: Random central map + random affine S, T + P = T ∘ F ∘ S
- **UOV Sign**: T^{-1}(msg), random vinegar + solve linear system for oil, S^{-1}(x)
- **UOV Verify**: Check P(sig) == msg
- **Rainbow KeyGen**: Multi-layer central map generation
- **Rainbow Sign**: Layered OV inversion (deterministic after layer 1)
- **HFE KeyGen**: Random core polynomial Q(X) over E, φ⁻¹ conversion, affine composition
- **HFE Encrypt/Decrypt**: c = P(x), decrypt via root-finding Q(Y) - c' = 0
- **Buchberger's Algorithm**: S-polynomial computation + reduction
- **F4 Algorithm**: Batched S-pair selection, linear algebra-based reduction
- **XL Solve**: Macaulay matrix construction, Gaussian elimination

## L6: Canonical Problems
- **MQ-Search**: Find x: F(x) = y (NP-complete)
- **MQ-Decision**: ∃x: F(x) = y? (NP-complete)
- **UOV Signature Forgery**: Given PK P, forge valid σ for any message (MQ on P)
- **Rainbow Key Recovery**: Find (F, S, T) from P (broken by Beullens 2021)
- **HFE Key Recovery**: Recover univariate Q from MQ polynomials (Kipnis-Shamir 1999)
- **Gröbner Basis Computation**: Buchberger, F4, F5 algorithms
- **Ideal Membership**: Test f ∈ ⟨G⟩ via normal form reduction

## L7: Applications
- **MAYO Signature Scheme** (NIST PQC Round 4): UOV variant with compressed keys
- **QUARTZ / GeMSS** (NIST PQC Round 3): HFE- based signature schemes
- **Post-Quantum Cryptography**: MQ schemes resist Shor's algorithm (no known quantum speedup)
- **NIST PQC Standardization**: All MQ candidates analyzed for security parameters

## L8: Advanced Topics
- **Beullens Rank Attack**: Oil subspace recovery via rank-deficient quadratic forms
- **Degree of Regularity**: d_reg = min{d: HS coeff ≤ 0}, determines Gröbner complexity
- **Hilbert Series**: HS(t) = (1+t)^n / (1-t^2)^m, coefficient analysis
- **Hybrid Approach**: Optimal k = n/3 for balanced, n/4 for overdetermined
- **XL Complexity Analysis**: O((n+D choose D)^ω), ω ≈ 2.81
- **Gröbner Complexity**: O((n+d_reg choose d_reg)^ω)

## L9: Research Frontiers
- **Beullens (2021)**: "Breaking Rainbow Takes a Weekend on a Laptop" (Crypto 2021)
- **MAYO**: "Whipping the MAYO Signature Scheme" (Beullens et al. 2024)
- **Tao-Yang (2022)**: Breaking GeMSS signature scheme
- **MQ Challenge**: Ongoing public challenges for MQ solving records
- **Quantum MQ**: Grover search gives O(q^{n/2}) vs classical O(q^n)
- **New Trapdoors**: Post-Rainbow constructions, randomized layer structures
