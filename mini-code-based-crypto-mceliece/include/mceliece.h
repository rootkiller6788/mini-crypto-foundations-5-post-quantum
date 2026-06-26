/**
 * mceliece.h ? McEliece Code-Based Cryptosystem
 *
 * Full implementation of the McEliece public-key cryptosystem, the
 * oldest and most-studied post-quantum cryptographic scheme based on
 * error-correcting codes.
 *
 * ## The McEliece Construction (1978)
 *
 * ### Key Generation:
 *   1. Choose a binary Goppa code ?(L,g) with parameters [n,k,t]
 *      that can correct up to t errors (trapdoor: Patterson decoding)
 *   2. Compute k?k invertible scrambler S over GF(2)
 *   3. Compute n?n permutation matrix P
 *   4. Public key:  G_pub = S ? G ? P  (k?n matrix)
 *   5. Private key: (S, G, P, g(x), L)
 *
 * ### Encryption:
 *   c = m ? G_pub + e
 *   where m ? F_2^k is plaintext, e ? F_2^n random with wt(e) = t
 *
 * ### Decryption:
 *   1. c' = c ? P^{-1} = m?S?G + e?P^{-1}
 *      (since G_pub ? P^{-1} = S?G and e'=e?P^{-1} has same weight)
 *   2. Decode c' using Patterson's algorithm on ?(L,g):
 *      recover m' = m?S (removing errors)
 *   3. Recover m = m' ? S^{-1}
 *
 * ### Security Basis:
 *   - Public G_pub looks like a random [n,k] linear code
 *   - Decoding random linear codes is NP-complete (Berlekamp et al., 1978)
 *   - No known quantum algorithm breaks this structure
 *   - NIST PQC: Classic McEliece advanced to Round 4 (2022)
 *
 * ### Classical Attacks:
 *   - Information-Set Decoding (ISD): O(2^{ct}) complexity
 *     variants: Prange (1962), Stern (1989), Lee-Brickell (1988),
 *     Finiasz-Sendrier (2009), May-Ozerov (2015)
 *   - Structural attacks: distinguishing G_pub from random
 *     (Sendrier, 2000; Faugere et al., 2010)
 *
 * Reference: McEliece, R.J. "A Public-Key Cryptosystem Based on
 *   Algebraic Coding Theory", DSN Progress Report 42-44, 1978.
 *   Bernstein, D.J. et al. "Classic McEliece: conservative code-based
 *   cryptography", NIST PQC Round 4 submission, 2022.
 *
 * Knowledge coverage:
 *   L1: Public/private key types, ciphertext, McEliece parameters
 *   L2: Trapdoor one-way function, code-based assumption
 *   L4: NP-hardness of decoding (Berlekamp-McEliece-van Tilborg, 1978)
 *   L5: Key generation, encryption, Patterson decryption algorithms
 *   L6: Syndrome decoding as canonical NP-complete problem
 *   L7: Post-quantum cryptography, NIST standardization
 *   L8: Information-set decoding attacks, structural attacks
 *   L9: NIST PQC Round 4, Classic McEliece standardization
 */

#ifndef MCELIECE_H
#define MCELIECE_H

#include "gf2.h"
#include "gf2m.h"
#include "goppa_code.h"
#include "linear_code.h"

/* ===================================================================
 * L1: McEliece Key Types
 * =================================================================== */

/**
 * mceliece_params ? System parameters for the McEliece cryptosystem.
 *
 * Classic McEliece NIST parameters:
 *   mceliece348864:  m=12, n=3488, t=64  ? 256-bit classical security
 *   mceliece460896:  m=13, n=4608, t=96  ? 256-bit security
 *   mceliece6688128: m=13, n=6688, t=128 ? 256-bit security
 *   mceliece6960119: m=13, n=6960, t=119 ? 256-bit security
 *   mceliece8192128: m=13, n=8192, t=128 ? 256-bit security
 *
 * For this mini-implementation, we use small demo parameters:
 *   m=6, n=64, t=3  ?  [64, 46, >=7] Goppa code
 */
typedef struct {
    int m;       /* GF(2^m) extension degree */
    int n;       /* code length */
    int t;       /* error correction capacity (errors added in encryption) */
    int k;       /* code dimension = message length */
    int security;/* estimated classical security bits */
} mceliece_params_t;

/**
 * mceliece_public_key ? Public key for encryption.
 *
 * G_pub = S ? G ? P  (k?n matrix over GF(2))
 * This is indistinguishable from a random [n,k] code generator matrix
 * under the code indistinguishability assumption.
 */
typedef struct {
    mceliece_params_t params;
    gf2mat_t         *G_pub;     /* k?n scrambled generator matrix */
} mceliece_pubkey_t;

/**
 * mceliece_private_key ? Private key for decryption.
 *
 * Contains the trapdoor information: the original Goppa code structure
 * and the scrambling matrices that reveal it.
 */
typedef struct {
    mceliece_params_t params;
    gf2mat_t         *S;         /* k?k invertible scrambler */
    gf2mat_t         *S_inv;     /* k?k inverse of S */
    gf2mat_t         *G;         /* k?n original Goppa generator matrix */
    gf2mat_t         *P;         /* n?n permutation matrix */
    gf2mat_t         *P_inv;     /* n?n inverse permutation */
    goppa_code_t     *goppa;     /* underlying Goppa code with trapdoor */
} mceliece_privkey_t;

/**
 * mceliece_keypair ? Combined public/private key pair.
 */
typedef struct {
    mceliece_pubkey_t  *pub;
    mceliece_privkey_t *priv;
} mceliece_keypair_t;

/**
 * mceliece_ciphertext ? Encrypted message.
 *
 * c = m ? G_pub + e, where e is a random error vector of weight t.
 */
typedef struct {
    size_t    length;    /* n */
    gf2vec_t *data;      /* ciphertext vector of length n */
} mceliece_ciphertext_t;

/* ===================================================================
 * L2-L5: Core McEliece Operations
 * =================================================================== */

/**
 * mceliece_keygen ? Generate a McEliece key pair.
 *
 * Algorithm (McEliece, 1978):
 *   1. Generate random irreducible Goppa polynomial g(x) of degree t
 *      over a random GF(2^m) field
 *   2. Set support L = all elements of GF(2^m) except roots of g
 *   3. Compute parity-check H, then generator G of Goppa code ?(L,g)
 *   4. Convert G to systematic form [I_k | P]
 *   5. Generate random k?k invertible matrix S
 *   6. Generate random n?n permutation matrix P_mat
 *   7. Compute public key: G_pub = S ? G ? P_mat
 *
 * Complexity: O(n?) dominated by matrix operations.
 *
 * Theorem (McEliece, 1978): Knowledge of (S^{-1}, G, P^{-1}, g, L)
 * allows efficient decryption; without these, the best known attack
 * requires exponential time (ISD variants).
 *
 * Returns: keypair, or NULL on failure.
 */
mceliece_keypair_t* mceliece_keygen(const mceliece_params_t *params);

/**
 * mceliece_encrypt ? Encrypt a message using the public key.
 *
 *   c = m ? G_pub + e
 *
 * where m ? F_2^k is the plaintext (message),
 *       e ? F_2^n is a random error vector with wt(e) = t.
 *
 * The security relies on the assumption that distinguishing
 * (G_pub, m?G_pub+e) from (G_pub, random) is hard.
 * This is the "McEliece assumption" or "LPN with structured noise."
 *
 * Complexity: O(k ? n) for encoding + O(n) for error addition.
 *
 * Reference: McEliece (1978), ?III; Pointcheval (2000) on semantic
 *   security of the McEliece encryption.
 */
mceliece_ciphertext_t* mceliece_encrypt(const mceliece_pubkey_t *pub,
                                         const gf2vec_t *plaintext);

/**
 * mceliece_decrypt ? Decrypt a ciphertext using the private key.
 *
 * Algorithm (McEliece decryption via Patterson):
 *   1. Unpermute: c' = c ? P^{-1}
 *   2. Compute syndrome polynomial S(x) from c'
 *   3. Run Patterson's algorithm: solve key equation
 *        ?(x) ? S(x) ? ?(x) (mod g(x))
 *      to get error locator polynomial ?(x)
 *   4. Find roots of ?(x) = error positions
 *   5. Correct errors: recover m' = decode(c')
 *   6. Unscramble: m = m' ? S^{-1}
 *
 * Complexity: O(n ? t + t?) for Patterson + O(k?k) for unscrambling.
 *
 * Theorem (Patterson, 1975): For binary Goppa codes, the key equation
 * can be solved in O(n?t) time by reduction to finding the GCD with g(x).
 *
 * Returns: plaintext vector, or NULL if decryption fails.
 */
gf2vec_t* mceliece_decrypt(const mceliece_privkey_t *priv,
                            const mceliece_ciphertext_t *ciphertext);

/**
 * mceliece_keypair_free ? Release key pair resources.
 */
void mceliece_keypair_free(mceliece_keypair_t *kp);

/**
 * mceliece_ciphertext_free ? Release ciphertext resources.
 */
void mceliece_ciphertext_free(mceliece_ciphertext_t *ct);

/* ===================================================================
 * L6: Canonical Problems & Security Analysis
 * =================================================================== */

/**
 * mceliece_security_level ? Estimate the classical security level.
 *
 * Based on the best known ISD attack complexity:
 *   security ? log?(C(n,t) / C(n-k, t)) ? t?log?(n/t)
 *
 * For the Classic McEliece NIST parameters, this formula gives
 * security estimates matching the NIST security categories.
 *
 * Reference: Torres & Sendrier (2016), "Analysis of Information Set
 *   Decoding for a Sub-linear Error Weight".
 */
int mceliece_security_level(const mceliece_params_t *params);

/**
 * mceliece_is_consistent ? Verify that a keypair is consistent.
 *
 * Tests: encrypt-then-decrypt cycle yields original message.
 * Also verifies G_pub = S ? G ? P.
 */
int mceliece_is_consistent(const mceliece_keypair_t *kp);

/* ===================================================================
 * L7: NIST PQC Standardization Context
 * =================================================================== */

/**
 * mceliece_nist_params ? Get the standard Classic McEliece parameters.
 *
 * Level 1: mceliece348864  (128-bit classical security)
 * Level 3: mceliece460896  (192-bit classical security)
 * Level 5: mceliece6688128 (256-bit classical security)
 *
 * Reference: NIST PQC Standardization, Round 4 (2022).
 *   https://csrc.nist.gov/projects/post-quantum-cryptography
 */
const mceliece_params_t* mceliece_nist_params(int level);

/**
 * mceliece_demo_params ? Get small demo parameters suitable for
 * testing and educational purposes.
 *
 * Demo: m=5, n=32, t=2 ? [32, 22, >=5] code
 * Small enough to run in milliseconds while demonstrating all concepts.
 */
const mceliece_params_t* mceliece_demo_params(void);

/* ===================================================================
 * L8: Information-Set Decoding (ISD) Attack Implementation
 * =================================================================== */

/**
 * isd_attack ? Attempt to recover plaintext from ciphertext using
 * Information-Set Decoding (Prange's algorithm).
 *
 * An information set is a set of k coordinates that forms an invertible
 * submatrix of G_pub. If the error positions are all outside this set,
 * the plaintext can be recovered by linear algebra.
 *
 * Prange's ISD (1962):
 *   1. Randomly pick k columns of G_pub as information set I
 *   2. If G_pub restricted to I is invertible:
 *      - Decode: m' = (c restricted to I) ? (G_pub|I)^{-1}
 *      - If c = m'?G_pub has weight <= t error: success!
 *   3. Repeat until success.
 *
 * Complexity: O(n? ? C(n,t)/C(k,t)) iterations on average.
 *
 * Reference: Prange (1962), "The use of information sets in decoding
 *   cyclic codes", IRE Trans. IT. See also Canteaut & Sendrier (1998),
 *   "Cryptoanalysis of the original McEliece cryptosystem", Eurocrypt.
 *
 * Returns: recovered plaintext or NULL if attack fails within budget.
 */
gf2vec_t* isd_attack(const mceliece_pubkey_t *pub,
                      const mceliece_ciphertext_t *ct,
                      int max_attempts);

/**
 * stern_isd_variant ? Stern's improved ISD (1989).
 *
 * Uses a meet-in-the-middle approach: splits the information set
 * and searches for weight-p errors on each half.
 *
 * Complexity: O(n? ? 2^{t/2}) ? significant improvement over Prange.
 *
 * Reference: Stern (1989), "A method for finding codewords of small
 *   weight", Coding Theory and Applications, LNCS 388.
 */
gf2vec_t* stern_isd_attack(const mceliece_pubkey_t *pub,
                            const mceliece_ciphertext_t *ct);

/**
 * structural_attack_test ? Test if G_pub is distinguishable from random.
 *
 * Key observation (Sendrier, 2000): The support splitting algorithm
 * can recover the permutation P if the Goppa code structure is
 * detectable with high probability. Modern parameters defeat this.
 *
 * Reference: Sendrier (2000), "Finding the permutation between
 *   equivalent linear codes", IEEE Trans. IT.
 */
int structural_attack_test(const mceliece_pubkey_t *pub);

/* ===================================================================
 * Utility Functions
 * =================================================================== */

/**
 * mceliece_print_key ? Print key information (human-readable).
 */
void mceliece_print_pubkey(const mceliece_pubkey_t *pub);
void mceliece_print_privkey(const mceliece_privkey_t *priv);

/**
 * mceliece_save_pubkey / mceliece_load_pubkey ? Serialization.
 *
 * Save/load public key in a simple binary format.
 * Format: [m(4B)][n(4B)][t(4B)][k(4B)][G_pub data (k?ceil(n/8)B)]
 */
int  mceliece_save_pubkey(const mceliece_pubkey_t *pub, const char *filename);
mceliece_pubkey_t* mceliece_load_pubkey(const char *filename);

#endif /* MCELIECE_H */
