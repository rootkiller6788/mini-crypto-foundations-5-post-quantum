/**
 * signature.h — GPV Lattice-based Signature Scheme
 *
 * The Gentry-Peikert-Vaikuntanathan (GPV) signature scheme is the first
 * provably secure lattice-based signature scheme. Its security reduces to
 * the SIS problem (existential unforgeability) in the random oracle model.
 *
 * The signing algorithm uses the trapdoor to sample a short preimage of
 * the message hash — a SIS solution for a message-dependent target.
 *
 * References:
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): "Trapdoors for hard
 *     lattices and new cryptographic constructions" — Sections 5-6
 *   - NIST PQC Standardization: Falcon and Dilithium are modern descendants
 *   - Ducas et al. (CRYPTO 2018): "CRYSTALS-Dilithium" — NIST PQC finalist
 *
 * Knowledge Coverage:
 *   L1: Hash-then-sign paradigm, GPV signature scheme definition
 *   L2: EUF-CMA security from SIS
 *   L5: Sign algorithm (Gaussian preimage sampling), Verify algorithm
 *   L6: Lattice-based signature canonical problem
 *   L7: Post-quantum digital signature application
 *   L9: NIST PQC standardization (Falcon, Dilithium)
 */

#ifndef SIGNATURE_H
#define SIGNATURE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "lattice.h"
#include "sis.h"
#include "trapdoor.h"
#include "hash.h"

/* ============================================================================
 * L1: GPV Signature Scheme Definition
 * ============================================================================
 *
 * KeyGen(1^λ):
 *   1. Generate (A, T) ← TrapGen(n, m, q)
 *   2. Output: vk = A (verification key), sk = T (secret key)
 *
 * Sign(sk, μ):
 *   1. Hash message: h ← H(μ) ∈ ℤ_q^n
 *   2. Sample preimage: σ ← SamplePre(A, T, h, s)
 *   3. Output: σ (short vector with A·σ ≡ h mod q)
 *
 * Verify(vk, μ, σ):
 *   1. h ← H(μ)
 *   2. Accept iff A·σ ≡ h (mod q) AND 0 < ||σ|| ≤ β
 */

/**
 * GPV key pair: public verification key A and secret signing key T.
 */
typedef struct {
    trapdoor_public_key_t *pk;   /**< public A matrix */
    lattice_trapdoor_t    *sk;   /**< secret trapdoor T */
    double                 beta; /**< maximum signature norm */
    double                 s;    /**< Gaussian width for signing */
} gpv_keypair_t;

/**
 * GPV signature structure.
 *
 * A signature is a short vector σ ∈ ℤ^m such that A·σ ≡ H(μ) (mod q).
 */
typedef struct {
    lattice_vector_t *sigma;     /**< signature vector σ ∈ ℤ^m */
    double            norm_l2;   /**< ||σ||₂ */
    double            norm_linf; /**< ||σ||_∞ */
    uint8_t          *message;   /**< copy of signed message */
    size_t            msg_len;   /**< message length */
} gpv_signature_t;

/* ============================================================================
 * L5: GPV Key Generation, Signing, Verification
 * ============================================================================
 */

/**
 * GPV key generation.
 *
 * Generates a trapdoor-based key pair:
 *   - Public key:  A ∈ ℤ_q^(n×m)
 *   - Secret key:  T (short basis for Λ_q^⊥(A))
 *
 * Using MP12 trapdoor generation for efficiency.
 *
 * Parameters for 128-bit post-quantum security:
 *   n = 512, q ≈ 2^24, m = n·(⌈log₂ q⌉ + 1)
 *
 * Complexity: O(n²·log q) for MP12.
 *
 * @param n       Security parameter
 * @param q       Modulus
 * @param s       Gaussian width (for trapdoor quality)
 * @param keypair Output key pair (caller frees)
 * @return 0 on success
 */
int gpv_keygen(size_t n, int64_t q, double s, gpv_keypair_t *keypair);

/**
 * GPV signing algorithm.
 *
 * Given secret key T (trapdoor) and message μ:
 *   1. Compute hash h = H(μ) ∈ ℤ_q^n
 *   2. Use trapdoor to sample σ ∈ Λ_q^h(A) with Gaussian distribution
 *   3. Output σ as the signature
 *
 * The signature is short: ||σ||₂ ≤ β with overwhelming probability.
 *
 * Complexity: O(n²·log q) for MP12 preimage sampling.
 *
 * @param keypair  Signer's key pair
 * @param msg      Message to sign
 * @param msg_len  Message length
 * @param sig      Output signature
 * @return 0 on success
 */
int gpv_sign(const gpv_keypair_t *keypair,
             const uint8_t *msg, size_t msg_len,
             gpv_signature_t *sig);

/**
 * GPV verification algorithm.
 *
 * Given public key A, message μ, and signature σ:
 *   1. Compute hash h = H(μ)
 *   2. Check A·σ ≡ h (mod q)
 *   3. Check 0 < ||σ|| ≤ β (non-zero and short)
 *
 * Complexity: O(n·m) for matrix-vector multiply.
 *
 * @param keypair  Public key (sk can be NULL)
 * @param sig      Signature to verify
 * @return true if signature is valid
 */
bool gpv_verify(const gpv_keypair_t *keypair, const gpv_signature_t *sig);

/** Free key pair */
void gpv_keypair_free(gpv_keypair_t *kp);

/** Free signature */
void gpv_signature_free(gpv_signature_t *sig);

/* ============================================================================
 * L2: Security Analysis
 * ============================================================================
 *
 * EUF-CMA (Existential Unforgeability under Chosen Message Attack):
 *
 * Theorem (GPV 2008): If SIS_{n,m,q,β} is hard, then the GPV signature
 * scheme is EUF-CMA secure in the random oracle model.
 *
 * Proof sketch:
 *   1. Simulator generates A with a trapdoor (via MP12)
 *   2. To answer sign queries (μ_i, σ_i), use the trapdoor
 *   3. To answer random oracle queries H(μ), program H(μ) = A·σ
 *      where σ is sampled from D_{ℤ^m,s}
 *   4. Forgery (μ*, σ*) with H(μ*) not queried for signing
 *      gives a SIS solution: A·(σ - σ') ≡ 0, ||σ - σ'|| ≤ 2β
 *
 * The security reduction has a tightness loss of roughly Q_H (number
 * of random oracle queries).
 */

/**
 * Estimate the EUF-CMA security level of GPV parameters.
 *
 * Considers:
 *   - Direct SIS attack on A
 *   - Signature forgery via lattice reduction
 *   - Statistical attacks from biased signatures
 *
 * @param n   Security parameter
 * @param m   Signature space dimension
 * @param q   Modulus
 * @param beta Signature norm bound
 * @return estimated bit security
 */
double gpv_security_estimate(size_t n, size_t m, int64_t q, double beta);

/**
 * Verify the GPV correctness condition:
 *   s ≥ ||T̃|| · ω(√log m)
 *
 * If this holds, signing produces valid signatures (||σ|| ≤ β) with
 * overwhelming probability.
 *
 * @return true if correctness condition holds
 */
bool gpv_check_correctness(const gpv_keypair_t *kp);

/* ============================================================================
 * L7: Message Encoding
 * ============================================================================
 */

/**
 * Hash a message to ℤ_q^n for GPV signing.
 *
 * Uses the SIS hash function to map arbitrary messages to ℤ_q^n,
 * then applies an additional randomized hash for the random oracle.
 *
 * @param msg      Input message
 * @param msg_len  Message length
 * @param n        Target dimension
 * @param q        Modulus
 * @param h        Output: hash value in ℤ_q^n
 * @return 0 on success
 */
int gpv_hash_message(const uint8_t *msg, size_t msg_len,
                     size_t n, int64_t q, lattice_vector_t *h);

/**
 * Serialize a signature to bytes for transmission.
 *
 * Format: || len(sigma) | sigma[0]...sigma[m-1] | msg_len | msg ||
 *
 * @param sig       Signature
 * @param out       Output buffer
 * @param out_len   On input: buffer size. On output: bytes written.
 * @return 0 on success, -1 if buffer too small
 */
int gpv_signature_serialize(const gpv_signature_t *sig,
                             uint8_t *out, size_t *out_len);

/**
 * Deserialize a signature from bytes.
 *
 * @param data     Serialized signature
 * @param data_len Length of input
 * @param sig      Output signature (caller frees)
 * @return 0 on success
 */
int gpv_signature_deserialize(const uint8_t *data, size_t data_len,
                               gpv_signature_t *sig);

/**
 * Compute required buffer size for serializing a given signature.
 *
 * @return number of bytes needed
 */
size_t gpv_signature_serialized_size(const gpv_signature_t *sig);

/* ============================================================================
 * L9: NIST PQC Standardization Context
 * ============================================================================
 *
 * Falcon (NIST PQC Round 3 finalist):
 *   - Based on GPV framework over NTRU lattices
 *   - Uses fast Fourier sampling (Ducas-Prest 2016)
 *   - Compact signatures (~666 bytes for N=512)
 *
 * CRYSTALS-Dilithium (NIST PQC Round 3 finalist, FIPS 204):
 *   - Based on Fiat-Shamir with aborts (Lyubashevsky 2009/2012)
 *   - Uses Module-SIS/Module-LWE over polynomial rings
 *   - Larger signatures but simpler implementation
 *
 * Both schemes fundamentally rely on SIS/LWE hardness,
 * sharing the same lattice security foundation as the GPV scheme
 * implemented here.
 */

#endif /* SIGNATURE_H */
