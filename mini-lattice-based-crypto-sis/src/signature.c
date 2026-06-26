/**
 * signature.c ? GPV Lattice-based Signature Scheme
 *
 * Implements the Gentry-Peikert-Vaikuntanathan (GPV) signature scheme:
 * key generation (trapdoor-based), signing (Gaussian preimage sampling),
 * verification (SIS solution checking), serialization, security analysis,
 * and NIST PQC context (Falcon, Dilithium lineage).
 *
 * References:
 *   - Gentry, Peikert, Vaikuntanathan (STOC 2008): Sections 5-6
 *   - Ducas et al. (CRYPTO 2018): CRYSTALS-Dilithium
 *   - Fouque et al. (CHES 2018): Falcon (NIST PQC finalist)
 */

#include "signature.h"
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

/* ============================================================================
 * L5: GPV Key Generation
 *
 * KeyGen(1^lambda):
 *   1. Generate trapdoor (A, T) <- TrapGen(n, m, q)
 *   2. Output: vk = A (public), sk = T (secret)
 *
 * For 128-bit post-quantum security, recommended parameters:
 *   n = 512, q ~ 2^24, m = n * (ceil(log2(q)) + 2)
 *
 * The security of the scheme relies on the SIS hardness over the
 * random matrix A. Without T, forging signatures requires solving
 * SIS ? believed hard even for quantum computers.
 *
 * Complexity: O(n^2 * log q) with MP12.
 * ============================================================================
 */

int gpv_keygen(size_t n, int64_t q, double s, gpv_keypair_t *keypair)
{
    if (!keypair || n < 64 || q < 2 || s <= 0.0) return -1;

    keypair->pk = calloc(1, sizeof(trapdoor_public_key_t));
    keypair->sk = calloc(1, sizeof(lattice_trapdoor_t));
    if (!keypair->pk || !keypair->sk) {
        free(keypair->pk);
        free(keypair->sk);
        return -1;
    }

    if (trapdoor_generate_mp12(n, q, s, keypair->pk, keypair->sk) != 0) {
        free(keypair->pk);
        free(keypair->sk);
        return -1;
    }

    keypair->beta = (double)keypair->pk->m * 2.0; /* Conservative bound */
    keypair->s = s;

    return 0;
}

/**
 * gpv_sign ? GPV signing algorithm.
 *
 * Sign(sk, mu):
 *   1. h = H(mu) in Z_q^n  (hash message to Z_q^n)
 *   2. sigma = SamplePre(A, T, h, s)  (Gaussian preimage sampling)
 *   3. Output sigma as signature
 *
 * The signature sigma is a short vector satisfying:
 *   A * sigma = H(mu) (mod q)
 *   ||sigma||_2 <= beta
 *
 * Without the trapdoor T, producing such a sigma is SIS-hard.
 *
 * Complexity: O(n^2 * log q) for MP12 preimage sampling.
 */
int gpv_sign(const gpv_keypair_t *keypair,
             const uint8_t *msg, size_t msg_len,
             gpv_signature_t *sig)
{
    if (!keypair || !keypair->sk || !msg || !sig) return -1;

    /* Step 1: Hash message to Z_q^n */
    lattice_vector_t *h = lattice_vector_alloc(keypair->pk->n);
    if (!h) return -1;

    if (gpv_hash_message(msg, msg_len, keypair->pk->n, keypair->pk->q, h) != 0) {
        lattice_vector_free(h);
        return -1;
    }

    /* Step 2: Gaussian preimage sampling */
    sis_solution_t sol;
    memset(&sol, 0, sizeof(sis_solution_t));

    if (trapdoor_gaussian_preimage(keypair->pk, keypair->sk, h,
                                    keypair->s, &sol) != 0) {
        lattice_vector_free(h);
        return -1;
    }

    /* Step 3: Output signature */
    sig->sigma = sol.x; /* Transfer ownership */
    sig->norm_l2 = sol.norm_l2;
    sig->norm_linf = sol.norm_linf;

    sig->message = calloc(msg_len, sizeof(uint8_t));
    if (!sig->message) {
        lattice_vector_free(sig->sigma);
        lattice_vector_free(h);
        return -1;
    }
    memcpy(sig->message, msg, msg_len);
    sig->msg_len = msg_len;

    lattice_vector_free(h);
    return 0;
}

/**
 * gpv_verify ? GPV verification algorithm.
 *
 * Verify(vk, mu, sigma):
 *   1. h = H(mu) in Z_q^n
 *   2. Check A * sigma = h (mod q)
 *   3. Check 0 < ||sigma||_2 <= beta
 *
 * Verification is extremely fast: just one matrix-vector multiply
 * and one norm check. This is a key advantage of lattice-based
 * signatures ? verification is simpler than signing.
 *
 * Complexity: O(n*m) = O(n^2 * log q).
 */
bool gpv_verify(const gpv_keypair_t *keypair, const gpv_signature_t *sig)
{
    if (!keypair || !keypair->pk || !sig || !sig->sigma) return false;
    if (sig->sigma->dim != keypair->pk->m) return false;

    /* Recompute h = H(message) */
    lattice_vector_t *h = lattice_vector_alloc(keypair->pk->n);
    if (!h) return false;

    if (gpv_hash_message(sig->message, sig->msg_len,
                         keypair->pk->n, keypair->pk->q, h) != 0) {
        lattice_vector_free(h);
        return false;
    }

    /* Compute A * sigma (mod q) */
    lattice_vector_t *ahs = lattice_vector_alloc(keypair->pk->n);
    if (!ahs) {
        lattice_vector_free(h);
        return false;
    }

    modular_lattice_mv_mult(keypair->pk->lattice, sig->sigma, ahs);

    /* Check A*sigma = h (mod q) */
    bool match = true;
    for (size_t i = 0; i < keypair->pk->n; i++) {
        if (ahs->coeffs[i] != h->coeffs[i]) {
            match = false;
            break;
        }
    }

    lattice_vector_free(ahs);
    lattice_vector_free(h);

    if (!match) return false;

    /* Check 0 < ||sigma|| <= beta */
    bool all_zero = true;
    for (size_t i = 0; i < sig->sigma->dim; i++) {
        if (sig->sigma->coeffs[i] != 0) { all_zero = false; break; }
    }
    if (all_zero) return false;

    double norm = lattice_vector_norm_l2(sig->sigma);
    if (keypair->beta > 0.0 && norm > keypair->beta) return false;

    return true;
}

void gpv_keypair_free(gpv_keypair_t *kp)
{
    if (!kp) return;
    if (kp->pk) {
        modular_lattice_free(kp->pk->lattice);
        free(kp->pk);
    }
    if (kp->sk) {
        lattice_basis_free(kp->sk->T);
        free(kp->sk);
    }
    memset(kp, 0, sizeof(gpv_keypair_t));
}

void gpv_signature_free(gpv_signature_t *sig)
{
    if (!sig) return;
    lattice_vector_free(sig->sigma);
    free(sig->message);
    memset(sig, 0, sizeof(gpv_signature_t));
}

/* ============================================================================
 * L2: Security Analysis ? EUF-CMA Security from SIS
 *
 * Theorem (GPV 2008):
 *   If SIS_{n,m,q,beta} is hard, then the GPV signature scheme is
 *   existentially unforgeable under chosen message attack (EUF-CMA)
 *   in the random oracle model.
 *
 * Proof sketch:
 *   - Simulator programs random oracle H(mu) = A * sigma where
 *     sigma is sampled from D_{Z^m, s}
 *   - Sign queries answered using trapdoor
 *   - Forgery (mu*, sigma*) gives A*(sigma - sigma*) = 0,
 *     yielding a SIS solution with norm <= 2*beta
 * ============================================================================
 */

double gpv_security_estimate(size_t n, size_t m, int64_t q, double beta)
{
    /* Estimate EUF-CMA security bits against known attacks.
     *
     * Primary attack: SIS on A (find short x with A*x = 0).
     * Secondary: direct forgery via lattice reduction on A.
     *
     * We estimate BKZ complexity needed to find a vector of
     * length beta in Lambda_q_perp(A).
     */

    sis_params_t p;
    p.n = n;
    p.m = m;
    p.q = q;
    p.beta = (int64_t)beta;
    p.beta_l2 = beta;

    return sis_estimate_security_bits(&p);
}

bool gpv_check_correctness(const gpv_keypair_t *kp)
{
    if (!kp || !kp->sk) return false;

    /* GPV correctness requires:
     *   s >= ||T_tilde|| * omega(sqrt(log m))
     *
     * where ||T_tilde|| is the max Gram-Schmidt norm of the trapdoor.
     * This ensures Gaussian sampling produces vectors with norm <= beta
     * with overwhelming probability.
     *
     * For our implementation, we check a simplified condition:
     *   s >= ||T_tilde|| * sqrt(log(m))
     */

    double max_gs = trapdoor_quality(kp->sk);
    double required = max_gs * sqrt(log((double)kp->pk->m));

    /* With omega factor of ~2 */
    return kp->s >= 2.0 * required;
}

/* ============================================================================
 * L7: Message Encoding ? Hash arbitrary messages to Z_q^n
 * ============================================================================
 */

int gpv_hash_message(const uint8_t *msg, size_t msg_len,
                     size_t n, int64_t q, lattice_vector_t *h)
{
    if (!msg || !h || h->dim != n) return -1;

    /* Hash the message to Z_q^n using the SIS hash function.
     *
     * For a proper random oracle model implementation, we would:
     *   1. Use a cryptographic hash (SHA-3, SHAKE) to get randomness
     *   2. Map randomness to Z_q^n via rejection sampling
     *
     * Here we use a simple deterministic mapping based on the
     * SIS hash for demonstration.
     */

    sis_hash_digest_t digest;
    memset(&digest, 0, sizeof(sis_hash_digest_t));

    /* Use SIS hash to produce output, then extract coefficients */
    if (sis_hash_direct(n, n * 4, q, msg, msg_len, &digest) != 0) {
        return -1;
    }

    /* Map digest bytes to coefficients in Z_q */
    for (size_t i = 0; i < n; i++) {
        int64_t coeff = 0;
        size_t byte_idx = (i * 4) % digest.len;
        for (int b = 0; b < 4 && (byte_idx + b) < digest.len; b++) {
            coeff |= ((int64_t)digest.data[byte_idx + b]) << (8 * b);
        }
        h->coeffs[i] = coeff % q;
        if (h->coeffs[i] < 0) h->coeffs[i] += q;
    }

    sis_hash_digest_free(&digest);
    return 0;
}

/* ============================================================================
 * L7: Signature Serialization
 * ============================================================================
 */

int gpv_signature_serialize(const gpv_signature_t *sig,
                             uint8_t *out, size_t *out_len)
{
    if (!sig || !out || !out_len) return -1;

    size_t needed = gpv_signature_serialized_size(sig);
    if (*out_len < needed) {
        *out_len = needed;
        return -1;
    }

    size_t pos = 0;

    /* Header: signature vector dimension */
    uint32_t dim = (uint32_t)sig->sigma->dim;
    memcpy(out + pos, &dim, sizeof(uint32_t)); pos += sizeof(uint32_t);

    /* Signature coefficients (as int64_t) */
    for (size_t i = 0; i < sig->sigma->dim; i++) {
        memcpy(out + pos, &sig->sigma->coeffs[i], sizeof(int64_t));
        pos += sizeof(int64_t);
    }

    /* Norms */
    memcpy(out + pos, &sig->norm_l2, sizeof(double)); pos += sizeof(double);
    memcpy(out + pos, &sig->norm_linf, sizeof(double)); pos += sizeof(double);

    /* Message length */
    uint32_t msglen = (uint32_t)sig->msg_len;
    memcpy(out + pos, &msglen, sizeof(uint32_t)); pos += sizeof(uint32_t);

    /* Message */
    memcpy(out + pos, sig->message, sig->msg_len); pos += sig->msg_len;

    *out_len = pos;
    return 0;
}

int gpv_signature_deserialize(const uint8_t *data, size_t data_len,
                               gpv_signature_t *sig)
{
    if (!data || !sig || data_len < sizeof(uint32_t)) return -1;

    size_t pos = 0;

    /* Header: dimension */
    uint32_t dim;
    memcpy(&dim, data + pos, sizeof(uint32_t)); pos += sizeof(uint32_t);

    if (pos + (size_t)dim * sizeof(int64_t) > data_len) return -1;

    sig->sigma = lattice_vector_alloc(dim);
    if (!sig->sigma) return -1;

    for (size_t i = 0; i < dim; i++) {
        memcpy(&sig->sigma->coeffs[i], data + pos, sizeof(int64_t));
        pos += sizeof(int64_t);
    }

    /* Norms */
    if (pos + 2 * sizeof(double) > data_len) {
        gpv_signature_free(sig);
        return -1;
    }
    memcpy(&sig->norm_l2, data + pos, sizeof(double)); pos += sizeof(double);
    memcpy(&sig->norm_linf, data + pos, sizeof(double)); pos += sizeof(double);

    /* Message length */
    if (pos + sizeof(uint32_t) > data_len) {
        gpv_signature_free(sig);
        return -1;
    }
    uint32_t msglen;
    memcpy(&msglen, data + pos, sizeof(uint32_t)); pos += sizeof(uint32_t);

    if (pos + msglen > data_len) {
        gpv_signature_free(sig);
        return -1;
    }

    sig->message = calloc(msglen, sizeof(uint8_t));
    if (!sig->message) {
        gpv_signature_free(sig);
        return -1;
    }
    memcpy(sig->message, data + pos, msglen);
    sig->msg_len = msglen;

    return 0;
}

size_t gpv_signature_serialized_size(const gpv_signature_t *sig)
{
    if (!sig || !sig->sigma) return 0;

    return sizeof(uint32_t)                          /* dimension */
           + sig->sigma->dim * sizeof(int64_t)        /* coefficients */
           + 2 * sizeof(double)                       /* norms */
           + sizeof(uint32_t)                         /* msg_len */
           + sig->msg_len;                            /* message */
}

/* ============================================================================
 * L9: NIST PQC Context ? Falcon and Dilithium
 *
 * Falcon (NIST PQC Round 3 finalist, selected for standardization):
 *   - Based on GPV framework over NTRU lattices
 *   - N = 512: signatures ~666 bytes, public key ~897 bytes
 *   - Security: 128-bit post-quantum (NIST Level 1)
 *   - Signing: fast Fourier sampling (Ducas-Prest 2016)
 *
 * CRYSTALS-Dilithium (NIST PQC winner, FIPS 204):
 *   - Based on Fiat-Shamir with aborts (Lyubashevsky 2009/2012)
 *   - Module-SIS/Module-LWE over polynomial rings
 *   - Security levels 2, 3, 5 (128, 192, 256-bit)
 *   - Larger signatures (~2420 bytes at Level 2) but simpler implementation
 *
 * Both schemes base their security on SIS/LWE variants, sharing
 * the same fundamental lattice assumptions as the GPV scheme
 * implemented here.
 *
 * NIST PQC Timeline:
 *   2016 - Call for proposals
 *   2022 - Round 3 finalists announced (CRYSTALS-Kyber, Dilithium, Falcon, SPHINCS+)
 *   2024 - FIPS 203 (ML-KEM), FIPS 204 (ML-DSA/Dilithium), FIPS 205 (SLH-DSA)
 * ============================================================================
 */
