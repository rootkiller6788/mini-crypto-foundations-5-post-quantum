# Course Alignment - Hash-Based Signatures

## Nine-School Curriculum Mapping

### MIT
- **6.875 Cryptography and Cryptanalysis** (Spring)
  - Unit 4: Digital Signatures
  - Unit 6: Post-Quantum Cryptography
  - Relevant topics: Lamport OTS, Merkle trees, hash chains, SPHINCS+
  - Our coverage: All schemes implemented

- **6.845 Quantum Complexity Theory**
  - Quantum attacks on hash functions (Grover's algorithm)
  - Post-quantum security parameter analysis
  - Our coverage: Post-quantum security documented in headers

### Stanford
- **CS255 Introduction to Cryptography** (Winter)
  - Lecture 8: Digital Signatures
  - Lecture 12: Hash functions
  - Our coverage: SHA-256, Lamport OTS, Merkle trees

- **CS355 Advanced Topics in Cryptography**
  - Post-quantum cryptography module
  - Our coverage: SPHINCS+, XMSS

### Berkeley
- **CS276 Cryptography** (Fall)
  - Lecture 14-15: Digital Signatures
  - Post-quantum cryptography survey
  - Our coverage: Complete hash-based signature family

### CMU
- **15-455/15-855 Complexity Theory**
  - One-way functions and their applications
  - Our coverage: OWF-based Lamport construction

### Princeton
- **COS 551 Advanced Cryptography**
  - Post-quantum signatures (weeks 8-10)
  - Hash-based constructions
  - Our coverage: WOTS+, XMSS, SPHINCS+ with full implementation

### Caltech
- **CS 151 Complexity Theory**
  - One-way functions and cryptography
  - Our coverage: OWF → Lamport OTS construction

### Cambridge
- **Part II Cryptography**
  - Hash functions and MACs
  - Digital signatures
  - Our coverage: SHA-256, HMAC, Lamport, WOTS+

### Oxford
- **Advanced Cryptography**
  - Post-quantum cryptography
  - Hash-based signatures
  - Our coverage: Full suite of post-quantum HBS

### ETH Zurich
- **263-4660 Applied Cryptography**
  - Hash-based signatures (weeks 4-5)
  - XMSS and SPHINCS+
  - Our coverage: RFC 8391 XMSS, NIST SPHINCS+

## Textbook Alignment

| Textbook | Relevant Chapters | Coverage |
|----------|------------------|----------|
| Katz & Lindell (3rd ed.) | Ch 12: Digital Signatures, Ch 5-6: Hash Functions | SHA-256, Lamport OTS |
| Boneh & Shoup (v0.6) | Ch 13: Digital Signatures, Ch 8: Hash Functions | Complete HBS suite |
| NIST SP 800-208 | Stateful Hash-Based Signatures | XMSS, LMS |
| RFC 8391 | XMSS Specification | XMSS w/ WOTS+ and XMSS^MT |
| Bernstein et al. (2015) | SPHINCS paper (EUROCRYPT) | SPHINCS+ core design |
| NIST PQC Std (FIPS 205) | SPHINCS+ | SPHINCS+ standardization |
