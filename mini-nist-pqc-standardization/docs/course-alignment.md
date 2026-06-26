# Course Alignment — NIST PQC Standardization

## Curriculum Mapping

| School | Course | Topics Covered |
|--------|--------|----------------|
| **MIT** | 6.845 Quantum Complexity | Grover's algorithm speedup model, quantum security levels, quantum query complexity for crypto analysis |
| **Stanford** | CS358 Circuit Complexity | Hardness assumptions as circuit complexity lower bound analogues |
| **Princeton** | COS 522 Computational Complexity | Cryptographic applications of complexity theory, OWF from lattice assumptions |
| **Princeton** | COS 551 Advanced Complexity | Applied post-quantum cryptography, NIST standardization process |
| **CMU** | 15-855 Graduate Complexity | Algorithmic efficiency analysis, BKZ cost modeling |
| **Berkeley** | CS278 Computational Complexity | Computational resource analysis, asymptotic security models |
| **Oxford** | Advanced Complexity Theory | Quantum attack models, provable security in quantum setting |
| **ETH** | 263-4650 Advanced Complexity | Lattice-based constructions, algebraic complexity for crypto |
| **Cambridge** | Part III Advanced Complexity | Post-quantum security models, hardness assumption analysis |

## Key Textbook References

| Textbook | Relevance |
|----------|-----------|
| Arora & Barak (2009) | Complexity foundations for cryptographic hardness |
| Goldreich (2008) | One-way functions, hardness amplification |
| Nielsen & Chuang (2010) | Quantum algorithms, Grover's algorithm |
| NIST IR 8413-upd1 (2023) | Primary source for PQC standardization status |
| FIPS 203/204/205 (2024) | Official NIST PQC standards |

## Topic Distribution

1. **Quantum Threat Model** (MIT 6.845, Oxford Advanced)
   - Grover's algorithm applied to symmetric crypto
   - Shor's algorithm threat to RSA/ECC
   - Quantum security = Classical security / 2

2. **Mathematical Hardness** (ETH 263-4650, Princeton COS 551)
   - Module-LWE, Module-SIS, NTRU
   - Syndrome decoding (Goppa, QC-MDPC, QC-LDPC)
   - Hash function security assumptions

3. **Standardization Process** (Princeton COS 551)
   - NIST PQC rounds 1-4 (2016-2024+)
   - Evaluation criteria: security, performance, implementation
   - FIPS 203/204/205 standardization

4. **Performance Analysis** (CMU 15-855, Berkeley CS278)
   - Multi-dimensional algorithm comparison
   - Use-case-driven algorithm selection
   - Communication and storage overhead models
