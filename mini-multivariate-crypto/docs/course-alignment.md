# Course Alignment — mini-multivariate-crypto

## MIT 6.875 (Cryptography)
- **§13.1**: MQ problem and NP-completeness → `mq_problem.h`, `src/mq_problem.c`
- **§13.2**: Polynomial maps and composition → `multivariate_poly.h`, `src/multivariate_poly.c`
- **§13.3**: HFE construction → `hfe.h`, `src/hfe.c`
- **§13.4**: UOV and Rainbow → `oil_vinegar.h`, `rainbow.h`
- **§13.5**: Gröbner basis attacks → `xl_grobner.h`, `src/xl_grobner.c`

## Stanford CS355 (Advanced Cryptography)
- **§12.1**: Finite fields for crypto → `include/gf256.h`, `src/gf256.c`
- **§12.2**: MQ trapdoor paradigm → `multivariate_poly.h`
- **§12.3**: HFE and variants → `hfe.h`
- **§12.4**: UOV/MAYO → `oil_vinegar.h`

## Berkeley CS276 (Cryptography)
- MQ problem hardness → `mq_problem.h`
- Trapdoor constructions → `oil_vinegar.h`, `hfe.h`
- Post-quantum security → all modules

## Princeton COS 522 (Computational Complexity)
- **§10.1**: MQ NP-completeness → `src/mq_problem.c:mq_from_3sat()`
- **§10.2**: HFE and QUARTZ → `hfe.h`
- **§10.3**: Algebraic attacks → `xl_grobner.h`

## CMU 15-855 (Graduate Complexity Theory)
- MQ as canonical NP-complete problem → `mq_problem.h`
- Complexity of MQ solving → `src/mq_problem.c:complexity_estimates()`

## ETH 263-4650 (Advanced Complexity Theory)
- Gröbner bases and F4/F5 → `src/xl_grobner.c`
- Degree of regularity → `xl_grobner.h`
- Macaulay matrices → `include/xl_grobner.h`

## Cambridge Part II (Complexity Theory)
- Polynomial ideals → `xl_grobner.h`
- Algebraic cryptanalysis → `src/xl_grobner.c`

## Oxford Advanced Complexity Theory
- Quantum attacks on MQ → documented in `docs/knowledge-graph.md §L9`
- Multivariate trapdoor analysis → `rainbow.h`, `oil_vinegar.h`

## Caltech CS 154 (Limits of Computation)
- NP-completeness over finite fields → `mq_problem.h`
- Reduction techniques → `src/mq_problem.c:mq_from_3sat()`
