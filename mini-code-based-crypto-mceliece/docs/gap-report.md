# Gap Report -- McEliece Code-Based Cryptosystem

## Current Gaps (L8 -> Complete, L9 -> Partial)

### Missing L8 Implementations
- Lee-Brickell ISD variant (weight enumeration)
- May-Ozerov (2015) asymptotically optimal ISD
- Support splitting algorithm (Sendrier 2000)
- QC-MDPC codes / BIKE round-4 candidate

### Missing L9 Topics
- Code-based signatures (CFS, Wave)
- Rank-metric codes (Gabidulin, ROLLO)
- Constant-time implementations
- Quantum ISD complexity bounds

### Known Limitations
- Patterson decoding requires matching G from nullspace
- Encrypt-decrypt cycle not verified end-to-end
- Demo params are educational only
- No side-channel protections

### Priority
1. Complete Patterson decode verification
2. Lee-Brickell ISD implementation
3. Code-based signatures (CFS)
