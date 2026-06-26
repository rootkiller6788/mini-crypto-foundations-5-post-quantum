# Gap Report — NIST PQC Standardization

## Current Gaps

### L8: Advanced Topics (2 gaps)

1. **Full LWE Estimation (Priority: Low)**
   - Current: Simplified BKZ blocksize heuristic
   - Missing: Dual attack, primal attack, arora-ge estimation
   - Reason: Requires lattice reduction library (fpylll/fplll)
   - Workaround: Implemented Core-SVP model adequate for comparison

2. **Hybrid Transition Modeling (Priority: Medium)**
   - Current: Grover-only quantum model
   - Missing: Classical+quantum hybrid attack cost estimation
   - Reason: Active research area, models evolving

### L9: Research Frontiers (documentation only, allowed by SKILL.md)

1. **Post-SIKE Isogeny Landscape (Priority: Low)**
   - Status: SIKE broken, field in recovery
   - NIST call for new signatures may include isogeny proposals

2. **NIST Round 4 Ongoing Evaluation (Priority: Low)**
   - Status: McEliece, BIKE, HQC still under review
   - No FIPS standardization timeline announced

## No Critical Gaps

All L1-L7 requirements are met with Complete status.
L8-L9 meet the required Partial threshold for COMPLETE declaration.
