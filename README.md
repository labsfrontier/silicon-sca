![SILICON-SCA Emblem](assets/emblem.jpg)

# `silicon-sca`

**Author:** LIMITLESS (Barbu Mario-Mihael)

**Pure-Rust FIPS 140-3 / ISO 17825 / Common Criteria Hardware Cryptographic Side-Channel & Fault-Analysis Assurance Suite.**

`silicon-sca` is a zero-unsafe (`#![forbid(unsafe_code)]`), zero-external-crypto-crate hardware security assurance laboratory implementing **NIST FIPS-197 AES-128** (with invertible Round-10 key schedule, **1st-order Boolean masking**, and **Dual-Modular Redundant + Infective fault countermeasures**), **ISO/IEC 17825 Welch's t-test TVLA** with ASCII oscilloscope visualization, **Sliding-Window Pearson Cross-Correlation Jitter Resynchronization**, **Fast Walsh-Hadamard Transform (FWHT) 1st-order & 2nd-order Centered-Product Correlation Power Analysis (CPA)**, and **Piret–Quisquater Algebraic Differential Fault Analysis (DFA)** — executing a full 5-stage 128-bit key-recovery and countermeasure verification lab in **~68 ms** (`--release`).

---

## Architecture Pipeline

```text
  Synthetic CMOS / Real Oscilloscope Traces (.csv / SSCA .bin) + Ciphertext Fault Pairs
                                         |
                                         v
  +-----------------------------------------------------------------------------------+
  |  1. FIPS-197 AES-128 & Hardened Silicon Targets                  (src/aes.rs)     |
  |     - Verified encrypt/decrypt + invertible K10 -> K0 key schedule                |
  |     - Unprotected CMOS HW model (Box-Muller Gaussian noise + random clock jitter) |
  |     - 1st-Order Boolean Masking: fresh per-trace masks + remasked S'(x^m_in)      |
  |     - Fault-Injectable AES-128 + Dual-Modular Redundant Infective Countermeasure  |
  +-----------------------------------------------------------------------------------+
                                         |
                                         v
  +-----------------------------------------------------------------------------------+
  |  2. Trace Matrix I/O & Cross-Correlation Resynchronizer  (src/trace.rs, align.rs) |
  |     - Strict CSV & compact binary SSCA v1 import/export (finiteness & schema)     |
  |     - Sliding-window Pearson cross-correlation realigns jittered clock grids      |
  +-----------------------------------------------------------------------------------+
                     |                                       |
                     v                                       v
  +-----------------------------------------+  +--------------------------------------+
  | 3. ISO/IEC 17825 TVLA     (src/tvla.rs) |  | 4. FWHT 1st & 2nd-Order CPA (cpa.rs) |
  |    - Welford online mean/variance       |  |    - Exact O(256 log 256) FWHT XOR   |
  |    - Fixed-vs-Random Welch's t-test     |  |      convolution Pearson correlation |
  |    - |t| > 4.5 verdict + ASCII scope    |  |    - Centered-product bivariate CPA  |
  |                                         |  |    - PGE rank, GE bits, Mangard SNR  |
  +-----------------------------------------+  +--------------------------------------+
                                         |
                                         v
  +-----------------------------------------------------------------------------------+
  |  5. Piret-Quisquater Algebraic DFA & Redundancy Audit            (src/dfa.rs)     |
  |     - Infers faulted column from ShiftRows diagonal; solves InvSbox + GF(2^8)     |
  |       MixColumns ratio (2d, d, d, 3d): 2^32 -> ~1,000 -> 1 per diagonal           |
  |     - Reconstructs K10 -> invert_round10_key -> verified 128-bit master key K0    |
  |     - Audits Dual-Redundant AES-128 constant-time detection (0 ciphertexts leaked)|
  +-----------------------------------------------------------------------------------+
```

---

## Mathematical Foundations

### 1. Non-Specific Fixed-vs-Random TVLA (ISO/IEC 17825 / NIST)

For interleaved power trace sets $A$ (fixed plaintext, size $N_A$) and $B$ (uniform random plaintexts, size $N_B$), `src/tvla.rs` computes Welford numerically stable column means $\mu_A, \mu_B$ and unbiased sample variances $s_A^2, s_B^2$ to evaluate Welch's $t$-statistic at every clock cycle $j$:

$$t_j = \frac{\mu_{A,j} - \mu_{B,j}}{\sqrt{\dfrac{s_{A,j}^2}{N_A} + \dfrac{s_{B,j}^2}{N_B}}}$$

Any cycle satisfying $|t_j| > 4.5$ indicates statistically significant 1st-order side-channel leakage at $>99.999\%$ confidence (`FAIL`). Under 1st-order Boolean masking with fresh uniform per-trace masks $(m_{\text{in}}, m_{\text{out}})$ and dynamically re-masked S-box $S'(x \oplus m_{\text{in}}) = S(x) \oplus m_{\text{out}}$, every intermediate wire is statistically independent of the secret key in 1st order, yielding $|t_j| < 4.5$ everywhere (`PASS`).

### 2. FWHT-Accelerated 1st-Order & 2nd-Order Centered-Product CPA

Let $h_{b,k}[n] = \text{HW}(S(p_n[b] \oplus k)) - 4$ be the centered Hamming-Weight leakage prediction for key byte $b \in \{0..15\}$ and hypothesis $k \in \{0..255\}$. Grouping mean-centered trace features $\tilde{c}[n]$ into 256 plaintext-byte buckets $B[v] = \sum_{n:\,p_n[b]=v} \tilde{c}[n]$ reduces the exact Pearson numerator across all 256 key hypotheses simultaneously to a single 256-point **XOR convolution** via the **Fast Walsh-Hadamard Transform** ($H_{256}$):

$$\sum_{n=0}^{N-1} h_{b,k}[n]\,\tilde{c}[n] = \sum_{v=0}^{255} f(v \oplus k)\,B[v] = \frac{1}{256}\,H_{256}\Big(H_{256}(f) \odot H_{256}(B)\Big)[k]$$

This is **bit-for-bit exact** (verified to $<10^{-12}$ against naive brute-force Pearson correlation) while accelerating bivariate 2nd-order CPA by orders of magnitude.

For **2nd-order CPA** against 1st-order Boolean masking, combining a mask cycle $L_{t_1} = \text{HW}(m) + \varepsilon_1$ and a masked S-box cycle $L_{t_2} = \text{HW}(y \oplus m) + \varepsilon_2$ (where $y = S(p_b \oplus k_b)$) via the centered product yields the exact conditional expectation:

$$\mathbb{E}\big[(\text{HW}(m) - 4)(\text{HW}(y \oplus m) - 4) \mid y\big] = 2 - \frac{1}{2}\,\text{HW}(y)$$

with theoretical peak correlation $|\rho(\sigma)| = \frac{1}{(2 + \sigma^2)\sqrt{2}}$ ($\approx 0.307$ at $\sigma = 0.55$, observed `0.3023` across 16/16 recovered key bytes). Key recovery quality is reported via Mangard SNR ($\text{SNR} = r^2 / (1 - r^2)$), per-byte Partial Guessing Entropy (PGE) rank, and remaining Guessing Entropy $\text{GE} = \sum_{i=0}^{15} \log_2(\text{rank}_i + 1)$ bits.

### 3. Piret–Quisquater Algebraic Penultimate-Round DFA

A single-byte XOR fault $\delta \neq 0$ injected into column $c \in \{0..3\}$ right before the penultimate `MixColumns` (0-indexed Round 8 / FIPS-197 Round 9) diffuses into one of four cyclic permutations of $(2\delta, \delta, \delta, 3\delta)$ in $GF(2^8)$, which Round-10 `ShiftRows` maps onto exactly four ciphertext positions $D_c$ (e.g., $D_0 = [0, 13, 10, 7]$). Propagating $(C, C^*)$ backwards through `InvSubBytes`:

$$\big[S^{-1}(C_i \oplus K_{10,i}) \oplus S^{-1}(C^*_i \oplus K_{10,i})\big]_{i \in D_c} \in \text{Rot}\big\{(2\delta, \delta, \delta, 3\delta) : \delta \in GF(2^8)^\times\big\}$$

A single fault shrinks the $2^{32}$ key space of diagonal $c$ to $\sim 1{,}000$ algebraic candidates; intersecting just **2 faults per column** (8 faults total) uniquely isolates every diagonal to `1` tuple, reconstructs $K_{10}$, and applies the bijective reverse key schedule `invert_round10_key(K10)` to recover the exact 128-bit master key $K_0$ in **~0.5 ms**.

---

## Live 5-Stage Assurance Lab Output

Captured verbatim from `cargo run --release -- demo --seed 2026`:

```text
==============================================================================
  SILICON-SCA :: FIPS 140-3 / ISO 17825 Hardware Cryptographic Assurance Lab
  Author: LIMITLESS (Barbu Mario-Mihael) | Seed: 2026 | Key: 2b7e151628aed2a6abf7158809cf4f3c
==============================================================================

[STAGE 1] ISO/IEC 17825 TVLA — Non-Specific Fixed-vs-Random Welch's t-Test
  Target A: Unprotected AES-128 (N=400 fixed + 400 random, sigma=1.5)
    Peak |t| = 24.14 @ cycle s27 | Leaking cycles = 13 | Verdict: FAIL (LEAKAGE DETECTED)
 25.4 |                                                        
 22.0 |                           #                            
 18.6 |                           #                            
 15.2 |                        #  #       # #                  
 11.8 |                        #  #       # #                  
  8.5 |                        ## # #   # ###                  
  5.1 |------------------------######--##-###-----#------------ <-- |t| = 4.5 threshold
  1.7 |   |   ||             | ######  ## ### |  |# |#         
  0.0 +--------------------------------------------------------
       0                                                     55

  Target B: 1st-Order Boolean-Masked AES-128 (N=400 fixed + 400 random, sigma=0.55)
    Peak |t| = 2.99 @ cycle s56 | Leaking cycles = 0 | Verdict: PASS (NO 1ST-ORDER LEAKAGE)
  6.0 |                                                                
  4.9 |---------------------------------------------------------------- <-- |t| = 4.5 threshold
  3.8 |                                                                
  2.7 |                                                        |       
  1.6 |              |    |    |        |                ||    ||    | 
  0.5 | ||| ||   || ||   || | ||| ||| | | |||||   |  ||  || |  ||  | ||
  0.0 +----------------------------------------------------------------
       0                                                             63

[STAGE 2] 1st-Order Correlation Power Analysis (Unprotected AES-128, N=300, sigma=1.5)
  Target Key   : 2b7e151628aed2a6abf7158809cf4f3c
  Recovered Key: 2b7e151628aed2a6abf7158809cf4f3c (16/16 bytes | 128/128 BITS EXACT MATCH | GE = 0.00 bits)
  Byte | Target | Recov | Peak |r| | 2nd |r| | Peak Cycle |    SNR | PGE Rank
  -----+--------+-------+----------+---------+------------+--------+---------
    0  |  0x2b  |  0x2b |  0.7071  |  0.2183 |    s22     |   1.00 |     0
    1  |  0x7e  |  0x7e |  0.6355  |  0.2845 |    s23     |   0.68 |     0
    2  |  0x15  |  0x15 |  0.6899  |  0.2229 |    s24     |   0.91 |     0
    3  |  0x16  |  0x16 |  0.6770  |  0.2351 |    s25     |   0.85 |     0
    4  |  0x28  |  0x28 |  0.6814  |  0.2403 |    s26     |   0.87 |     0
    5  |  0xae  |  0xae |  0.7644  |  0.2671 |    s27     |   1.41 |     0
    6  |  0xd2  |  0xd2 |  0.6777  |  0.2499 |    s28     |   0.85 |     0
    7  |  0xa6  |  0xa6 |  0.6558  |  0.2752 |    s29     |   0.75 |     0
    8  |  0xab  |  0xab |  0.6942  |  0.2647 |    s30     |   0.93 |     0
    9  |  0xf7  |  0xf7 |  0.6859  |  0.2339 |    s31     |   0.89 |     0
   10  |  0x15  |  0x15 |  0.6272  |  0.2467 |    s32     |   0.65 |     0
   11  |  0x88  |  0x88 |  0.7037  |  0.2468 |    s33     |   0.98 |     0
   12  |  0x09  |  0x09 |  0.6900  |  0.2793 |    s34     |   0.91 |     0
   13  |  0xcf  |  0xcf |  0.6631  |  0.2344 |    s35     |   0.78 |     0
   14  |  0x4f  |  0x4f |  0.6718  |  0.2312 |    s36     |   0.82 |     0
   15  |  0x3c  |  0x3c |  0.7032  |  0.2486 |    s37     |   0.98 |     0

[STAGE 3] Jitter Resynchronization & Boolean Masking Higher-Order Audit
  3A. Clock-Jittered Unprotected AES-128 (N=300, jitter=+/-4 cycles, sigma=1.5)
      Before Alignment : 0/16 bytes recovered | mean |r| = 0.2333 | GE = 86.23 bits
      Cross-Corr Sync  : mean corr = 0.9669 | exact shift lock = 100.0%
      After Alignment  : 16/16 bytes recovered (2b7e151628aed2a6abf7158809cf4f3c) | mean |r| = 0.6955 | GE = 0.00 bits
  3B. 1st-Order Boolean-Masked AES-128 (N=1000, sigma=0.55)
      1st-Order CPA    : 0/16 bytes | mean |r| = 0.1300 | GE = 105.63 bits (MASK HOLDS)
      2nd-Order CPA    : 16/16 bytes (2b7e151628aed2a6abf7158809cf4f3c) | mean |r| = 0.3023 | pairs = 256 | GE = 0.00b

[STAGE 4] Piret-Quisquater Algebraic DFA & Dual-Redundancy Verification
  4A. Unprotected AES-128 (8 penultimate-round single-byte faults):
      Col 0 (bytes [0, 13, 10, 7]): 2^32 -> 1248 (1st) ->  1 (2 faults) | K10=d0630c89
      Col 1 (bytes [4, 1, 14, 11]): 2^32 -> 1008 (1st) ->  1 (2 faults) | K10=c9140cc8
      Col 2 (bytes [8, 5, 2, 15]): 2^32 ->  992 (1st) ->  1 (2 faults) | K10=e1eef9a6
      Col 3 (bytes [12, 9, 6, 3]): 2^32 ->  992 (1st) ->  1 (2 faults) | K10=b63f25a8
      Reconstructed K10 : d014f9a8c9ee2589e13f0cc8b6630ca6
      Inverted Master K0: 2b7e151628aed2a6abf7158809cf4f3c (verified=true | exact_match=true | elapsed=495 us)
  4B. Dual-Modular Redundant + Infective AES-128 (8 faults injected):
      Faults Detected: 8/8 | Faulted Ciphertexts Leaked: 0 | Status: DFA BLOCKED

[STAGE 5] FIPS 140-3 / ISO 17825 Hardware Cryptographic Assurance Verdict Table
  +----------------------------+---------------------------+------------------------+---------+
  | Target Implementation      | Assurance Test            | Observed Metric        | Verdict |
  +----------------------------+---------------------------+------------------------+---------+
  | Unprotected AES-128        | TVLA Welch's t-Test       | peak |t| = 24.14       | FAIL    |
  | 1st-Order Boolean Masked   | TVLA Welch's t-Test       | peak |t| = 2.99        | PASS    |
  | Unprotected AES-128        | 1st-Order CPA             | 16/16 bytes (GE 0.0b)  | FAIL    |
  | Jitter-Only AES-128        | Cross-Corr Sync + CPA     | 0/16 -> 16/16 bytes    | FAIL    |
  | 1st-Order Boolean Masked   | 1st-Order CPA             | 0/16 bytes (GE 105.6b) | PASS    |
  | 1st-Order Boolean Masked   | 2nd-Order Centered CPA    | 16/16 bytes (GE 0.0b)  | FAIL    |
  | Unprotected AES-128        | Piret-Quisquater DFA      | 8 faults -> 495 us     | FAIL    |
  | Dual-Redundant AES-128     | Piret-Quisquater DFA      | 8/8 caught, 0 leaked   | BLOCKED |
  +----------------------------+---------------------------+------------------------+---------+
  Total lab runtime: 68 ms
```

---

## CLI Usage

```bash
# Run the complete 5-stage live assurance lab (human-readable or JSON)
cargo run --release -- demo --seed 2026
cargo run --release -- demo --seed 2026 --json

# Run ISO/IEC 17825 Fixed-vs-Random Welch's t-test TVLA on an oscilloscope CSV trace matrix
cargo run --release -- tvla traces.csv --threshold 4.5
cargo run --release -- tvla traces.csv --threshold 4.5 --json

# Run 1st-order CPA (with optional cross-correlation jitter alignment) or blind 2nd-order CPA
cargo run --release -- cpa traces.csv --order 1 --align --max-shift 8
cargo run --release -- cpa masked_traces.csv --order 2 --json

# Run Piret-Quisquater algebraic penultimate-round AES-128 DFA on captured ciphertext faults
cargo run --release -- dfa \
  --good 3925841d02dc09fbdc118597196a0b32 \
  --faults <hex1>,<hex2>,<hex3>,<hex4>,<hex5>,<hex6>,<hex7>,<hex8> \
  --plaintext 3243f6a8885a308d313198a2e0370734 \
  --json
```

### CSV Trace Schema

`silicon-sca` ingests real or simulated oscilloscope trace matrices in plain CSV format:

```csv
plaintext,ciphertext,group,s0,s1,s2,...
3243f6a8885a308d313198a2e0370734,3925841d02dc09fbdc118597196a0b32,fixed,10.120400,9.842100,...
```

The `group` column (`fixed`/`random` or `1`/`0`) is optional; if omitted during `tvla`, `silicon-sca` automatically partitions the most frequent fixed plaintext against the random plaintext class. Compact binary `SSCA` v1 trace serialization (`TraceSet::to_bytes` / `TraceSet::from_bytes`) is also provided for high-throughput datasets.

---

## Engineering & Verification Standards

- **100% Safe Rust:** `#![forbid(unsafe_code)]` enforced in both library and binary crates and via `[lints.rust]`.
- **Zero-Panic Policy:** `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented` denied in `[lints.clippy]` across `src/` and `tests/`.
- **Zero External Crypto/Math Crates:** AES-128, $GF(2^8)$ arithmetic, Box-Muller Gaussian sampling, Welford online variance, sliding-window cross-correlation, 256-point FWHT, and Piret–Quisquater algebraic solving are implemented from scratch in pure Rust.
- **29 Automated Tests (28 Integration + 1 Doc Test):** Covers official NIST FIPS-197 Appendix B & C.1 vectors, algebraic S-box bijection, Round-10 key schedule inversion, 64-trial Boolean-masked functional equivalence, exact Welch's $t$-statistic verification, TVLA Unprotected-FAIL vs Masked-PASS, ASCII waveform bounds, exact integer jitter-shift recovery, FWHT vs naive Pearson equivalence ($<10^{-12}$), 1st-order & 2nd-order (windowed + blind auto-PoI) 128-bit key recovery, Piret–Quisquater DFA (both penultimate fault boundaries + corrupt ciphertext rejection), Dual-Redundancy fault blocking, CSV/binary roundtrip & rejection, and live CLI binary smoke tests.

```bash
RUSTFLAGS="-D warnings" cargo test --all-targets
RUSTFLAGS="-D warnings" cargo test --doc
```

---

## License

**Proprietary Source-Available License — Strict Security & Evaluation Only (All Rights Reserved).** Copyright (c) 2026 **LIMITLESS (Barbu Mario-Mihael)**. Strictly for authorized technical/security evaluation; modification, redistribution, commercial use, or resale without prior explicit written consent of the author is prohibited. See [LICENSE](LICENSE).