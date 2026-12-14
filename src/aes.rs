use std::f64::consts::TAU;

use rand_chacha::ChaCha20Rng;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::ScaError;

/// Length (in clock cycles) of a simulated unprotected AES-128 power trace.
pub const UNPROTECTED_TRACE_LEN: usize = 56;
/// Start cycle of the deterministic hardware trigger/init preamble in unprotected traces.
pub const UNPROTECTED_PREAMBLE_START: usize = 10;
/// Length of the deterministic hardware trigger/init preamble.
pub const UNPROTECTED_PREAMBLE_LEN: usize = 10;
/// Start cycle of the 16 Round-1 `SubBytes` leakage points in unprotected traces.
pub const UNPROTECTED_SBOX_START: usize = 22;

/// Length (in clock cycles) of a simulated 1st-order Boolean-masked AES-128 power trace.
pub const MASKED_TRACE_LEN: usize = 64;
/// Start cycle of the 16 mask load cycles (`HW(m_out[b])`) in Boolean-masked traces.
pub const MASKED_MASK_START: usize = 16;
/// Start cycle of the 16 masked Round-1 `SubBytes` cycles (`HW(S(p ^ k) ^ m_out)`).
pub const MASKED_SBOX_START: usize = 32;

const BASE_POWER: f64 = 10.0;

/// Barker-like 10-cycle hardware trigger preamble with sharp lag-0 autocorrelation peak.
const PREAMBLE_PATTERN: [f64; UNPROTECTED_PREAMBLE_LEN] =
    [18.0, 18.0, 18.0, 2.0, 2.0, 18.0, 2.0, 18.0, 2.0, 2.0];

/// Standard NIST FIPS-197 AES forward S-box.
#[rustfmt::skip]
pub const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Standard NIST FIPS-197 AES inverse S-box.
#[rustfmt::skip]
pub const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// AES-128 round constants (1-indexed: `RCON[1..=10]`).
const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Noise and clock-jitter parameters for synthetic CMOS power trace acquisition.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TraceNoiseConfig {
    /// Standard deviation of additive Gaussian electronic noise (`N(0, sigma^2)`).
    pub sigma: f64,
    /// Maximum uniform integer clock-jitter shift in `[-max_jitter, +max_jitter]`.
    pub max_jitter: usize,
}

impl TraceNoiseConfig {
    /// Creates a noise configuration with Gaussian noise `sigma` and zero clock jitter.
    pub fn with_sigma(sigma: f64) -> Self {
        Self {
            sigma,
            max_jitter: 0,
        }
    }

    /// Creates a noise configuration with both Gaussian noise and random clock jitter.
    pub fn with_jitter(sigma: f64, max_jitter: usize) -> Self {
        Self { sigma, max_jitter }
    }
}

/// Injection stage for penultimate-round AES-128 differential fault simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultStage {
    /// Injects right before the penultimate `MixColumns` (0-indexed Round 8 / FIPS-197 Round 9).
    BeforePenultimateMixColumns,
    /// Injects at the end of FIPS-197 Round 8 (before Round 9 `SubBytes`/`ShiftRows`/`MixColumns`).
    BeforePenultimateSubBytes,
}

/// Single-byte fault specification for Piret-Quisquater AES-128 DFA simulation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct FaultSpec {
    /// Target state column (`0..4`).
    pub column: usize,
    /// Target state row (`0..4`).
    pub row: usize,
    /// Nonzero XOR fault perturbation applied to the target byte.
    pub xor_mask: u8,
    /// Exact round boundary at which the fault is injected.
    pub stage: FaultStage,
}

impl FaultSpec {
    /// Creates a validated single-byte fault right before the penultimate `MixColumns`.
    pub fn new(column: usize, row: usize, xor_mask: u8) -> Result<Self, ScaError> {
        Self::with_stage(column, row, xor_mask, FaultStage::BeforePenultimateMixColumns)
    }

    /// Creates a validated single-byte fault at the requested penultimate-round stage.
    pub fn with_stage(
        column: usize,
        row: usize,
        xor_mask: u8,
        stage: FaultStage,
    ) -> Result<Self, ScaError> {
        if column >= 4 || row >= 4 {
            return Err(ScaError::InvalidFaultSpec(format!(
                "state coordinates ({column}, {row}) out of bounds (expected 0..4)"
            )));
        }
        if xor_mask == 0 {
            return Err(ScaError::InvalidFaultSpec("fault XOR mask must be nonzero".to_string()));
        }
        Ok(Self {
            column,
            row,
            xor_mask,
            stage,
        })
    }
}

/// Multiplication by `x` (`0x02`) in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`.
#[inline]
pub const fn xtime(b: u8) -> u8 {
    let mask = ((b >> 7) & 1).wrapping_neg();
    (b << 1) ^ (mask & 0x1b)
}

/// Branchless multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`.
#[inline]
pub const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = (b & 1).wrapping_neg();
        acc ^= a & mask;
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    acc
}

/// Hamming weight (number of set bits) of a byte.
#[inline]
pub const fn hamming_weight(byte: u8) -> u8 {
    byte.count_ones() as u8
}

/// Hamming distance (number of differing bits) between two bytes.
#[inline]
pub const fn hamming_distance(a: u8, b: u8) -> u8 {
    (a ^ b).count_ones() as u8
}

/// Draws a standard-normal Gaussian sample `N(0, sigma^2)` via Box-Muller on `ChaCha20Rng`.
pub fn sample_gaussian(rng: &mut ChaCha20Rng, sigma: f64) -> f64 {
    if sigma <= 0.0 {
        return 0.0;
    }
    let scale = 1.0 / ((1u64 << 53) as f64);
    let u1 = ((rng.next_u64() >> 11) as f64 + 0.5) * scale;
    let u2 = ((rng.next_u64() >> 11) as f64) * scale;
    let radius = (-2.0 * u1.ln()).sqrt();
    sigma * radius * (TAU * u2).cos()
}

/// Expands a 128-bit AES master key into 11 round keys (`K0..=K10`) per FIPS-197 Section 5.2.
pub fn expand_key_128(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rkeys = [[0u8; 16]; 11];
    rkeys[0] = *key;

    for r in 1..=10 {
        let prev = rkeys[r - 1];
        let mut next = [0u8; 16];

        // Word 0: W[4r] = W[4r-4] ^ SubWord(RotWord(W[4r-1])) ^ Rcon[r]
        next[0] = prev[0] ^ SBOX[usize::from(prev[13])] ^ RCON[r];
        next[1] = prev[1] ^ SBOX[usize::from(prev[14])];
        next[2] = prev[2] ^ SBOX[usize::from(prev[15])];
        next[3] = prev[3] ^ SBOX[usize::from(prev[12])];

        // Words 1..3: W[4r + j] = W[4r - 4 + j] ^ W[4r + j - 1]
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }

        rkeys[r] = next;
    }

    rkeys
}

/// Inverts the AES-128 key schedule from Round-10 subkey `K10` back to the 128-bit master key `K0`.
pub fn invert_round10_key(k10: &[u8; 16]) -> [u8; 16] {
    let mut cur = *k10;

    for r in (1..=10).rev() {
        let mut prev = [0u8; 16];

        // Recover words 3, 2, 1 directly from adjacent XORs in `cur`.
        for i in (4..16).rev() {
            prev[i] = cur[i] ^ cur[i - 4];
        }

        // Recover word 0 using the already-recovered word 3 (`prev[12..16]`).
        prev[0] = cur[0] ^ SBOX[usize::from(prev[13])] ^ RCON[r];
        prev[1] = cur[1] ^ SBOX[usize::from(prev[14])];
        prev[2] = cur[2] ^ SBOX[usize::from(prev[15])];
        prev[3] = cur[3] ^ SBOX[usize::from(prev[12])];

        cur = prev;
    }

    cur
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for (s, k) in state.iter_mut().zip(rk.iter()) {
        *s ^= *k;
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SBOX[usize::from(*byte)];
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INV_SBOX[usize::from(*byte)];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let s = *state;
    // Row 0 unchanged: 0, 4, 8, 12
    // Row 1 shift left 1
    state[1] = s[5];
    state[5] = s[9];
    state[9] = s[13];
    state[13] = s[1];
    // Row 2 shift left 2
    state[2] = s[10];
    state[6] = s[14];
    state[10] = s[2];
    state[14] = s[6];
    // Row 3 shift left 3
    state[3] = s[15];
    state[7] = s[3];
    state[11] = s[7];
    state[15] = s[11];
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let s = *state;
    // Row 1 shift right 1
    state[1] = s[13];
    state[5] = s[1];
    state[9] = s[5];
    state[13] = s[9];
    // Row 2 shift right 2
    state[2] = s[10];
    state[6] = s[14];
    state[10] = s[2];
    state[14] = s[6];
    // Row 3 shift right 3
    state[3] = s[7];
    state[7] = s[11];
    state[11] = s[15];
    state[15] = s[3];
}

fn mix_columns(state: &mut [u8; 16]) {
    for col in state.chunks_exact_mut(4) {
        let a0 = col[0];
        let a1 = col[1];
        let a2 = col[2];
        let a3 = col[3];

        let t0 = xtime(a0);
        let t1 = xtime(a1);
        let t2 = xtime(a2);
        let t3 = xtime(a3);

        col[0] = t0 ^ (t1 ^ a1) ^ a2 ^ a3;
        col[1] = a0 ^ t1 ^ (t2 ^ a2) ^ a3;
        col[2] = a0 ^ a1 ^ t2 ^ (t3 ^ a3);
        col[3] = (t0 ^ a0) ^ a1 ^ a2 ^ t3;
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for col in state.chunks_exact_mut(4) {
        let a0 = col[0];
        let a1 = col[1];
        let a2 = col[2];
        let a3 = col[3];

        col[0] = gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09);
        col[1] = gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d);
        col[2] = gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b);
        col[3] = gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e);
    }
}

/// Standard FIPS-197 AES-128 block encryption.
pub fn encrypt_block(key: &[u8; 16], plaintext: &[u8; 16]) -> [u8; 16] {
    let rkeys = expand_key_128(key);
    let mut state = *plaintext;
    add_round_key(&mut state, &rkeys[0]);

    for rk in rkeys.iter().take(10).skip(1) {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
    }

    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &rkeys[10]);
    state
}

/// Standard FIPS-197 AES-128 block decryption.
pub fn decrypt_block(key: &[u8; 16], ciphertext: &[u8; 16]) -> [u8; 16] {
    let rkeys = expand_key_128(key);
    let mut state = *ciphertext;
    add_round_key(&mut state, &rkeys[10]);

    for rk in rkeys.iter().skip(1).take(9).rev() {
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, rk);
        inv_mix_columns(&mut state);
    }

    inv_shift_rows(&mut state);
    inv_sub_bytes(&mut state);
    add_round_key(&mut state, &rkeys[0]);
    state
}

/// Encrypts with an injected single-byte fault in the penultimate AES-128 round.
pub fn encrypt_with_fault(
    key: &[u8; 16],
    plaintext: &[u8; 16],
    fault: FaultSpec,
) -> Result<[u8; 16], ScaError> {
    if fault.column >= 4 || fault.row >= 4 {
        return Err(ScaError::InvalidFaultSpec(format!(
            "state coordinates ({}, {}) out of bounds",
            fault.column, fault.row
        )));
    }
    if fault.xor_mask == 0 {
        return Err(ScaError::InvalidFaultSpec("fault XOR mask must be nonzero".to_string()));
    }

    let rkeys = expand_key_128(key);
    let mut state = *plaintext;
    let fault_idx = fault.column * 4 + fault.row;
    add_round_key(&mut state, &rkeys[0]);

    for (round_idx, rk) in rkeys.iter().enumerate().take(10).skip(1) {
        if round_idx == 9 && fault.stage == FaultStage::BeforePenultimateSubBytes {
            state[fault_idx] ^= fault.xor_mask;
        }
        sub_bytes(&mut state);
        shift_rows(&mut state);
        if round_idx == 9 && fault.stage == FaultStage::BeforePenultimateMixColumns {
            state[fault_idx] ^= fault.xor_mask;
        }
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
    }

    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &rkeys[10]);
    Ok(state)
}

/// Dual-Modular Redundant + Infective Countermeasure AES-128 encryption.
///
/// Computes a primary encryption (optionally subjected to `fault`) and an independent
/// redundant shadow execution, compares both final ciphertexts in constant time, and
/// suppresses output with `ScaError::FaultDetected` on any single-bit divergence.
pub fn encrypt_dual_redundant(
    key: &[u8; 16],
    plaintext: &[u8; 16],
    fault: Option<FaultSpec>,
) -> Result<[u8; 16], ScaError> {
    let mut primary = match fault {
        Some(spec) => encrypt_with_fault(key, plaintext, spec)?,
        None => encrypt_block(key, plaintext),
    };
    let shadow = encrypt_block(key, plaintext);

    // Constant-time comparison across all 16 ciphertext bytes.
    let mut diff_or = 0u8;
    let mut divergent_bytes = 0usize;
    for (&p, &s) in primary.iter().zip(shadow.iter()) {
        let delta = p ^ s;
        diff_or |= delta;
        divergent_bytes += usize::from(delta != 0);
    }

    if diff_or != 0 {
        // Infective zeroization so no faulted state escapes.
        for byte in &mut primary {
            *byte = 0;
        }
        return Err(ScaError::FaultDetected { divergent_bytes });
    }

    Ok(primary)
}

fn mean_state_hw(state: &[u8; 16]) -> f64 {
    let sum: u32 = state.iter().map(|&b| u32::from(hamming_weight(b))).sum();
    f64::from(sum) / 16.0
}

fn apply_clock_jitter(
    raw: &[f64],
    noise: TraceNoiseConfig,
    rng: &mut ChaCha20Rng,
) -> (Vec<f64>, isize) {
    if noise.max_jitter == 0 {
        return (raw.to_vec(), 0);
    }
    let span = (2 * noise.max_jitter + 1) as u64;
    let shift = (rng.next_u64() % span) as isize - noise.max_jitter as isize;
    let len = raw.len();
    let mut shifted = Vec::with_capacity(len);
    for t in 0..len {
        let src = t as isize - shift;
        if (0..len as isize).contains(&src) {
            shifted.push(raw[src as usize]);
        } else {
            shifted.push(BASE_POWER + sample_gaussian(rng, noise.sigma));
        }
    }
    (shifted, shift)
}

/// Unprotected AES-128 encryption emitting a realistic 56-cycle synthetic CMOS power trace.
///
/// Returns `(ciphertext, power_trace, applied_jitter_shift)`.
pub fn encrypt_unprotected_with_trace(
    key: &[u8; 16],
    plaintext: &[u8; 16],
    noise: TraceNoiseConfig,
    rng: &mut ChaCha20Rng,
) -> ([u8; 16], Vec<f64>, isize) {
    let rkeys = expand_key_128(key);
    let mut state = *plaintext;
    let mut raw = [0.0f64; UNPROTECTED_TRACE_LEN];

    for sample in &mut raw {
        *sample = BASE_POWER + sample_gaussian(rng, noise.sigma);
    }
    for (i, &amp) in PREAMBLE_PATTERN.iter().enumerate() {
        raw[UNPROTECTED_PREAMBLE_START + i] = amp + sample_gaussian(rng, noise.sigma);
    }

    add_round_key(&mut state, &rkeys[0]);

    // Round 1: record per-byte SubBytes Hamming-Weight leakage across cycles 22..38.
    for (b, byte) in state.iter_mut().enumerate() {
        *byte = SBOX[usize::from(*byte)];
        raw[UNPROTECTED_SBOX_START + b] =
            BASE_POWER + f64::from(hamming_weight(*byte)) + sample_gaussian(rng, noise.sigma);
    }
    shift_rows(&mut state);
    mix_columns(&mut state);
    add_round_key(&mut state, &rkeys[1]);

    // Rounds 2..=9: aggregate CMOS bus switching power.
    for (offset, rk) in rkeys.iter().skip(2).take(8).enumerate() {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
        raw[UNPROTECTED_SBOX_START + 16 + offset] =
            BASE_POWER + mean_state_hw(&state) + sample_gaussian(rng, noise.sigma);
    }

    // Round 10 final round.
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &rkeys[10]);
    raw[UNPROTECTED_SBOX_START + 24] =
        BASE_POWER + mean_state_hw(&state) + sample_gaussian(rng, noise.sigma);

    let (trace, shift) = apply_clock_jitter(&raw, noise, rng);
    (state, trace, shift)
}

/// Builds a dynamically re-masked AES S-box `S'(x) = SBOX[x ^ m_in] ^ m_out`.
pub fn build_masked_sbox(m_in: u8, m_out: u8) -> [u8; 256] {
    let mut table = [0u8; 256];
    for (x, slot) in table.iter_mut().enumerate() {
        *slot = SBOX[x ^ usize::from(m_in)] ^ m_out;
    }
    table
}

/// 1st-Order Boolean-Masked AES-128 encryption emitting a 64-cycle synthetic CMOS power trace.
///
/// Uses fresh per-trace uniform random byte masks and a dynamically re-masked S-box table
/// `S'(x ^ m_in) = S(x) ^ m_out` so every intermediate wire across all 10 rounds is
/// statistically independent of the plaintext and secret key in 1st order.
/// Returns `(ciphertext, power_trace, applied_jitter_shift)`.
pub fn encrypt_masked_with_trace(
    key: &[u8; 16],
    plaintext: &[u8; 16],
    noise: TraceNoiseConfig,
    rng: &mut ChaCha20Rng,
) -> ([u8; 16], Vec<f64>, isize) {
    let rkeys = expand_key_128(key);

    // Fresh per-trace uniform masks: per-byte input/output masks + shared S-box table masks.
    let mut cur_mask = [0u8; 16];
    let mut next_mask = [0u8; 16];
    let mut sbox_masks = [0u8; 2];
    rng.fill_bytes(&mut cur_mask);
    rng.fill_bytes(&mut next_mask);
    rng.fill_bytes(&mut sbox_masks);
    let m_sbox_in = sbox_masks[0];
    let m_sbox_out = sbox_masks[1];
    let masked_sbox = build_masked_sbox(m_sbox_in, m_sbox_out);

    let mut raw = [0.0f64; MASKED_TRACE_LEN];
    for sample in &mut raw {
        *sample = BASE_POWER + sample_gaussian(rng, noise.sigma);
    }
    for (i, &amp) in PREAMBLE_PATTERN.iter().enumerate() {
        raw[6 + i] = amp + sample_gaussian(rng, noise.sigma);
    }

    // Mask plaintext before ever XORing the secret key: `state = (P ^ cur_mask) ^ K0`.
    let mut masked_state = [0u8; 16];
    for i in 0..16 {
        masked_state[i] = plaintext[i] ^ cur_mask[i];
    }
    add_round_key(&mut masked_state, &rkeys[0]);

    // Record mask load cycles `HW(next_mask[b])` at cycles 16..32.
    for (b, &m) in next_mask.iter().enumerate() {
        raw[MASKED_MASK_START + b] =
            BASE_POWER + f64::from(hamming_weight(m)) + sample_gaussian(rng, noise.sigma);
    }

    // Round 1 Masked SubBytes: never unmasks the secret intermediate byte at any instruction.
    for b in 0..16 {
        let remasked_in = (masked_state[b] ^ m_sbox_in) ^ cur_mask[b];
        let sbox_out = masked_sbox[usize::from(remasked_in)];
        let masked_out = (sbox_out ^ next_mask[b]) ^ m_sbox_out;
        masked_state[b] = masked_out;
        raw[MASKED_SBOX_START + b] =
            BASE_POWER + f64::from(hamming_weight(masked_out)) + sample_gaussian(rng, noise.sigma);
    }
    cur_mask = next_mask;

    // Linear layers preserve the invariant `masked_state ^ cur_mask == true_state`.
    shift_rows(&mut masked_state);
    shift_rows(&mut cur_mask);
    mix_columns(&mut masked_state);
    mix_columns(&mut cur_mask);
    add_round_key(&mut masked_state, &rkeys[1]);

    // Rounds 2..=9 fully masked.
    for (offset, rk) in rkeys.iter().skip(2).take(8).enumerate() {
        rng.fill_bytes(&mut next_mask);
        for b in 0..16 {
            let remasked_in = (masked_state[b] ^ m_sbox_in) ^ cur_mask[b];
            let sbox_out = masked_sbox[usize::from(remasked_in)];
            masked_state[b] = (sbox_out ^ next_mask[b]) ^ m_sbox_out;
        }
        cur_mask = next_mask;
        shift_rows(&mut masked_state);
        shift_rows(&mut cur_mask);
        mix_columns(&mut masked_state);
        mix_columns(&mut cur_mask);
        add_round_key(&mut masked_state, rk);
        raw[MASKED_SBOX_START + 16 + offset] =
            BASE_POWER + mean_state_hw(&masked_state) + sample_gaussian(rng, noise.sigma);
    }

    // Round 10 final masked round.
    rng.fill_bytes(&mut next_mask);
    for b in 0..16 {
        let remasked_in = (masked_state[b] ^ m_sbox_in) ^ cur_mask[b];
        let sbox_out = masked_sbox[usize::from(remasked_in)];
        masked_state[b] = (sbox_out ^ next_mask[b]) ^ m_sbox_out;
    }
    cur_mask = next_mask;
    shift_rows(&mut masked_state);
    shift_rows(&mut cur_mask);
    add_round_key(&mut masked_state, &rkeys[10]);
    raw[MASKED_SBOX_START + 24] =
        BASE_POWER + mean_state_hw(&masked_state) + sample_gaussian(rng, noise.sigma);

    // Unmask final ciphertext.
    let mut ciphertext = [0u8; 16];
    for i in 0..16 {
        ciphertext[i] = masked_state[i] ^ cur_mask[i];
    }

    let (trace, shift) = apply_clock_jitter(&raw, noise, rng);
    (ciphertext, trace, shift)
}

/// Parses a 32-character hexadecimal string into a 16-byte AES block or key.
pub fn parse_block_hex(field: &str, input: &str) -> Result<[u8; 16], ScaError> {
    let trimmed = input.trim();
    let bytes = hex::decode(trimmed).map_err(|err| ScaError::InvalidHex {
        field: field.to_string(),
        reason: err.to_string(),
    })?;
    let block: [u8; 16] = bytes.try_into().map_err(|v: Vec<u8>| ScaError::InvalidHex {
        field: field.to_string(),
        reason: format!("expected 16 bytes (32 hex chars), got {} bytes", v.len()),
    })?;
    Ok(block)
}
