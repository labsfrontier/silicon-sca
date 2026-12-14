use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::aes::{
    encrypt_block, encrypt_dual_redundant, invert_round10_key, xtime, FaultSpec, INV_SBOX,
};
use crate::error::ScaError;

/// Ciphertext byte indices affected by a single-byte fault in column `c` before the
/// penultimate `MixColumns`, ordered by pre-`ShiftRows` row `(0, 1, 2, 3)`.
pub const DIAGONALS: [[usize; 4]; 4] = [
    [0, 13, 10, 7],
    [4, 1, 14, 11],
    [8, 5, 2, 15],
    [12, 9, 6, 3],
];

/// A pair of valid and penultimate-round single-byte faulted AES-128 ciphertexts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct FaultPair {
    /// Unfaulted ciphertext `C = AES_K(P)`.
    pub good: [u8; 16],
    /// Faulted ciphertext `C*` produced under a single-byte fault before penultimate `MixColumns`.
    pub faulted: [u8; 16],
    /// Optional corresponding plaintext `P` for cryptographic key verification.
    pub plaintext: Option<[u8; 16]>,
}

/// Per-diagonal algebraic reduction statistics for Piret-Quisquater AES-128 DFA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagonalRecovery {
    /// Penultimate-round column index (`0..4`).
    pub column: usize,
    /// Ciphertext byte indices forming this Round-10 `ShiftRows` diagonal.
    pub ciphertext_indices: [usize; 4],
    /// Number of fault pairs constraining this diagonal.
    pub faults_used: usize,
    /// Surviving 4-byte `K10` diagonal candidates after the 1st fault (out of `2^32`).
    pub candidates_after_first_fault: usize,
    /// Surviving 4-byte `K10` diagonal candidates after intersecting all faults on this column.
    pub candidates_after_intersection: usize,
    /// Recovered 4 bytes of Round-10 subkey `K10` at `ciphertext_indices`.
    pub recovered_bytes: [u8; 4],
}

/// Complete output of Piret-Quisquater Algebraic Differential Fault Analysis on AES-128.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DfaReport {
    /// Total number of fault pairs processed across all 4 diagonals.
    pub total_faults_supplied: usize,
    /// Per-diagonal candidate reduction and recovered Round-10 bytes.
    pub diagonals: Vec<DiagonalRecovery>,
    /// Reconstructed 16-byte Round-10 subkey `K10`.
    pub round10_key: [u8; 16],
    /// Lowercase hex encoding of `K10`.
    pub round10_key_hex: String,
    /// Inverted 16-byte AES-128 master key `K0 = invert_round10_key(K10)`.
    pub master_key: [u8; 16],
    /// Lowercase hex encoding of `K0`.
    pub master_key_hex: String,
    /// Whether `AES_K0(P) == C` was verified (`Some(true)` when plaintext is available).
    pub ciphertext_verified: Option<bool>,
    /// Wall-clock recovery time in microseconds.
    pub elapsed_micros: u64,
}

/// Verification report for Dual-Modular Redundant + Infective AES-128 fault resistance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedundancyAuditReport {
    /// Number of single-byte penultimate-round faults injected.
    pub faults_injected: usize,
    /// Number of faults caught by constant-time state comparison.
    pub faults_detected: usize,
    /// Number of faulted ciphertexts leaked to the attacker (`0` = complete mitigation).
    pub leaked_ciphertexts: usize,
    /// `true` iff every injected fault was detected and zero faulted ciphertexts escaped.
    pub dfa_blocked: bool,
}

/// Identifies which penultimate-round column (`0..4`) produced the 4-byte ciphertext differential.
pub fn identify_faulted_column(good: &[u8; 16], faulted: &[u8; 16]) -> Result<usize, ScaError> {
    let mut diff_mask = [false; 16];
    let mut nonzero_count = 0usize;
    for i in 0..16 {
        if good[i] != faulted[i] {
            diff_mask[i] = true;
            nonzero_count += 1;
        }
    }

    if nonzero_count == 0 {
        return Err(ScaError::DfaFailure(
            "faulted ciphertext is identical to good ciphertext (no fault effect)".to_string(),
        ));
    }
    if nonzero_count != 4 {
        return Err(ScaError::DfaFailure(format!(
            "expected 4 differing ciphertext bytes for penultimate-round DFA, got {nonzero_count}"
        )));
    }

    for (col, diag) in DIAGONALS.iter().enumerate() {
        if diag.iter().all(|&idx| diff_mask[idx]) {
            return Ok(col);
        }
    }

    Err(ScaError::DfaFailure(
        "4 differing ciphertext bytes do not align with any AES ShiftRows diagonal".to_string(),
    ))
}

/// Checks whether a 4-byte pre-`SubBytes` differential matches a valid `MixColumns` ratio
/// `(2*d, d, d, 3*d)` under any of the 4 row positions for some nonzero `d in GF(2^8)`.
#[inline]
pub const fn is_valid_mixcolumns_diff(d: [u8; 4]) -> bool {
    if d[0] == 0 || d[1] == 0 || d[2] == 0 || d[3] == 0 {
        return false;
    }

    // Row 0 fault: [2x, x, x, 3x]
    let x0 = d[1];
    let t0 = xtime(x0);
    if d[2] == x0 && d[0] == t0 && d[3] == (t0 ^ x0) {
        return true;
    }

    // Row 1 fault: [3x, 2x, x, x]
    let x1 = d[2];
    let t1 = xtime(x1);
    if d[3] == x1 && d[1] == t1 && d[0] == (t1 ^ x1) {
        return true;
    }

    // Row 2 fault: [x, 3x, 2x, x]
    let x2 = d[3];
    let t2 = xtime(x2);
    if d[0] == x2 && d[2] == t2 && d[1] == (t2 ^ x2) {
        return true;
    }

    // Row 3 fault: [x, x, 3x, 2x]
    let x3 = d[0];
    let t3 = xtime(x3);
    d[1] == x3 && d[3] == t3 && d[2] == (t3 ^ x3)
}

/// Computes all valid 4-byte `K10` diagonal candidates consistent with a single penultimate fault.
///
/// Reduces the `2^32` diagonal key space down to ~1,000 algebraic solutions in sub-millisecond
/// time using `InvSubBytes` differential tables and GF(2^8) `MixColumns` ratio equations.
pub fn candidates_for_single_fault(
    good: &[u8; 16],
    faulted: &[u8; 16],
    column: usize,
) -> Vec<[u8; 4]> {
    let diag = DIAGONALS[column];

    // Precompute `sol[m][diff] = { k : InvSbox[C ^ k] ^ InvSbox[C* ^ k] == diff }`.
    let mut sol: [[Vec<u8>; 256]; 4] = std::array::from_fn(|_| std::array::from_fn(|_| Vec::new()));
    for (m, &idx) in diag.iter().enumerate() {
        let c = good[idx];
        let cf = faulted[idx];
        for k in 0..=255u8 {
            let diff = INV_SBOX[usize::from(c ^ k)] ^ INV_SBOX[usize::from(cf ^ k)];
            sol[m][usize::from(diff)].push(k);
        }
    }

    let mut candidates = Vec::with_capacity(1200);
    for delta in 1..=255u8 {
        let d2 = xtime(delta);
        let d3 = d2 ^ delta;
        let patterns = [
            [d2, delta, delta, d3],
            [d3, d2, delta, delta],
            [delta, d3, d2, delta],
            [delta, delta, d3, d2],
        ];

        for pat in patterns {
            let s0 = &sol[0][usize::from(pat[0])];
            if s0.is_empty() {
                continue;
            }
            let s1 = &sol[1][usize::from(pat[1])];
            if s1.is_empty() {
                continue;
            }
            let s2 = &sol[2][usize::from(pat[2])];
            if s2.is_empty() {
                continue;
            }
            let s3 = &sol[3][usize::from(pat[3])];
            if s3.is_empty() {
                continue;
            }

            for &k0 in s0 {
                for &k1 in s1 {
                    for &k2 in s2 {
                        for &k3 in s3 {
                            candidates.push([k0, k1, k2, k3]);
                        }
                    }
                }
            }
        }
    }

    candidates.sort_unstable();
    candidates.dedup();
    candidates
}

/// Filters an existing diagonal candidate list against an additional fault pair on `column`.
fn filter_diagonal_candidates(
    candidates: &[[u8; 4]],
    good: &[u8; 16],
    faulted: &[u8; 16],
    column: usize,
) -> Vec<[u8; 4]> {
    let diag = DIAGONALS[column];
    let mut filtered = Vec::new();
    for &cand in candidates {
        let d = [
            INV_SBOX[usize::from(good[diag[0]] ^ cand[0])]
                ^ INV_SBOX[usize::from(faulted[diag[0]] ^ cand[0])],
            INV_SBOX[usize::from(good[diag[1]] ^ cand[1])]
                ^ INV_SBOX[usize::from(faulted[diag[1]] ^ cand[1])],
            INV_SBOX[usize::from(good[diag[2]] ^ cand[2])]
                ^ INV_SBOX[usize::from(faulted[diag[2]] ^ cand[2])],
            INV_SBOX[usize::from(good[diag[3]] ^ cand[3])]
                ^ INV_SBOX[usize::from(faulted[diag[3]] ^ cand[3])],
        ];
        if is_valid_mixcolumns_diff(d) {
            filtered.push(cand);
        }
    }
    filtered
}

/// Recovers the full 128-bit AES master key from penultimate-round single-byte fault pairs.
pub fn recover_key_from_faults(pairs: &[FaultPair]) -> Result<DfaReport, ScaError> {
    let started = Instant::now();
    if pairs.is_empty() {
        return Err(ScaError::DfaFailure("no fault pairs supplied".to_string()));
    }

    let mut by_col: [Vec<FaultPair>; 4] = std::array::from_fn(|_| Vec::new());
    let mut verify_sample: Option<([u8; 16], [u8; 16])> = None;

    for &pair in pairs {
        let col = identify_faulted_column(&pair.good, &pair.faulted)?;
        if verify_sample.is_none() {
            verify_sample = pair.plaintext.map(|pt| (pt, pair.good));
        }
        by_col[col].push(pair);
    }

    for (col, group) in by_col.iter().enumerate() {
        if group.is_empty() {
            return Err(ScaError::DfaFailure(format!(
                "missing fault pairs for diagonal column {col} (need faults across all 4 columns)"
            )));
        }
    }

    let mut col_candidates: [Vec<[u8; 4]>; 4] = std::array::from_fn(|_| Vec::new());
    let mut first_counts = [0usize; 4];

    for col in 0..4 {
        let group = &by_col[col];
        let mut cands = candidates_for_single_fault(&group[0].good, &group[0].faulted, col);
        first_counts[col] = cands.len();

        for extra in &group[1..] {
            cands = filter_diagonal_candidates(&cands, &extra.good, &extra.faulted, col);
        }
        if cands.is_empty() {
            return Err(ScaError::DfaFailure(format!(
                "zero consistent K10 candidates survived for column {col} (corrupt fault)"
            )));
        }
        col_candidates[col] = cands;
    }

    let total_combos = col_candidates.iter().try_fold(1usize, |acc, c| acc.checked_mul(c.len()));

    let (chosen_tuple, ciphertext_verified) = match (total_combos, verify_sample) {
        (Some(1), maybe_ver) => {
            let picked = [
                col_candidates[0][0],
                col_candidates[1][0],
                col_candidates[2][0],
                col_candidates[3][0],
            ];
            let k10 = assemble_round10_key(&picked);
            let master = invert_round10_key(&k10);
            let verified = match maybe_ver {
                Some((pt, expected_ct)) => {
                    if encrypt_block(&master, &pt) != expected_ct {
                        return Err(ScaError::DfaFailure(
                            "recovered master key failed plaintext/ciphertext verification"
                                .to_string(),
                        ));
                    }
                    Some(true)
                }
                None => None,
            };
            (picked, verified)
        }
        (Some(n), Some((pt, expected_ct))) if n <= 4096 => {
            let Some(picked) = find_verified_candidate(&col_candidates, &pt, &expected_ct) else {
                return Err(ScaError::DfaFailure(
                    "none of the surviving diagonal candidates matched the reference ciphertext"
                        .to_string(),
                ));
            };
            (picked, Some(true))
        }
        _ => {
            return Err(ScaError::DfaFailure(format!(
                "ambiguous DFA candidates [{}, {}, {}, {}]; supply >= 2 faults per column",
                col_candidates[0].len(),
                col_candidates[1].len(),
                col_candidates[2].len(),
                col_candidates[3].len(),
            )));
        }
    };

    let round10_key = assemble_round10_key(&chosen_tuple);
    let master_key = invert_round10_key(&round10_key);

    let diagonals: Vec<DiagonalRecovery> = (0..4)
        .map(|col| DiagonalRecovery {
            column: col,
            ciphertext_indices: DIAGONALS[col],
            faults_used: by_col[col].len(),
            candidates_after_first_fault: first_counts[col],
            candidates_after_intersection: col_candidates[col].len(),
            recovered_bytes: chosen_tuple[col],
        })
        .collect();

    Ok(DfaReport {
        total_faults_supplied: pairs.len(),
        diagonals,
        round10_key,
        round10_key_hex: hex::encode(round10_key),
        master_key,
        master_key_hex: hex::encode(master_key),
        ciphertext_verified,
        elapsed_micros: started.elapsed().as_micros() as u64,
    })
}

/// Convenience wrapper when all faulted ciphertexts share one good ciphertext `good`.
pub fn recover_key_from_ciphertexts(
    good: [u8; 16],
    faulted: &[[u8; 16]],
    plaintext: Option<[u8; 16]>,
) -> Result<DfaReport, ScaError> {
    let pairs: Vec<FaultPair> = faulted
        .iter()
        .map(|&f| FaultPair {
            good,
            faulted: f,
            plaintext,
        })
        .collect();
    recover_key_from_faults(&pairs)
}

/// Audits Dual-Modular Redundant + Infective AES-128 against a fault-injection campaign.
pub fn audit_dual_redundancy(
    key: &[u8; 16],
    plaintext: &[u8; 16],
    faults: &[FaultSpec],
) -> Result<RedundancyAuditReport, ScaError> {
    let mut faults_detected = 0usize;
    let mut leaked_ciphertexts = 0usize;

    for &spec in faults {
        match encrypt_dual_redundant(key, plaintext, Some(spec)) {
            Ok(_) => leaked_ciphertexts += 1,
            Err(ScaError::FaultDetected { .. }) => faults_detected += 1,
            Err(other) => return Err(other),
        }
    }

    let faults_injected = faults.len();
    let dfa_blocked =
        faults_injected > 0 && faults_detected == faults_injected && leaked_ciphertexts == 0;
    Ok(RedundancyAuditReport {
        faults_injected,
        faults_detected,
        leaked_ciphertexts,
        dfa_blocked,
    })
}

fn find_verified_candidate(
    col_candidates: &[Vec<[u8; 4]>; 4],
    pt: &[u8; 16],
    expected_ct: &[u8; 16],
) -> Option<[[u8; 4]; 4]> {
    for &c0 in &col_candidates[0] {
        for &c1 in &col_candidates[1] {
            for &c2 in &col_candidates[2] {
                for &c3 in &col_candidates[3] {
                    let picked = [c0, c1, c2, c3];
                    let k10 = assemble_round10_key(&picked);
                    let master = invert_round10_key(&k10);
                    if encrypt_block(&master, pt) == *expected_ct {
                        return Some(picked);
                    }
                }
            }
        }
    }
    None
}

fn assemble_round10_key(diags: &[[u8; 4]; 4]) -> [u8; 16] {
    let mut k10 = [0u8; 16];
    for col in 0..4 {
        for row in 0..4 {
            k10[DIAGONALS[col][row]] = diags[col][row];
        }
    }
    k10
}
