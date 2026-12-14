use std::collections::BTreeSet;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::aes::{hamming_weight, SBOX};
use crate::error::ScaError;
use crate::trace::TraceSet;

/// Per-byte key recovery statistics produced by 1st- or 2nd-order CPA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpaByteResult {
    /// AES key byte position (`0..16`).
    pub byte_index: usize,
    /// Key byte hypothesis achieving the highest `|r|`.
    pub best_key_byte: u8,
    /// Signed Pearson correlation `r` at the peak leakage feature.
    pub best_correlation: f64,
    /// Absolute Pearson correlation `|r|` for the winning hypothesis.
    pub best_abs_correlation: f64,
    /// Second-highest hypothesis `|r|` (measures key discrimination margin).
    pub second_best_abs_correlation: f64,
    /// Peak leakage time sample index (or `t2` for 2nd-order pairs).
    pub peak_sample: usize,
    /// Peak `(t1, t2)` sample pair for 2nd-order CPA (`None` for 1st-order CPA).
    pub peak_pair: Option<(usize, usize)>,
    /// Mangard SNR estimate `r^2 / (1 - r^2)` derived from peak `|r|`.
    pub snr_estimate: f64,
    /// Partial Guessing Entropy (PGE) rank (`0` = exact top-1 recovery, `0..=255`).
    pub pge_rank: Option<usize>,
    /// Ground-truth key byte when supplied for assurance auditing.
    pub true_key_byte: Option<u8>,
}

/// Aggregate result of a 1st-order or 2nd-order Correlation Power Analysis attack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpaReport {
    /// Attack order (`1` for univariate CPA, `2` for centered-product bivariate CPA).
    pub order: u8,
    /// Number of traces analyzed.
    pub num_traces: usize,
    /// Number of time samples per trace.
    pub num_samples: usize,
    /// Number of time samples (1st-order) or sample pairs (2nd-order) evaluated.
    pub evaluated_features: usize,
    /// Recovered 16-byte AES-128 key.
    pub recovered_key: [u8; 16],
    /// Lowercase hex encoding of `recovered_key`.
    pub recovered_key_hex: String,
    /// Detailed per-byte correlation, SNR, and PGE rank metrics.
    pub bytes: Vec<CpaByteResult>,
    /// Mean peak `|r|` across all 16 key bytes.
    pub mean_peak_abs_correlation: f64,
    /// Mean estimated SNR across all 16 key bytes.
    pub mean_snr: f64,
    /// Count of recovered key bytes matching `true_key` (`0..=16`).
    pub recovered_bytes: Option<usize>,
    /// Mean Partial Guessing Entropy rank across all 16 bytes (`0.0` = exact key recovery).
    pub mean_pge_rank: Option<f64>,
    /// Remaining Guessing Entropy in bits: `sum_i log2(rank_i + 1)` (`0.0` = 128-bit recovery).
    pub guessing_entropy_bits: Option<f64>,
    /// `true` iff all 16/16 bytes match `true_key`.
    pub exact_key_match: Option<bool>,
}

/// Runs exact 1st-order Correlation Power Analysis (CPA) against Round-1 AES `SubBytes` leakage.
///
/// Uses the Hamming-Weight power model `HW(SBOX[p_i ^ k])` and Fast Walsh-Hadamard Transform
/// (FWHT) XOR-convolution to compute exact IEEE-754 Pearson correlations across all 256 key
/// hypotheses per byte and every time sample.
pub fn run_cpa_first_order(
    traces: &TraceSet,
    true_key: Option<&[u8; 16]>,
) -> Result<CpaReport, ScaError> {
    if traces.num_traces() < 3 {
        return Err(ScaError::InsufficientData {
            operation: "1st-order CPA".to_string(),
            reason: format!("need at least 3 traces, got {}", traces.num_traces()),
        });
    }

    let n = traces.num_traces();
    let m = traces.num_samples;
    let prep = CpaPrecomputed::new(traces);
    let mut tracker = CpaTracker::new();
    let mut col_buf = vec![0.0; n];

    for t in 0..m {
        for (idx, row) in traces.rows().enumerate() {
            col_buf[idx] = row[t];
        }
        evaluate_feature_column(&col_buf, t, None, &prep, &mut tracker);
    }

    Ok(tracker.finalize(1, n, m, m, true_key))
}

/// Runs exact 2nd-order Centered-Product CPA over sample pairs `(t1, t2)` across two windows.
///
/// For each unique pair `(t1, t2)` with `t1 in window_a`, `t2 in window_b`, `t1 != t2`, forms
/// the mean-centered product `(x[n, t1] - mean[t1]) * (x[n, t2] - mean[t2])` and correlates it
/// against `HW(SBOX[p_n ^ k])` via exact FWHT Pearson correlation.
pub fn run_cpa_second_order(
    traces: &TraceSet,
    window_a: Range<usize>,
    window_b: Range<usize>,
    true_key: Option<&[u8; 16]>,
) -> Result<CpaReport, ScaError> {
    let m = traces.num_samples;
    if traces.num_traces() < 3 {
        return Err(ScaError::InsufficientData {
            operation: "2nd-order CPA".to_string(),
            reason: format!("need at least 3 traces, got {}", traces.num_traces()),
        });
    }
    if window_a.start >= window_a.end || window_a.end > m {
        return Err(ScaError::InvalidParameter(format!(
            "window_a {}..{} out of bounds for trace length {m}",
            window_a.start, window_a.end
        )));
    }
    if window_b.start >= window_b.end || window_b.end > m {
        return Err(ScaError::InvalidParameter(format!(
            "window_b {}..{} out of bounds for trace length {m}",
            window_b.start, window_b.end
        )));
    }

    let mut pairs = BTreeSet::new();
    for t1 in window_a {
        for t2 in window_b.clone() {
            if t1 != t2 {
                pairs.insert((t1.min(t2), t1.max(t2)));
            }
        }
    }
    if pairs.is_empty() {
        return Err(ScaError::InvalidParameter(
            "windows produced zero distinct sample pairs".to_string(),
        ));
    }

    let pair_vec: Vec<(usize, usize)> = pairs.into_iter().collect();
    run_cpa_second_order_pairs(traces, &pair_vec, true_key)
}

/// Runs blind 2nd-order Centered-Product CPA by automatically selecting high-variance PoIs.
///
/// Selects up to the top `36` highest-variance samples (or all samples if `num_samples <= 36`)
/// and evaluates all `K * (K - 1) / 2` centered-product pairs without prior cycle knowledge.
pub fn run_cpa_second_order_auto(
    traces: &TraceSet,
    true_key: Option<&[u8; 16]>,
) -> Result<CpaReport, ScaError> {
    let m = traces.num_samples;
    if traces.num_traces() < 3 {
        return Err(ScaError::InsufficientData {
            operation: "2nd-order auto CPA".to_string(),
            reason: format!("need at least 3 traces, got {}", traces.num_traces()),
        });
    }
    if m < 2 {
        return Err(ScaError::InvalidParameter(
            "2nd-order CPA requires traces with at least 2 time samples".to_string(),
        ));
    }

    let max_pois = 36usize;
    let pois: Vec<usize> = if m <= max_pois {
        (0..m).collect()
    } else {
        let mut ranked: Vec<(usize, f64)> =
            sample_variances(traces).into_iter().enumerate().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut selected: Vec<usize> = ranked.into_iter().take(max_pois).map(|(i, _)| i).collect();
        selected.sort_unstable();
        selected
    };

    let mut pairs = Vec::with_capacity(pois.len() * (pois.len() - 1) / 2);
    for (idx_a, &t1) in pois.iter().enumerate() {
        for &t2 in &pois[idx_a + 1..] {
            pairs.push((t1, t2));
        }
    }

    run_cpa_second_order_pairs(traces, &pairs, true_key)
}

fn run_cpa_second_order_pairs(
    traces: &TraceSet,
    pairs: &[(usize, usize)],
    true_key: Option<&[u8; 16]>,
) -> Result<CpaReport, ScaError> {
    let n = traces.num_traces();
    let m = traces.num_samples;
    let prep = CpaPrecomputed::new(traces);
    let mut tracker = CpaTracker::new();

    // Pre-center every trace column once so centered products are simple elementwise multiplies.
    let mut centered_cols = vec![vec![0.0; n]; m];
    for t in 0..m {
        let mut sum = 0.0;
        for row in traces.rows() {
            sum += row[t];
        }
        let mean = sum / (n as f64);
        for (idx, row) in traces.rows().enumerate() {
            centered_cols[t][idx] = row[t] - mean;
        }
    }

    let mut prod_buf = vec![0.0; n];
    for &(t1, t2) in pairs {
        let c1 = &centered_cols[t1];
        let c2 = &centered_cols[t2];
        for i in 0..n {
            prod_buf[i] = c1[i] * c2[i];
        }
        evaluate_feature_column(&prod_buf, t2, Some((t1, t2)), &prep, &mut tracker);
    }

    Ok(tracker.finalize(2, n, m, pairs.len(), true_key))
}

struct CpaPrecomputed {
    /// Pre-scaled `FWHT(HW(SBOX[x]) - 4.0) / 256.0`.
    fwht_hw_scaled: [f64; 256],
    /// Plaintext byte value per trace, transposed as `[byte_idx][trace_idx]` for cache locality.
    pt_by_byte: Vec<Vec<u8>>,
    /// Inverse L2-norm `1 / sqrt(sum (h - h_bar)^2)` for every `[byte_idx][key_guess]`.
    inv_std_h: [[f64; 256]; 16],
}

impl CpaPrecomputed {
    fn new(traces: &TraceSet) -> Self {
        let n = traces.num_traces();
        let n_f64 = n as f64;

        let mut hw_centered = [0.0f64; 256];
        let mut hw_sq = [0.0f64; 256];
        for x in 0..256 {
            let h = f64::from(hamming_weight(SBOX[x])) - 4.0;
            hw_centered[x] = h;
            hw_sq[x] = h * h;
        }

        let mut fwht_hw_scaled = hw_centered;
        fwht_256(&mut fwht_hw_scaled);
        for v in &mut fwht_hw_scaled {
            *v /= 256.0;
        }

        let mut fwht_hw_sq_scaled = hw_sq;
        fwht_256(&mut fwht_hw_sq_scaled);
        for v in &mut fwht_hw_sq_scaled {
            *v /= 256.0;
        }

        let mut pt_by_byte = vec![Vec::with_capacity(n); 16];
        let mut inv_std_h = [[0.0f64; 256]; 16];

        for b in 0..16 {
            let mut counts = [0.0f64; 256];
            for pt in &traces.plaintexts {
                let v = pt[b];
                pt_by_byte[b].push(v);
                counts[usize::from(v)] += 1.0;
            }
            let sum_h = xor_convolve_scaled(&counts, &fwht_hw_scaled);
            let sum_h2 = xor_convolve_scaled(&counts, &fwht_hw_sq_scaled);
            for k in 0..256 {
                let s_hh = sum_h2[k] - (sum_h[k] * sum_h[k]) / n_f64;
                inv_std_h[b][k] = if s_hh > 1e-18 { 1.0 / s_hh.sqrt() } else { 0.0 };
            }
        }

        Self {
            fwht_hw_scaled,
            pt_by_byte,
            inv_std_h,
        }
    }
}

struct CpaTracker {
    best_abs: [[f64; 256]; 16],
    best_signed: [[f64; 256]; 16],
    best_sample: [[usize; 256]; 16],
    best_pair: [[Option<(usize, usize)>; 256]; 16],
}

impl CpaTracker {
    fn new() -> Self {
        Self {
            best_abs: [[0.0; 256]; 16],
            best_signed: [[0.0; 256]; 16],
            best_sample: [[0; 256]; 16],
            best_pair: [[None; 256]; 16],
        }
    }

    fn finalize(
        self,
        order: u8,
        num_traces: usize,
        num_samples: usize,
        evaluated_features: usize,
        true_key: Option<&[u8; 16]>,
    ) -> CpaReport {
        let mut recovered_key = [0u8; 16];
        let mut bytes = Vec::with_capacity(16);
        let mut sum_peak_abs = 0.0;
        let mut sum_snr = 0.0;
        let mut matched_count = 0usize;
        let mut sum_ranks = 0usize;
        let mut ge_bits = 0.0f64;

        for b in 0..16 {
            let mut order_k: Vec<(u8, f64)> = (0..=255u8)
                .map(|k| (k, self.best_abs[b][usize::from(k)]))
                .collect();
            order_k.sort_by(|a, b_item| b_item.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b_item.0)));

            let best_k = order_k[0].0;
            let best_abs = order_k[0].1;
            let second_abs = order_k[1].1;
            let best_signed = self.best_signed[b][usize::from(best_k)];
            let peak_sample = self.best_sample[b][usize::from(best_k)];
            let peak_pair = self.best_pair[b][usize::from(best_k)];
            let r2 = best_abs * best_abs;
            let snr = if r2 >= 0.9999 {
                9999.0
            } else {
                r2 / (1.0 - r2)
            };

            recovered_key[b] = best_k;
            sum_peak_abs += best_abs;
            sum_snr += snr;

            let (pge_rank, true_byte) = match true_key {
                Some(tk) => {
                    let target = tk[b];
                    let rank = order_k.iter().position(|&(k, _)| k == target).unwrap_or(255);
                    if best_k == target {
                        matched_count += 1;
                    }
                    sum_ranks += rank;
                    ge_bits += ((rank + 1) as f64).log2();
                    (Some(rank), Some(target))
                }
                None => (None, None),
            };

            bytes.push(CpaByteResult {
                byte_index: b,
                best_key_byte: best_k,
                best_correlation: best_signed,
                best_abs_correlation: best_abs,
                second_best_abs_correlation: second_abs,
                peak_sample,
                peak_pair,
                snr_estimate: snr,
                pge_rank,
                true_key_byte: true_byte,
            });
        }

        let (recovered_bytes, mean_pge_rank, guessing_entropy_bits, exact_key_match) =
            if true_key.is_some() {
                (
                    Some(matched_count),
                    Some((sum_ranks as f64) / 16.0),
                    Some(ge_bits),
                    Some(matched_count == 16),
                )
            } else {
                (None, None, None, None)
            };

        CpaReport {
            order,
            num_traces,
            num_samples,
            evaluated_features,
            recovered_key,
            recovered_key_hex: hex::encode(recovered_key),
            bytes,
            mean_peak_abs_correlation: sum_peak_abs / 16.0,
            mean_snr: sum_snr / 16.0,
            recovered_bytes,
            mean_pge_rank,
            guessing_entropy_bits,
            exact_key_match,
        }
    }
}

fn evaluate_feature_column(
    col: &[f64],
    sample_idx: usize,
    pair: Option<(usize, usize)>,
    prep: &CpaPrecomputed,
    tracker: &mut CpaTracker,
) {
    let n = col.len();
    let mean = col.iter().sum::<f64>() / (n as f64);
    let mut s_cc = 0.0;
    let mut centered = Vec::with_capacity(n);
    for &x in col {
        let d = x - mean;
        s_cc += d * d;
        centered.push(d);
    }
    if s_cc <= 1e-18 {
        return;
    }
    let inv_std_c = 1.0 / s_cc.sqrt();

    for b in 0..16 {
        let mut buckets = [0.0f64; 256];
        let pt_col = &prep.pt_by_byte[b];
        for (&v, &c) in pt_col.iter().zip(centered.iter()) {
            buckets[usize::from(v)] += c;
        }
        let numerators = xor_convolve_scaled(&buckets, &prep.fwht_hw_scaled);
        let inv_h_row = &prep.inv_std_h[b];

        for k in 0..256 {
            let r = (numerators[k] * inv_h_row[k] * inv_std_c).clamp(-1.0, 1.0);
            let abs_r = r.abs();
            if abs_r > tracker.best_abs[b][k] {
                tracker.best_abs[b][k] = abs_r;
                tracker.best_signed[b][k] = r;
                tracker.best_sample[b][k] = sample_idx;
                tracker.best_pair[b][k] = pair;
            }
        }
    }
}

/// In-place 256-point Fast Walsh-Hadamard Transform (`H_256`).
fn fwht_256(a: &mut [f64; 256]) {
    let mut len = 1usize;
    while len < 256 {
        let mut i = 0usize;
        while i < 256 {
            for j in 0..len {
                let u = a[i + j];
                let v = a[i + j + len];
                a[i + j] = u + v;
                a[i + j + len] = u - v;
            }
            i += len * 2;
        }
        len *= 2;
    }
}

/// Computes exact XOR convolution `out[k] = sum_{v=0..255} f[v ^ k] * g[v]` using `fwht_f_scaled`.
fn xor_convolve_scaled(g: &[f64; 256], fwht_f_scaled: &[f64; 256]) -> [f64; 256] {
    let mut buf = *g;
    fwht_256(&mut buf);
    for (slot, &fh) in buf.iter_mut().zip(fwht_f_scaled.iter()) {
        *slot *= fh;
    }
    fwht_256(&mut buf);
    buf
}

fn sample_variances(traces: &TraceSet) -> Vec<f64> {
    let m = traces.num_samples;
    let n = traces.num_traces() as f64;
    let mut means = vec![0.0; m];
    let mut m2s = vec![0.0; m];
    for (idx, row) in traces.rows().enumerate() {
        let k = (idx + 1) as f64;
        for j in 0..m {
            let delta = row[j] - means[j];
            means[j] += delta / k;
            let delta2 = row[j] - means[j];
            m2s[j] += delta * delta2;
        }
    }
    let denom = (n - 1.0).max(1.0);
    for v in &mut m2s {
        *v /= denom;
    }
    m2s
}
