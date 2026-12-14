use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::error::ScaError;
use crate::trace::TraceSet;

/// Output of sliding-window Pearson cross-correlation trace resynchronization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlignedTraces {
    /// Resynchronized trace set aligned to reference trace `0`.
    pub traces: TraceSet,
    /// Estimated integer clock-jitter shift per trace relative to trace `0`.
    pub shifts: Vec<isize>,
    /// Peak Pearson cross-correlation achieved for each trace against the reference template.
    pub correlations: Vec<f64>,
    /// Mean peak cross-correlation across all traces.
    pub mean_correlation: f64,
}

/// Aligns clock-jittered power traces to trace `0` using sliding-window Pearson cross-correlation.
///
/// For each trace `i`, searches integer lags in `[-max_shift, +max_shift]` to maximize Pearson
/// correlation between `trace_0[ref_window]` and `trace_i[ref_window + lag]`, then shifts
/// `trace_i` by `-best_lag` so features realign to a common clock grid.
pub fn align_traces(
    traces: &TraceSet,
    ref_window: Range<usize>,
    max_shift: usize,
) -> Result<AlignedTraces, ScaError> {
    let n_samples = traces.num_samples;
    if ref_window.start >= ref_window.end || ref_window.end > n_samples {
        return Err(ScaError::InvalidParameter(format!(
            "reference window {}..{} out of bounds for trace length {n_samples}",
            ref_window.start, ref_window.end
        )));
    }
    let win_len = ref_window.len();
    if win_len < 2 {
        return Err(ScaError::InvalidParameter(
            "reference window must contain at least 2 samples".to_string(),
        ));
    }

    let ref_trace = traces.trace(0).ok_or_else(|| {
        ScaError::InsufficientData {
            operation: "trace alignment".to_string(),
            reason: "trace set is empty".to_string(),
        }
    })?;
    let template = &ref_trace[ref_window.clone()];
    let tpl_mean = template.iter().sum::<f64>() / (win_len as f64);
    let tpl_centered: Vec<f64> = template.iter().map(|&x| x - tpl_mean).collect();
    let tpl_norm = tpl_centered.iter().map(|&x| x * x).sum::<f64>().sqrt();
    if tpl_norm <= 1e-12 {
        return Err(ScaError::InvalidParameter(
            "reference template window has zero variance".to_string(),
        ));
    }

    let max_shift_i = max_shift as isize;
    let n_samples_i = n_samples as isize;
    let start_i = ref_window.start as isize;
    let end_i = ref_window.end as isize;

    let mut aligned_samples = Vec::with_capacity(traces.samples.len());
    let mut shifts = Vec::with_capacity(traces.num_traces());
    let mut correlations = Vec::with_capacity(traces.num_traces());

    for row in traces.rows() {
        let mut best_lag = 0isize;
        let mut best_corr = f64::NEG_INFINITY;

        for lag in -max_shift_i..=max_shift_i {
            let cand_start = start_i + lag;
            let cand_end = end_i + lag;
            if cand_start < 0 || cand_end > n_samples_i {
                continue;
            }
            let cand = &row[cand_start as usize..cand_end as usize];
            let corr = pearson_against_centered(&tpl_centered, tpl_norm, cand);
            if corr > best_corr {
                best_corr = corr;
                best_lag = lag;
            }
        }

        if !best_corr.is_finite() {
            best_corr = 0.0;
            best_lag = 0;
        }

        let left_pad = edge_baseline(row, true);
        let right_pad = edge_baseline(row, false);
        for t in 0..n_samples {
            let src = t as isize + best_lag;
            let val = if src < 0 {
                left_pad
            } else if src >= n_samples_i {
                right_pad
            } else {
                row[src as usize]
            };
            aligned_samples.push(val);
        }

        shifts.push(best_lag);
        correlations.push(best_corr);
    }

    let mean_correlation = correlations.iter().sum::<f64>() / (correlations.len() as f64);
    let aligned = TraceSet::new(
        traces.plaintexts.clone(),
        traces.ciphertexts.clone(),
        n_samples,
        aligned_samples,
        traces.groups.clone(),
    )?;

    Ok(AlignedTraces {
        traces: aligned,
        shifts,
        correlations,
        mean_correlation,
    })
}

/// Automatically locates the highest-variance trigger window in trace `0` and aligns all traces.
pub fn align_traces_auto(traces: &TraceSet, max_shift: usize) -> Result<AlignedTraces, ScaError> {
    let n_samples = traces.num_samples;
    if n_samples < 4 {
        return Err(ScaError::InvalidParameter(
            "auto-alignment requires traces with at least 4 samples".to_string(),
        ));
    }
    let ref_trace = traces.trace(0).ok_or_else(|| {
        ScaError::InsufficientData {
            operation: "auto trace alignment".to_string(),
            reason: "trace set is empty".to_string(),
        }
    })?;

    let win_len = (n_samples / 3).clamp(4, 10);
    let mut best_start = 0usize;
    let mut best_var = f64::NEG_INFINITY;

    for start in 0..=(n_samples - win_len) {
        let slice = &ref_trace[start..start + win_len];
        let mean = slice.iter().sum::<f64>() / (win_len as f64);
        let var = slice.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / (win_len as f64);
        if var > best_var {
            best_var = var;
            best_start = start;
        }
    }

    align_traces(traces, best_start..best_start + win_len, max_shift)
}

fn pearson_against_centered(tpl_centered: &[f64], tpl_norm: f64, cand: &[f64]) -> f64 {
    let len = cand.len() as f64;
    let mean = cand.iter().sum::<f64>() / len;
    let mut dot = 0.0;
    let mut sq = 0.0;
    for (&t, &c) in tpl_centered.iter().zip(cand.iter()) {
        let d = c - mean;
        dot += t * d;
        sq += d * d;
    }
    let cand_norm = sq.sqrt();
    if cand_norm <= 1e-12 {
        return 0.0;
    }
    (dot / (tpl_norm * cand_norm)).clamp(-1.0, 1.0)
}

fn edge_baseline(row: &[f64], left: bool) -> f64 {
    let k = row.len().min(4);
    let slice = if left {
        &row[..k]
    } else {
        &row[row.len() - k..]
    };
    slice.iter().sum::<f64>() / (k as f64)
}
