use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::ScaError;
use crate::trace::TraceSet;

/// Standard ISO/IEC 17825 and NIST TVLA leakage significance threshold (`>99.999%` confidence).
pub const ISO_17825_THRESHOLD: f64 = 4.5;

/// Result of a non-specific Fixed-vs-Random Welch's t-test TVLA evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TvlaReport {
    /// Number of traces in the Fixed plaintext group (`N_A`).
    pub fixed_count: usize,
    /// Number of traces in the Random plaintext group (`N_B`).
    pub random_count: usize,
    /// Number of evaluated clock cycles per trace.
    pub num_samples: usize,
    /// Absolute t-statistic threshold separating PASS and FAIL (typically `4.5`).
    pub threshold: f64,
    /// Signed Welch's t-statistic for every time sample `j`.
    pub t_values: Vec<f64>,
    /// Maximum `|t_j|` observed across all time samples.
    pub peak_abs_t: f64,
    /// Time sample index achieving `peak_abs_t`.
    pub peak_sample: usize,
    /// All sample indices where `|t_j| > threshold`.
    pub leaking_samples: Vec<usize>,
    /// `true` iff no sample exceeds `threshold` (`|t_j| <= threshold` everywhere).
    pub passed: bool,
}

/// Computes exact Welch's two-sample t-statistic using Welford's numerically stable variance.
pub fn welch_t_statistic(group_a: &[f64], group_b: &[f64]) -> Result<f64, ScaError> {
    if group_a.len() < 2 || group_b.len() < 2 {
        return Err(ScaError::InsufficientData {
            operation: "Welch's t-test".to_string(),
            reason: format!(
                "both groups require >= 2 samples (got N_A={}, N_B={})",
                group_a.len(),
                group_b.len()
            ),
        });
    }

    let (mean_a, var_a) = welford_mean_var(group_a);
    let (mean_b, var_b) = welford_mean_var(group_b);
    let se = (var_a / (group_a.len() as f64) + var_b / (group_b.len() as f64)).sqrt();

    if se <= 1e-15 {
        return Ok(0.0);
    }
    Ok((mean_a - mean_b) / se)
}

/// Runs non-specific Fixed-vs-Random TVLA over separate `fixed` and `random` trace sets.
pub fn run_tvla(
    fixed: &TraceSet,
    random: &TraceSet,
    threshold: f64,
) -> Result<TvlaReport, ScaError> {
    if !threshold.is_finite() || threshold <= 0.0 {
        return Err(ScaError::InvalidParameter(format!(
            "TVLA threshold must be positive and finite, got {threshold}"
        )));
    }
    if fixed.num_samples != random.num_samples {
        return Err(ScaError::InvalidTraceSet(format!(
            "sample count mismatch: fixed={} vs random={}",
            fixed.num_samples, random.num_samples
        )));
    }
    if fixed.num_traces() < 2 || random.num_traces() < 2 {
        return Err(ScaError::InsufficientData {
            operation: "TVLA".to_string(),
            reason: format!(
                "need >= 2 traces per group (fixed={}, random={})",
                fixed.num_traces(),
                random.num_traces()
            ),
        });
    }

    let num_samples = fixed.num_samples;
    let (means_a, vars_a) = column_welford_stats(fixed);
    let (means_b, vars_b) = column_welford_stats(random);

    let na = fixed.num_traces() as f64;
    let nb = random.num_traces() as f64;

    let mut t_values = Vec::with_capacity(num_samples);
    let mut peak_abs_t = 0.0f64;
    let mut peak_sample = 0usize;
    let mut leaking_samples = Vec::new();

    for j in 0..num_samples {
        let se = (vars_a[j] / na + vars_b[j] / nb).sqrt();
        let t = if se <= 1e-15 {
            0.0
        } else {
            (means_a[j] - means_b[j]) / se
        };
        let abs_t = t.abs();
        if abs_t > peak_abs_t {
            peak_abs_t = abs_t;
            peak_sample = j;
        }
        if abs_t > threshold {
            leaking_samples.push(j);
        }
        t_values.push(t);
    }

    let passed = leaking_samples.is_empty();
    Ok(TvlaReport {
        fixed_count: fixed.num_traces(),
        random_count: random.num_traces(),
        num_samples,
        threshold,
        t_values,
        peak_abs_t,
        peak_sample,
        leaking_samples,
        passed,
    })
}

/// Runs Fixed-vs-Random TVLA on a combined `TraceSet` using group labels or plaintext partitioning.
pub fn run_tvla_partitioned(traces: &TraceSet, threshold: f64) -> Result<TvlaReport, ScaError> {
    let (fixed, random) = traces.split_by_group()?;
    run_tvla(&fixed, &random, threshold)
}

/// Renders an ASCII oscilloscope `|t|`-waveform plot showing the ISO 17825 threshold line.
pub fn render_tvla_waveform(report: &TvlaReport, height: usize) -> String {
    let rows = height.clamp(6, 18);
    let max_cols = 64usize;
    let num_samples = report.t_values.len();
    if num_samples == 0 {
        return String::new();
    }

    // Downsample via max-pooling only when trace length exceeds oscilloscope column budget.
    let (cols, binned_abs): (usize, Vec<f64>) = if num_samples <= max_cols {
        (num_samples, report.t_values.iter().map(|&t| t.abs()).collect())
    } else {
        let mut bins = Vec::with_capacity(max_cols);
        for c in 0..max_cols {
            let lo = (c * num_samples) / max_cols;
            let hi = (((c + 1) * num_samples) / max_cols).max(lo + 1).min(num_samples);
            let peak = report.t_values[lo..hi].iter().map(|&t| t.abs()).fold(0.0f64, f64::max);
            bins.push(peak);
        }
        (max_cols, bins)
    };

    let y_max = (report.peak_abs_t * 1.12).max(report.threshold * 1.45).max(1.0);
    let thresh_row = (0..rows)
        .min_by(|&a, &b| {
            let va = y_max * ((a as f64) + 0.5) / (rows as f64);
            let vb = y_max * ((b as f64) + 0.5) / (rows as f64);
            (va - report.threshold).abs().total_cmp(&(vb - report.threshold).abs())
        })
        .unwrap_or(0);

    let mut out = String::new();
    for r in (0..rows).rev() {
        let level = y_max * ((r as f64) + 0.5) / (rows as f64);
        let is_thresh_row = r == thresh_row;
        let _ = write!(out, "{level:5.1} |");

        for &val in &binned_abs {
            let filled = val >= level;
            let ch = if filled {
                if val > report.threshold { '#' } else { '|' }
            } else if is_thresh_row {
                '-'
            } else {
                ' '
            };
            out.push(ch);
        }

        if is_thresh_row {
            let _ = write!(out, " <-- |t| = {:.1} threshold", report.threshold);
        }
        out.push('\n');
    }

    out.push_str("  0.0 +");
    for _ in 0..cols {
        out.push('-');
    }
    out.push('\n');

    // Sample index axis footer bounded cleanly to oscilloscope width.
    let _ = writeln!(
        out,
        "       0{:>width$}",
        num_samples - 1,
        width = cols.saturating_sub(1),
    );
    out
}

fn welford_mean_var(xs: &[f64]) -> (f64, f64) {
    let mut mean = 0.0;
    let mut m2 = 0.0;
    for (idx, &x) in xs.iter().enumerate() {
        let n = (idx + 1) as f64;
        let delta = x - mean;
        mean += delta / n;
        let delta2 = x - mean;
        m2 += delta * delta2;
    }
    let var = if xs.len() > 1 {
        m2 / ((xs.len() - 1) as f64)
    } else {
        0.0
    };
    (mean, var)
}

fn column_welford_stats(traces: &TraceSet) -> (Vec<f64>, Vec<f64>) {
    let m = traces.num_samples;
    let mut means = vec![0.0; m];
    let mut m2s = vec![0.0; m];

    for (idx, row) in traces.rows().enumerate() {
        let n = (idx + 1) as f64;
        for j in 0..m {
            let delta = row[j] - means[j];
            means[j] += delta / n;
            let delta2 = row[j] - means[j];
            m2s[j] += delta * delta2;
        }
    }

    let denom = (traces.num_traces() - 1) as f64;
    for v in &mut m2s {
        *v /= denom;
    }
    (means, m2s)
}
