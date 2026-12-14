use std::fmt::Write as _;
use std::time::Instant;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};

use crate::aes::{
    encrypt_block, encrypt_with_fault, FaultSpec, TraceNoiseConfig, MASKED_MASK_START,
    MASKED_SBOX_START,
};
use crate::align::align_traces_auto;
use crate::cpa::{run_cpa_first_order, run_cpa_second_order, CpaReport};
use crate::dfa::{
    audit_dual_redundancy, recover_key_from_ciphertexts, DfaReport, RedundancyAuditReport,
};
use crate::error::ScaError;
use crate::trace::TraceSet;
use crate::tvla::{render_tvla_waveform, run_tvla_partitioned, TvlaReport, ISO_17825_THRESHOLD};

/// FIPS-197 Appendix B 128-bit target key used in the live assurance lab.
pub const DEMO_TARGET_KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];

/// FIPS-197 Appendix B fixed plaintext used for TVLA and DFA verification.
pub const DEMO_FIXED_PLAINTEXT: [u8; 16] = [
    0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
];

/// Single row of the FIPS 140-3 / ISO 17825 Hardware Assurance Verdict Table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssuranceVerdictRow {
    /// Hardware/cryptographic target evaluated.
    pub target: String,
    /// Assurance methodology applied.
    pub test_name: String,
    /// Key quantitative metric observed.
    pub metric: String,
    /// Certification verdict (`PASS`, `FAIL`, `BLOCKED`, or `BROKEN`).
    pub verdict: String,
}

/// Jitter resynchronization stage metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JitterAuditStage {
    /// Maximum random integer clock-jitter amplitude (`+/- max_jitter` cycles).
    pub max_jitter: usize,
    /// Mean Pearson cross-correlation after sliding-window resynchronization.
    pub alignment_mean_correlation: f64,
    /// Fraction of traces whose exact relative clock shift was recovered (`0.0..=1.0`).
    pub exact_shift_accuracy: f64,
    /// 1st-order CPA result prior to alignment.
    pub unaligned_cpa: CpaReport,
    /// 1st-order CPA result after cross-correlation resynchronization.
    pub aligned_cpa: CpaReport,
}

/// Complete structured report for the 5-stage `silicon-sca demo` hardware assurance lab.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoReport {
    /// Deterministic PRNG seed used to reproduce every trace and noise sample.
    pub seed: u64,
    /// Lowercase hex encoding of the 128-bit target AES key.
    pub target_key_hex: String,
    /// Stage 1A: TVLA against unprotected AES-128 (expected FAIL).
    pub tvla_unprotected: TvlaReport,
    /// Stage 1B: TVLA against 1st-order Boolean-masked AES-128 (expected PASS).
    pub tvla_masked: TvlaReport,
    /// Stage 2: 1st-order CPA against noisy unprotected AES-128 (expected 16/16).
    pub cpa_unprotected: CpaReport,
    /// Stage 3A: Jittered unprotected AES-128 before and after resynchronization.
    pub jitter_audit: JitterAuditStage,
    /// Stage 3B: 1st-order CPA against 1st-order Boolean-masked AES-128 (expected defeated).
    pub cpa_masked_first_order: CpaReport,
    /// Stage 3C: 2nd-order Centered-Product CPA against Boolean-masked AES-128 (expected 16/16).
    pub cpa_masked_second_order: CpaReport,
    /// Stage 4A: Piret-Quisquater algebraic DFA against unprotected AES-128.
    pub dfa_unprotected: DfaReport,
    /// Stage 4B: Dual-Modular Redundant + Infective AES-128 fault audit (expected BLOCKED).
    pub dfa_redundancy_audit: RedundancyAuditReport,
    /// Stage 5: Consolidated FIPS 140-3 / ISO 17825 assurance verdict table.
    pub verdicts: Vec<AssuranceVerdictRow>,
    /// Total end-to-end execution duration in milliseconds.
    pub total_elapsed_ms: u64,
}

/// Executes the complete 5-stage `silicon-sca` hardware cryptographic assurance lab.
pub fn run_demo(seed: u64) -> Result<DemoReport, ScaError> {
    let started = Instant::now();
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let key = DEMO_TARGET_KEY;
    let fixed_pt = DEMO_FIXED_PLAINTEXT;

    // Stage 1: ISO/IEC 17825 TVLA (Fixed-vs-Random Welch's t-Test)
    let tvla_unprot_traces = TraceSet::acquire_tvla_unprotected(
        &key,
        &fixed_pt,
        400,
        TraceNoiseConfig::with_sigma(1.5),
        &mut rng,
    )?;
    let tvla_unprotected = run_tvla_partitioned(&tvla_unprot_traces, ISO_17825_THRESHOLD)?;

    let tvla_masked_traces = TraceSet::acquire_tvla_masked(
        &key,
        &fixed_pt,
        400,
        TraceNoiseConfig::with_sigma(0.55),
        &mut rng,
    )?;
    let tvla_masked = run_tvla_partitioned(&tvla_masked_traces, ISO_17825_THRESHOLD)?;

    // Stage 2: 1st-Order CPA on Noisy Unprotected AES-128
    let (unprot_traces, _) =
        TraceSet::acquire_unprotected(&key, 300, TraceNoiseConfig::with_sigma(1.5), &mut rng)?;
    let cpa_unprotected = run_cpa_first_order(&unprot_traces, Some(&key))?;

    // Stage 3A: Clock-Jitter Resynchronization + CPA
    let max_jitter = 4usize;
    let (jittered_traces, true_shifts) = TraceSet::acquire_unprotected(
        &key,
        300,
        TraceNoiseConfig::with_jitter(1.5, max_jitter),
        &mut rng,
    )?;
    let unaligned_cpa = run_cpa_first_order(&jittered_traces, Some(&key))?;
    let aligned = align_traces_auto(&jittered_traces, max_jitter * 2)?;
    let base_shift = true_shifts[0];
    let exact_shifts = aligned
        .shifts
        .iter()
        .zip(true_shifts.iter())
        .filter(|(&est, &actual)| est == actual - base_shift)
        .count();
    let exact_shift_accuracy = (exact_shifts as f64) / (true_shifts.len() as f64);
    let aligned_cpa = run_cpa_first_order(&aligned.traces, Some(&key))?;
    let jitter_audit = JitterAuditStage {
        max_jitter,
        alignment_mean_correlation: aligned.mean_correlation,
        exact_shift_accuracy,
        unaligned_cpa,
        aligned_cpa,
    };

    // Stage 3B: Boolean Masking Audit (1st-Order CPA defeated vs 2nd-Order Centered-Product CPA)
    let (masked_traces, _) =
        TraceSet::acquire_masked(&key, 1000, TraceNoiseConfig::with_sigma(0.55), &mut rng)?;
    let cpa_masked_first_order = run_cpa_first_order(&masked_traces, Some(&key))?;
    let cpa_masked_second_order = run_cpa_second_order(
        &masked_traces,
        MASKED_MASK_START..MASKED_MASK_START + 16,
        MASKED_SBOX_START..MASKED_SBOX_START + 16,
        Some(&key),
    )?;

    // Stage 4: Piret-Quisquater Algebraic DFA & Dual-Redundancy Verification
    let good_ct = encrypt_block(&key, &fixed_pt);
    let fault_specs = [
        FaultSpec::new(0, 0, 0x5a)?,
        FaultSpec::new(0, 1, 0xa3)?,
        FaultSpec::new(1, 0, 0x3c)?,
        FaultSpec::new(1, 2, 0xc7)?,
        FaultSpec::new(2, 1, 0x71)?,
        FaultSpec::new(2, 3, 0x9e)?,
        FaultSpec::new(3, 0, 0x4b)?,
        FaultSpec::new(3, 2, 0xe2)?,
    ];
    let mut faulted_cts = Vec::with_capacity(fault_specs.len());
    for &spec in &fault_specs {
        faulted_cts.push(encrypt_with_fault(&key, &fixed_pt, spec)?);
    }
    let dfa_unprotected = recover_key_from_ciphertexts(good_ct, &faulted_cts, Some(fixed_pt))?;
    let dfa_redundancy_audit = audit_dual_redundancy(&key, &fixed_pt, &fault_specs)?;

    // Stage 5: Consolidated Hardware Assurance Verdict Table
    let verdicts = build_verdict_table(&VerdictContext {
        tvla_unprotected: &tvla_unprotected,
        tvla_masked: &tvla_masked,
        cpa_unprotected: &cpa_unprotected,
        jitter_audit: &jitter_audit,
        cpa_masked_1st: &cpa_masked_first_order,
        cpa_masked_2nd: &cpa_masked_second_order,
        dfa_unprotected: &dfa_unprotected,
        dfa_redundancy: &dfa_redundancy_audit,
        target_key: &key,
    });

    Ok(DemoReport {
        seed,
        target_key_hex: hex::encode(key),
        tvla_unprotected,
        tvla_masked,
        cpa_unprotected,
        jitter_audit,
        cpa_masked_first_order,
        cpa_masked_second_order,
        dfa_unprotected,
        dfa_redundancy_audit,
        verdicts,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Formats a `DemoReport` into a structured human-readable hardware assurance terminal dossier.
pub fn format_demo_report(report: &DemoReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "=============================================================================="
    );
    let _ = writeln!(
        out,
        "  SILICON-SCA :: FIPS 140-3 / ISO 17825 Hardware Cryptographic Assurance Lab"
    );
    let _ = writeln!(
        out,
        "  Author: LIMITLESS (Barbu Mario-Mihael) | Seed: {} | Key: {}",
        report.seed, report.target_key_hex
    );
    let _ = writeln!(
        out,
        "==============================================================================\n"
    );

    // Stage 1
    let _ = writeln!(
        out,
        "[STAGE 1] ISO/IEC 17825 TVLA — Non-Specific Fixed-vs-Random Welch's t-Test"
    );
    let _ = writeln!(
        out,
        "  Target A: Unprotected AES-128 (N={} fixed + {} random, sigma=1.5)",
        report.tvla_unprotected.fixed_count, report.tvla_unprotected.random_count
    );
    let unprot_verdict = if report.tvla_unprotected.passed {
        "PASS"
    } else {
        "FAIL (LEAKAGE DETECTED)"
    };
    let _ = writeln!(
        out,
        "    Peak |t| = {:.2} @ cycle s{} | Leaking cycles = {} | Verdict: {}",
        report.tvla_unprotected.peak_abs_t,
        report.tvla_unprotected.peak_sample,
        report.tvla_unprotected.leaking_samples.len(),
        unprot_verdict
    );
    out.push_str(&render_tvla_waveform(&report.tvla_unprotected, 8));

    let _ = writeln!(
        out,
        "\n  Target B: 1st-Order Boolean-Masked AES-128 (N={} fixed + {} random, sigma=0.55)",
        report.tvla_masked.fixed_count, report.tvla_masked.random_count
    );
    let _ = writeln!(
        out,
        "    Peak |t| = {:.2} @ cycle s{} | Leaking cycles = {} | Verdict: {}",
        report.tvla_masked.peak_abs_t,
        report.tvla_masked.peak_sample,
        report.tvla_masked.leaking_samples.len(),
        if report.tvla_masked.passed {
            "PASS (NO 1ST-ORDER LEAKAGE)"
        } else {
            "FAIL (LEAKAGE DETECTED)"
        }
    );
    out.push_str(&render_tvla_waveform(&report.tvla_masked, 6));

    // Stage 2
    let _ = writeln!(
        out,
        "\n[STAGE 2] 1st-Order Correlation Power Analysis (Unprotected AES-128, N={}, sigma=1.5)",
        report.cpa_unprotected.num_traces
    );
    let _ = writeln!(out, "  Target Key   : {}", report.target_key_hex);
    let _ = writeln!(
        out,
        "  Recovered Key: {} ({}/16 bytes | {} | GE = {:.2} bits)",
        report.cpa_unprotected.recovered_key_hex,
        report.cpa_unprotected.recovered_bytes.unwrap_or(0),
        if report.cpa_unprotected.exact_key_match.unwrap_or(false) {
            "128/128 BITS EXACT MATCH"
        } else {
            "PARTIAL"
        },
        report.cpa_unprotected.guessing_entropy_bits.unwrap_or(128.0)
    );
    out.push_str(&format_cpa_table(&report.cpa_unprotected));

    // Stage 3
    let _ = writeln!(
        out,
        "\n[STAGE 3] Jitter Resynchronization & Boolean Masking Higher-Order Audit"
    );
    let _ = writeln!(
        out,
        "  3A. Clock-Jittered Unprotected AES-128 (N={}, jitter=+/-{} cycles, sigma=1.5)",
        report.jitter_audit.unaligned_cpa.num_traces, report.jitter_audit.max_jitter
    );
    let _ = writeln!(
        out,
        "      Before Alignment : {}/16 bytes recovered | mean |r| = {:.4} | GE = {:.2} bits",
        report.jitter_audit.unaligned_cpa.recovered_bytes.unwrap_or(0),
        report.jitter_audit.unaligned_cpa.mean_peak_abs_correlation,
        report.jitter_audit.unaligned_cpa.guessing_entropy_bits.unwrap_or(128.0)
    );
    let _ = writeln!(
        out,
        "      Cross-Corr Sync  : mean corr = {:.4} | exact shift lock = {:.1}%",
        report.jitter_audit.alignment_mean_correlation,
        report.jitter_audit.exact_shift_accuracy * 100.0
    );
    let _ = writeln!(
        out,
        "      After Alignment  : {}/16 bytes recovered ({}) | mean |r| = {:.4} | GE = {:.2} bits",
        report.jitter_audit.aligned_cpa.recovered_bytes.unwrap_or(0),
        report.jitter_audit.aligned_cpa.recovered_key_hex,
        report.jitter_audit.aligned_cpa.mean_peak_abs_correlation,
        report.jitter_audit.aligned_cpa.guessing_entropy_bits.unwrap_or(128.0)
    );
    let _ = writeln!(
        out,
        "  3B. 1st-Order Boolean-Masked AES-128 (N={}, sigma=0.55)",
        report.cpa_masked_first_order.num_traces
    );
    let _ = writeln!(
        out,
        "      1st-Order CPA    : {}/16 bytes | mean |r| = {:.4} | GE = {:.2} bits (MASK HOLDS)",
        report.cpa_masked_first_order.recovered_bytes.unwrap_or(0),
        report.cpa_masked_first_order.mean_peak_abs_correlation,
        report.cpa_masked_first_order.guessing_entropy_bits.unwrap_or(128.0)
    );
    let _ = writeln!(
        out,
        "      2nd-Order CPA    : {}/16 bytes ({}) | mean |r| = {:.4} | pairs = {} | GE = {:.2}b",
        report.cpa_masked_second_order.recovered_bytes.unwrap_or(0),
        report.cpa_masked_second_order.recovered_key_hex,
        report.cpa_masked_second_order.mean_peak_abs_correlation,
        report.cpa_masked_second_order.evaluated_features,
        report.cpa_masked_second_order.guessing_entropy_bits.unwrap_or(128.0)
    );

    // Stage 4
    let _ = writeln!(
        out,
        "\n[STAGE 4] Piret-Quisquater Algebraic DFA & Dual-Redundancy Verification"
    );
    let _ = writeln!(
        out,
        "  4A. Unprotected AES-128 ({} penultimate-round single-byte faults):",
        report.dfa_unprotected.total_faults_supplied
    );
    for d in &report.dfa_unprotected.diagonals {
        let diag_hex = hex::encode(d.recovered_bytes);
        let _ = writeln!(
            out,
            "      Col {} (bytes {:?}): 2^32 -> {:>4} (1st) -> {:>2} ({} faults) | K10={}",
            d.column,
            d.ciphertext_indices,
            d.candidates_after_first_fault,
            d.candidates_after_intersection,
            d.faults_used,
            diag_hex
        );
    }
    let _ = writeln!(
        out,
        "      Reconstructed K10 : {}",
        report.dfa_unprotected.round10_key_hex
    );
    let _ = writeln!(
        out,
        "      Inverted Master K0: {} (verified={} | exact_match={} | elapsed={} us)",
        report.dfa_unprotected.master_key_hex,
        report.dfa_unprotected.ciphertext_verified.unwrap_or(false),
        report.dfa_unprotected.master_key_hex == report.target_key_hex,
        report.dfa_unprotected.elapsed_micros
    );
    let _ = writeln!(
        out,
        "  4B. Dual-Modular Redundant + Infective AES-128 ({} faults injected):",
        report.dfa_redundancy_audit.faults_injected
    );
    let red_status = if report.dfa_redundancy_audit.dfa_blocked {
        "DFA BLOCKED"
    } else {
        "VULNERABLE"
    };
    let _ = writeln!(
        out,
        "      Faults Detected: {}/{} | Faulted Ciphertexts Leaked: {} | Status: {}",
        report.dfa_redundancy_audit.faults_detected,
        report.dfa_redundancy_audit.faults_injected,
        report.dfa_redundancy_audit.leaked_ciphertexts,
        red_status
    );

    // Stage 5
    let border = concat!(
        "  +----------------------------+---------------------------+",
        "------------------------+---------+"
    );
    let _ = writeln!(
        out,
        "\n[STAGE 5] FIPS 140-3 / ISO 17825 Hardware Cryptographic Assurance Verdict Table"
    );
    let _ = writeln!(out, "{border}");
    let _ = writeln!(
        out,
        "  | {:<26} | {:<25} | {:<22} | {:<7} |",
        "Target Implementation", "Assurance Test", "Observed Metric", "Verdict"
    );
    let _ = writeln!(out, "{border}");
    for row in &report.verdicts {
        let _ = writeln!(
            out,
            "  | {:<26} | {:<25} | {:<22} | {:<7} |",
            row.target, row.test_name, row.metric, row.verdict
        );
    }
    let _ = writeln!(out, "{border}");
    let _ = writeln!(out, "  Total lab runtime: {} ms", report.total_elapsed_ms);
    out
}

/// Formats a compact per-byte CPA key recovery table.
pub fn format_cpa_table(report: &CpaReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "  Byte | Target | Recov | Peak |r| | 2nd |r| | Peak Cycle |    SNR | PGE Rank"
    );
    let _ = writeln!(
        out,
        "  -----+--------+-------+----------+---------+------------+--------+---------"
    );
    for b in &report.bytes {
        let target_str = match b.true_key_byte {
            Some(t) => format!("0x{t:02x}"),
            None => "  --".to_string(),
        };
        let rank_str = match b.pge_rank {
            Some(r) => format!("{r:>3}"),
            None => " --".to_string(),
        };
        let loc_str = match b.peak_pair {
            Some((t1, t2)) => format!("(s{t1:02},s{t2:02})"),
            None => format!("   s{:02}    ", b.peak_sample),
        };
        let _ = writeln!(
            out,
            "   {:>2}  |  {}  |  0x{:02x} |  {:.4}  |  {:.4} | {} | {:>6.2} |   {}",
            b.byte_index,
            target_str,
            b.best_key_byte,
            b.best_abs_correlation,
            b.second_best_abs_correlation,
            loc_str,
            b.snr_estimate,
            rank_str
        );
    }
    out
}

struct VerdictContext<'a> {
    tvla_unprotected: &'a TvlaReport,
    tvla_masked: &'a TvlaReport,
    cpa_unprotected: &'a CpaReport,
    jitter_audit: &'a JitterAuditStage,
    cpa_masked_1st: &'a CpaReport,
    cpa_masked_2nd: &'a CpaReport,
    dfa_unprotected: &'a DfaReport,
    dfa_redundancy: &'a RedundancyAuditReport,
    target_key: &'a [u8; 16],
}

fn verdict_str(passed: bool, pass_label: &str) -> String {
    if passed {
        pass_label.to_string()
    } else {
        "FAIL".to_string()
    }
}

fn build_verdict_table(ctx: &VerdictContext<'_>) -> Vec<AssuranceVerdictRow> {
    vec![
        AssuranceVerdictRow {
            target: "Unprotected AES-128".to_string(),
            test_name: "TVLA Welch's t-Test".to_string(),
            metric: format!("peak |t| = {:.2}", ctx.tvla_unprotected.peak_abs_t),
            verdict: verdict_str(ctx.tvla_unprotected.passed, "PASS"),
        },
        AssuranceVerdictRow {
            target: "1st-Order Boolean Masked".to_string(),
            test_name: "TVLA Welch's t-Test".to_string(),
            metric: format!("peak |t| = {:.2}", ctx.tvla_masked.peak_abs_t),
            verdict: verdict_str(ctx.tvla_masked.passed, "PASS"),
        },
        AssuranceVerdictRow {
            target: "Unprotected AES-128".to_string(),
            test_name: "1st-Order CPA".to_string(),
            metric: format!(
                "{}/16 bytes (GE {:.1}b)",
                ctx.cpa_unprotected.recovered_bytes.unwrap_or(0),
                ctx.cpa_unprotected.guessing_entropy_bits.unwrap_or(128.0)
            ),
            verdict: verdict_str(!ctx.cpa_unprotected.exact_key_match.unwrap_or(false), "PASS"),
        },
        AssuranceVerdictRow {
            target: "Jitter-Only AES-128".to_string(),
            test_name: "Cross-Corr Sync + CPA".to_string(),
            metric: format!(
                "{}/16 -> {}/16 bytes",
                ctx.jitter_audit.unaligned_cpa.recovered_bytes.unwrap_or(0),
                ctx.jitter_audit.aligned_cpa.recovered_bytes.unwrap_or(0)
            ),
            verdict: verdict_str(
                !ctx.jitter_audit.aligned_cpa.exact_key_match.unwrap_or(false),
                "PASS",
            ),
        },
        AssuranceVerdictRow {
            target: "1st-Order Boolean Masked".to_string(),
            test_name: "1st-Order CPA".to_string(),
            metric: format!(
                "{}/16 bytes (GE {:.1}b)",
                ctx.cpa_masked_1st.recovered_bytes.unwrap_or(0),
                ctx.cpa_masked_1st.guessing_entropy_bits.unwrap_or(128.0)
            ),
            verdict: verdict_str(ctx.cpa_masked_1st.recovered_bytes.unwrap_or(16) <= 2, "PASS"),
        },
        AssuranceVerdictRow {
            target: "1st-Order Boolean Masked".to_string(),
            test_name: "2nd-Order Centered CPA".to_string(),
            metric: format!(
                "{}/16 bytes (GE {:.1}b)",
                ctx.cpa_masked_2nd.recovered_bytes.unwrap_or(0),
                ctx.cpa_masked_2nd.guessing_entropy_bits.unwrap_or(128.0)
            ),
            verdict: verdict_str(!ctx.cpa_masked_2nd.exact_key_match.unwrap_or(false), "PASS"),
        },
        AssuranceVerdictRow {
            target: "Unprotected AES-128".to_string(),
            test_name: "Piret-Quisquater DFA".to_string(),
            metric: format!(
                "{} faults -> {} us",
                ctx.dfa_unprotected.total_faults_supplied, ctx.dfa_unprotected.elapsed_micros
            ),
            verdict: verdict_str(ctx.dfa_unprotected.master_key != *ctx.target_key, "PASS"),
        },
        AssuranceVerdictRow {
            target: "Dual-Redundant AES-128".to_string(),
            test_name: "Piret-Quisquater DFA".to_string(),
            metric: format!(
                "{}/{} caught, {} leaked",
                ctx.dfa_redundancy.faults_detected,
                ctx.dfa_redundancy.faults_injected,
                ctx.dfa_redundancy.leaked_ciphertexts
            ),
            verdict: verdict_str(ctx.dfa_redundancy.dfa_blocked, "BLOCKED"),
        },
    ]
}
