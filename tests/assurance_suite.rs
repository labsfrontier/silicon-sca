use std::error::Error;
use std::process::Command;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use tempfile::tempdir;

use silicon_sca::aes::{
    decrypt_block, encrypt_block, encrypt_dual_redundant, encrypt_masked_with_trace,
    encrypt_unprotected_with_trace, encrypt_with_fault, expand_key_128, gf_mul, hamming_weight,
    invert_round10_key, FaultSpec, FaultStage, TraceNoiseConfig, INV_SBOX, MASKED_MASK_START,
    MASKED_SBOX_START, SBOX, UNPROTECTED_PREAMBLE_LEN, UNPROTECTED_PREAMBLE_START,
    UNPROTECTED_SBOX_START, UNPROTECTED_TRACE_LEN,
};
use silicon_sca::align::{align_traces, align_traces_auto};
use silicon_sca::cpa::{
    run_cpa_first_order, run_cpa_second_order, run_cpa_second_order_auto, CpaReport,
};
use silicon_sca::demo::{run_demo, DemoReport, DEMO_FIXED_PLAINTEXT, DEMO_TARGET_KEY};
use silicon_sca::dfa::{
    audit_dual_redundancy, candidates_for_single_fault, identify_faulted_column,
    recover_key_from_ciphertexts, recover_key_from_faults, DfaReport, FaultPair, DIAGONALS,
};
use silicon_sca::error::ScaError;
use silicon_sca::trace::TraceSet;
use silicon_sca::tvla::{
    render_tvla_waveform, run_tvla_partitioned, welch_t_statistic, TvlaReport, ISO_17825_THRESHOLD,
};

type TestResult = Result<(), Box<dyn Error>>;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_silicon-sca")
}

#[test]
fn test_aes128_fips197_appendix_b_encrypt_decrypt() {
    let key = DEMO_TARGET_KEY;
    let pt = DEMO_FIXED_PLAINTEXT;
    let expected_ct = [
        0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b,
        0x32,
    ];

    let ct = encrypt_block(&key, &pt);
    assert_eq!(ct, expected_ct);
    assert_eq!(decrypt_block(&key, &ct), pt);
}

#[test]
fn test_aes128_fips197_appendix_c1_encrypt_decrypt() {
    let key = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let pt = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let expected_ct = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5,
        0x5a,
    ];

    let ct = encrypt_block(&key, &pt);
    assert_eq!(ct, expected_ct);
    assert_eq!(decrypt_block(&key, &ct), pt);
}

#[test]
fn test_sbox_and_inv_sbox_algebraic_bijection() {
    fn gf_inv(a: u8) -> u8 {
        if a == 0 {
            return 0;
        }
        // a^254 in GF(2^8) equals a^(-1) by Lagrange's theorem.
        let mut res = 1u8;
        let mut base = a;
        let mut exp = 254u8;
        while exp > 0 {
            if (exp & 1) != 0 {
                res = gf_mul(res, base);
            }
            base = gf_mul(base, base);
            exp >>= 1;
        }
        res
    }

    for x in 0..=255u8 {
        let s = SBOX[usize::from(x)];
        assert_eq!(INV_SBOX[usize::from(s)], x);
        assert_eq!(SBOX[usize::from(INV_SBOX[usize::from(x)])], x);

        let inv = gf_inv(x);
        let affine = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        assert_eq!(s, affine);
    }
}

#[test]
fn test_round10_key_schedule_inversion_exact() {
    let fips_rkeys = expand_key_128(&DEMO_TARGET_KEY);
    let expected_k10 = [
        0xd0, 0x14, 0xf9, 0xa8, 0xc9, 0xee, 0x25, 0x89, 0xe1, 0x3f, 0x0c, 0xc8, 0xb6, 0x63, 0x0c,
        0xa6,
    ];
    assert_eq!(fips_rkeys[10], expected_k10);
    assert_eq!(invert_round10_key(&fips_rkeys[10]), DEMO_TARGET_KEY);

    let mut rng = ChaCha20Rng::seed_from_u64(0x1234_5678);
    for _ in 0..64 {
        let mut key = [0u8; 16];
        rng.fill_bytes(&mut key);
        let rkeys = expand_key_128(&key);
        assert_eq!(invert_round10_key(&rkeys[10]), key);
    }
}

#[test]
fn test_boolean_masked_aes_functional_equivalence() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xbeef_cafe);
    let noise = TraceNoiseConfig::with_sigma(0.5);

    for _ in 0..64 {
        let mut key = [0u8; 16];
        let mut pt = [0u8; 16];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut pt);

        let expected = encrypt_block(&key, &pt);
        let (masked_ct, trace, shift) = encrypt_masked_with_trace(&key, &pt, noise, &mut rng);
        assert_eq!(masked_ct, expected);
        assert_eq!(trace.len(), 64);
        assert_eq!(shift, 0);
    }
}

#[test]
fn test_dual_redundant_aes_clean_and_fault_detection() -> TestResult {
    let expected = encrypt_block(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT);
    let clean = encrypt_dual_redundant(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, None)?;
    assert_eq!(clean, expected);

    for col in 0..4 {
        for row in 0..4 {
            let spec = FaultSpec::new(col, row, 0x55)?;
            let res = encrypt_dual_redundant(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, Some(spec));
            assert!(matches!(res, Err(ScaError::FaultDetected { divergent_bytes: 4 })));
        }
    }
    Ok(())
}

#[test]
fn test_welch_t_statistic_exact_analytical_formula() -> TestResult {
    // Group A: mean = 10.0, unbiased var = 4.0, N = 4 -> var/N = 1.0
    let a = [8.0, 9.0, 11.0, 12.0];
    // wait: sample var of [8,9,11,12] = (4+1+1+4)/3 = 10/3
    // Group B: [4, 6, 8], mean = 6.0, unbiased var = (4+0+4)/2 = 4.0, N = 3 -> var/N = 4/3
    let b = [4.0, 6.0, 8.0];
    let expected_se = (10.0f64 / 12.0 + 4.0 / 3.0).sqrt();
    let expected_t = (10.0 - 6.0) / expected_se;
    let actual_t = welch_t_statistic(&a, &b)?;
    assert!((actual_t - expected_t).abs() < 1e-12);

    // Zero-variance identical distributions yield t = 0.0.
    let c = [5.0, 5.0, 5.0];
    assert_eq!(welch_t_statistic(&c, &c)?, 0.0);

    // Rejects group smaller than 2 samples.
    assert!(welch_t_statistic(&[1.0], &b).is_err());
    Ok(())
}

#[test]
fn test_tvla_unprotected_fails_and_masked_passes() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let unprot = TraceSet::acquire_tvla_unprotected(
        &DEMO_TARGET_KEY,
        &DEMO_FIXED_PLAINTEXT,
        350,
        TraceNoiseConfig::with_sigma(1.5),
        &mut rng,
    )?;
    let report_unprot = run_tvla_partitioned(&unprot, ISO_17825_THRESHOLD)?;
    assert!(!report_unprot.passed);
    assert!(report_unprot.peak_abs_t > 10.0);
    assert!(!report_unprot.leaking_samples.is_empty());
    assert!(
        (UNPROTECTED_SBOX_START..UNPROTECTED_SBOX_START + 16).contains(&report_unprot.peak_sample)
    );

    let masked = TraceSet::acquire_tvla_masked(
        &DEMO_TARGET_KEY,
        &DEMO_FIXED_PLAINTEXT,
        350,
        TraceNoiseConfig::with_sigma(0.55),
        &mut rng,
    )?;
    let report_masked = run_tvla_partitioned(&masked, ISO_17825_THRESHOLD)?;
    assert!(report_masked.passed);
    assert!(report_masked.peak_abs_t < ISO_17825_THRESHOLD);
    assert!(report_masked.leaking_samples.is_empty());
    Ok(())
}

#[test]
fn test_tvla_ascii_waveform_rendering_bounds() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(99);
    let unprot = TraceSet::acquire_tvla_unprotected(
        &DEMO_TARGET_KEY,
        &DEMO_FIXED_PLAINTEXT,
        200,
        TraceNoiseConfig::with_sigma(1.2),
        &mut rng,
    )?;
    let fail_report = run_tvla_partitioned(&unprot, ISO_17825_THRESHOLD)?;
    let fail_plot = render_tvla_waveform(&fail_report, 8);
    assert!(fail_plot.contains("4.5 threshold"));
    assert!(fail_plot.contains('#'));
    assert!(fail_plot.lines().all(|line| line.len() <= 96));

    // Synthetic long trace (200 samples) with all values below threshold must downsample cleanly.
    let pass_report = TvlaReport {
        fixed_count: 100,
        random_count: 100,
        num_samples: 200,
        threshold: ISO_17825_THRESHOLD,
        t_values: vec![1.2; 200],
        peak_abs_t: 1.2,
        peak_sample: 0,
        leaking_samples: Vec::new(),
        passed: true,
    };
    let pass_plot = render_tvla_waveform(&pass_report, 6);
    assert!(pass_plot.contains("4.5 threshold"));
    assert!(!pass_plot.contains('#'));
    assert!(pass_plot.lines().all(|line| line.len() <= 96));
    Ok(())
}

#[test]
fn test_cross_correlation_align_recovers_exact_known_shifts() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(777);
    let known_shifts: [isize; 12] = [0, 3, -2, 4, -4, 1, -3, 2, 0, -1, 4, -2];
    let noise = TraceNoiseConfig::with_sigma(0.8);

    let mut plaintexts = Vec::new();
    let mut ciphertexts = Vec::new();
    let mut samples = Vec::new();

    for &shift in &known_shifts {
        let mut pt = [0u8; 16];
        rng.fill_bytes(&mut pt);
        let (ct, base_trace, _) =
            encrypt_unprotected_with_trace(&DEMO_TARGET_KEY, &pt, noise, &mut rng);

        let mut shifted = Vec::with_capacity(UNPROTECTED_TRACE_LEN);
        for t in 0..UNPROTECTED_TRACE_LEN {
            let src = t as isize - shift;
            if (0..UNPROTECTED_TRACE_LEN as isize).contains(&src) {
                shifted.push(base_trace[src as usize]);
            } else {
                shifted.push(10.0);
            }
        }
        plaintexts.push(pt);
        ciphertexts.push(ct);
        samples.extend_from_slice(&shifted);
    }

    let set = TraceSet::new(plaintexts, ciphertexts, UNPROTECTED_TRACE_LEN, samples, None)?;
    let ref_win = UNPROTECTED_PREAMBLE_START..UNPROTECTED_PREAMBLE_START + UNPROTECTED_PREAMBLE_LEN;
    let aligned = align_traces(&set, ref_win, 5)?;
    assert_eq!(aligned.shifts, known_shifts);
    assert!(aligned.mean_correlation > 0.94);
    Ok(())
}

#[test]
fn test_cpa_fwht_matches_naive_pearson_to_machine_precision() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(5150);
    let (traces, _) = TraceSet::acquire_unprotected(
        &DEMO_TARGET_KEY,
        60,
        TraceNoiseConfig::with_sigma(1.2),
        &mut rng,
    )?;
    let report = run_cpa_first_order(&traces, Some(&DEMO_TARGET_KEY))?;

    let n = traces.num_traces() as f64;
    for byte_res in &report.bytes {
        let b = byte_res.byte_index;
        let k = byte_res.best_key_byte;
        let t = byte_res.peak_sample;

        let h: Vec<f64> = traces
            .plaintexts
            .iter()
            .map(|pt| f64::from(hamming_weight(SBOX[usize::from(pt[b] ^ k)])))
            .collect();
        let x: Vec<f64> = traces.rows().map(|row| row[t]).collect();
        let mh = h.iter().sum::<f64>() / n;
        let mx = x.iter().sum::<f64>() / n;

        let mut num = 0.0;
        let mut sh = 0.0;
        let mut sx = 0.0;
        for (&hi, &xi) in h.iter().zip(x.iter()) {
            let dh = hi - mh;
            let dx = xi - mx;
            num += dh * dx;
            sh += dh * dh;
            sx += dx * dx;
        }
        let naive_r = num / (sh * sx).sqrt();
        assert!((byte_res.best_correlation - naive_r).abs() < 1e-12);
    }
    Ok(())
}

#[test]
fn test_cpa_first_order_full_128bit_key_recovery_noisy() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(1337);
    let (traces, _) = TraceSet::acquire_unprotected(
        &DEMO_TARGET_KEY,
        300,
        TraceNoiseConfig::with_sigma(1.5),
        &mut rng,
    )?;
    let report = run_cpa_first_order(&traces, Some(&DEMO_TARGET_KEY))?;

    assert_eq!(report.recovered_key, DEMO_TARGET_KEY);
    assert_eq!(report.recovered_bytes, Some(16));
    assert_eq!(report.exact_key_match, Some(true));
    assert_eq!(report.guessing_entropy_bits, Some(0.0));
    assert!(report.mean_peak_abs_correlation > 0.55);
    for (idx, b) in report.bytes.iter().enumerate() {
        assert_eq!(b.pge_rank, Some(0));
        assert_eq!(b.peak_sample, UNPROTECTED_SBOX_START + idx);
    }
    Ok(())
}

#[test]
fn test_cpa_first_order_defeated_by_boolean_masking() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(2025);
    let (masked_traces, _) = TraceSet::acquire_masked(
        &DEMO_TARGET_KEY,
        800,
        TraceNoiseConfig::with_sigma(0.55),
        &mut rng,
    )?;
    let report = run_cpa_first_order(&masked_traces, Some(&DEMO_TARGET_KEY))?;

    assert_eq!(report.exact_key_match, Some(false));
    assert!(report.recovered_bytes.is_some_and(|n| n <= 2));
    assert!(report.guessing_entropy_bits.is_some_and(|ge| ge > 60.0));
    Ok(())
}

#[test]
fn test_cpa_second_order_breaks_first_order_boolean_masking() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(2026);
    let (masked_traces, _) = TraceSet::acquire_masked(
        &DEMO_TARGET_KEY,
        1000,
        TraceNoiseConfig::with_sigma(0.55),
        &mut rng,
    )?;
    let report = run_cpa_second_order(
        &masked_traces,
        MASKED_MASK_START..MASKED_MASK_START + 16,
        MASKED_SBOX_START..MASKED_SBOX_START + 16,
        Some(&DEMO_TARGET_KEY),
    )?;

    assert_eq!(report.order, 2);
    assert_eq!(report.recovered_key, DEMO_TARGET_KEY);
    assert_eq!(report.recovered_bytes, Some(16));
    assert_eq!(report.exact_key_match, Some(true));
    assert_eq!(report.guessing_entropy_bits, Some(0.0));
    for (idx, b) in report.bytes.iter().enumerate() {
        assert_eq!(b.peak_pair, Some((MASKED_MASK_START + idx, MASKED_SBOX_START + idx)));
        assert!(b.best_correlation < -0.20);
    }
    Ok(())
}

#[test]
fn test_cpa_second_order_auto_blind_poi_recovery() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(9001);
    let (masked_traces, _) = TraceSet::acquire_masked(
        &DEMO_TARGET_KEY,
        1100,
        TraceNoiseConfig::with_sigma(0.50),
        &mut rng,
    )?;
    let report = run_cpa_second_order_auto(&masked_traces, Some(&DEMO_TARGET_KEY))?;

    assert_eq!(report.order, 2);
    assert_eq!(report.recovered_key, DEMO_TARGET_KEY);
    assert_eq!(report.exact_key_match, Some(true));
    assert_eq!(report.guessing_entropy_bits, Some(0.0));
    Ok(())
}

#[test]
fn test_jittered_cpa_fails_unaligned_then_recovers_16_of_16_after_align() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(4242);
    let max_jitter = 4usize;
    let (jittered, _) = TraceSet::acquire_unprotected(
        &DEMO_TARGET_KEY,
        300,
        TraceNoiseConfig::with_jitter(1.5, max_jitter),
        &mut rng,
    )?;

    let before = run_cpa_first_order(&jittered, Some(&DEMO_TARGET_KEY))?;
    assert_eq!(before.exact_key_match, Some(false));
    assert!(before.recovered_bytes.is_some_and(|n| n <= 2));

    let aligned = align_traces_auto(&jittered, max_jitter * 2)?;
    let after = run_cpa_first_order(&aligned.traces, Some(&DEMO_TARGET_KEY))?;
    assert_eq!(after.recovered_key, DEMO_TARGET_KEY);
    assert_eq!(after.recovered_bytes, Some(16));
    assert_eq!(after.exact_key_match, Some(true));
    assert_eq!(after.guessing_entropy_bits, Some(0.0));
    Ok(())
}

#[test]
fn test_dfa_single_fault_candidate_reduction() -> TestResult {
    let rkeys = expand_key_128(&DEMO_TARGET_KEY);
    let k10 = rkeys[10];
    let good = encrypt_block(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT);

    for col in 0..4 {
        let faulted = encrypt_with_fault(
            &DEMO_TARGET_KEY,
            &DEMO_FIXED_PLAINTEXT,
            FaultSpec::new(col, 1, 0x7a)?,
        )?;
        assert_eq!(identify_faulted_column(&good, &faulted)?, col);

        let cands = candidates_for_single_fault(&good, &faulted, col);
        assert!((400..=3000).contains(&cands.len()));
        let true_diag = [
            k10[DIAGONALS[col][0]],
            k10[DIAGONALS[col][1]],
            k10[DIAGONALS[col][2]],
            k10[DIAGONALS[col][3]],
        ];
        assert!(cands.contains(&true_diag));
    }
    Ok(())
}

#[test]
fn test_dfa_two_faults_per_column_exact_128bit_recovery() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(0xdead_beef);
    let mut key = [0u8; 16];
    let mut pt = [0u8; 16];
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut pt);

    let good = encrypt_block(&key, &pt);
    let specs = [
        FaultSpec::new(0, 0, 0x11)?,
        FaultSpec::new(0, 2, 0x89)?,
        FaultSpec::new(1, 1, 0x22)?,
        FaultSpec::new(1, 3, 0xab)?,
        FaultSpec::new(2, 0, 0x33)?,
        FaultSpec::new(2, 1, 0xcd)?,
        FaultSpec::new(3, 2, 0x44)?,
        FaultSpec::new(3, 3, 0xef)?,
    ];
    let mut faulted = Vec::new();
    for spec in specs {
        faulted.push(encrypt_with_fault(&key, &pt, spec)?);
    }

    let report = recover_key_from_ciphertexts(good, &faulted, Some(pt))?;
    assert_eq!(report.master_key, key);
    assert_eq!(report.round10_key, expand_key_128(&key)[10]);
    assert_eq!(report.ciphertext_verified, Some(true));
    assert!(report.diagonals.iter().all(|d| d.candidates_after_intersection == 1));
    Ok(())
}

#[test]
fn test_dfa_before_penultimate_subbytes_stage_also_recovers_key() -> TestResult {
    let good = encrypt_block(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT);
    // Injecting at end of FIPS-197 Round 8 (before Round 9 SubBytes/ShiftRows/MixColumns):
    // row 0 stays in the same column, while row 1 shifts left by 1 column.
    let specs = [
        FaultSpec::with_stage(0, 0, 0x37, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(1, 1, 0x91, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(1, 0, 0x52, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(2, 1, 0xa4, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(2, 0, 0x6b, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(3, 1, 0xc3, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(3, 0, 0x7d, FaultStage::BeforePenultimateSubBytes)?,
        FaultSpec::with_stage(0, 1, 0xe8, FaultStage::BeforePenultimateSubBytes)?,
    ];

    let mut faulted = Vec::new();
    for spec in specs {
        faulted.push(encrypt_with_fault(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, spec)?);
    }
    let report = recover_key_from_ciphertexts(good, &faulted, Some(DEMO_FIXED_PLAINTEXT))?;
    assert_eq!(report.master_key, DEMO_TARGET_KEY);
    assert_eq!(report.ciphertext_verified, Some(true));
    Ok(())
}

#[test]
fn test_dfa_rejects_unfaulted_wrong_and_corrupt_ciphertexts() -> TestResult {
    let good = encrypt_block(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT);

    // Unfaulted ciphertext (identical to good).
    assert!(identify_faulted_column(&good, &good).is_err());

    // Single-byte corruption (not 4 bytes).
    let mut one_byte = good;
    one_byte[0] ^= 0xff;
    assert!(identify_faulted_column(&good, &one_byte).is_err());

    // 4-byte non-diagonal corruption (indices 0, 1, 2, 3 are not a ShiftRows diagonal).
    let mut bad_diag = good;
    for byte in bad_diag.iter_mut().take(4) {
        *byte ^= 0x42;
    }
    assert!(identify_faulted_column(&good, &bad_diag).is_err());

    // Missing column faults (only column 0 supplied).
    let f0a =
        encrypt_with_fault(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, FaultSpec::new(0, 0, 0x12)?)?;
    let f0b =
        encrypt_with_fault(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, FaultSpec::new(0, 1, 0x34)?)?;
    assert!(recover_key_from_ciphertexts(good, &[f0a, f0b], None).is_err());

    // Valid faults paired with WRONG plaintext must fail verification.
    let mut all_faults = Vec::new();
    for col in 0..4 {
        all_faults.push(encrypt_with_fault(
            &DEMO_TARGET_KEY,
            &DEMO_FIXED_PLAINTEXT,
            FaultSpec::new(col, 0, 0x19)?,
        )?);
        all_faults.push(encrypt_with_fault(
            &DEMO_TARGET_KEY,
            &DEMO_FIXED_PLAINTEXT,
            FaultSpec::new(col, 2, 0x84)?,
        )?);
    }
    let wrong_pt = [0u8; 16];
    assert!(recover_key_from_ciphertexts(good, &all_faults, Some(wrong_pt)).is_err());

    // Corrupt diagonal fault pair (random XOR on diagonal bytes of a valid column).
    let mut corrupt = good;
    for &idx in &DIAGONALS[0] {
        corrupt[idx] ^= 0xaa;
    }
    let mut mixed = all_faults;
    mixed[0] = corrupt;
    let pairs: Vec<FaultPair> = mixed
        .iter()
        .map(|&f| FaultPair {
            good,
            faulted: f,
            plaintext: None,
        })
        .collect();
    assert!(recover_key_from_faults(&pairs).is_err());
    Ok(())
}

#[test]
fn test_dfa_dual_redundancy_blocks_fault_campaign() -> TestResult {
    let mut specs = Vec::new();
    for col in 0..4 {
        for row in 0..4 {
            specs.push(FaultSpec::new(col, row, (col * 17 + row * 31 + 5) as u8)?);
        }
    }
    let audit = audit_dual_redundancy(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, &specs)?;
    assert_eq!(audit.faults_injected, 16);
    assert_eq!(audit.faults_detected, 16);
    assert_eq!(audit.leaked_ciphertexts, 0);
    assert!(audit.dfa_blocked);
    Ok(())
}

#[test]
fn test_csv_and_binary_trace_roundtrip() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(31415);
    let dir = tempdir()?;

    // Grouped TVLA trace set roundtrip (CSV + SSCA binary).
    let tvla_set = TraceSet::acquire_tvla_unprotected(
        &DEMO_TARGET_KEY,
        &DEMO_FIXED_PLAINTEXT,
        12,
        TraceNoiseConfig::with_sigma(1.0),
        &mut rng,
    )?;
    let csv_path = dir.path().join("tvla.csv");
    let bin_path = dir.path().join("tvla.bin");
    tvla_set.write_csv_file(&csv_path)?;
    tvla_set.write_binary_file(&bin_path)?;

    let from_csv = TraceSet::read_csv_file(&csv_path)?;
    let from_bin = TraceSet::read_binary_file(&bin_path)?;
    assert_eq!(from_csv.num_traces(), tvla_set.num_traces());
    assert_eq!(from_csv.num_samples, tvla_set.num_samples);
    assert_eq!(from_csv.plaintexts, tvla_set.plaintexts);
    assert_eq!(from_csv.ciphertexts, tvla_set.ciphertexts);
    assert_eq!(from_csv.groups, tvla_set.groups);
    for (&a, &b) in from_csv.samples.iter().zip(tvla_set.samples.iter()) {
        assert!((a - b).abs() < 1e-5);
    }
    assert_eq!(from_bin.samples, tvla_set.samples);
    assert_eq!(from_bin.groups, tvla_set.groups);

    // Ungrouped CPA trace set roundtrip.
    let (cpa_set, _) = TraceSet::acquire_unprotected(
        &DEMO_TARGET_KEY,
        10,
        TraceNoiseConfig::with_sigma(0.5),
        &mut rng,
    )?;
    let parsed_cpa = TraceSet::from_csv(&cpa_set.to_csv())?;
    assert_eq!(parsed_cpa.groups, None);
    assert_eq!(parsed_cpa.plaintexts, cpa_set.plaintexts);
    Ok(())
}

#[test]
fn test_malformed_csv_and_binary_rejection() {
    let blk = "00112233445566778899aabbccddeeff";
    assert!(TraceSet::from_csv("").is_err());
    assert!(TraceSet::from_csv("bad,header,s0\n").is_err());
    assert!(TraceSet::from_csv("plaintext,ciphertext,s0\n").is_err());
    assert!(TraceSet::from_csv(&format!("plaintext,ciphertext,s0\nnothex,{blk},1.0\n")).is_err());
    assert!(TraceSet::from_csv(&format!("plaintext,ciphertext,s0,s1\n{blk},{blk},1.0\n")).is_err());
    assert!(TraceSet::from_csv(&format!("plaintext,ciphertext,s0\n{blk},{blk},NaN\n")).is_err());
    let bad_grp = format!("plaintext,ciphertext,group,s0\n{blk},{blk},maybe,1.0\n");
    assert!(TraceSet::from_csv(&bad_grp).is_err());

    // Binary rejections: short buffer, bad magic, bad version, truncated payload.
    assert!(TraceSet::from_bytes(b"short").is_err());
    assert!(TraceSet::from_bytes(b"NOPE\x01\x00\x01\x00\x00\x00\x01\x00\x00\x00").is_err());
    assert!(TraceSet::from_bytes(b"SSCA\x09\x00\x01\x00\x00\x00\x01\x00\x00\x00").is_err());
    assert!(TraceSet::from_bytes(b"SSCA\x01\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00").is_err());
}

#[test]
fn test_demo_report_json_serialization_and_metrics() -> TestResult {
    let report = run_demo(2026)?;
    assert!(!report.tvla_unprotected.passed);
    assert!(report.tvla_masked.passed);
    assert_eq!(report.cpa_unprotected.exact_key_match, Some(true));
    assert_eq!(report.jitter_audit.unaligned_cpa.exact_key_match, Some(false));
    assert_eq!(report.jitter_audit.aligned_cpa.exact_key_match, Some(true));
    assert_eq!(report.cpa_masked_first_order.exact_key_match, Some(false));
    assert_eq!(report.cpa_masked_second_order.exact_key_match, Some(true));
    assert_eq!(report.dfa_unprotected.master_key, DEMO_TARGET_KEY);
    assert!(report.dfa_redundancy_audit.dfa_blocked);

    let json = serde_json::to_string_pretty(&report)?;
    let decoded: DemoReport = serde_json::from_str(&json)?;
    assert_eq!(decoded.target_key_hex, hex::encode(DEMO_TARGET_KEY));
    assert_eq!(decoded.verdicts.len(), 8);
    Ok(())
}

#[test]
fn test_cli_demo_and_demo_json_smoke() -> TestResult {
    let text_out = Command::new(bin_path()).args(["demo", "--seed", "2026"]).output()?;
    assert!(text_out.status.success());
    let stdout = String::from_utf8(text_out.stdout)?;
    assert!(stdout.contains("SILICON-SCA"));
    assert!(stdout.contains("LIMITLESS (Barbu Mario-Mihael)"));
    assert!(stdout.contains("128/128 BITS EXACT MATCH"));
    assert!(stdout.contains("DFA BLOCKED"));

    let json_out = Command::new(bin_path()).args(["demo", "--seed", "2026", "--json"]).output()?;
    assert!(json_out.status.success());
    let parsed: DemoReport = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(parsed.dfa_unprotected.master_key, DEMO_TARGET_KEY);
    assert_eq!(parsed.cpa_unprotected.recovered_key, DEMO_TARGET_KEY);
    assert_eq!(parsed.cpa_masked_second_order.recovered_key, DEMO_TARGET_KEY);
    Ok(())
}

#[test]
fn test_cli_tvla_csv_smoke() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(8080);
    let dir = tempdir()?;
    let csv_path = dir.path().join("tvla_unprot.csv");
    let set = TraceSet::acquire_tvla_unprotected(
        &DEMO_TARGET_KEY,
        &DEMO_FIXED_PLAINTEXT,
        250,
        TraceNoiseConfig::with_sigma(1.4),
        &mut rng,
    )?;
    set.write_csv_file(&csv_path)?;

    let out = Command::new(bin_path())
        .arg("tvla")
        .arg(csv_path)
        .args(["--threshold", "4.5", "--json"])
        .output()?;
    assert!(out.status.success());
    let parsed: TvlaReport = serde_json::from_slice(&out.stdout)?;
    assert!(!parsed.passed);
    assert!(parsed.peak_abs_t > 4.5);
    Ok(())
}

#[test]
fn test_cli_cpa_order1_aligned_and_order2_smoke() -> TestResult {
    let mut rng = ChaCha20Rng::seed_from_u64(6060);
    let dir = tempdir()?;

    // 1st-order CPA with --align on jittered unprotected traces.
    let jitter_csv = dir.path().join("jittered.csv");
    let (jittered, _) = TraceSet::acquire_unprotected(
        &DEMO_TARGET_KEY,
        280,
        TraceNoiseConfig::with_jitter(1.4, 3),
        &mut rng,
    )?;
    jittered.write_csv_file(&jitter_csv)?;

    let out1 = Command::new(bin_path())
        .arg("cpa")
        .arg(jitter_csv)
        .args(["--order", "1", "--align", "--max-shift", "6", "--json"])
        .output()?;
    assert!(out1.status.success());
    let rep1: CpaReport = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(rep1.recovered_key, DEMO_TARGET_KEY);

    // 2nd-order blind CPA on 1st-order Boolean-masked traces.
    let masked_csv = dir.path().join("masked.csv");
    let (masked, _) = TraceSet::acquire_masked(
        &DEMO_TARGET_KEY,
        1050,
        TraceNoiseConfig::with_sigma(0.50),
        &mut rng,
    )?;
    masked.write_csv_file(&masked_csv)?;

    let out2 = Command::new(bin_path())
        .arg("cpa")
        .arg(masked_csv)
        .args(["--order", "2", "--json"])
        .output()?;
    assert!(out2.status.success());
    let rep2: CpaReport = serde_json::from_slice(&out2.stdout)?;
    assert_eq!(rep2.order, 2);
    assert_eq!(rep2.recovered_key, DEMO_TARGET_KEY);
    Ok(())
}

#[test]
fn test_cli_dfa_smoke_and_error_exit() -> TestResult {
    let good = encrypt_block(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT);
    let specs = [
        FaultSpec::new(0, 0, 0x5a)?,
        FaultSpec::new(0, 1, 0xa3)?,
        FaultSpec::new(1, 0, 0x3c)?,
        FaultSpec::new(1, 2, 0xc7)?,
        FaultSpec::new(2, 1, 0x71)?,
        FaultSpec::new(2, 3, 0x9e)?,
        FaultSpec::new(3, 0, 0x4b)?,
        FaultSpec::new(3, 2, 0xe2)?,
    ];
    let mut fault_hexes = Vec::new();
    for spec in specs {
        let ct = encrypt_with_fault(&DEMO_TARGET_KEY, &DEMO_FIXED_PLAINTEXT, spec)?;
        fault_hexes.push(hex::encode(ct));
    }

    let ok_out = Command::new(bin_path())
        .args([
            "dfa",
            "--good",
            &hex::encode(good),
            "--faults",
            &fault_hexes.join(","),
            "--plaintext",
            &hex::encode(DEMO_FIXED_PLAINTEXT),
            "--json",
        ])
        .output()?;
    assert!(ok_out.status.success());
    let parsed: DfaReport = serde_json::from_slice(&ok_out.stdout)?;
    assert_eq!(parsed.master_key, DEMO_TARGET_KEY);
    assert_eq!(parsed.ciphertext_verified, Some(true));

    // Error exit on unfaulted ciphertext.
    let bad_out = Command::new(bin_path())
        .args(["dfa", "--good", &hex::encode(good), "--faults", &hex::encode(good)])
        .output()?;
    assert!(!bad_out.status.success());
    Ok(())
}
