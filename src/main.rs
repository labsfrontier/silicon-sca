#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use silicon_sca::aes::parse_block_hex;
use silicon_sca::align::align_traces_auto;
use silicon_sca::cpa::{run_cpa_first_order, run_cpa_second_order_auto};
use silicon_sca::demo::{format_cpa_table, format_demo_report, run_demo};
use silicon_sca::dfa::recover_key_from_ciphertexts;
use silicon_sca::error::ScaError;
use silicon_sca::trace::TraceSet;
use silicon_sca::tvla::{render_tvla_waveform, run_tvla_partitioned, ISO_17825_THRESHOLD};

#[derive(Debug, Parser)]
#[command(
    name = "silicon-sca",
    version,
    author = "LIMITLESS (Barbu Mario-Mihael)",
    about = "FIPS 140-3 / ISO 17825 Hardware Side-Channel & Fault-Analysis Assurance Suite"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Execute the live 5-stage hardware cryptographic assurance lab.
    Demo {
        /// Deterministic ChaCha20 PRNG seed for reproducible trace acquisition.
        #[arg(long, default_value_t = 2026)]
        seed: u64,
        /// Emit structured JSON output instead of human-readable terminal tables.
        #[arg(long)]
        json: bool,
    },
    /// Run ISO/IEC 17825 non-specific Fixed-vs-Random Welch's t-test TVLA on a CSV trace file.
    Tvla {
        /// Path to CSV trace matrix (`plaintext,ciphertext,[group,]s0,s1,...`).
        traces: PathBuf,
        /// Absolute t-statistic leakage threshold (default: 4.5 per ISO 17825).
        #[arg(long, default_value_t = ISO_17825_THRESHOLD)]
        threshold: f64,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run 1st-order or 2nd-order Correlation Power Analysis (CPA) on a CSV trace file.
    Cpa {
        /// Path to CSV trace matrix (`plaintext,ciphertext,[group,]s0,s1,...`).
        traces: PathBuf,
        /// Attack order: 1 (univariate HW CPA) or 2 (bivariate centered-product CPA).
        #[arg(long, default_value_t = 1)]
        order: u8,
        /// Apply sliding-window Pearson cross-correlation jitter alignment before CPA.
        #[arg(long)]
        align: bool,
        /// Maximum lag (+/- samples) searched when `--align` is enabled.
        #[arg(long, default_value_t = 8)]
        max_shift: usize,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run Piret-Quisquater algebraic penultimate-round DFA to recover an AES-128 master key.
    Dfa {
        /// Valid unfaulted ciphertext (32 hex characters).
        #[arg(long)]
        good: String,
        /// Comma-separated faulted ciphertexts (32 hex chars each, >= 2 per column).
        #[arg(long, required = true, value_delimiter = ',')]
        faults: Vec<String>,
        /// Optional plaintext (32 hex characters) to cryptographically verify the recovered key.
        #[arg(long)]
        plaintext: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cli: Cli) -> Result<(), ScaError> {
    match cli.command {
        Commands::Demo { seed, json } => {
            let report = run_demo(seed)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_demo_report(&report));
            }
            Ok(())
        }
        Commands::Tvla { traces, threshold, json } => {
            let set = TraceSet::read_csv_file(&traces)?;
            let report = run_tvla_partitioned(&set, threshold)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let verdict = if report.passed { "PASS" } else { "FAIL" };
                println!(
                    "TVLA: {verdict} | N=({},{}) | Peak |t|={:.2} @ s{} | Thr={:.1} | Leaks={}",
                    report.fixed_count,
                    report.random_count,
                    report.peak_abs_t,
                    report.peak_sample,
                    report.threshold,
                    report.leaking_samples.len()
                );
                print!("{}", render_tvla_waveform(&report, 10));
            }
            Ok(())
        }
        Commands::Cpa { traces, order, align, max_shift, json } => {
            let raw = TraceSet::read_csv_file(&traces)?;
            let working = if align {
                align_traces_auto(&raw, max_shift)?.traces
            } else {
                raw
            };
            let report = match order {
                1 => run_cpa_first_order(&working, None)?,
                2 => run_cpa_second_order_auto(&working, None)?,
                other => {
                    return Err(ScaError::InvalidParameter(format!(
                        "unsupported CPA order {other} (expected 1 or 2)"
                    )));
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "CPA Order-{} | N={} | L={} | Features={} | Mean |r|={:.4} | Mean SNR={:.2}",
                    report.order,
                    report.num_traces,
                    report.num_samples,
                    report.evaluated_features,
                    report.mean_peak_abs_correlation,
                    report.mean_snr
                );
                println!("Recovered 128-bit Key: {}", report.recovered_key_hex);
                print!("{}", format_cpa_table(&report));
            }
            Ok(())
        }
        Commands::Dfa { good, faults, plaintext, json } => {
            let good_block = parse_block_hex("good", &good)?;
            let mut fault_blocks = Vec::with_capacity(faults.len());
            for (idx, item) in faults.iter().enumerate() {
                fault_blocks.push(parse_block_hex(&format!("fault[{idx}]"), item)?);
            }
            let pt_block = match plaintext {
                Some(ref p) => Some(parse_block_hex("plaintext", p)?),
                None => None,
            };
            let report = recover_key_from_ciphertexts(good_block, &fault_blocks, pt_block)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Piret-Quisquater AES-128 DFA | Faults={} | Elapsed={} us",
                    report.total_faults_supplied, report.elapsed_micros
                );
                for d in &report.diagonals {
                    println!(
                        "  Col {} (bytes {:?}): 2^32 -> {} -> {} | K10={:02x}{:02x}{:02x}{:02x}",
                        d.column,
                        d.ciphertext_indices,
                        d.candidates_after_first_fault,
                        d.candidates_after_intersection,
                        d.recovered_bytes[0],
                        d.recovered_bytes[1],
                        d.recovered_bytes[2],
                        d.recovered_bytes[3]
                    );
                }
                println!("Round-10 Subkey (K10): {}", report.round10_key_hex);
                println!("Master Key      (K0) : {}", report.master_key_hex);
                if let Some(verified) = report.ciphertext_verified {
                    println!("Ciphertext Verified  : {verified}");
                }
            }
            Ok(())
        }
    }
}
