use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use rand_chacha::ChaCha20Rng;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};

use crate::aes::{
    encrypt_masked_with_trace, encrypt_unprotected_with_trace, parse_block_hex, TraceNoiseConfig,
    MASKED_TRACE_LEN, UNPROTECTED_TRACE_LEN,
};
use crate::error::ScaError;

const BINARY_MAGIC: &[u8; 4] = b"SSCA";
const BINARY_VERSION: u8 = 1;
const FLAG_HAS_GROUPS: u8 = 0x01;

/// Matrix of acquired power traces paired with plaintexts, ciphertexts, and optional TVLA groups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSet {
    /// 16-byte AES plaintexts, one per trace.
    pub plaintexts: Vec<[u8; 16]>,
    /// 16-byte AES ciphertexts, one per trace.
    pub ciphertexts: Vec<[u8; 16]>,
    /// Number of time samples (clock cycles) in every trace.
    pub num_samples: usize,
    /// Row-major matrix of length `num_traces() * num_samples`.
    pub samples: Vec<f64>,
    /// Optional TVLA class labels (`true` = Fixed group, `false` = Random group).
    pub groups: Option<Vec<bool>>,
}

impl TraceSet {
    /// Validates dimensions and finiteness and constructs a `TraceSet`.
    pub fn new(
        plaintexts: Vec<[u8; 16]>,
        ciphertexts: Vec<[u8; 16]>,
        num_samples: usize,
        samples: Vec<f64>,
        groups: Option<Vec<bool>>,
    ) -> Result<Self, ScaError> {
        let num_traces = plaintexts.len();
        if num_traces == 0 {
            return Err(ScaError::InvalidTraceSet("trace set cannot be empty".to_string()));
        }
        if ciphertexts.len() != num_traces {
            return Err(ScaError::InvalidTraceSet(format!(
                "plaintext count ({num_traces}) does not match ciphertext count ({})",
                ciphertexts.len()
            )));
        }
        if num_samples == 0 {
            return Err(ScaError::InvalidTraceSet(
                "traces must contain at least one time sample".to_string(),
            ));
        }
        let expected_len = num_traces.checked_mul(num_samples).ok_or_else(|| {
            ScaError::InvalidTraceSet("trace matrix dimensions overflowed usize".to_string())
        })?;
        if samples.len() != expected_len {
            return Err(ScaError::InvalidTraceSet(format!(
                "expected {expected_len} total samples ({num_traces} x {num_samples}), got {}",
                samples.len()
            )));
        }
        if let Some(bad_len) = groups.as_ref().map(Vec::len).filter(|&len| len != num_traces) {
            return Err(ScaError::InvalidTraceSet(format!(
                "group label count ({bad_len}) does not match trace count ({num_traces})"
            )));
        }
        if let Some((idx, _)) = samples.iter().enumerate().find(|(_, &v)| !v.is_finite()) {
            return Err(ScaError::InvalidTraceSet(format!(
                "non-finite sample encountered at flat index {idx}"
            )));
        }

        Ok(Self {
            plaintexts,
            ciphertexts,
            num_samples,
            samples,
            groups,
        })
    }

    /// Number of traces in the dataset.
    pub fn num_traces(&self) -> usize {
        self.plaintexts.len()
    }

    /// Returns the sample slice for trace `idx`, if in range.
    pub fn trace(&self, idx: usize) -> Option<&[f64]> {
        let start = idx.checked_mul(self.num_samples)?;
        let end = start.checked_add(self.num_samples)?;
        self.samples.get(start..end)
    }

    /// Iterates over every trace row as a `&[f64]` slice of length `num_samples`.
    pub fn rows(&self) -> std::slice::ChunksExact<'_, f64> {
        self.samples.chunks_exact(self.num_samples)
    }

    /// Acquires synthetic power traces from unprotected AES-128 with random plaintexts.
    ///
    /// Returns `(trace_set, applied_jitter_shifts)`.
    pub fn acquire_unprotected(
        key: &[u8; 16],
        num_traces: usize,
        noise: TraceNoiseConfig,
        rng: &mut ChaCha20Rng,
    ) -> Result<(Self, Vec<isize>), ScaError> {
        let mut plaintexts = Vec::with_capacity(num_traces);
        let mut ciphertexts = Vec::with_capacity(num_traces);
        let mut samples = Vec::with_capacity(num_traces * UNPROTECTED_TRACE_LEN);
        let mut shifts = Vec::with_capacity(num_traces);

        for _ in 0..num_traces {
            let mut pt = [0u8; 16];
            rng.fill_bytes(&mut pt);
            let (ct, trace, shift) = encrypt_unprotected_with_trace(key, &pt, noise, rng);
            plaintexts.push(pt);
            ciphertexts.push(ct);
            samples.extend_from_slice(&trace);
            shifts.push(shift);
        }

        let set = Self::new(plaintexts, ciphertexts, UNPROTECTED_TRACE_LEN, samples, None)?;
        Ok((set, shifts))
    }

    /// Acquires synthetic power traces from 1st-order Boolean-masked AES-128.
    ///
    /// Returns `(trace_set, applied_jitter_shifts)`.
    pub fn acquire_masked(
        key: &[u8; 16],
        num_traces: usize,
        noise: TraceNoiseConfig,
        rng: &mut ChaCha20Rng,
    ) -> Result<(Self, Vec<isize>), ScaError> {
        let mut plaintexts = Vec::with_capacity(num_traces);
        let mut ciphertexts = Vec::with_capacity(num_traces);
        let mut samples = Vec::with_capacity(num_traces * MASKED_TRACE_LEN);
        let mut shifts = Vec::with_capacity(num_traces);

        for _ in 0..num_traces {
            let mut pt = [0u8; 16];
            rng.fill_bytes(&mut pt);
            let (ct, trace, shift) = encrypt_masked_with_trace(key, &pt, noise, rng);
            plaintexts.push(pt);
            ciphertexts.push(ct);
            samples.extend_from_slice(&trace);
            shifts.push(shift);
        }

        let set = Self::new(plaintexts, ciphertexts, MASKED_TRACE_LEN, samples, None)?;
        Ok((set, shifts))
    }

    /// Acquires an interleaved Fixed-vs-Random TVLA trace set from unprotected AES-128.
    pub fn acquire_tvla_unprotected(
        key: &[u8; 16],
        fixed_pt: &[u8; 16],
        traces_per_group: usize,
        noise: TraceNoiseConfig,
        rng: &mut ChaCha20Rng,
    ) -> Result<Self, ScaError> {
        acquire_tvla_interleaved(
            key,
            fixed_pt,
            traces_per_group,
            UNPROTECTED_TRACE_LEN,
            noise,
            rng,
            false,
        )
    }

    /// Acquires an interleaved Fixed-vs-Random TVLA trace set from Boolean-masked AES-128.
    pub fn acquire_tvla_masked(
        key: &[u8; 16],
        fixed_pt: &[u8; 16],
        traces_per_group: usize,
        noise: TraceNoiseConfig,
        rng: &mut ChaCha20Rng,
    ) -> Result<Self, ScaError> {
        acquire_tvla_interleaved(
            key,
            fixed_pt,
            traces_per_group,
            MASKED_TRACE_LEN,
            noise,
            rng,
            true,
        )
    }

    /// Partitions a trace set into `(fixed_group, random_group)` for Fixed-vs-Random TVLA.
    ///
    /// Uses explicit `groups` labels when present; otherwise automatically classifies the most
    /// frequently occurring plaintext as the Fixed group and all remaining traces as Random.
    pub fn split_by_group(&self) -> Result<(Self, Self), ScaError> {
        let flags: Vec<bool> = match &self.groups {
            Some(g) => g.clone(),
            None => infer_fixed_group_flags(&self.plaintexts)?,
        };

        let mut f_pt = Vec::new();
        let mut f_ct = Vec::new();
        let mut f_samples = Vec::new();
        let mut r_pt = Vec::new();
        let mut r_ct = Vec::new();
        let mut r_samples = Vec::new();

        for (i, &is_fixed) in flags.iter().enumerate() {
            let row = self.trace(i).ok_or_else(|| {
                ScaError::InvalidTraceSet(format!("trace index {i} out of bounds"))
            })?;
            if is_fixed {
                f_pt.push(self.plaintexts[i]);
                f_ct.push(self.ciphertexts[i]);
                f_samples.extend_from_slice(row);
            } else {
                r_pt.push(self.plaintexts[i]);
                r_ct.push(self.ciphertexts[i]);
                r_samples.extend_from_slice(row);
            }
        }

        if f_pt.len() < 2 || r_pt.len() < 2 {
            return Err(ScaError::InsufficientData {
                operation: "TVLA partition".to_string(),
                reason: format!(
                    "need >= 2 traces per group, found fixed={} random={}",
                    f_pt.len(),
                    r_pt.len()
                ),
            });
        }

        let fixed_set = Self::new(f_pt, f_ct, self.num_samples, f_samples, None)?;
        let random_set = Self::new(r_pt, r_ct, self.num_samples, r_samples, None)?;
        Ok((fixed_set, random_set))
    }

    /// Exports the trace set to CSV text (`plaintext,ciphertext,[group,]s0,s1,...`).
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        out.push_str("plaintext,ciphertext");
        if self.groups.is_some() {
            out.push_str(",group");
        }
        for s in 0..self.num_samples {
            let _ = write!(out, ",s{s}");
        }
        out.push('\n');

        for (i, row) in self.rows().enumerate() {
            out.push_str(&hex::encode(self.plaintexts[i]));
            out.push(',');
            out.push_str(&hex::encode(self.ciphertexts[i]));
            if let Some(ref g) = self.groups {
                out.push(',');
                out.push_str(if g[i] { "fixed" } else { "random" });
            }
            for &val in row {
                let _ = write!(out, ",{val:.6}");
            }
            out.push('\n');
        }
        out
    }

    /// Parses a `TraceSet` from CSV text.
    pub fn from_csv(content: &str) -> Result<Self, ScaError> {
        let mut lines = content.lines().enumerate().filter(|(_, l)| !l.trim().is_empty());
        let (header_idx, header_line) = lines.next().ok_or_else(|| ScaError::InvalidCsv {
            line: 1,
            reason: "empty CSV input".to_string(),
        })?;
        let headers: Vec<&str> = header_line.split(',').map(str::trim).collect();
        if headers.len() < 3
            || !headers[0].eq_ignore_ascii_case("plaintext")
            || !headers[1].eq_ignore_ascii_case("ciphertext")
        {
            return Err(ScaError::InvalidCsv {
                line: header_idx + 1,
                reason: "header must start with 'plaintext,ciphertext,...'".to_string(),
            });
        }

        let has_group = headers[2].eq_ignore_ascii_case("group");
        let sample_start = if has_group { 3 } else { 2 };
        if headers.len() <= sample_start {
            return Err(ScaError::InvalidCsv {
                line: header_idx + 1,
                reason: "header contains no sample columns".to_string(),
            });
        }
        let num_samples = headers.len() - sample_start;

        let mut plaintexts = Vec::new();
        let mut ciphertexts = Vec::new();
        let mut samples = Vec::new();
        let mut groups = if has_group { Some(Vec::new()) } else { None };

        for (line_idx, raw_line) in lines {
            let line_no = line_idx + 1;
            let fields: Vec<&str> = raw_line.split(',').map(str::trim).collect();
            if fields.len() != headers.len() {
                return Err(ScaError::InvalidCsv {
                    line: line_no,
                    reason: format!(
                        "expected {} columns, found {}",
                        headers.len(),
                        fields.len()
                    ),
                });
            }

            let pt = parse_block_hex("plaintext", fields[0]).map_err(|err| {
                ScaError::InvalidCsv {
                    line: line_no,
                    reason: err.to_string(),
                }
            })?;
            let ct = parse_block_hex("ciphertext", fields[1]).map_err(|err| {
                ScaError::InvalidCsv {
                    line: line_no,
                    reason: err.to_string(),
                }
            })?;

            if let Some(ref mut g_vec) = groups {
                let flag = match fields[2].to_ascii_lowercase().as_str() {
                    "fixed" | "1" | "true" => true,
                    "random" | "0" | "false" => false,
                    other => {
                        return Err(ScaError::InvalidCsv {
                            line: line_no,
                            reason: format!(
                                "invalid group value '{other}' (expected fixed/random or 1/0)"
                            ),
                        });
                    }
                };
                g_vec.push(flag);
            }

            for (col_off, raw_val) in fields[sample_start..].iter().enumerate() {
                let parsed: f64 = raw_val.parse().map_err(|_| ScaError::InvalidCsv {
                    line: line_no,
                    reason: format!("invalid float '{raw_val}' at sample s{col_off}"),
                })?;
                if !parsed.is_finite() {
                    return Err(ScaError::InvalidCsv {
                        line: line_no,
                        reason: format!("non-finite float at sample s{col_off}"),
                    });
                }
                samples.push(parsed);
            }

            plaintexts.push(pt);
            ciphertexts.push(ct);
        }

        if plaintexts.is_empty() {
            return Err(ScaError::InvalidCsv {
                line: header_idx + 1,
                reason: "CSV header present but contains zero trace rows".to_string(),
            });
        }

        Self::new(plaintexts, ciphertexts, num_samples, samples, groups)
    }

    /// Writes the trace set to a CSV file on disk.
    pub fn write_csv_file(&self, path: &Path) -> Result<(), ScaError> {
        fs::write(path, self.to_csv())?;
        Ok(())
    }

    /// Reads and parses a `TraceSet` from a CSV file on disk.
    pub fn read_csv_file(path: &Path) -> Result<Self, ScaError> {
        let content = fs::read_to_string(path)?;
        Self::from_csv(&content)
    }

    /// Encodes the trace set into the compact `SSCA` binary format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ScaError> {
        let num_traces_u32 = u32::try_from(self.num_traces()).map_err(|_| {
            ScaError::InvalidBinaryTrace("trace count exceeds u32::MAX".to_string())
        })?;
        let num_samples_u32 = u32::try_from(self.num_samples).map_err(|_| {
            ScaError::InvalidBinaryTrace("sample count exceeds u32::MAX".to_string())
        })?;

        let has_groups = self.groups.is_some();
        let flags = if has_groups { FLAG_HAS_GROUPS } else { 0 };
        let row_bytes = 32 + usize::from(has_groups) + self.num_samples * 8;
        let mut buf = Vec::with_capacity(14 + self.num_traces() * row_bytes);

        buf.extend_from_slice(BINARY_MAGIC);
        buf.push(BINARY_VERSION);
        buf.push(flags);
        buf.extend_from_slice(&num_traces_u32.to_le_bytes());
        buf.extend_from_slice(&num_samples_u32.to_le_bytes());

        for (i, row) in self.rows().enumerate() {
            buf.extend_from_slice(&self.plaintexts[i]);
            buf.extend_from_slice(&self.ciphertexts[i]);
            if let Some(ref g) = self.groups {
                buf.push(u8::from(g[i]));
            }
            for &v in row {
                buf.extend_from_slice(&v.to_le_bytes());
            }
        }
        Ok(buf)
    }

    /// Decodes a `TraceSet` from the compact `SSCA` binary format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ScaError> {
        if bytes.len() < 14 {
            return Err(ScaError::InvalidBinaryTrace(
                "buffer shorter than 14-byte SSCA header".to_string(),
            ));
        }
        if &bytes[0..4] != BINARY_MAGIC {
            return Err(ScaError::InvalidBinaryTrace(
                "magic header mismatch (expected 'SSCA')".to_string(),
            ));
        }
        let version = bytes[4];
        if version != BINARY_VERSION {
            return Err(ScaError::InvalidBinaryTrace(format!(
                "unsupported binary trace version {version}"
            )));
        }
        let flags = bytes[5];
        if (flags & !FLAG_HAS_GROUPS) != 0 {
            return Err(ScaError::InvalidBinaryTrace(format!(
                "unknown binary header flags 0x{flags:02x}"
            )));
        }
        let has_groups = (flags & FLAG_HAS_GROUPS) != 0;

        let num_traces = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let num_samples = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        if num_traces == 0 || num_samples == 0 {
            return Err(ScaError::InvalidBinaryTrace(
                "binary trace header specifies zero traces or samples".to_string(),
            ));
        }

        let row_bytes = num_samples
            .checked_mul(8)
            .and_then(|s| s.checked_add(32 + usize::from(has_groups)))
            .ok_or_else(|| ScaError::InvalidBinaryTrace("row byte size overflow".to_string()))?;
        let expected_total = num_traces
            .checked_mul(row_bytes)
            .and_then(|p| p.checked_add(14))
            .ok_or_else(|| ScaError::InvalidBinaryTrace("payload byte size overflow".to_string()))?;
        if bytes.len() != expected_total {
            return Err(ScaError::InvalidBinaryTrace(format!(
                "expected {expected_total} bytes, got {}",
                bytes.len()
            )));
        }

        let mut plaintexts = Vec::with_capacity(num_traces);
        let mut ciphertexts = Vec::with_capacity(num_traces);
        let mut samples = Vec::with_capacity(num_traces * num_samples);
        let mut groups = if has_groups {
            Some(Vec::with_capacity(num_traces))
        } else {
            None
        };

        let mut cursor = 14;
        for _ in 0..num_traces {
            let mut pt = [0u8; 16];
            let mut ct = [0u8; 16];
            pt.copy_from_slice(&bytes[cursor..cursor + 16]);
            cursor += 16;
            ct.copy_from_slice(&bytes[cursor..cursor + 16]);
            cursor += 16;

            if let Some(ref mut g_vec) = groups {
                let raw_flag = bytes[cursor];
                cursor += 1;
                match raw_flag {
                    0 => g_vec.push(false),
                    1 => g_vec.push(true),
                    other => {
                        return Err(ScaError::InvalidBinaryTrace(format!(
                            "invalid group byte {other} (expected 0 or 1)"
                        )));
                    }
                }
            }

            for _ in 0..num_samples {
                let raw = [
                    bytes[cursor],
                    bytes[cursor + 1],
                    bytes[cursor + 2],
                    bytes[cursor + 3],
                    bytes[cursor + 4],
                    bytes[cursor + 5],
                    bytes[cursor + 6],
                    bytes[cursor + 7],
                ];
                cursor += 8;
                let val = f64::from_le_bytes(raw);
                if !val.is_finite() {
                    return Err(ScaError::InvalidBinaryTrace(
                        "binary trace payload contains non-finite float".to_string(),
                    ));
                }
                samples.push(val);
            }

            plaintexts.push(pt);
            ciphertexts.push(ct);
        }

        Self::new(plaintexts, ciphertexts, num_samples, samples, groups)
    }

    /// Writes the trace set in compact binary `SSCA` format.
    pub fn write_binary_file(&self, path: &Path) -> Result<(), ScaError> {
        let bytes = self.to_bytes()?;
        fs::write(path, bytes)?;
        Ok(())
    }

    /// Reads a `TraceSet` from a compact binary `SSCA` file.
    pub fn read_binary_file(path: &Path) -> Result<Self, ScaError> {
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }
}

fn acquire_tvla_interleaved(
    key: &[u8; 16],
    fixed_pt: &[u8; 16],
    traces_per_group: usize,
    trace_len: usize,
    noise: TraceNoiseConfig,
    rng: &mut ChaCha20Rng,
    masked: bool,
) -> Result<TraceSet, ScaError> {
    if traces_per_group < 2 {
        return Err(ScaError::InsufficientData {
            operation: "TVLA acquisition".to_string(),
            reason: "traces_per_group must be >= 2".to_string(),
        });
    }

    let total = traces_per_group * 2;
    let mut order = Vec::with_capacity(total);
    order.resize(traces_per_group, true);
    order.resize(total, false);

    // Fisher-Yates shuffle to eliminate temporal acquisition bias per ISO 17825.
    for i in (1..total).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        order.swap(i, j);
    }

    let mut plaintexts = Vec::with_capacity(total);
    let mut ciphertexts = Vec::with_capacity(total);
    let mut samples = Vec::with_capacity(total * trace_len);

    for &is_fixed in &order {
        let pt = if is_fixed {
            *fixed_pt
        } else {
            let mut random_pt = [0u8; 16];
            rng.fill_bytes(&mut random_pt);
            random_pt
        };
        let (ct, trace, _) = if masked {
            encrypt_masked_with_trace(key, &pt, noise, rng)
        } else {
            encrypt_unprotected_with_trace(key, &pt, noise, rng)
        };
        plaintexts.push(pt);
        ciphertexts.push(ct);
        samples.extend_from_slice(&trace);
    }

    TraceSet::new(plaintexts, ciphertexts, trace_len, samples, Some(order))
}

fn infer_fixed_group_flags(plaintexts: &[[u8; 16]]) -> Result<Vec<bool>, ScaError> {
    let mut counts: HashMap<[u8; 16], usize> = HashMap::new();
    for &pt in plaintexts {
        *counts.entry(pt).or_insert(0) += 1;
    }

    let (best_pt, best_count) = counts
        .into_iter()
        .max_by_key(|&(_, count)| count)
        .ok_or_else(|| ScaError::InvalidTraceSet("empty plaintext list".to_string()))?;

    if best_count < 2 || plaintexts.len() - best_count < 2 {
        return Err(ScaError::InsufficientData {
            operation: "TVLA auto-partition".to_string(),
            reason: "trace set lacks a distinct fixed plaintext group (add a 'group' column)"
                .to_string(),
        });
    }

    Ok(plaintexts.iter().map(|&pt| pt == best_pt).collect())
}
