#![forbid(unsafe_code)]
//! `silicon-sca`: Pure-Rust FIPS 140-3 / ISO 17825 hardware cryptographic side-channel
//! and fault-analysis assurance suite.
//!
//! Provides zero-dependency FIPS-197 AES-128 (with invertible Round-10 key schedule,
//! 1st-order Boolean masking, and Dual-Modular Redundant + Infective fault countermeasures),
//! Welch's t-test TVLA with ASCII oscilloscope rendering, sliding-window Pearson
//! cross-correlation jitter alignment, FWHT-accelerated 1st-order & 2nd-order CPA, and
//! Piret-Quisquater algebraic penultimate-round DFA.
//!
//! # Quick Start
//!
//! ```
//! use silicon_sca::aes::{decrypt_block, encrypt_block, expand_key_128, invert_round10_key};
//!
//! let key = [
//!     0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
//!     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
//! ];
//! let pt = [
//!     0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
//!     0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
//! ];
//! let ct = encrypt_block(&key, &pt);
//! assert_eq!(decrypt_block(&key, &ct), pt);
//! let rkeys = expand_key_128(&key);
//! assert_eq!(invert_round10_key(&rkeys[10]), key);
//! ```

pub mod aes;
pub mod align;
pub mod cpa;
pub mod demo;
pub mod dfa;
pub mod error;
pub mod trace;
pub mod tvla;
