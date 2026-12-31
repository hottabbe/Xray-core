//! Deterministic fuzz/property helpers and benchmark support for M10.
//!
//! The benchmark binary and the fuzz/property/stress integration tests share
//! this crate. No external fuzzing framework is used: [`fuzz::Rng`] is a small
//! xorshift generator and [`fuzz::run`] applies bounded, deterministic
//! mutations to fixed seeds.

pub mod fuzz;
pub mod stats;
