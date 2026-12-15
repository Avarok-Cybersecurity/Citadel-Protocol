//! The benchmark history every regression bench appends to (SSOT for its format, included by each
//! bench with `#[path = "common/history.rs"]`): one JSON line per (suite, case) in
//! `bench/history.jsonl` (git-ignored; CI keeps it in a per-runner cache), compared by
//! `ci/bench_compare.py` only against entries from the same runner.
//!
//! A line is recorded only when `BENCH_RUNNER` names the machine: an unnamed machine's numbers
//! cannot be compared with anything, so they are printed and not stored.

#![allow(dead_code)]

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

/// Percentiles of a sample, nearest-rank.
pub struct Percentiles {
    pub p50: f64,
    pub p99: f64,
    pub p999: f64,
}

/// Percentiles of `samples` in `unit_per_sec` units (1e6 for microseconds).
pub fn percentiles(samples: &mut [Duration], unit_per_sec: f64) -> Percentiles {
    assert!(!samples.is_empty(), "no samples to take percentiles of");
    samples.sort_unstable();
    let at = |p: f64| {
        let i = ((p * (samples.len() as f64 - 1.0)).round() as usize).min(samples.len() - 1);
        samples[i].as_secs_f64() * unit_per_sec
    };
    Percentiles {
        p50: at(0.50),
        p99: at(0.99),
        p999: at(0.999),
    }
}

/// One measurement. `p999` is `None` where the suite takes too few samples for it.
pub struct Entry<'a> {
    pub suite: &'a str,
    pub case: &'a str,
    pub p50: f64,
    pub p99: f64,
    pub p999: Option<f64>,
    pub unit: &'a str,
}

fn command_out(cmd: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(cmd).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The one-minute load average, the context every number is read in.
pub fn load_average() -> f64 {
    let raw = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .or_else(|| command_out("sysctl", &["-n", "vm.loadavg"]))
        .expect("no load average on this platform (/proc/loadavg or sysctl vm.loadavg)");
    raw.trim_start_matches('{')
        .split_whitespace()
        .next()
        .and_then(|v| v.parse().ok())
        .expect("an unparseable load average")
}

fn commit() -> String {
    std::env::var("BENCH_COMMIT")
        .ok()
        .or_else(|| command_out("git", &["rev-parse", "HEAD"]))
        .expect("no commit: set BENCH_COMMIT or run inside the git checkout")
}

fn history_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bench/history.jsonl")
}

/// Prints `entry`, and appends it to the history when `BENCH_RUNNER` is set.
pub fn record(entry: &Entry<'_>) {
    let load = load_average();
    let p999 = entry.p999.map_or("null".to_string(), |v| format!("{v:.3}"));
    println!(
        "[{}/{}] p50 {:.3} p99 {:.3} p999 {} {} (load {load:.2})",
        entry.suite, entry.case, entry.p50, entry.p99, p999, entry.unit
    );
    let Ok(runner) = std::env::var("BENCH_RUNNER") else {
        println!("  (not recorded: set BENCH_RUNNER to store this in bench/history.jsonl)");
        return;
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    let line = format!(
        "{{\"suite\":\"{}\",\"case\":\"{}\",\"p50\":{:.3},\"p99\":{:.3},\"p999\":{p999},\"unit\":\"{}\",\"commit\":\"{}\",\"runner\":\"{runner}\",\"load\":{load:.2},\"ts\":{ts}}}\n",
        entry.suite, entry.case, entry.p50, entry.p99, entry.unit, commit()
    );
    let path = history_path();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("cannot open {}: {e}", path.display()));
    file.write_all(line.as_bytes())
        .unwrap_or_else(|e| panic!("cannot append to {}: {e}", path.display()));
}
