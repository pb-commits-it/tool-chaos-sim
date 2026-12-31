//! CLI entrypoint for `tool-chaos-sim`.

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand, ValueEnum};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tool_chaos_core::cassette::Cassette;
use tool_chaos_core::dag::{run_custom_dag_spec, run_dag_suite_checked, DagSpec};
use tool_chaos_core::fault::{ExpectedResolution, FaultSchedule};
use tool_chaos_core::fuzz::{run_adversarial_fuzz, FuzzCategory, FuzzConfig};
use tool_chaos_core::invariants::InvariantConfig;
use tool_chaos_core::metrics::SuiteRuntimeMode;
use tool_chaos_core::proxy::sse::{SseLiveProxyConfig, SseProxyConfig, SseProxyHandle};
use tool_chaos_core::proxy::stdio::{
    run_stdio_proxy, run_stdio_record, run_stdio_replay, StdioProxyOptions,
};
use tool_chaos_core::scorecard::{
    build_scorecard, load_bounded_scorecard_json, render_junit_xml, render_sarif_2_1_0, GatePolicy,
};
use tool_chaos_core::session::ChaosSession;
use tool_chaos_core::shrink::{
    build_minimized_cassette, diff_cassettes, load_bounded_json, shrink_trace, ShrinkConfig,
    ShrinkPredicate, TraceCall,
};
use tool_chaos_core::stream_probe::{run_stream_probe_suite, ProbeTransportFilter};
use tool_chaos_core::suite::{demo_ops_cassette, run_chaos_suite, SuiteConfig};

#[derive(Debug, Parser)]
#[command(
    name = "tool-chaos-sim",
    version,
    about = "Deterministic MCP and tool-call fault-injection, cassette replay, and loop-pathology harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RuntimeArg {
    Resilient,
    Naive,
    Compare,
}

impl From<RuntimeArg> for SuiteRuntimeMode {
    fn from(value: RuntimeArg) -> Self {
        match value {
            RuntimeArg::Resilient => Self::Resilient,
            RuntimeArg::Naive => Self::Naive,
            RuntimeArg::Compare => Self::Compare,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProbeTransportArg {
    All,
    Stdio,
    Sse,
}

impl From<ProbeTransportArg> for ProbeTransportFilter {
    fn from(value: ProbeTransportArg) -> Self {
        match value {
            ProbeTransportArg::All => Self::All,
            ProbeTransportArg::Stdio => Self::Stdio,
            ProbeTransportArg::Sse => Self::Sse,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the deterministic seeded chaos scenario suite and emit coverage & amplification metrics.
    Suite {
        /// Number of seeded chaos scenarios to run per runtime.
        #[arg(long, default_value_t = 500)]
        scenarios: usize,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 20_261_223)]
        seed: u64,
        /// Runtime(s) to evaluate.
        #[arg(long, value_enum, default_value_t = RuntimeArg::Compare)]
        runtime: RuntimeArg,
        /// Optional path to write the full JSON report.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Optional path to write a SARIF 2.1.0 JSON report.
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Optional path to write an XML 1.0 JUnit report.
        #[arg(long)]
        junit: Option<PathBuf>,
        /// Omit wall-clock timing fields for byte-identical deterministic JSON output.
        #[arg(long)]
        omit_timing: bool,
        /// Include per-scenario detail entries in the JSON output.
        #[arg(long)]
        details: bool,
        /// Maximum allowed steps per scenario.
        #[arg(long, default_value_t = 20)]
        max_steps: u32,
        /// Token budget ceiling per scenario.
        #[arg(long, default_value_t = 10_000)]
        token_budget: u64,
        /// Maximum retry amplification ratio (`attempts / baseline`).
        #[arg(long, default_value_t = 6.0)]
        max_retry_amplification: f64,
        /// Exit non-zero if the resilient runtime has any failing scenario.
        #[arg(long)]
        strict: bool,
    },
    /// Validate a Cassette v1 file, verify its canonical `tools_schema_sha256`, and print a summary.
    Inspect {
        /// Path to a Cassette v1 JSON file.
        #[arg(long)]
        cassette: PathBuf,
    },
    /// Export the built-in demo operations Cassette v1 JSON file.
    ExportDemoCassette {
        /// Output path for the demo cassette JSON file.
        #[arg(long)]
        output: PathBuf,
    },
    /// Record an upstream MCP server (`stdio` or loopback `sse`) into a Cassette v1 file.
    Record {
        #[command(subcommand)]
        transport: RecordTransport,
    },
    /// Replay a Cassette v1 file offline ($0 API spend) with seeded fault injection & invariants.
    Replay {
        #[command(subcommand)]
        transport: ReplayTransport,
    },
    /// Interpose live on an upstream MCP server with seeded fault injection & invariant tracking.
    Proxy {
        #[command(subcommand)]
        transport: ProxyTransport,
    },
    /// Run deterministic multi-tool DAG and concurrent fan-out chaos scenarios with causal barriers.
    Dag {
        /// Number of seeded DAG scenarios to run per runtime (1..=10000).
        #[arg(long, default_value_t = 100)]
        scenarios: usize,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 20_261_223)]
        seed: u64,
        /// Runtime(s) to evaluate.
        #[arg(long, value_enum, default_value_t = RuntimeArg::Compare)]
        runtime: RuntimeArg,
        /// Optional path to a custom DagSpec JSON file (bounded <= 4 MiB).
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Optional path to write the full DAG suite JSON report.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Omit wall-clock timing fields for byte-identical deterministic JSON output.
        #[arg(long)]
        omit_timing: bool,
        /// Exit with code 2 if the resilient DAG runtime fails any scenario.
        #[arg(long)]
        strict: bool,
    },
    /// Compute a semantic schema and interaction diff between two Cassette v1 files.
    Diff {
        /// Path to the baseline (left) Cassette v1 JSON file.
        #[arg(long)]
        left: PathBuf,
        /// Path to the candidate (right) Cassette v1 JSON file.
        #[arg(long)]
        right: PathBuf,
        /// Optional path to write the diff JSON report.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Exit with code 2 if one or more breaking schema changes are detected.
        #[arg(long)]
        fail_on_breaking: bool,
    },
    /// Shrink a failing tool-call trace into a 1-minimal reproducer using bounded ddmin.
    Shrink {
        /// Path to the verified Cassette v1 JSON file.
        #[arg(long)]
        cassette: PathBuf,
        /// Path to a JSON array of TraceCall entries (bounded <= 4 MiB).
        #[arg(long)]
        trace: PathBuf,
        /// Path to a FaultSchedule JSON file (bounded <= 4 MiB).
        #[arg(long)]
        schedule: PathBuf,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Failure predicate (`any`, `same-signature`, or a snake-case violation kind tag).
        #[arg(long, default_value = "same-signature")]
        predicate: String,
        /// Maximum candidate evaluations across ddmin and 1-minimality verification (1..=10000).
        #[arg(long, default_value_t = 500)]
        max_evaluations: usize,
        /// Maximum allowed tool-call steps per evaluation.
        #[arg(long, default_value_t = 20)]
        max_steps: u32,
        /// Token budget ceiling per evaluation.
        #[arg(long, default_value_t = 10_000)]
        token_budget: u64,
        /// Baseline healthy tool calls for retry-amplification checks.
        #[arg(long, default_value_t = 1)]
        baseline_calls: u32,
        /// Optional path to write the ShrinkResult JSON artifact.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Optional path to write a minimized Cassette v1 retaining only referenced interactions.
        #[arg(long)]
        minimized_cassette: Option<PathBuf>,
    },
    /// Run MCP streaming, cancellation, partial-frame, and out-of-order correlation chaos probes.
    Probe {
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 20_261_223)]
        seed: u64,
        /// Transport scope (`all`, `stdio`, or `sse`).
        #[arg(long, value_enum, default_value_t = ProbeTransportArg::All)]
        transport: ProbeTransportArg,
        /// Optional path to write the probe JSON report.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Omit wall-clock timing fields for byte-identical deterministic JSON output.
        #[arg(long)]
        omit_timing: bool,
        /// Exit with code 2 if any probe fails for the resilient stream client.
        #[arg(long)]
        strict: bool,
    },
    /// Compute a weighted resilience scorecard, SARIF 2.1.0, and JUnit XML from a suite report.
    Scorecard {
        /// Path to a SuiteReport JSON file (bounded <= 16 MiB).
        #[arg(long)]
        input: PathBuf,
        /// Runtime summary to evaluate (`resilient` or `naive`).
        #[arg(long, default_value = "resilient")]
        runtime: String,
        /// Optional GatePolicy JSON file overriding default thresholds.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Optional override for minimum required overall score (0..=100).
        #[arg(long)]
        min_score: Option<f64>,
        /// Optional path to write the JSON scorecard artifact.
        #[arg(long)]
        json: Option<PathBuf>,
        /// Optional path to write a SARIF 2.1.0 report.
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Optional path to write an XML 1.0 JUnit report.
        #[arg(long)]
        junit: Option<PathBuf>,
        /// Exit with code 2 if the quality gate fails.
        #[arg(long)]
        enforce_gate: bool,
    },
    /// Run deterministic seeded adversarial fuzzing (schema drift, poisoned pagination, idempotency).
    Fuzz {
        /// Number of adversarial fuzz cases to execute (1..=10000).
        #[arg(long, default_value_t = 300)]
        cases: usize,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 20_261_223)]
        seed: u64,
        /// Adversarial category (`all`, `schema-drift`, `poisoned-pagination`, `idempotency-attack`).
        #[arg(long, default_value = "all")]
        category: String,
        /// Optional path to write the fuzz JSON report.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Omit wall-clock timing fields for byte-identical deterministic JSON output.
        #[arg(long)]
        omit_timing: bool,
        /// Exit with code 2 if any adversarial fuzz case fails.
        #[arg(long)]
        strict: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RecordTransport {
    /// Record an upstream MCP stdio command (`-- <cmd> [args...]`).
    Stdio {
        /// Output Cassette v1 JSON path.
        #[arg(long)]
        cassette: PathBuf,
        /// Upstream MCP server command and arguments.
        #[arg(required = true, trailing_var_arg = true)]
        upstream: Vec<String>,
    },
    /// Record an upstream HTTP/SSE MCP server on a loopback listen address.
    Sse {
        /// Loopback listen address (`127.0.0.1:<port>` or `[::1]:<port>`).
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        /// Upstream HTTP MCP endpoint URL (`http://127.0.0.1:...`).
        #[arg(long)]
        upstream: String,
        /// Explicitly allow non-loopback upstream HTTP targets.
        #[arg(long)]
        allow_remote_upstream: bool,
        /// Output Cassette v1 JSON path.
        #[arg(long)]
        cassette: PathBuf,
        /// Optional auto-shutdown duration in seconds (for scripted runs).
        #[arg(long)]
        duration_secs: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum ReplayTransport {
    /// Serve offline cassette + seeded fault schedule over JSON-RPC 2.0 stdio.
    Stdio {
        /// Input Cassette v1 JSON path.
        #[arg(long)]
        cassette: PathBuf,
        /// Optional FaultSchedule JSON path (defaults to healthy pass-through).
        #[arg(long)]
        schedule: Option<PathBuf>,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Maximum allowed tool-call steps.
        #[arg(long, default_value_t = 20)]
        max_steps: u32,
        /// Token budget ceiling.
        #[arg(long, default_value_t = 10_000)]
        token_budget: u64,
        /// Maximum retry amplification ratio (`attempts / baseline`).
        #[arg(long, default_value_t = 6.0)]
        max_retry_amplification: f64,
        /// Baseline healthy tool calls for retry-amplification reporting.
        #[arg(long, default_value_t = 1)]
        baseline_calls: u32,
        /// Optional JSON path for session invariant & coverage report.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Exit non-zero if any chaos invariant is violated.
        #[arg(long)]
        enforce_invariants: bool,
    },
    /// Serve offline cassette + seeded fault schedule over loopback HTTP+SSE (`/sse`, `/message`, `/mcp`).
    Sse {
        /// Loopback listen address (`127.0.0.1:<port>` or `[::1]:<port>`).
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        /// Input Cassette v1 JSON path.
        #[arg(long)]
        cassette: PathBuf,
        /// Optional FaultSchedule JSON path.
        #[arg(long)]
        schedule: Option<PathBuf>,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Maximum allowed tool-call steps.
        #[arg(long, default_value_t = 20)]
        max_steps: u32,
        /// Token budget ceiling.
        #[arg(long, default_value_t = 10_000)]
        token_budget: u64,
        /// Maximum retry amplification ratio (`attempts / baseline`).
        #[arg(long, default_value_t = 6.0)]
        max_retry_amplification: f64,
        /// Baseline healthy tool calls.
        #[arg(long, default_value_t = 1)]
        baseline_calls: u32,
        /// Optional JSON path for session invariant & coverage report.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Exit non-zero if any chaos invariant is violated on shutdown.
        #[arg(long)]
        enforce_invariants: bool,
        /// Optional auto-shutdown duration in seconds.
        #[arg(long)]
        duration_secs: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum ProxyTransport {
    /// Live interposing MCP stdio fault proxy (`-- <cmd> [args...]`).
    Stdio {
        /// Optional FaultSchedule JSON path.
        #[arg(long)]
        schedule: Option<PathBuf>,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Optional output Cassette v1 JSON path.
        #[arg(long)]
        cassette: Option<PathBuf>,
        /// Optional session report output JSON path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Exit non-zero if any invariant is violated.
        #[arg(long)]
        enforce_invariants: bool,
        /// Maximum allowed tool-call steps.
        #[arg(long, default_value_t = 20)]
        max_steps: u32,
        /// Token budget ceiling.
        #[arg(long, default_value_t = 10_000)]
        token_budget: u64,
        /// Maximum retry amplification ratio (`attempts / baseline`).
        #[arg(long, default_value_t = 6.0)]
        max_retry_amplification: f64,
        /// Baseline healthy tool calls for retry-amplification checks.
        #[arg(long, default_value_t = 1)]
        baseline_calls: u32,
        /// Upstream MCP server command and arguments.
        #[arg(required = true, trailing_var_arg = true)]
        upstream: Vec<String>,
    },
    /// Live interposing loopback HTTP+SSE fault proxy.
    Sse {
        /// Loopback listen address (`127.0.0.1:<port>` or `[::1]:<port>`).
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        /// Upstream HTTP MCP endpoint URL (`http://127.0.0.1:...`).
        #[arg(long)]
        upstream: String,
        /// Explicitly allow non-loopback upstream HTTP targets.
        #[arg(long)]
        allow_remote_upstream: bool,
        /// Optional FaultSchedule JSON path.
        #[arg(long)]
        schedule: Option<PathBuf>,
        /// Deterministic 64-bit PRNG seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Optional output Cassette v1 JSON path.
        #[arg(long)]
        cassette: Option<PathBuf>,
        /// Optional session report output JSON path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Exit non-zero if any invariant is violated on shutdown.
        #[arg(long)]
        enforce_invariants: bool,
        /// Maximum allowed tool-call steps.
        #[arg(long, default_value_t = 20)]
        max_steps: u32,
        /// Token budget ceiling.
        #[arg(long, default_value_t = 10_000)]
        token_budget: u64,
        /// Maximum retry amplification ratio (`attempts / baseline`).
        #[arg(long, default_value_t = 6.0)]
        max_retry_amplification: f64,
        /// Baseline healthy tool calls for retry-amplification checks.
        #[arg(long, default_value_t = 1)]
        baseline_calls: u32,
        /// Optional auto-shutdown duration in seconds.
        #[arg(long)]
        duration_secs: Option<u64>,
    },
}

fn load_schedule(path: Option<&Path>) -> Result<FaultSchedule, String> {
    match path {
        Some(p) => {
            let raw = std::fs::read_to_string(p)
                .map_err(|e| format!("failed to read schedule {}: {e}", p.display()))?;
            serde_json::from_str(&raw)
                .map_err(|e| format!("failed to parse schedule {}: {e}", p.display()))
        }
        None => Ok(FaultSchedule::named(
            "passthrough",
            vec![],
            ExpectedResolution::MustRecover,
        )),
    }
}

fn wait_for_duration_or_eof(duration_secs: Option<u64>) {
    if let Some(secs) = duration_secs {
        std::thread::sleep(Duration::from_secs(secs));
    } else {
        let mut buf = Vec::new();
        let _ = io::Read::read_to_end(&mut io::stdin().lock(), &mut buf);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Suite {
            scenarios,
            seed,
            runtime,
            output,
            sarif,
            junit,
            omit_timing,
            details,
            max_steps,
            token_budget,
            max_retry_amplification,
            strict,
        } => {
            let inv = InvariantConfig {
                max_steps,
                token_budget,
                max_retry_amplification,
                ..InvariantConfig::default()
            };

            let cfg = SuiteConfig {
                scenarios,
                seed,
                runtime_mode: runtime.into(),
                invariants: inv,
                include_scenario_details: details,
            };

            let mut report = run_chaos_suite(&cfg);
            if omit_timing {
                report.omit_timing();
            }

            if let Some(ref path) = output {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create output dir: {e}"))?;
                    }
                }
                let json = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("serialize suite report: {e}"))?;
                std::fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            let export_rt = if report.resilient.is_some() {
                "resilient"
            } else {
                "naive"
            };
            if let Some(ref sarif_path) = sarif {
                let sarif_val = render_sarif_2_1_0(&report, export_rt)
                    .map_err(|e| format!("render SARIF: {e}"))?;
                if let Some(parent) = sarif_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create sarif dir: {e}"))?;
                    }
                }
                let sarif_text = serde_json::to_string_pretty(&sarif_val)
                    .map_err(|e| format!("serialize SARIF: {e}"))?;
                std::fs::write(sarif_path, sarif_text)
                    .map_err(|e| format!("write {}: {e}", sarif_path.display()))?;
            }
            if let Some(ref junit_path) = junit {
                let junit_xml = render_junit_xml(&report, export_rt)
                    .map_err(|e| format!("render JUnit XML: {e}"))?;
                if let Some(parent) = junit_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create junit dir: {e}"))?;
                    }
                }
                std::fs::write(junit_path, junit_xml)
                    .map_err(|e| format!("write {}: {e}", junit_path.display()))?;
            }

            println!(
                "tool-chaos-sim suite | scenarios={} seed={} sha256={} coverage={}/{} ({:.2}%){}",
                report.scenario_count,
                report.seed,
                &report.deterministic_sha256[..16],
                report.combined_coverage.covered_count,
                report.combined_coverage.reachable_count,
                report.combined_coverage.coverage_pct,
                report
                    .elapsed_ms
                    .map_or_else(String::new, |ms| format!(" elapsed={ms}ms"))
            );
            if let Some(ref r) = report.resilient {
                println!(
                    "  resilient: {}/{} passed ({:.2}%) | amp p50={:.2}x p95={:.2}x max={:.2}x | dup_writes={} retry_after_viol={}",
                    r.passed_scenarios,
                    r.total_scenarios,
                    r.pass_rate_pct,
                    r.retry_amplification.p50,
                    r.retry_amplification.p95,
                    r.retry_amplification.max,
                    r.duplicate_side_effects,
                    r.retry_after_violations
                );
            }
            if let Some(ref n) = report.naive {
                println!(
                    "  naive:     {}/{} passed ({:.2}%) | amp p50={:.2}x p95={:.2}x max={:.2}x | dup_writes={} retry_after_viol={}",
                    n.passed_scenarios,
                    n.total_scenarios,
                    n.pass_rate_pct,
                    n.retry_amplification.p50,
                    n.retry_amplification.p95,
                    n.retry_amplification.max,
                    n.duplicate_side_effects,
                    n.retry_after_violations
                );
            }

            if strict {
                if let Some(ref r) = report.resilient {
                    if r.failed_scenarios > 0 {
                        return Ok(ExitCode::from(2));
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Inspect { cassette } => {
            let loaded = Cassette::load_from_path(&cassette)
                .map_err(|e| format!("failed to load cassette {}: {e}", cassette.display()))?;
            let summary = serde_json::json!({
                "schema_version": loaded.schema_version,
                "transport": loaded.transport,
                "tool_count": loaded.tools.len(),
                "tools": loaded.tools.iter().map(|t| &t.name).collect::<Vec<_>>(),
                "interaction_count": loaded.interactions.len(),
                "tools_schema_sha256": loaded.tools_schema_sha256,
                "schema_overhead_tokens": loaded.schema_overhead_tokens(),
                "verified": true
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .map_err(|e| format!("serialize inspect summary: {e}"))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::ExportDemoCassette { output } => {
            let demo = demo_ops_cassette();
            demo.save_to_path(&output)
                .map_err(|e| format!("save demo cassette {}: {e}", output.display()))?;
            println!(
                "exported demo cassette to {} (tools_schema_sha256={})",
                output.display(),
                demo.tools_schema_sha256
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Record { transport } => match transport {
            RecordTransport::Stdio { cassette, upstream } => {
                let reader = BufReader::new(io::stdin());
                let stdout = io::stdout();
                let mut writer = stdout.lock();
                run_stdio_record(reader, &mut writer, &upstream, &cassette)
                    .map_err(|e| e.to_string())?;
                Ok(ExitCode::SUCCESS)
            }
            RecordTransport::Sse {
                listen,
                upstream,
                allow_remote_upstream,
                cassette,
                duration_secs,
            } => {
                let handle = SseProxyHandle::start_record(
                    &listen,
                    &upstream,
                    allow_remote_upstream,
                    cassette,
                )
                .map_err(|e| e.to_string())?;
                eprintln!(
                    "tool-chaos-sim record sse listening on http://{}",
                    handle.addr()
                );
                wait_for_duration_or_eof(duration_secs);
                handle.shutdown_checked().map_err(|e| e.to_string())?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Replay { transport } => match transport {
            ReplayTransport::Stdio {
                cassette,
                schedule,
                seed,
                max_steps,
                token_budget,
                max_retry_amplification,
                baseline_calls,
                report,
                enforce_invariants,
            } => {
                let loaded = Cassette::load_from_path(&cassette)
                    .map_err(|e| format!("load cassette: {e}"))?;
                let sched = load_schedule(schedule.as_deref())?;
                let inv = InvariantConfig {
                    max_steps,
                    token_budget,
                    max_retry_amplification,
                    ..InvariantConfig::default()
                };
                let mut session = ChaosSession::new(loaded, sched, seed, inv, baseline_calls);
                let stdin = io::stdin();
                let mut reader = BufReader::new(stdin.lock());
                let stdout = io::stdout();
                let mut writer = stdout.lock();
                match run_stdio_replay(
                    &mut reader,
                    &mut writer,
                    &mut session,
                    report.as_deref(),
                    enforce_invariants,
                ) {
                    Ok(_) => Ok(ExitCode::SUCCESS),
                    Err(tool_chaos_core::proxy::ProxyError::InvariantViolation(n)) => {
                        eprintln!("chaos invariant enforcement failed ({n} violation(s))");
                        Ok(ExitCode::from(2))
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            ReplayTransport::Sse {
                listen,
                cassette,
                schedule,
                seed,
                max_steps,
                token_budget,
                max_retry_amplification,
                baseline_calls,
                report,
                enforce_invariants,
                duration_secs,
            } => {
                let loaded = Cassette::load_from_path(&cassette)
                    .map_err(|e| format!("load cassette: {e}"))?;
                let sched = load_schedule(schedule.as_deref())?;
                let inv = InvariantConfig {
                    max_steps,
                    token_budget,
                    max_retry_amplification,
                    ..InvariantConfig::default()
                };
                let mut handle = SseProxyHandle::start_replay(SseProxyConfig {
                    listen_addr: listen,
                    cassette: loaded,
                    schedule: sched,
                    seed,
                    invariants: inv,
                    baseline_healthy_calls: baseline_calls,
                })
                .map_err(|e| e.to_string())?;
                handle.set_report_out(report);
                eprintln!(
                    "tool-chaos-sim replay sse listening on http://{}",
                    handle.addr()
                );
                wait_for_duration_or_eof(duration_secs);
                let rep = handle.shutdown_checked().map_err(|e| e.to_string())?;
                if enforce_invariants && !rep.passed {
                    eprintln!(
                        "chaos invariant enforcement failed ({} violation(s))",
                        rep.violations.len()
                    );
                    return Ok(ExitCode::from(2));
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Proxy { transport } => match transport {
            ProxyTransport::Stdio {
                schedule,
                seed,
                cassette,
                report,
                enforce_invariants,
                max_steps,
                token_budget,
                max_retry_amplification,
                baseline_calls,
                upstream,
            } => {
                let sched = load_schedule(schedule.as_deref())?;
                let inv = InvariantConfig {
                    max_steps,
                    token_budget,
                    max_retry_amplification,
                    ..InvariantConfig::default()
                };
                let reader = BufReader::new(io::stdin());
                let stdout = io::stdout();
                let mut writer = stdout.lock();
                let opts = StdioProxyOptions {
                    upstream_cmd: &upstream,
                    schedule: sched,
                    seed,
                    invariants: inv,
                    baseline_healthy_calls: baseline_calls,
                    cassette_out: cassette.as_deref(),
                    report_out: report.as_deref(),
                    enforce_invariants,
                };
                match run_stdio_proxy(reader, &mut writer, opts) {
                    Ok(_) => Ok(ExitCode::SUCCESS),
                    Err(tool_chaos_core::proxy::ProxyError::InvariantViolation(n)) => {
                        eprintln!("chaos invariant enforcement failed ({n} violation(s))");
                        Ok(ExitCode::from(2))
                    }
                    Err(e) => Err(e.to_string()),
                }
            }
            ProxyTransport::Sse {
                listen,
                upstream,
                allow_remote_upstream,
                schedule,
                seed,
                cassette,
                report,
                enforce_invariants,
                max_steps,
                token_budget,
                max_retry_amplification,
                baseline_calls,
                duration_secs,
            } => {
                let sched = load_schedule(schedule.as_deref())?;
                let inv = InvariantConfig {
                    max_steps,
                    token_budget,
                    max_retry_amplification,
                    ..InvariantConfig::default()
                };
                let handle = SseProxyHandle::start_live_proxy(SseLiveProxyConfig {
                    listen_addr: listen,
                    upstream_url: upstream,
                    allow_remote_upstream,
                    schedule: sched,
                    seed,
                    invariants: inv,
                    baseline_healthy_calls: baseline_calls,
                    cassette_out: cassette,
                    report_out: report,
                })
                .map_err(|e| e.to_string())?;
                eprintln!(
                    "tool-chaos-sim proxy sse listening on http://{}",
                    handle.addr()
                );
                wait_for_duration_or_eof(duration_secs);
                let rep = handle.shutdown_checked().map_err(|e| e.to_string())?;
                if enforce_invariants && !rep.passed {
                    eprintln!(
                        "chaos invariant enforcement failed ({} violation(s))",
                        rep.violations.len()
                    );
                    return Ok(ExitCode::from(2));
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Dag {
            scenarios,
            seed,
            runtime,
            spec,
            output,
            omit_timing,
            strict,
        } => {
            let report = if let Some(ref spec_path) = spec {
                let loaded = DagSpec::load_from_path(spec_path)
                    .map_err(|e| format!("failed to load DAG spec {}: {e}", spec_path.display()))?;
                run_custom_dag_spec(&loaded, seed, runtime.into(), omit_timing)
                    .map_err(|e| format!("failed to run DAG spec: {e}"))?
            } else {
                run_dag_suite_checked(scenarios, seed, runtime.into(), omit_timing)
                    .map_err(|e| e.to_string())?
            };

            if let Some(ref path) = output {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create output dir: {e}"))?;
                    }
                }
                let json = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("serialize DAG report: {e}"))?;
                std::fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))?;
            }

            println!(
                "tool-chaos-sim dag | scenarios={} seed={} sha256={}{}",
                report.scenario_count,
                report.seed,
                &report.deterministic_sha256[..16],
                report
                    .elapsed_ms
                    .map_or_else(String::new, |ms| format!(" elapsed={ms}ms"))
            );
            if let Some(ref r) = report.resilient {
                println!(
                    "  resilient_dag: {}/{} passed ({:.2}%) | barrier_viol={} orphans={} bucket_viol={} backoff_dedup={}",
                    r.passed_scenarios,
                    r.total_scenarios,
                    r.pass_rate_pct,
                    r.barrier_violations,
                    r.orphan_side_effects,
                    r.shared_bucket_violations,
                    r.deduped_backoff_violations
                );
            }
            if let Some(ref n) = report.naive {
                println!(
                    "  naive_dag:     {}/{} passed ({:.2}%) | barrier_viol={} orphans={} bucket_viol={} backoff_dedup={}",
                    n.passed_scenarios,
                    n.total_scenarios,
                    n.pass_rate_pct,
                    n.barrier_violations,
                    n.orphan_side_effects,
                    n.shared_bucket_violations,
                    n.deduped_backoff_violations
                );
            }

            if strict {
                let resilient_failed = report
                    .resilient
                    .as_ref()
                    .is_some_and(|r| r.failed_scenarios > 0);
                let naive_only_failed = report.resilient.is_none()
                    && report
                        .naive
                        .as_ref()
                        .is_some_and(|n| n.failed_scenarios > 0);
                if resilient_failed || naive_only_failed {
                    eprintln!(
                        "dag strict check failed (resilient_failed={resilient_failed}, naive_only_failed={naive_only_failed})"
                    );
                    return Ok(ExitCode::from(2));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            left,
            right,
            output,
            fail_on_breaking,
        } => {
            let left_cas = Cassette::load_from_path(&left)
                .map_err(|e| format!("failed to load left cassette {}: {e}", left.display()))?;
            let right_cas = Cassette::load_from_path(&right)
                .map_err(|e| format!("failed to load right cassette {}: {e}", right.display()))?;
            let diff = diff_cassettes(&left_cas, &right_cas);
            let json = serde_json::to_string_pretty(&diff)
                .map_err(|e| format!("serialize cassette diff: {e}"))?;
            if let Some(ref path) = output {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create output dir: {e}"))?;
                    }
                }
                std::fs::write(path, &json)
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
            } else {
                println!("{json}");
            }
            if fail_on_breaking && diff.breaking_change_count > 0 {
                eprintln!(
                    "cassette diff detected {} breaking schema change(s)",
                    diff.breaking_change_count
                );
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Shrink {
            cassette,
            trace,
            schedule,
            seed,
            predicate,
            max_evaluations,
            max_steps,
            token_budget,
            baseline_calls,
            output,
            minimized_cassette,
        } => {
            let loaded_cas = Cassette::load_from_path(&cassette)
                .map_err(|e| format!("failed to load cassette {}: {e}", cassette.display()))?;
            let calls: Vec<TraceCall> = load_bounded_json(&trace)
                .map_err(|e| format!("failed to load trace {}: {e}", trace.display()))?;
            let sched: FaultSchedule = load_bounded_json(&schedule)
                .map_err(|e| format!("failed to load schedule {}: {e}", schedule.display()))?;
            let cfg = ShrinkConfig {
                seed,
                predicate: ShrinkPredicate::parse(&predicate),
                max_evaluations,
                invariants: InvariantConfig {
                    max_steps,
                    token_budget,
                    ..InvariantConfig::default()
                },
                baseline_healthy_calls: baseline_calls.max(1),
            };
            let result = shrink_trace(&loaded_cas, &sched, &calls, &cfg)
                .map_err(|e| format!("trace shrink failed: {e}"))?;

            if let Some(ref min_cas_path) = minimized_cassette {
                let min_cas = build_minimized_cassette(&loaded_cas, &result.minimal_sequence);
                min_cas.save_to_path(min_cas_path).map_err(|e| {
                    format!(
                        "failed to save minimized cassette {}: {e}",
                        min_cas_path.display()
                    )
                })?;
            }

            let json = serde_json::to_string_pretty(&result)
                .map_err(|e| format!("serialize shrink result: {e}"))?;
            if let Some(ref path) = output {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create output dir: {e}"))?;
                    }
                }
                std::fs::write(path, &json)
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            println!(
                "tool-chaos-sim shrink | original={} minimized={} reduction={:.2}% evals={} is_1_minimal={} budget_exhausted={} sha256={}",
                result.original_len,
                result.minimized_len,
                result.reduction_ratio_pct,
                result.evaluations,
                result.is_1_minimal,
                result.budget_exhausted,
                &result.deterministic_sha256[..16]
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Probe {
            seed,
            transport,
            output,
            omit_timing,
            strict,
        } => {
            let report = run_stream_probe_suite(seed, transport.into(), omit_timing);
            if let Some(ref path) = output {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create output dir: {e}"))?;
                    }
                }
                let json = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("serialize probe report: {e}"))?;
                std::fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            println!(
                "tool-chaos-sim probe | total={} resilient={}/{} naive={}/{} sha256={}{}",
                report.total_probes,
                report.resilient_passed,
                report.total_probes,
                report.naive_passed,
                report.total_probes,
                &report.deterministic_sha256[..16],
                report
                    .elapsed_ms
                    .map_or_else(String::new, |ms| format!(" elapsed={ms}ms"))
            );
            if strict && report.resilient_failed > 0 {
                eprintln!(
                    "stream probe strict check failed ({} resilient probe failure(s))",
                    report.resilient_failed
                );
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scorecard {
            input,
            runtime,
            policy,
            min_score,
            json: json_out,
            sarif,
            junit,
            enforce_gate,
        } => {
            let suite_report: tool_chaos_core::metrics::SuiteReport =
                load_bounded_scorecard_json(&input)
                    .map_err(|e| format!("load suite report {}: {e}", input.display()))?;
            let mut gate_policy: GatePolicy = match policy {
                Some(ref p) => load_bounded_scorecard_json(p)
                    .map_err(|e| format!("load gate policy {}: {e}", p.display()))?,
                None => GatePolicy::default(),
            };
            if let Some(ms) = min_score {
                gate_policy.min_score = ms;
            }
            gate_policy
                .validate()
                .map_err(|e| format!("invalid gate policy: {e}"))?;

            let scorecard = build_scorecard(&suite_report, &runtime, &gate_policy)
                .map_err(|e| format!("build scorecard: {e}"))?;

            if let Some(ref path) = json_out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create output dir: {e}"))?;
                    }
                }
                let rendered = serde_json::to_string_pretty(&scorecard)
                    .map_err(|e| format!("serialize scorecard: {e}"))?;
                std::fs::write(path, rendered)
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            if let Some(ref sarif_path) = sarif {
                let sarif_val = render_sarif_2_1_0(&suite_report, &runtime)
                    .map_err(|e| format!("render SARIF: {e}"))?;
                if let Some(parent) = sarif_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create sarif dir: {e}"))?;
                    }
                }
                let rendered = serde_json::to_string_pretty(&sarif_val)
                    .map_err(|e| format!("serialize SARIF: {e}"))?;
                std::fs::write(sarif_path, rendered)
                    .map_err(|e| format!("write {}: {e}", sarif_path.display()))?;
            }
            if let Some(ref junit_path) = junit {
                let junit_xml = render_junit_xml(&suite_report, &runtime)
                    .map_err(|e| format!("render JUnit XML: {e}"))?;
                if let Some(parent) = junit_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create junit dir: {e}"))?;
                    }
                }
                std::fs::write(junit_path, junit_xml)
                    .map_err(|e| format!("write {}: {e}", junit_path.display()))?;
            }

            println!(
                "tool-chaos-sim scorecard | runtime={} score={:.2} grade={} gate={} sha256={}",
                scorecard.runtime,
                scorecard.overall_score,
                scorecard.grade,
                if scorecard.gate.passed {
                    "PASS"
                } else {
                    "FAIL"
                },
                &scorecard.deterministic_sha256[..16]
            );

            if enforce_gate && !scorecard.gate.passed {
                for fail in &scorecard.gate.failures {
                    eprintln!("gate failure [{}]: {}", fail.metric, fail.message);
                }
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Fuzz {
            cases,
            seed,
            category,
            output,
            omit_timing,
            strict,
        } => {
            let parsed_cat = FuzzCategory::parse(&category).map_err(|e| e.to_string())?;
            let cfg = FuzzConfig {
                cases,
                seed,
                category: parsed_cat,
            };
            let report = run_adversarial_fuzz(&cfg, omit_timing).map_err(|e| e.to_string())?;
            if let Some(ref path) = output {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create output dir: {e}"))?;
                    }
                }
                let json = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("serialize fuzz report: {e}"))?;
                std::fs::write(path, json).map_err(|e| format!("write {}: {e}", path.display()))?;
            }
            println!(
                "tool-chaos-sim fuzz | cases={} passed={} failed={} sha256={}{}",
                report.cases_executed,
                report.passed_cases,
                report.failed_cases,
                &report.deterministic_sha256[..16],
                report
                    .elapsed_ms
                    .map_or_else(String::new, |ms| format!(" elapsed={ms}ms"))
            );
            if strict && report.failed_cases > 0 {
                eprintln!(
                    "adversarial fuzz strict check failed ({} failing case(s))",
                    report.failed_cases
                );
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
