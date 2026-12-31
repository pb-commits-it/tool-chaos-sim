//! PyO3 `abi3-py312` native extension exposing `tool-chaos-core` directly to Python 3.12+.

#![forbid(unsafe_code)]

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use serde_json::{json, Value};
use std::io::{BufReader, Cursor};
use std::path::Path;
use tool_chaos_core::cassette::Cassette;
use tool_chaos_core::dag::{run_dag_suite_checked, DagConfig, DagSession, DagSpec};
use tool_chaos_core::fault::{FaultSchedule, FaultState};
use tool_chaos_core::fuzz::{run_adversarial_fuzz, FuzzCategory, FuzzConfig};
use tool_chaos_core::invariants::InvariantConfig;
use tool_chaos_core::metrics::{SuiteReport, SuiteRuntimeMode};
use tool_chaos_core::protocol::{JsonRpcId, JsonRpcMessage};
use tool_chaos_core::proxy::sse::{SseProxyConfig, SseProxyHandle, StreamChaosProfile};
use tool_chaos_core::proxy::stdio::{run_stdio_record, run_stdio_replay};
use tool_chaos_core::runtime::ScenarioTask;
use tool_chaos_core::scorecard::{
    build_scorecard, render_junit_xml, render_sarif_2_1_0, GatePolicy,
};
use tool_chaos_core::session::{ChaosSession, SessionDispatch};
use tool_chaos_core::shrink::{
    build_minimized_cassette, diff_cassettes, shrink_trace, ShrinkConfig, ShrinkPredicate,
    TraceCall,
};
use tool_chaos_core::stream_probe::{run_stream_probe_suite, ProbeTransportFilter};
use tool_chaos_core::suite::{demo_ops_cassette, generate_scenarios, run_chaos_suite, SuiteConfig};

fn parse_runtime_mode(mode: &str) -> PyResult<SuiteRuntimeMode> {
    match mode {
        "resilient" => Ok(SuiteRuntimeMode::Resilient),
        "naive" => Ok(SuiteRuntimeMode::Naive),
        "compare" => Ok(SuiteRuntimeMode::Compare),
        other => Err(PyValueError::new_err(format!(
            "invalid runtime mode `{other}` (expected resilient|naive|compare)"
        ))),
    }
}

fn dispatch_to_json(disp: SessionDispatch) -> PyResult<String> {
    let val = match disp {
        SessionDispatch::JsonRpc {
            http_status,
            retry_after_ms,
            etag,
            response,
            fault_state,
        } => json!({
            "kind": "jsonrpc",
            "http_status": http_status,
            "retry_after_ms": retry_after_ms,
            "etag": etag,
            "response": response,
            "fault_state": fault_state,
        }),
        SessionDispatch::TruncatedRaw {
            http_status,
            raw_payload,
            cut,
            eof_drop,
        } => json!({
            "kind": "truncated_raw",
            "http_status": http_status,
            "raw_payload": raw_payload,
            "cut": cut,
            "eof_drop": eof_drop,
            "fault_state": FaultState::TruncatedPayload,
        }),
    };
    serde_json::to_string(&val).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (scenarios=500, seed=20_261_223, runtime="compare", omit_timing=false, include_details=false, max_steps=20, token_budget=10_000))]
#[allow(clippy::too_many_arguments)]
fn run_suite_json(
    py: Python<'_>,
    scenarios: usize,
    seed: u64,
    runtime: &str,
    omit_timing: bool,
    include_details: bool,
    max_steps: u32,
    token_budget: u64,
) -> PyResult<String> {
    let runtime_mode = parse_runtime_mode(runtime)?;
    let cfg = SuiteConfig {
        scenarios,
        seed,
        runtime_mode,
        invariants: InvariantConfig {
            max_steps,
            token_budget,
            ..InvariantConfig::default()
        },
        include_scenario_details: include_details,
    };

    let mut report = py.detach(|| run_chaos_suite(&cfg));
    if omit_timing {
        report.omit_timing();
    }
    serde_json::to_string(&report).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn demo_ops_cassette_json() -> PyResult<String> {
    serde_json::to_string(&demo_ops_cassette()).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn load_and_verify_cassette_json(path: &str) -> PyResult<String> {
    let cassette = Cassette::load_from_path(Path::new(path))
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&cassette).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (count=500, seed=20_261_223))]
fn generate_scenarios_json(count: usize, seed: u64) -> PyResult<String> {
    let scenarios = generate_scenarios(count, seed);
    serde_json::to_string(&scenarios).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyclass(name = "ChaosSession")]
struct PyChaosSession {
    inner: ChaosSession,
}

#[pymethods]
impl PyChaosSession {
    #[new]
    #[pyo3(signature = (cassette_json, schedule_json, seed=42, max_steps=20, token_budget=10_000, baseline_calls=1, max_retry_amplification=6.0))]
    fn new(
        cassette_json: &str,
        schedule_json: &str,
        seed: u64,
        max_steps: u32,
        token_budget: u64,
        baseline_calls: u32,
        max_retry_amplification: f64,
    ) -> PyResult<Self> {
        let cassette: Cassette = serde_json::from_str(cassette_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        cassette
            .verify_schema_fingerprint()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let schedule: FaultSchedule = serde_json::from_str(schedule_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let inv = InvariantConfig {
            max_steps,
            token_budget,
            max_retry_amplification,
            ..InvariantConfig::default()
        };
        let baseline = baseline_calls.max(1);
        Ok(Self {
            inner: ChaosSession::new(cassette, schedule, seed, inv, baseline),
        })
    }

    fn handle_request_json(&mut self, request_json: &str, now_ms: u64) -> PyResult<String> {
        let msg = JsonRpcMessage::parse_line(request_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        match msg {
            JsonRpcMessage::Request(req) => {
                dispatch_to_json(self.inner.handle_request(&req, now_ms))
            }
            JsonRpcMessage::Notification(_) => Ok(r#"{"kind":"notification_ack"}"#.to_string()),
            JsonRpcMessage::Response(_) => Err(PyValueError::new_err(
                "expected JSON-RPC request or notification",
            )),
        }
    }

    fn call_tool_json(
        &mut self,
        id: i64,
        tool_name: &str,
        args_json: &str,
        now_ms: u64,
    ) -> PyResult<String> {
        let args: Value =
            serde_json::from_str(args_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let disp = self
            .inner
            .call_tool(JsonRpcId::Number(id), tool_name, &args, now_ms);
        dispatch_to_json(disp)
    }

    fn finalize_for_task_json(
        &mut self,
        scenario_id: &str,
        family: &str,
        runtime_name: &str,
        task_json: &str,
    ) -> PyResult<String> {
        let task: ScenarioTask =
            serde_json::from_str(task_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let rep = self
            .inner
            .finalize_for_task(scenario_id, family, runtime_name, &task);
        serde_json::to_string(&rep).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    fn report_json(&mut self) -> PyResult<String> {
        serde_json::to_string(&self.inner.build_session_report())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    #[getter]
    fn steps(&self) -> u32 {
        self.inner.invariants().steps()
    }

    #[getter]
    fn tokens_used(&self) -> u64 {
        self.inner.invariants().tokens_used()
    }

    #[getter]
    fn duplicate_side_effects(&self) -> u32 {
        self.inner.invariants().duplicate_side_effects()
    }

    #[getter]
    fn retry_after_violations(&self) -> u32 {
        self.inner.invariants().retry_after_violations()
    }
}

#[pyclass(name = "SseReplayProxy")]
struct PySseReplayProxy {
    handle: Option<SseProxyHandle>,
    addr: String,
}

#[pymethods]
impl PySseReplayProxy {
    #[new]
    #[pyo3(signature = (cassette_json, schedule_json, listen_addr="127.0.0.1:0", seed=42, max_steps=20, token_budget=10_000, baseline_calls=1, max_retry_amplification=6.0, stream_profile_json=None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        cassette_json: &str,
        schedule_json: &str,
        listen_addr: &str,
        seed: u64,
        max_steps: u32,
        token_budget: u64,
        baseline_calls: u32,
        max_retry_amplification: f64,
        stream_profile_json: Option<&str>,
    ) -> PyResult<Self> {
        let cassette: Cassette = serde_json::from_str(cassette_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        cassette
            .verify_schema_fingerprint()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let schedule: FaultSchedule = serde_json::from_str(schedule_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let inv = InvariantConfig {
            max_steps,
            token_budget,
            max_retry_amplification,
            ..InvariantConfig::default()
        };
        let cfg = SseProxyConfig {
            listen_addr: listen_addr.to_string(),
            cassette,
            schedule,
            seed,
            invariants: inv,
            baseline_healthy_calls: baseline_calls.max(1),
        };
        let handle = match stream_profile_json {
            Some(raw_profile) => {
                let profile: StreamChaosProfile = serde_json::from_str(raw_profile)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
                SseProxyHandle::start_replay_with_profile(cfg, profile)
            }
            None => SseProxyHandle::start_replay(cfg),
        }
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let addr = handle.addr().to_string();
        Ok(Self {
            handle: Some(handle),
            addr,
        })
    }

    #[getter]
    fn addr(&self) -> &str {
        &self.addr
    }

    fn snapshot_report_json(&self) -> PyResult<String> {
        let Some(ref h) = self.handle else {
            return Err(PyRuntimeError::new_err("proxy already shut down"));
        };
        serde_json::to_string(&h.snapshot_report())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    fn shutdown_json(&mut self, py: Python<'_>) -> PyResult<String> {
        let Some(h) = self.handle.take() else {
            return Err(PyRuntimeError::new_err("proxy already shut down"));
        };
        let rep = py
            .detach(|| h.shutdown_checked())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        serde_json::to_string(&rep).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }
}

#[pyfunction]
#[pyo3(signature = (lines, cassette_json, schedule_json, seed=42, max_steps=20, token_budget=10_000, baseline_calls=1, enforce_invariants=false, max_retry_amplification=6.0))]
#[allow(clippy::too_many_arguments)]
fn run_stdio_replay_batch(
    py: Python<'_>,
    lines: Vec<String>,
    cassette_json: &str,
    schedule_json: &str,
    seed: u64,
    max_steps: u32,
    token_budget: u64,
    baseline_calls: u32,
    enforce_invariants: bool,
    max_retry_amplification: f64,
) -> PyResult<(Vec<String>, String)> {
    let cassette: Cassette =
        serde_json::from_str(cassette_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    cassette
        .verify_schema_fingerprint()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let schedule: FaultSchedule =
        serde_json::from_str(schedule_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let inv = InvariantConfig {
        max_steps,
        token_budget,
        max_retry_amplification,
        ..InvariantConfig::default()
    };

    let input = lines.join("\n") + "\n";
    let (out_bytes, report) = py
        .detach(move || {
            let mut session =
                ChaosSession::new(cassette, schedule, seed, inv, baseline_calls.max(1));
            let mut reader = BufReader::new(Cursor::new(input.as_bytes()));
            let mut out = Vec::new();
            let rep = run_stdio_replay(
                &mut reader,
                &mut out,
                &mut session,
                None,
                enforce_invariants,
            )?;
            Ok::<_, tool_chaos_core::proxy::ProxyError>((out, rep))
        })
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;

    let out_str =
        String::from_utf8(out_bytes).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    let out_lines: Vec<String> = out_str.lines().map(ToOwned::to_owned).collect();
    let rep_json =
        serde_json::to_string(&report).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    Ok((out_lines, rep_json))
}

#[pyfunction]
fn run_stdio_record_cmd(
    py: Python<'_>,
    lines: Vec<String>,
    upstream_cmd: Vec<String>,
    cassette_out: &str,
) -> PyResult<(Vec<String>, String)> {
    let input = lines.join("\n") + "\n";
    let out_path = cassette_out.to_string();
    let (out_bytes, cassette) = py
        .detach(move || {
            let reader = BufReader::new(Cursor::new(input.into_bytes()));
            let mut out = Vec::new();
            let cas = run_stdio_record(reader, &mut out, &upstream_cmd, Path::new(&out_path))?;
            Ok::<_, tool_chaos_core::proxy::ProxyError>((out, cas))
        })
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;

    let out_str =
        String::from_utf8(out_bytes).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    let out_lines: Vec<String> = out_str.lines().map(ToOwned::to_owned).collect();
    let cas_json =
        serde_json::to_string(&cassette).map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
    Ok((out_lines, cas_json))
}

#[pyfunction]
#[pyo3(signature = (scenarios=100, seed=20_261_223, runtime="compare", omit_timing=false))]
fn run_dag_suite_json(
    py: Python<'_>,
    scenarios: usize,
    seed: u64,
    runtime: &str,
    omit_timing: bool,
) -> PyResult<String> {
    let runtime_mode = parse_runtime_mode(runtime)?;
    let report = py
        .detach(|| run_dag_suite_checked(scenarios, seed, runtime_mode, omit_timing))
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn validate_dag_spec_json(spec_json: &str) -> PyResult<String> {
    let spec: DagSpec =
        serde_json::from_str(spec_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let validated = spec
        .validate()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&validated).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyclass(name = "DagSession")]
struct PyDagSession {
    inner: DagSession,
}

#[pymethods]
impl PyDagSession {
    #[new]
    #[pyo3(signature = (cassette_json, dag_spec_json, schedule_json, seed=42, max_session_steps=128))]
    fn new(
        cassette_json: &str,
        dag_spec_json: &str,
        schedule_json: &str,
        seed: u64,
        max_session_steps: u32,
    ) -> PyResult<Self> {
        let cassette: Cassette = serde_json::from_str(cassette_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        cassette
            .verify_schema_fingerprint()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let spec: DagSpec = serde_json::from_str(dag_spec_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let validated = spec
            .validate()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let schedule: FaultSchedule = serde_json::from_str(schedule_json)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let cfg = DagConfig {
            max_session_steps,
            ..DagConfig::default()
        };
        Ok(Self {
            inner: DagSession::new(cassette, validated, schedule, seed, cfg),
        })
    }

    #[pyo3(signature = (node_id, args_json=None, now_ms=0))]
    fn execute_node_json(
        &mut self,
        node_id: &str,
        args_json: Option<&str>,
        now_ms: u64,
    ) -> PyResult<String> {
        let args_val = match args_json {
            Some(raw) => Some(
                serde_json::from_str::<Value>(raw)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?,
            ),
            None => None,
        };
        let step = self
            .inner
            .execute_node(node_id, args_val.as_ref(), now_ms)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        serde_json::to_string(&step).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    #[pyo3(signature = (node_id, now_ms=0))]
    fn execute_compensation_json(&mut self, node_id: &str, now_ms: u64) -> PyResult<String> {
        let step = self
            .inner
            .execute_compensation(node_id, now_ms)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        serde_json::to_string(&step).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    fn barrier_status_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.inner.barrier_statuses())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    #[pyo3(signature = (scenario_id="dag-py", family="custom", runtime_name="python"))]
    fn report_json(
        &mut self,
        scenario_id: &str,
        family: &str,
        runtime_name: &str,
    ) -> PyResult<String> {
        let rep = self.inner.finalize(scenario_id, family, runtime_name);
        serde_json::to_string(&rep).map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }
}

#[pyfunction]
fn diff_cassettes_json(left_json: &str, right_json: &str) -> PyResult<String> {
    let left: Cassette =
        serde_json::from_str(left_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let right: Cassette =
        serde_json::from_str(right_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    left.verify_schema_fingerprint()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    right
        .verify_schema_fingerprint()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let diff = diff_cassettes(&left, &right);
    serde_json::to_string(&diff).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (cassette_json, trace_json, schedule_json, seed=42, predicate="same-signature", max_evaluations=500, max_steps=20, token_budget=10_000, baseline_calls=1))]
#[allow(clippy::too_many_arguments)]
fn shrink_trace_json(
    py: Python<'_>,
    cassette_json: &str,
    trace_json: &str,
    schedule_json: &str,
    seed: u64,
    predicate: &str,
    max_evaluations: usize,
    max_steps: u32,
    token_budget: u64,
    baseline_calls: u32,
) -> PyResult<String> {
    let cassette: Cassette =
        serde_json::from_str(cassette_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    cassette
        .verify_schema_fingerprint()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let trace: Vec<TraceCall> =
        serde_json::from_str(trace_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let schedule: FaultSchedule =
        serde_json::from_str(schedule_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cfg = ShrinkConfig {
        seed,
        predicate: ShrinkPredicate::parse(predicate),
        max_evaluations,
        invariants: InvariantConfig {
            max_steps,
            token_budget,
            ..InvariantConfig::default()
        },
        baseline_healthy_calls: baseline_calls.max(1),
    };
    let result = py
        .detach(|| shrink_trace(&cassette, &schedule, &trace, &cfg))
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&result).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
fn build_minimized_cassette_json(
    cassette_json: &str,
    minimal_sequence_json: &str,
) -> PyResult<String> {
    let cassette: Cassette =
        serde_json::from_str(cassette_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    cassette
        .verify_schema_fingerprint()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let seq: Vec<TraceCall> = serde_json::from_str(minimal_sequence_json)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let minimized = build_minimized_cassette(&cassette, &seq);
    serde_json::to_string(&minimized).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (seed=20_261_223, transport="all", omit_timing=false))]
fn run_stream_probes_json(
    py: Python<'_>,
    seed: u64,
    transport: &str,
    omit_timing: bool,
) -> PyResult<String> {
    let filter = match transport {
        "all" => ProbeTransportFilter::All,
        "stdio" => ProbeTransportFilter::Stdio,
        "sse" => ProbeTransportFilter::Sse,
        other => {
            return Err(PyValueError::new_err(format!(
                "invalid transport `{other}` (expected all|stdio|sse)"
            )))
        }
    };
    let report = py.detach(|| run_stream_probe_suite(seed, filter, omit_timing));
    serde_json::to_string(&report).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (suite_report_json, runtime="resilient", policy_json=None))]
fn build_scorecard_json(
    suite_report_json: &str,
    runtime: &str,
    policy_json: Option<&str>,
) -> PyResult<String> {
    let report: SuiteReport = serde_json::from_str(suite_report_json)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let policy: GatePolicy = match policy_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => GatePolicy::default(),
    };
    let card = build_scorecard(&report, runtime, &policy)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&card).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (suite_report_json, runtime="resilient"))]
fn export_sarif_json(suite_report_json: &str, runtime: &str) -> PyResult<String> {
    let report: SuiteReport = serde_json::from_str(suite_report_json)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let sarif =
        render_sarif_2_1_0(&report, runtime).map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&sarif).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (suite_report_json, runtime="resilient"))]
fn export_junit_xml(suite_report_json: &str, runtime: &str) -> PyResult<String> {
    let report: SuiteReport = serde_json::from_str(suite_report_json)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    render_junit_xml(&report, runtime).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (cases=300, seed=20_261_223, category="all", omit_timing=false))]
fn run_adversarial_fuzz_json(
    py: Python<'_>,
    cases: usize,
    seed: u64,
    category: &str,
    omit_timing: bool,
) -> PyResult<String> {
    let parsed_cat =
        FuzzCategory::parse(category).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cfg = FuzzConfig {
        cases,
        seed,
        category: parsed_cat,
    };
    let report = py
        .detach(|| run_adversarial_fuzz(&cfg, omit_timing))
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(run_suite_json, m)?)?;
    m.add_function(wrap_pyfunction!(run_dag_suite_json, m)?)?;
    m.add_function(wrap_pyfunction!(validate_dag_spec_json, m)?)?;
    m.add_function(wrap_pyfunction!(diff_cassettes_json, m)?)?;
    m.add_function(wrap_pyfunction!(shrink_trace_json, m)?)?;
    m.add_function(wrap_pyfunction!(build_minimized_cassette_json, m)?)?;
    m.add_function(wrap_pyfunction!(run_stream_probes_json, m)?)?;
    m.add_function(wrap_pyfunction!(build_scorecard_json, m)?)?;
    m.add_function(wrap_pyfunction!(export_sarif_json, m)?)?;
    m.add_function(wrap_pyfunction!(export_junit_xml, m)?)?;
    m.add_function(wrap_pyfunction!(run_adversarial_fuzz_json, m)?)?;
    m.add_function(wrap_pyfunction!(demo_ops_cassette_json, m)?)?;
    m.add_function(wrap_pyfunction!(load_and_verify_cassette_json, m)?)?;
    m.add_function(wrap_pyfunction!(generate_scenarios_json, m)?)?;
    m.add_function(wrap_pyfunction!(run_stdio_replay_batch, m)?)?;
    m.add_function(wrap_pyfunction!(run_stdio_record_cmd, m)?)?;
    m.add_class::<PyChaosSession>()?;
    m.add_class::<PyDagSession>()?;
    m.add_class::<PySseReplayProxy>()?;
    Ok(())
}
