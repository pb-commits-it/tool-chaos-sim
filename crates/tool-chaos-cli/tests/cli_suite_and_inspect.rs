use serde_json::Value;
use std::process::Command;

#[test]
fn cli_suite_runs_500_scenarios_deterministically_and_inspects_cassette() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let tmp = std::env::temp_dir().join(format!("tool-chaos-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let run1 = tmp.join("run1.json");
    let run2 = tmp.join("run2.json");
    let cassette = tmp.join("demo.json");

    let out1 = Command::new(bin)
        .args([
            "suite",
            "--scenarios",
            "500",
            "--seed",
            "20261223",
            "--runtime",
            "compare",
            "--omit-timing",
            "--strict",
            "--output",
        ])
        .arg(&run1)
        .output()
        .expect("run suite 1");
    assert!(
        out1.status.success(),
        "suite 1 failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let out2 = Command::new(bin)
        .args([
            "suite",
            "--scenarios",
            "500",
            "--seed",
            "20261223",
            "--runtime",
            "compare",
            "--omit-timing",
            "--strict",
            "--output",
        ])
        .arg(&run2)
        .output()
        .expect("run suite 2");
    assert!(out2.status.success());

    let b1 = std::fs::read(&run1).expect("read run1");
    let b2 = std::fs::read(&run2).expect("read run2");
    assert_eq!(b1, b2, "--omit-timing JSON output must be byte-identical");

    let parsed: Value = serde_json::from_slice(&b1).expect("parse report");
    assert_eq!(parsed["resilient"]["passed_scenarios"], 500);
    assert!(parsed["naive"]["failed_scenarios"].as_u64().unwrap_or(0) >= 350);

    // Export and inspect demo cassette
    let exp = Command::new(bin)
        .args(["export-demo-cassette", "--output"])
        .arg(&cassette)
        .output()
        .expect("export demo cassette");
    assert!(exp.status.success());

    let insp = Command::new(bin)
        .args(["inspect", "--cassette"])
        .arg(&cassette)
        .output()
        .expect("inspect cassette");
    assert!(insp.status.success());
    let insp_json: Value = serde_json::from_slice(&insp.stdout).expect("parse inspect stdout");
    assert_eq!(insp_json["verified"], true);
    assert_eq!(insp_json["tool_count"], 6);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_dag_suite_is_deterministic_and_strict() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let fixture = root.join("fixtures/schedules/dag_fanout_barrier.json");

    let tmp = std::env::temp_dir().join(format!("tool-chaos-cli-dag-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let dag1 = tmp.join("dag1.json");
    let dag2 = tmp.join("dag2.json");
    let dag_naive = tmp.join("dag_naive.json");
    let dag_spec = tmp.join("dag_spec.json");

    for out_path in [&dag1, &dag2] {
        let out = Command::new(bin)
            .args([
                "dag",
                "--scenarios",
                "40",
                "--seed",
                "20261223",
                "--runtime",
                "compare",
                "--omit-timing",
                "--strict",
                "--output",
            ])
            .arg(out_path)
            .output()
            .expect("run dag compare");
        assert!(
            out.status.success(),
            "dag compare failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let b1 = std::fs::read(&dag1).expect("read dag1");
    let b2 = std::fs::read(&dag2).expect("read dag2");
    assert_eq!(b1, b2, "dag --omit-timing output must be byte-identical");
    let parsed: Value = serde_json::from_slice(&b1).expect("parse dag json");
    assert_eq!(parsed["resilient"]["passed_scenarios"], 40);
    assert!(parsed["naive"]["failed_scenarios"].as_u64().unwrap_or(0) >= 30);

    // Custom --spec fixture runs cleanly under --strict
    let spec_out = Command::new(bin)
        .args([
            "dag",
            "--spec",
            fixture.to_str().unwrap(),
            "--runtime",
            "compare",
            "--omit-timing",
            "--strict",
            "--output",
        ])
        .arg(&dag_spec)
        .output()
        .expect("run dag custom spec");
    assert!(
        spec_out.status.success(),
        "dag --spec failed: stderr={}",
        String::from_utf8_lossy(&spec_out.stderr)
    );

    // Strict mode on naive-only must exit 2 AND emit structured failure payload
    let fail_out = Command::new(bin)
        .args([
            "dag",
            "--scenarios",
            "12",
            "--seed",
            "20261223",
            "--runtime",
            "naive",
            "--omit-timing",
            "--strict",
            "--output",
        ])
        .arg(&dag_naive)
        .output()
        .expect("run dag naive strict");
    assert_eq!(fail_out.status.code(), Some(2));
    let fail_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&dag_naive).expect("read naive json"))
            .expect("parse naive json");
    assert!(
        fail_json["naive"]["failed_scenarios"].as_u64().unwrap_or(0) > 0,
        "exit code 2 must correspond to real DAG failures, not CLI usage error"
    );

    // Bounds check: --scenarios 0 rejected
    let zero_out = Command::new(bin)
        .args(["dag", "--scenarios", "0"])
        .output()
        .expect("run dag 0");
    assert!(!zero_out.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_diff_breaking_and_shrink_minimized_cassette_e2e() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let base_cassette = root.join("fixtures/cassettes/demo_ops_tools.json");
    let schedule = root.join("fixtures/schedules/post_exec_drop_504.json");

    let tmp = std::env::temp_dir().join(format!("tool-chaos-cli-shrink-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. Build a breaking candidate cassette (remove sync_ledger, recompute fingerprint)
    let mut cand: tool_chaos_core::cassette::Cassette =
        tool_chaos_core::cassette::Cassette::load_from_path(&base_cassette).expect("load base");
    cand.tools.retain(|t| t.name != "sync_ledger");
    cand.tools_schema_sha256 = cand.compute_schema_sha256();
    let cand_path = tmp.join("cand.json");
    cand.save_to_path(&cand_path).expect("save cand");

    let diff_out_path = tmp.join("diff.json");
    let diff_out = Command::new(bin)
        .args([
            "diff",
            "--left",
            base_cassette.to_str().unwrap(),
            "--right",
            cand_path.to_str().unwrap(),
            "--output",
            diff_out_path.to_str().unwrap(),
            "--fail-on-breaking",
        ])
        .output()
        .expect("run diff");
    assert_eq!(diff_out.status.code(), Some(2));
    let diff_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&diff_out_path).expect("read diff"))
            .expect("parse diff");
    assert!(
        diff_json["breaking_change_count"].as_u64().unwrap_or(0) > 0,
        "exit 2 must accompany structured breaking_change_count > 0"
    );

    // 2. Shrink a 30-call noisy trace to 2 calls and emit a loadable minimized cassette
    let mut trace_entries = Vec::new();
    for i in 0..14 {
        trace_entries.push(serde_json::json!({
            "id": i + 1,
            "tool": "search_orders",
            "args": {"query": format!("q-{i}")},
            "now_ms": i * 20
        }));
    }
    trace_entries.push(serde_json::json!({
        "id": 100,
        "tool": "create_invoice",
        "args": {"account_id": "acct-cli", "amount_cents": 4500, "idempotency_key": "k-a"},
        "now_ms": 500
    }));
    for i in 0..14 {
        trace_entries.push(serde_json::json!({
            "id": 200 + i,
            "tool": "get_order",
            "args": {"order_id": format!("ord-{i}")},
            "now_ms": 600 + i * 20
        }));
    }
    trace_entries.push(serde_json::json!({
        "id": 300,
        "tool": "create_invoice",
        "args": {"account_id": "acct-cli", "amount_cents": 4500, "idempotency_key": "k-b"},
        "now_ms": 1000
    }));
    let trace_path = tmp.join("trace.json");
    std::fs::write(
        &trace_path,
        serde_json::to_string_pretty(&trace_entries).unwrap(),
    )
    .expect("write trace");

    let shrink_out_path = tmp.join("shrink.json");
    let min_cas_path = tmp.join("min_cassette.json");
    let shrink_out = Command::new(bin)
        .args([
            "shrink",
            "--cassette",
            base_cassette.to_str().unwrap(),
            "--trace",
            trace_path.to_str().unwrap(),
            "--schedule",
            schedule.to_str().unwrap(),
            "--seed",
            "42",
            "--predicate",
            "duplicate_side_effect",
            "--max-evaluations",
            "500",
            "--max-steps",
            "50",
            "--output",
            shrink_out_path.to_str().unwrap(),
            "--minimized-cassette",
            min_cas_path.to_str().unwrap(),
        ])
        .output()
        .expect("run shrink");
    assert!(
        shrink_out.status.success(),
        "shrink failed: stderr={}",
        String::from_utf8_lossy(&shrink_out.stderr)
    );
    let shrink_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&shrink_out_path).expect("read shrink"))
            .expect("parse shrink");
    assert_eq!(shrink_json["original_len"], 30);
    assert_eq!(shrink_json["minimized_len"], 2);
    assert_eq!(shrink_json["is_1_minimal"], true);
    assert_eq!(shrink_json["budget_exhausted"], false);

    // Minimized cassette must pass inspect / load_from_path cleanly
    let loaded_min =
        tool_chaos_core::cassette::Cassette::load_from_path(&min_cas_path).expect("load min");
    assert_eq!(loaded_min.interactions.len(), 1);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_scorecard_gate_sarif_and_junit_e2e() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let tmp = std::env::temp_dir().join(format!("tool-chaos-cli-scorecard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let suite_path = tmp.join("suite.json");
    let suite_sarif = tmp.join("suite.sarif.json");
    let suite_junit = tmp.join("suite.junit.xml");
    let res_card = tmp.join("resilient_card.json");
    let naive_card = tmp.join("naive_card.json");
    let naive_sarif = tmp.join("naive.sarif.json");
    let naive_junit = tmp.join("naive.junit.xml");

    let suite_out = Command::new(bin)
        .args([
            "suite",
            "--scenarios",
            "100",
            "--seed",
            "20261223",
            "--runtime",
            "compare",
            "--details",
            "--omit-timing",
            "--strict",
            "--output",
            suite_path.to_str().unwrap(),
            "--sarif",
            suite_sarif.to_str().unwrap(),
            "--junit",
            suite_junit.to_str().unwrap(),
        ])
        .output()
        .expect("run suite with sarif/junit");
    assert!(
        suite_out.status.success(),
        "suite failed: stderr={}",
        String::from_utf8_lossy(&suite_out.stderr)
    );
    assert!(suite_sarif.is_file());
    assert!(suite_junit.is_file());

    // 1. Resilient passes default quality gate (rc == 0)
    let pass_out = Command::new(bin)
        .args([
            "scorecard",
            "--input",
            suite_path.to_str().unwrap(),
            "--runtime",
            "resilient",
            "--json",
            res_card.to_str().unwrap(),
            "--enforce-gate",
        ])
        .output()
        .expect("run scorecard resilient");
    assert!(
        pass_out.status.success(),
        "resilient scorecard gate should pass: stderr={}",
        String::from_utf8_lossy(&pass_out.stderr)
    );
    let pass_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&res_card).expect("read res_card"))
            .expect("parse res_card");
    assert_eq!(pass_json["grade"], "A");
    assert_eq!(pass_json["gate"]["passed"], true);

    // 2. Naive fails default quality gate (rc == 2 AND gate.passed == false in JSON!)
    let fail_out = Command::new(bin)
        .args([
            "scorecard",
            "--input",
            suite_path.to_str().unwrap(),
            "--runtime",
            "naive",
            "--json",
            naive_card.to_str().unwrap(),
            "--sarif",
            naive_sarif.to_str().unwrap(),
            "--junit",
            naive_junit.to_str().unwrap(),
            "--enforce-gate",
        ])
        .output()
        .expect("run scorecard naive");
    assert_eq!(fail_out.status.code(), Some(2));
    let fail_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&naive_card).expect("read naive_card"))
            .expect("parse naive_card");
    assert_eq!(fail_json["gate"]["passed"], false);
    assert!(
        !fail_json["gate"]["failures"]
            .as_array()
            .expect("failures array")
            .is_empty(),
        "exit code 2 must accompany explicit gate failures, not CLI usage error"
    );
    let sarif_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&naive_sarif).expect("read sarif"))
            .expect("parse sarif");
    assert_eq!(sarif_val["version"], "2.1.0");
    assert!(!sarif_val["runs"][0]["results"]
        .as_array()
        .unwrap()
        .is_empty());
    let junit_str = std::fs::read_to_string(&naive_junit).expect("read junit");
    assert!(junit_str.contains("<failure type=\"TCS"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_fuzz_300_cases_is_deterministic_and_strict() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let tmp = std::env::temp_dir().join(format!("tool-chaos-cli-fuzz-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let run1 = tmp.join("fuzz1.json");
    let run2 = tmp.join("fuzz2.json");

    for out_path in [&run1, &run2] {
        let out = Command::new(bin)
            .args([
                "fuzz",
                "--cases",
                "300",
                "--seed",
                "20261223",
                "--category",
                "all",
                "--omit-timing",
                "--strict",
                "--output",
            ])
            .arg(out_path)
            .output()
            .expect("run fuzz");
        assert!(
            out.status.success(),
            "fuzz failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let b1 = std::fs::read(&run1).expect("read fuzz1");
    let b2 = std::fs::read(&run2).expect("read fuzz2");
    assert_eq!(b1, b2, "fuzz --omit-timing JSON must be byte-identical");

    let parsed: Value = serde_json::from_slice(&b1).expect("parse fuzz json");
    assert_eq!(parsed["cases_executed"], 300);
    assert_eq!(parsed["passed_cases"], 300);
    assert_eq!(parsed["failed_cases"], 0);

    let bad = Command::new(bin)
        .args(["fuzz", "--cases", "0"])
        .output()
        .expect("run fuzz 0");
    assert!(!bad.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_scorecard_rejects_non_finite_and_out_of_range_thresholds_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let tmp = std::env::temp_dir().join(format!(
        "tool-chaos-cli-scorecard-invalid-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let suite_path = tmp.join("suite.json");
    let suite_out = Command::new(bin)
        .args([
            "suite",
            "--scenarios",
            "10",
            "--seed",
            "20261223",
            "--runtime",
            "resilient",
            "--omit-timing",
            "--output",
            suite_path.to_str().unwrap(),
        ])
        .output()
        .expect("run suite");
    assert!(suite_out.status.success());

    for bad_arg in [
        "--min-score=NaN",
        "--min-score=inf",
        "--min-score=-inf",
        "--min-score=-1",
        "--min-score=101",
    ] {
        let out = Command::new(bin)
            .args([
                "scorecard",
                "--input",
                suite_path.to_str().unwrap(),
                "--runtime",
                "resilient",
                bad_arg,
                "--enforce-gate",
            ])
            .output()
            .expect("run scorecard invalid min-score");
        assert!(
            !out.status.success(),
            "{bad_arg} --enforce-gate must fail closed (got status {:?})",
            out.status.code()
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid gate policy"),
            "{bad_arg} must be rejected by gate policy validation, stderr={stderr}"
        );
    }

    // Space-separated `--min-score NaN --enforce-gate` must also fail closed.
    let nan_space = Command::new(bin)
        .args([
            "scorecard",
            "--input",
            suite_path.to_str().unwrap(),
            "--runtime",
            "resilient",
            "--min-score",
            "NaN",
            "--enforce-gate",
        ])
        .output()
        .expect("run scorecard space-separated NaN");
    assert!(!nan_space.status.success());
    assert!(String::from_utf8_lossy(&nan_space.stderr).contains("invalid gate policy"));

    let bad_policy_path = tmp.join("bad_policy.json");
    std::fs::write(
        &bad_policy_path,
        r#"{"min_score": 90.0, "max_p95_retry_amplification": -0.5}"#,
    )
    .expect("write bad policy");
    let bad_pol_out = Command::new(bin)
        .args([
            "scorecard",
            "--input",
            suite_path.to_str().unwrap(),
            "--runtime",
            "resilient",
            "--policy",
            bad_policy_path.to_str().unwrap(),
            "--enforce-gate",
        ])
        .output()
        .expect("run scorecard bad policy json");
    assert!(
        !bad_pol_out.status.success(),
        "negative max_p95_retry_amplification policy must fail closed"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
