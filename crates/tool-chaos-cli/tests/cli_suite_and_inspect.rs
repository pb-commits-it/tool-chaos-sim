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
