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
