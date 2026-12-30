use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[test]
fn cli_replay_stdio_enforces_invariants_and_writes_report() {
    let bin = env!("CARGO_BIN_EXE_tool-chaos-sim");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let cassette = root.join("fixtures/cassettes/demo_ops_tools.json");
    let schedule = root.join("fixtures/schedules/post_exec_drop_504.json");

    let tmp = std::env::temp_dir().join(format!("tool-chaos-cli-proxy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let pass_report = tmp.join("pass_report.json");
    let fail_report = tmp.join("fail_report.json");

    // 1. Resilient client reuses idempotency_key -> exit 0 + passed=true
    let mut child = Command::new(bin)
        .args([
            "replay",
            "stdio",
            "--cassette",
            cassette.to_str().unwrap(),
            "--schedule",
            schedule.to_str().unwrap(),
            "--seed",
            "42",
            "--report",
            pass_report.to_str().unwrap(),
            "--enforce-invariants",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn replay stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        let lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":900,"idempotency_key":"k-good"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":900,"idempotency_key":"k-good"}}}),
        ];
        for l in lines {
            writeln!(stdin, "{l}").expect("write stdin");
        }
    }
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value =
        serde_json::from_str(&std::fs::read_to_string(&pass_report).expect("read report"))
            .expect("json");
    assert_eq!(rep["passed"], true);
    assert_eq!(rep["duplicate_side_effects"], 0);

    // 2. Naive client mints fresh idempotency_key on retry -> exit 2 + duplicate_side_effects=1
    let mut bad_child = Command::new(bin)
        .args([
            "replay",
            "stdio",
            "--cassette",
            cassette.to_str().unwrap(),
            "--schedule",
            schedule.to_str().unwrap(),
            "--seed",
            "42",
            "--report",
            fail_report.to_str().unwrap(),
            "--enforce-invariants",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn naive replay stdio");

    {
        let mut stdin = bad_child.stdin.take().expect("stdin");
        let lines = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":900,"idempotency_key":"k-1"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":900,"idempotency_key":"k-2"}}}),
        ];
        for l in lines {
            writeln!(stdin, "{l}").expect("write stdin");
        }
    }
    let bad_out = bad_child.wait_with_output().expect("wait");
    assert_eq!(
        bad_out.status.code(),
        Some(2),
        "expected exit code 2 on duplicate side effect"
    );
    let bad_rep: Value =
        serde_json::from_str(&std::fs::read_to_string(&fail_report).expect("read bad report"))
            .expect("json");
    assert_eq!(bad_rep["passed"], false);
    assert_eq!(bad_rep["duplicate_side_effects"], 1);

    let _ = std::fs::remove_dir_all(&tmp);
}
