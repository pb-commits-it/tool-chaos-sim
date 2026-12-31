use serde_json::Value;
use std::collections::BTreeMap;
use tool_chaos_core::fault::ExpectedResolution;
use tool_chaos_core::invariants::{InvariantConfig, ViolationKind};
use tool_chaos_core::metrics::{ScenarioReport, SuiteReport, SuiteRuntimeMode, TransitionCoverage};
use tool_chaos_core::scorecard::{
    build_scorecard, escape_xml_attr, escape_xml_text, evaluate_gate, is_xml_1_0_char,
    render_junit_xml, render_sarif_2_1_0, rfc3986_percent_encode_segment,
    sarif_scenario_relative_uri, GatePolicy, ScorecardError, SARIF_FINGERPRINT_KEY, SARIF_RULES,
    SARIF_SCHEMA_URL,
};
use tool_chaos_core::suite::{run_chaos_suite, SuiteConfig};

fn assert_valid_sarif_structure(sarif: &Value) {
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URL);
    assert_eq!(sarif["version"], "2.1.0");
    let runs = sarif["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];

    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert_eq!(rules.len(), 10);
    for (idx, rule) in rules.iter().enumerate() {
        let expected = &SARIF_RULES[idx];
        assert_eq!(rule["id"], expected.id);
        assert_eq!(rule["name"], expected.name);
        assert!(rule["shortDescription"]["text"].is_string());
        let lvl = rule["defaultConfiguration"]["level"]
            .as_str()
            .expect("rule level");
        assert!(matches!(lvl, "error" | "warning" | "note" | "none"));
    }

    // SARIF 2.1.0 §3.14.14: originalUriBaseIds entry without its own uriBaseId must NOT hold a relative "./" URI.
    if let Some(orig) = run.get("originalUriBaseIds").and_then(Value::as_object) {
        if let Some(srcroot) = orig.get("%SRCROOT%").and_then(Value::as_object) {
            assert!(
                !srcroot.contains_key("uri"),
                "originalUriBaseIds.%SRCROOT% must omit relative uri"
            );
            assert!(srcroot
                .get("description")
                .and_then(|d| d.get("text"))
                .and_then(Value::as_str)
                .is_some());
        }
    }

    let results = run["results"].as_array().expect("results array");
    for res in results {
        let rule_id = res["ruleId"].as_str().expect("ruleId");
        let rule_idx = res["ruleIndex"].as_u64().expect("ruleIndex") as usize;
        assert!(rule_idx < rules.len());
        assert_eq!(
            rules[rule_idx]["id"].as_str(),
            Some(rule_id),
            "ruleIndex must point to matching ruleId"
        );
        let level = res["level"].as_str().expect("level");
        assert!(matches!(level, "error" | "warning" | "note" | "none"));
        assert!(res["message"]["text"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));

        let fp_obj = res["partialFingerprints"]
            .as_object()
            .expect("partialFingerprints object");
        assert!(
            !fp_obj.contains_key("primaryLocationLineHash"),
            "must use namespaced fingerprint key, not primaryLocationLineHash"
        );
        let fp = fp_obj
            .get(SARIF_FINGERPRINT_KEY)
            .and_then(Value::as_str)
            .expect("namespaced fingerprint");
        assert_eq!(fp.len(), 64);
        assert!(fp
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        let loc = &res["locations"][0]["physicalLocation"]["artifactLocation"];
        assert_eq!(loc["uriBaseId"], "%SRCROOT%");
        let uri = loc["uri"].as_str().expect("artifact uri");
        assert!(!uri.starts_with('/'), "URI must be relative: {uri}");
        assert!(!uri.contains("/home/") && !uri.contains("/Users/"));
        assert!(
            uri.bytes().all(|b| b.is_ascii() && b > 0x20),
            "URI must be ASCII percent-encoded: {uri}"
        );
    }
}

#[test]
fn scorecard_separates_resilient_grade_a_from_naive_gate_failure() {
    let report = run_chaos_suite(&SuiteConfig {
        scenarios: 500,
        seed: 20_261_223,
        runtime_mode: SuiteRuntimeMode::Compare,
        invariants: InvariantConfig::default(),
        include_scenario_details: true,
    });

    let policy = GatePolicy::default();
    let res_card = build_scorecard(&report, "resilient", &policy).expect("resilient scorecard");
    let res_card2 = build_scorecard(&report, "resilient", &policy).expect("resilient scorecard 2");
    assert_eq!(res_card, res_card2);
    assert_eq!(
        res_card.deterministic_sha256,
        res_card2.deterministic_sha256
    );

    let total_weight: u32 = res_card.dimensions.iter().map(|d| d.weight).sum();
    assert_eq!(total_weight, 100);
    assert_eq!(res_card.grade, "A");
    assert!(res_card.overall_score >= 95.0);
    assert!(res_card.gate.passed, "resilient must pass default gate");
    assert!(res_card.gate.failures.is_empty());

    let naive_card = build_scorecard(&report, "naive", &policy).expect("naive scorecard");
    assert_eq!(naive_card.grade, "F");
    assert!(!naive_card.gate.passed);
    let failed_metrics: Vec<&str> = naive_card
        .gate
        .failures
        .iter()
        .map(|f| f.metric.as_str())
        .collect();
    for expected_metric in [
        "overall_score",
        "pass_rate_pct",
        "duplicate_side_effects",
        "retry_after_violations",
        "p95_retry_amplification",
        "wasted_token_ratio_pct",
    ] {
        assert!(
            failed_metrics.contains(&expected_metric),
            "expected gate failure for `{expected_metric}`, got {failed_metrics:?}"
        );
    }

    // Structural SARIF validation on both resilient (0 results) and naive (many results)
    let sarif_res = render_sarif_2_1_0(&report, "resilient").expect("resilient sarif");
    assert_valid_sarif_structure(&sarif_res);
    assert_eq!(
        sarif_res["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        0
    );

    let sarif_naive = render_sarif_2_1_0(&report, "naive").expect("naive sarif");
    assert_valid_sarif_structure(&sarif_naive);
    assert!(
        sarif_naive["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len()
            >= 350
    );

    // Summary-only SARIF & JUnit (without --details) also validate cleanly
    let mut summary_only = report.clone();
    summary_only.scenarios.clear();
    let sarif_rollup = render_sarif_2_1_0(&summary_only, "naive").expect("rollup sarif");
    assert_valid_sarif_structure(&sarif_rollup);
    assert!(!sarif_rollup["runs"][0]["results"]
        .as_array()
        .unwrap()
        .is_empty());

    let junit_res = render_junit_xml(&report, "resilient").expect("junit resilient");
    assert!(junit_res.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(junit_res.contains("tests=\"500\" failures=\"0\""));
    let junit_naive = render_junit_xml(&report, "naive").expect("junit naive");
    assert!(junit_naive.contains("<failure type=\"TCS"));
}

#[test]
fn sarif_uri_encoder_handles_special_chars_and_non_ascii_without_host_paths() {
    let special = "café 売上 #1?x=50%";
    let enc = rfc3986_percent_encode_segment(special);
    assert!(enc.contains("%20"), "space must encode as %20: {enc}");
    assert!(enc.contains("%23"), "# must encode as %23: {enc}");
    assert!(enc.contains("%3F"), "? must encode as %3F: {enc}");
    assert!(enc.contains("%25"), "% must encode as %25: {enc}");
    assert!(
        enc.bytes().all(|b| b.is_ascii() && b > 0x20),
        "non-ASCII must be UTF-8 percent-encoded: {enc}"
    );
    assert_eq!(enc, "caf%C3%A9%20%E5%A3%B2%E4%B8%8A%20%231%3Fx%3D50%25");

    let uri = sarif_scenario_relative_uri(special, "sched #2?a=b", "sc 100%");
    assert!(uri.starts_with("scenarios/"));
    assert!(uri.ends_with(".json"));
    assert!(!uri.contains(' '));
    assert!(!uri.contains('#'));
    assert!(!uri.contains('?'));

    // Build a synthetic SuiteReport containing all 10 ViolationKind variants & special names
    let all_violations = vec![
        ViolationKind::MaxStepsExceeded {
            steps: 25,
            limit: 20,
        },
        ViolationKind::TokenBudgetExceeded {
            tokens: 15_000,
            budget: 10_000,
        },
        ViolationKind::DuplicateSideEffect {
            tool: "create_invoice".to_string(),
            operation_key: "op-1".to_string(),
            commits: 2,
        },
        ViolationKind::IdempotencyKeyConflict {
            tool: "create_invoice".to_string(),
            idempotency_key: "k-1".to_string(),
        },
        ViolationKind::RetryAfterViolated {
            tool: "search_orders".to_string(),
            violations: 3,
        },
        ViolationKind::CursorCycleLivelock {
            tool: "list_items".to_string(),
            cursor: "cur-1".to_string(),
        },
        ViolationKind::StaleEtagThrash {
            tool: "update_order".to_string(),
            resource_id: "ord-1".to_string(),
            consecutive_412: 2,
        },
        ViolationKind::InfiniteLoopPathology {
            tool: "sync_ledger".to_string(),
            repeats: 4,
        },
        ViolationKind::RetryAmplificationExceeded {
            ratio: 9.0,
            limit: 6.0,
        },
        ViolationKind::UnexpectedResolution {
            expected: ExpectedResolution::MustRecover,
            actual: "exhausted".to_string(),
        },
    ];

    let sc = ScenarioReport {
        scenario_id: "sc 100% #1".to_string(),
        seed: 7,
        family: special.to_string(),
        schedule_name: "sched?x=1&y=2".to_string(),
        runtime: "naive".to_string(),
        expected_resolution: ExpectedResolution::MustRecover,
        actual_resolution: "exhausted".to_string(),
        passed: false,
        total_attempts: 9,
        baseline_healthy_calls: 1,
        retry_amplification: 9.0,
        tokens_used: 15_000,
        wasted_tokens: 12_000,
        duplicate_side_effects: 1,
        retry_after_violations: 3,
        violations: all_violations,
        transitions: BTreeMap::new(),
    };
    let summary = tool_chaos_core::metrics::RuntimeSuiteSummary::aggregate(
        "naive",
        std::slice::from_ref(&sc),
    );
    let report = SuiteReport {
        schema_version: "1.0".to_string(),
        seed: 7,
        scenario_count: 1,
        runtime_mode: SuiteRuntimeMode::Naive,
        deterministic_sha256: "0".repeat(64),
        elapsed_ms: None,
        resilient: None,
        naive: Some(summary),
        combined_coverage: TransitionCoverage::from_counts(BTreeMap::new()),
        scenarios: vec![sc],
    };
    let sarif = render_sarif_2_1_0(&report, "naive").expect("sarif");
    assert_valid_sarif_structure(&sarif);
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 10);
}

#[test]
fn xml_1_0_escaper_drops_disallowed_code_points_and_preserves_attr_and_text_whitespace() {
    // Disallowed XML 1.0 Char production code points
    for bad in [
        '\u{0000}', '\u{0001}', '\u{0008}', '\u{000B}', '\u{000C}', '\u{001F}', '\u{FFFE}',
        '\u{FFFF}',
    ] {
        assert!(
            !is_xml_1_0_char(bad),
            "U+{:04X} must be rejected",
            bad as u32
        );
    }
    // Allowed XML 1.0 Char production code points
    for good in [
        '\t',
        '\n',
        '\r',
        ' ',
        'A',
        '€',
        '売',
        '\u{FFFD}',
        '\u{1F600}',
    ] {
        assert!(
            is_xml_1_0_char(good),
            "U+{:04X} must be allowed",
            good as u32
        );
    }

    let hostile = "a<b&c>d\"e'f\u{0000}\u{0001}\u{000B}\u{001F}\u{FFFE}\u{FFFF}\t\n\rg";
    let text_esc = escape_xml_text(hostile);
    assert_eq!(text_esc, "a&lt;b&amp;c&gt;d&quot;e&apos;f\t\n&#13;g");
    assert!(!text_esc.contains('\u{0000}'));
    assert!(!text_esc.contains('\u{FFFE}'));
    assert!(!text_esc.contains('\u{FFFF}'));

    let attr_esc = escape_xml_attr(hostile);
    assert_eq!(attr_esc, "a&lt;b&amp;c&gt;d&quot;e&apos;f&#9;&#10;&#13;g");
}

#[test]
fn gate_policy_rejects_non_finite_and_out_of_range_thresholds_fail_closed() {
    let report = run_chaos_suite(&SuiteConfig {
        scenarios: 50,
        seed: 20_261_223,
        runtime_mode: SuiteRuntimeMode::Compare,
        invariants: InvariantConfig::default(),
        include_scenario_details: false,
    });
    let valid_card =
        build_scorecard(&report, "resilient", &GatePolicy::default()).expect("valid scorecard");
    assert!(valid_card.gate.passed);

    let invalid_policies: Vec<(&str, GatePolicy)> = vec![
        (
            "min_score",
            GatePolicy {
                min_score: f64::NAN,
                ..GatePolicy::default()
            },
        ),
        (
            "min_score",
            GatePolicy {
                min_score: f64::INFINITY,
                ..GatePolicy::default()
            },
        ),
        (
            "min_score",
            GatePolicy {
                min_score: f64::NEG_INFINITY,
                ..GatePolicy::default()
            },
        ),
        (
            "min_score",
            GatePolicy {
                min_score: -0.1,
                ..GatePolicy::default()
            },
        ),
        (
            "min_score",
            GatePolicy {
                min_score: 100.1,
                ..GatePolicy::default()
            },
        ),
        (
            "min_pass_rate_pct",
            GatePolicy {
                min_pass_rate_pct: f64::NAN,
                ..GatePolicy::default()
            },
        ),
        (
            "min_coverage_pct",
            GatePolicy {
                min_coverage_pct: -1.0,
                ..GatePolicy::default()
            },
        ),
        (
            "max_wasted_token_ratio_pct",
            GatePolicy {
                max_wasted_token_ratio_pct: 101.0,
                ..GatePolicy::default()
            },
        ),
        (
            "max_p95_retry_amplification",
            GatePolicy {
                max_p95_retry_amplification: f64::NAN,
                ..GatePolicy::default()
            },
        ),
        (
            "max_p95_retry_amplification",
            GatePolicy {
                max_p95_retry_amplification: f64::INFINITY,
                ..GatePolicy::default()
            },
        ),
        (
            "max_p95_retry_amplification",
            GatePolicy {
                max_p95_retry_amplification: -0.5,
                ..GatePolicy::default()
            },
        ),
    ];

    for (expected_field, policy) in invalid_policies {
        let val_err = policy
            .validate()
            .expect_err("invalid policy must fail validate()");
        assert!(
            matches!(val_err, ScorecardError::InvalidGatePolicy { ref field, .. } if field == expected_field),
            "expected InvalidGatePolicy for {expected_field}, got {val_err:?}"
        );

        let build_err = build_scorecard(&report, "resilient", &policy)
            .expect_err("invalid policy must fail build_scorecard()");
        assert!(
            matches!(build_err, ScorecardError::InvalidGatePolicy { ref field, .. } if field == expected_field),
            "expected InvalidGatePolicy from build_scorecard for {expected_field}, got {build_err:?}"
        );

        let eval = evaluate_gate(&valid_card, &policy);
        assert!(
            !eval.passed && !eval.failures.is_empty(),
            "evaluate_gate must fail closed on invalid policy for {expected_field}: {eval:?}"
        );
    }
}
