use proptest::prelude::*;
use serde_json::{json, Map, Value};
use tool_chaos_core::cassette::{
    is_idempotency_key_name, redact_json_secrets, redact_schema_values,
    strip_volatile_fault_fields, Cassette, CassetteRecorder, ToolDescriptor,
    MAX_JSON_RECURSION_DEPTH, REDACTED_VALUE,
};
use tool_chaos_core::fuzz::{run_adversarial_fuzz, FuzzCategory, FuzzConfig};
use tool_chaos_core::invariants::{
    extract_idempotency_key, IdempotencyCheck, IdempotencyKeyExtraction, InvariantConfig,
    InvariantTracker, ViolationKind,
};
use tool_chaos_core::metrics::SuiteRuntimeMode;
use tool_chaos_core::protocol::canonical_json_string;
use tool_chaos_core::suite::{run_chaos_suite, SuiteConfig};

#[test]
fn adversarial_fuzz_300_cases_passes_deterministically() {
    let cfg = FuzzConfig {
        cases: 300,
        seed: 20_261_223,
        category: FuzzCategory::All,
    };
    let r1 = run_adversarial_fuzz(&cfg, true).expect("fuzz run 1");
    let r2 = run_adversarial_fuzz(&cfg, true).expect("fuzz run 2");
    assert_eq!(r1, r2);
    assert_eq!(r1.deterministic_sha256, r2.deterministic_sha256);
    assert_eq!(r1.cases_executed, 300);
    assert_eq!(
        r1.passed_cases, 300,
        "expected 300/300 adversarial fuzz passes, failures={:?}",
        r1.failures
    );
    assert_eq!(r1.failed_cases, 0);
    assert_eq!(r1.by_category.len(), 3);
    for cat in ["schema_drift", "poisoned_pagination", "idempotency_attack"] {
        let sum = r1.by_category.get(cat).expect("category present");
        assert_eq!(sum.total, 100);
        assert_eq!(sum.passed, 100);
        assert_eq!(sum.failed, 0);
    }
}

#[test]
fn idempotency_key_predicate_guarantees_strip_extract_parity_and_conflict_rules() {
    let matching_spellings = [
        "idempotency_key",
        "IDEMPOTENCY_KEY",
        "idempotencyKey",
        "IdempotencyKey",
        "iDeMpOtEnCy_KeY",
        "IDEMPOTENCYKEY",
    ];
    let non_matching_spellings = [
        "idempotency-key",
        "idempotency",
        "idem_key",
        "x_idempotency_key",
        "idempotency_key_v2",
        "account_id",
    ];

    for key in matching_spellings {
        assert!(is_idempotency_key_name(key), "{key} must match predicate");
        let args = json!({ "account_id": "acct-1", key: "val-123" });
        let stripped = strip_volatile_fault_fields(&args);
        assert!(
            stripped.get(key).is_none(),
            "{key} must be stripped by strip_volatile_fault_fields"
        );
        assert_eq!(
            extract_idempotency_key(&args),
            IdempotencyKeyExtraction::Single("val-123".to_string()),
            "{key} must be extracted by extract_idempotency_key"
        );
    }

    for key in non_matching_spellings {
        assert!(
            !is_idempotency_key_name(key),
            "{key} must NOT match predicate"
        );
        let args = json!({ "account_id": "acct-1", key: "val-123" });
        let stripped = strip_volatile_fault_fields(&args);
        assert!(stripped.get(key).is_some(), "{key} must NOT be stripped");
        assert_eq!(
            extract_idempotency_key(&args),
            IdempotencyKeyExtraction::None,
            "{key} must NOT be extracted"
        );
    }

    // Nested matching keys are neither stripped nor extracted (top-level only).
    let nested = json!({
        "account_id": "acct-1",
        "meta": {
            "idempotency_key": "nested-1",
            "idempotencyKey": "nested-2"
        }
    });
    let nested_stripped = strip_volatile_fault_fields(&nested);
    assert_eq!(nested_stripped["meta"]["idempotency_key"], "nested-1");
    assert_eq!(nested_stripped["meta"]["idempotencyKey"], "nested-2");
    assert_eq!(
        extract_idempotency_key(&nested),
        IdempotencyKeyExtraction::None
    );

    // Non-string and empty-string values produce None (no panic, no coercion).
    for non_str in [
        json!(42),
        json!(true),
        json!(null),
        json!([]),
        json!({}),
        json!(""),
    ] {
        let args = json!({ "account_id": "acct-1", "idempotencyKey": non_str });
        assert_eq!(
            extract_idempotency_key(&args),
            IdempotencyKeyExtraction::None
        );
    }

    // Two matching keys with the same non-empty string value -> Single
    let same_val = json!({
        "account_id": "acct-1",
        "idempotency_key": "shared-k",
        "idempotencyKey": "shared-k"
    });
    assert_eq!(
        extract_idempotency_key(&same_val),
        IdempotencyKeyExtraction::Single("shared-k".to_string())
    );

    // Two matching keys with distinct non-empty string values -> AmbiguousConflict -> 409
    let conflict_args = json!({
        "account_id": "acct-1",
        "idempotency_key": "k-one",
        "IDEMPOTENCY_KEY": "k-two"
    });
    assert!(matches!(
        extract_idempotency_key(&conflict_args),
        IdempotencyKeyExtraction::AmbiguousConflict { ref keys } if keys.len() == 2
    ));
    let mut tracker = InvariantTracker::new(InvariantConfig::default(), 0);
    let chk = tracker.check_idempotency_before_exec("create_invoice", &conflict_args, true);
    assert!(matches!(chk, IdempotencyCheck::Conflict409 { .. }));
    assert!(tracker
        .violations()
        .iter()
        .any(|v| matches!(v, ViolationKind::IdempotencyKeyConflict { .. })));
}

#[test]
fn v01_500_scenario_suite_deterministic_sha256_is_unchanged() {
    let report = run_chaos_suite(&SuiteConfig {
        scenarios: 500,
        seed: 20_261_223,
        runtime_mode: SuiteRuntimeMode::Compare,
        invariants: InvariantConfig::default(),
        include_scenario_details: false,
    });
    assert_eq!(
        report.deterministic_sha256,
        "1be617629d17d3a9c32da11e5b140601229ff663ee7b06175ef7fa984edf11ec",
        "v0.1 500-scenario deterministic_sha256 must remain unchanged"
    );
}

fn nest_value(depth: usize, leaf: Value) -> Value {
    let mut cur = leaf;
    for i in (0..depth).rev() {
        let mut m = Map::new();
        m.insert(format!("n{i}"), cur);
        cur = Value::Object(m);
    }
    cur
}

#[test]
fn over_depth_redaction_fails_closed_at_depths_65_and_127_in_output_and_saved_cassette() {
    assert_eq!(MAX_JSON_RECURSION_DEPTH, 64);

    for depth in [65usize, 127usize] {
        let raw_key_val = format!("raw_secret_key_depth_{depth}");
        let raw_bearer = format!("Bearer raw_bearer_depth_{depth}");
        let raw_sk = format!("{}{}depth{depth}", "sk-", "overdeepsecret");

        let secret_leaf = json!({
            "api_key": raw_key_val,
            "note": format!("leaked {raw_bearer} and {raw_sk}")
        });
        let deep_payload = nest_value(depth, secret_leaf);

        // 1. Direct redact_json_secrets fails closed by replacing over-deep subtree with [REDACTED]
        let red_json = redact_json_secrets(&deep_payload);
        let red_text = canonical_json_string(&red_json);
        assert!(
            red_text.contains(REDACTED_VALUE),
            "over-depth subtree at depth {depth} must be replaced with REDACTED_VALUE"
        );
        assert!(!red_text.contains(&raw_key_val));
        assert!(!red_text.contains(&raw_bearer));
        assert!(!red_text.contains(&raw_sk));

        // 2. Direct redact_schema_values also fails closed at depth 65 and 127
        let deep_schema = json!({
            "type": "object",
            "properties": {
                "deep": nest_value(depth, json!({"default": raw_sk, "description": raw_bearer}))
            }
        });
        let red_schema = redact_schema_values(&deep_schema);
        let red_schema_text = canonical_json_string(&red_schema);
        assert!(red_schema_text.contains(REDACTED_VALUE));
        assert!(!red_schema_text.contains(&raw_bearer));
        assert!(!red_schema_text.contains(&raw_sk));

        // 3. Recorded & saved Cassette on disk contains ZERO raw secrets from depth 65 or 127
        let mut rec = CassetteRecorder::new("stdio");
        rec.record_initialize(deep_payload.clone());
        rec.record_tools(vec![ToolDescriptor {
            name: "deep_tool".to_string(),
            description: "deep secret test".to_string(),
            input_schema: deep_schema,
            mutating: false,
            supports_etag: false,
            paginated: false,
        }]);
        rec.record_interaction(
            "tools/call",
            Some("deep_tool"),
            deep_payload.clone(),
            Ok(deep_payload),
        );
        let cassette = rec.finish();
        let tmp = std::env::temp_dir().join(format!(
            "tcs-overdepth-redact-{}-{depth}.json",
            std::process::id()
        ));
        cassette.save_to_path(&tmp).expect("save cassette");
        let saved_raw = std::fs::read_to_string(&tmp).expect("read saved cassette");
        let reloaded = Cassette::load_from_path(&tmp).expect("reload saved cassette");
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(reloaded.tools_schema_sha256, cassette.tools_schema_sha256);
        assert!(
            !saved_raw.contains(&raw_key_val),
            "saved cassette leaked raw secret key at depth {depth}"
        );
        assert!(
            !saved_raw.contains(&raw_bearer),
            "saved cassette leaked raw Bearer token at depth {depth}"
        );
        assert!(
            !saved_raw.contains(&raw_sk),
            "saved cassette leaked raw sk- token at depth {depth}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn prop_idempotency_key_stripped_iff_extracted(
        use_matching in any::<bool>(),
        variant in 0usize..6,
        val in "[a-zA-Z0-9_-]{1,16}"
    ) {
        let matching = [
            "idempotency_key",
            "IDEMPOTENCY_KEY",
            "idempotencyKey",
            "IdempotencyKey",
            "iDeMpOtEnCyKeY",
            "idempotency_KEY",
        ];
        let non_matching = [
            "idempotency-key",
            "idempotency_key_2",
            "my_idempotency_key",
            "key",
            "request_id",
            "order_id",
        ];
        let field = if use_matching {
            matching[variant]
        } else {
            non_matching[variant]
        };
        let args = json!({ "account_id": "acct-prop", field: val.clone() });
        let stripped = strip_volatile_fault_fields(&args);
        let was_stripped = stripped.get(field).is_none();
        let was_extracted = matches!(
            extract_idempotency_key(&args),
            IdempotencyKeyExtraction::Single(ref s) if s == &val
        );
        prop_assert_eq!(was_stripped, was_extracted);
        prop_assert_eq!(was_stripped, use_matching);
    }
}
