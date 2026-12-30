use aho_corasick::AhoCorasickKind;
use waf_core::bytes::Bytes;
use waf_core::{
    Decision, EngineConfig, ExecutionContext, Mode, Phase, Program, RequestView, Verdict,
};
use waf_dsl::{
    compile_str, compile_str_with_exceptions, parse, DslError, PathException,
    MAX_DFA_PATTERN_BYTES, MAX_EXCEPTIONS, MAX_NESTING, MAX_OPERANDS, MAX_PATTERNS,
    MAX_PATTERN_SETS, MAX_PATTERN_SET_BYTES, MAX_REGEXES, MAX_SET_PATTERNS,
};

const WORKER_STACK: usize = 2 * 1024 * 1024;

fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

fn rule(cond: &str) -> String {
    format!("rule \"r\" {{ id 1 when {cond} {{ block }} }}")
}

fn parse_message(src: String) -> String {
    on_worker_stack(move || match parse(&src) {
        Err(DslError::Parse { message, .. }) => message,
        Err(e) => panic!("unexpected error {e}"),
        Ok(_) => panic!("accepted"),
    })
}

#[test]
fn deep_parentheses_are_refused_without_overflow() {
    let src = rule(&format!(
        "{}true{}",
        "(".repeat(1_000_000),
        ")".repeat(1_000_000)
    ));
    assert_eq!(parse_message(src), "expression nested too deeply");
}

#[test]
fn deep_not_chain_is_refused() {
    let src = rule(&format!("{}true", "not ".repeat(200_000)));
    assert_eq!(parse_message(src), "expression nested too deeply");
}

#[test]
fn deep_call_nesting_is_refused() {
    let src = rule(&format!(
        "{}query{}",
        "lower(".repeat(100_000),
        ")".repeat(100_000)
    ));
    assert_eq!(parse_message(src), "expression nested too deeply");
}

#[test]
fn long_flat_chains_are_refused() {
    for op in ["and", "or"] {
        let chain = vec!["true"; 200_000].join(&format!(" {op} "));
        assert_eq!(
            parse_message(rule(&chain)),
            "too many operands in one expression"
        );
    }
}

fn worst_allowed(level: usize) -> String {
    if level == 0 {
        return "true".to_string();
    }
    let mut parts = vec![format!("({})", worst_allowed(level - 1))];
    parts.extend(std::iter::repeat_n("true".to_string(), MAX_OPERANDS - 1));
    parts.join(" and ")
}

#[test]
fn largest_allowed_expression_compiles_clones_and_drops_on_a_worker_stack() {
    on_worker_stack(|| {
        let src = rule(&worst_allowed(MAX_NESTING - 1));
        let ruleset = parse(&src).expect("largest allowed expression parses");
        let copy = ruleset.clone();
        drop(ruleset);
        waf_dsl::compile(&copy).expect("compiles");
    });
}

#[test]
fn limits_leave_room_for_real_rules() {
    let src = rule(&format!(
        "{} and {}",
        vec!["lower(query) contains \"a\""; MAX_OPERANDS / 2].join(" or "),
        "(".repeat(MAX_NESTING - 2) + "true" + &")".repeat(MAX_NESTING - 2)
    ));
    parse(&src).expect("within limits");
}

#[test]
fn regex_count_is_capped() {
    let many: String = (0..=MAX_REGEXES)
        .map(|i| {
            format!(
                "rule \"r{i}\" {{ id {} when query matches \"a{i}\" {{ block }} }}\n",
                i + 1
            )
        })
        .collect();
    match compile_str(&many) {
        Err(DslError::Compile { message, .. }) => {
            assert!(message.contains("regular expressions"), "{message}")
        }
        other => panic!("expected a compile error, got {:?}", other.map(|_| ())),
    }
}

#[test]
fn regex_source_size_is_capped() {
    let big = "a".repeat(4_000);
    let many: String = (0..20)
        .map(|i| {
            format!(
                "rule \"r{i}\" {{ id {} when query matches \"{big}{i}\" {{ block }} }}\n",
                i + 1
            )
        })
        .collect();
    match compile_str(&many) {
        Err(DslError::Compile { message, .. }) => {
            assert!(message.contains("bytes in total"), "{message}")
        }
        other => panic!("expected a compile error, got {:?}", other.map(|_| ())),
    }
}

fn any_of_rule(id: usize, patterns: &[String]) -> String {
    let list = patterns
        .iter()
        .map(|p| format!("\"{p}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("rule \"s{id}\" {{ id {id} phase body when any_of(body, [{list}]) {{ block }} }}\n")
}

fn compile_message(src: &str) -> String {
    match compile_str(src) {
        Err(DslError::Compile { message, .. }) => message,
        other => panic!("expected a compile error, got {:?}", other.map(|_| ())),
    }
}

fn set_memory(src: &str) -> usize {
    let prog = compile_str(src).expect("within limits");
    prog.sets.iter().map(|s| s.memory_usage()).sum()
}

fn body_blocks(prog: &Program, body: &[u8]) -> bool {
    let req = RequestView::builder()
        .method(Bytes::from_static(b"POST"))
        .target(Bytes::from_static(b"/"))
        .body(Bytes::from(body.to_vec()))
        .build();
    prog.evaluate(&ExecutionContext::new(req, EngineConfig::default()))
        .decision
        == Decision::Block
}

#[test]
fn oversized_pattern_set_from_untrusted_rule_text_is_refused() {
    let mut patterns: Vec<String> = (0..100)
        .map(|i| format!("{i:03}{}", "a".repeat(10_000)))
        .collect();
    patterns.push((0..=255u8).map(|b| format!("\\x{b:02x}")).collect());
    let message = compile_message(&any_of_rule(1, &patterns));
    assert!(message.contains("any_of patterns exceed"), "{message}");
}

#[test]
fn pattern_set_count_is_capped() {
    let many: String = (0..=MAX_PATTERN_SETS)
        .map(|i| any_of_rule(i + 1, &[format!("needle{i}")]))
        .collect();
    let message = compile_message(&many);
    assert!(message.contains("any_of pattern sets"), "{message}");
}

#[test]
fn patterns_per_set_are_capped() {
    let patterns: Vec<String> = (0..=MAX_SET_PATTERNS).map(|i| format!("p{i}")).collect();
    let message = compile_message(&any_of_rule(1, &patterns));
    assert!(message.contains("patterns in one any_of set"), "{message}");
}

#[test]
fn pattern_bytes_are_capped_across_sets() {
    let big = "b".repeat(MAX_PATTERN_SET_BYTES / 4);
    let many: String = (0..5)
        .map(|i| any_of_rule(i + 1, &[format!("{big}{i}")]))
        .collect();
    let message = compile_message(&many);
    assert!(message.contains("bytes in total"), "{message}");
}

#[test]
fn largest_allowed_pattern_sets_stay_small_in_memory() {
    const BUDGET: usize = 16 * 1024 * 1024;
    let every_byte: String = (0..=255u8).map(|b| format!("\\x{b:02x}")).collect();
    let mut dense: Vec<String> = (0..100)
        .map(|i| format!("{i:03}{}", "a".repeat(600)))
        .collect();
    dense.push(every_byte);
    let one_set = set_memory(&any_of_rule(1, &dense));
    assert!(one_set < BUDGET, "{one_set} bytes");

    let single_bytes: Vec<String> = (0..=255u8).map(|b| format!("\\x{b:02x}z")).collect();
    let spread: String = (0..MAX_PATTERNS / single_bytes.len())
        .map(|i| any_of_rule(i + 1, &single_bytes))
        .collect();
    let many_sets = set_memory(&spread);
    assert!(many_sets < BUDGET, "{many_sets} bytes");
}

#[test]
fn ordinary_any_of_rules_compile_and_match() {
    let src = any_of_rule(
        1,
        &[
            "sqlmap".to_string(),
            "nikto".to_string(),
            "nik".to_string(),
            "\\xc0\\xae".to_string(),
            "Havij".to_string(),
        ],
    );
    let prog = compile_str(&src).expect("compile");
    for hit in [
        &b"sqlmap/1.7"[..],
        b"xx nikto xx",
        b"a nik",
        b"\xc0\xae",
        b"prefix Havij",
        b"sqlmasqlmap",
    ] {
        assert!(body_blocks(&prog, hit), "{}", String::from_utf8_lossy(hit));
    }
    for miss in [
        &b""[..],
        b"Mozilla/5.0",
        b"SQLMAP",
        b"havij",
        b"ni kto",
        b"\xc0",
    ] {
        assert!(
            !body_blocks(&prog, miss),
            "{}",
            String::from_utf8_lossy(miss)
        );
    }
}

#[test]
fn pattern_set_limits_leave_room_for_the_shipped_rules() {
    let prog = compile_str(include_str!("../../../examples/owasp-core.waf")).expect("compile");
    assert!(prog.sets.len() * 8 <= MAX_PATTERN_SETS);
    let wide: Vec<String> = (0..MAX_SET_PATTERNS / 2)
        .map(|i| format!("scanner-{i}"))
        .collect();
    let many: String = (0..MAX_PATTERN_SETS / 2)
        .map(|i| any_of_rule(i + 1, &[format!("agent-{i}"), "curl".to_string()]))
        .chain(std::iter::once(any_of_rule(900, &wide)))
        .collect();
    compile_str(&many).expect("within limits");
}

#[test]
fn total_pattern_count_is_capped() {
    let patterns: Vec<String> = (0..MAX_SET_PATTERNS).map(|i| format!("p{i}")).collect();
    let many: String = (0..=MAX_PATTERNS / MAX_SET_PATTERNS)
        .map(|i| any_of_rule(i + 1, &patterns))
        .collect();
    let message = compile_message(&many);
    assert!(message.contains("any_of patterns in total"), "{message}");
}

#[test]
fn only_a_small_budget_of_pattern_bytes_gets_the_dense_automaton() {
    let shipped = compile_str(include_str!("../../../examples/owasp-core.waf")).expect("compile");
    assert!(shipped
        .sets
        .iter()
        .all(|s| s.kind() == AhoCorasickKind::DFA));

    let every_byte: String = (0..=255u8).map(|b| format!("\\x{b:02x}")).collect();
    let quarter = MAX_DFA_PATTERN_BYTES / 4;
    let wide: Vec<String> = (0..4)
        .map(|i| format!("{i}{}", every_byte.repeat(quarter / 256)))
        .collect();
    let src: String = (0..8).map(|i| any_of_rule(i + 1, &wide)).collect();
    let prog = compile_str(&src).expect("within limits");
    let dense = prog
        .sets
        .iter()
        .filter(|s| s.kind() == AhoCorasickKind::DFA)
        .count();
    assert_eq!(dense, 0);
    let memory: usize = prog.sets.iter().map(|s| s.memory_usage()).sum();
    assert!(memory < 16 * 1024 * 1024, "{memory} bytes");

    let fits: Vec<String> = (0..3).map(|i| format!("{i}{every_byte}")).collect();
    let prog = compile_str(&any_of_rule(1, &fits)).expect("within limits");
    assert_eq!(prog.sets[0].kind(), AhoCorasickKind::DFA);
    assert!(prog.sets[0].memory_usage() < 2 * 1024 * 1024);
}

fn exceptions(count: usize) -> Vec<PathException> {
    (0..count)
        .map(|i| PathException::new(1, &format!("/page{i}")).unwrap())
        .collect()
}

fn decide_path(program: &Program, path: &str) -> Decision {
    let request = RequestView::builder()
        .target(Bytes::from(format!("{path}?q=marker")))
        .build();
    program
        .evaluate(&ExecutionContext::new(request, EngineConfig::default()))
        .decision
}

#[test]
fn many_exceptions_compile_and_each_one_applies() {
    for count in [1, 2, 43, 200, MAX_EXCEPTIONS] {
        let list = exceptions(count);
        let src = rule("query contains \"marker\"");
        let program =
            on_worker_stack(move || compile_str_with_exceptions(&src, 50, &[], &list)).unwrap();
        assert_eq!(program.regexes.len(), 1);
        for i in [0, count / 2, count - 1] {
            assert_eq!(decide_path(&program, &format!("/page{i}")), Decision::Allow);
            assert_eq!(
                decide_path(&program, &format!("/page{i}/sub")),
                Decision::Allow
            );
            assert_eq!(
                decide_path(&program, &format!("/page{i}/%41")),
                Decision::Block
            );
        }
        assert_eq!(
            decide_path(&program, &format!("/page{count}")),
            Decision::Block
        );
    }
}

#[test]
fn too_many_exceptions_are_refused() {
    let list = exceptions(MAX_EXCEPTIONS + 1);
    let err = compile_str_with_exceptions(&rule("true"), 50, &[], &list)
        .err()
        .unwrap();
    assert_eq!(
        err.to_string(),
        format!("1001 path exceptions, at most {MAX_EXCEPTIONS} are allowed")
    );
}

#[test]
fn a_repeated_expression_counts_once() {
    let mut src = String::new();
    for i in 0..MAX_REGEXES * 2 {
        src += &format!("rule \"r{i}\" {{ id {i} when path matches \"^/same$\" {{ block }} }}\n");
    }
    assert_eq!(compile_str(&src).unwrap().regexes.len(), 1);
}

fn body_verdict(src: &str, body: String) -> Verdict {
    let config = EngineConfig {
        mode: Mode::Monitor,
        ..EngineConfig::default()
    };
    let request = RequestView::builder().body(Bytes::from(body)).build();
    compile_str(src)
        .unwrap()
        .execute(Phase::Body, &ExecutionContext::new(request, config))
}

#[test]
fn every_boundary_of_a_large_body_is_inspected() {
    let src = r#"
        rule "contains" { id 1 when multipart_values(body) contains "last-marker" { block } }
        rule "matches"  { id 2 when lower(multipart_values(body)) matches "^last-marker$" { block } }
        rule "equals"   { id 3 when multipart_values(body) == "last-marker" { block } }
        rule "length"   { id 4 when len(multipart_values(body)) > 200000 { block } }
        rule "absent"   { id 5 when not multipart_values(body) contains "last-marker" { block } }
        rule "nested"   { id 6 when multipart_values(multipart_values(body)) contains "last-marker" { block } }
        rule "none"     { id 7 when multipart_values(body) contains "not there" { block } }
    "#;
    let part = |b: usize, value: &str| {
        format!("--b{b}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{value}\r\n")
    };
    for filler in [10, 60_000] {
        let mut body = String::new();
        for b in 0..5 {
            body += &part(b, &"x ".repeat(filler));
        }
        body += &part(5, "last-marker");
        body += "--b5--\r\n";
        let hits: Vec<u32> = body_verdict(src, body)
            .hits
            .iter()
            .map(|h| h.rule_id)
            .collect();
        let expected: &[u32] = if filler > 100 {
            &[1, 2, 3, 4, 6]
        } else {
            &[1, 2, 3, 6]
        };
        assert_eq!(hits, expected);
    }
}
