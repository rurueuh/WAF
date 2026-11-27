use waf_dsl::{compile_str, parse, DslError, MAX_NESTING, MAX_OPERANDS, MAX_REGEXES};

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
