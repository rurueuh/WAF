use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Program, RequestView};

fn rule(cond: &str) -> Program {
    waf_dsl::compile_str(&format!(
        "rule \"t\" {{\n id 990001\n phase headers\n severity high\n msg \"t\"\n when {cond} {{\n block\n score 10\n }}\n}}\n"
    ))
    .expect("compile")
}

fn blocked(prog: &Program, target: &str, headers: &[(&str, &str)]) -> bool {
    let mut b = RequestView::builder()
        .method(Bytes::from_static(b"GET"))
        .target(Bytes::from(target.as_bytes().to_vec()));
    for (k, v) in headers {
        b = b.header(
            Bytes::from(k.as_bytes().to_vec()),
            Bytes::from(v.as_bytes().to_vec()),
        );
    }
    let v = prog.evaluate(&ExecutionContext::new(b.build(), EngineConfig::default()));
    v.decision == Decision::Block
}

#[test]
fn equality_applies_to_each_duplicate_param() {
    let p = rule(r#"param("action") == "delete""#);
    assert!(blocked(&p, "/x?action=delete", &[]));
    assert!(blocked(&p, "/x?action=delete&action=delete", &[]));
    assert!(blocked(&p, "/x?action=view&action=delete", &[]));
    assert!(!blocked(&p, "/x?action=view&action=list", &[]));
}

#[test]
fn inequality_fires_when_any_duplicate_differs() {
    let p = rule(r#"param("cmd") != """#);
    assert!(blocked(&p, "/x?cmd=id", &[]));
    assert!(blocked(&p, "/x?cmd=id&cmd=", &[]));
    assert!(!blocked(&p, "/x?other=1", &[]));
}

#[test]
fn prefix_suffix_and_any_of_per_header_value() {
    let starts = rule(r#"header("x-a") startswith "evil""#);
    assert!(blocked(&starts, "/", &[("x-a", "ok"), ("x-a", "evil-1")]));
    assert!(!blocked(&starts, "/", &[("x-a", "ok"), ("x-a", "fine")]));
    let ends = rule(r#"header("x-a") endswith "evil""#);
    assert!(blocked(&ends, "/", &[("x-a", "1-evil"), ("x-a", "ok")]));
    let any = rule(r#"any_of(header("x-a"), ["sqlmap"])"#);
    assert!(blocked(&any, "/", &[("x-a", "ok"), ("x-a", "sqlmap")]));
}

#[test]
fn regex_does_not_match_across_two_headers() {
    let p = rule(r#"header("x-a") matches /^ab$/"#);
    assert!(!blocked(&p, "/", &[("x-a", "a"), ("x-a", "b")]));
    assert!(blocked(&p, "/", &[("x-a", "x"), ("x-a", "ab")]));
    let span = rule(r#"header("x-a") matches /a.b/"#);
    assert!(!blocked(&span, "/", &[("x-a", "xa"), ("x-a", "bx")]));
}

#[test]
fn len_is_the_longest_value() {
    let p = rule(r#"len(header("x-a")) > 5"#);
    assert!(!blocked(&p, "/", &[("x-a", "abcd"), ("x-a", "abcd")]));
    assert!(blocked(&p, "/", &[("x-a", "a"), ("x-a", "abcdefgh")]));
}

#[test]
fn list_transforms_keep_values_apart() {
    let p = rule(r#"param_values(header("x-a")) == "b=2""#);
    assert!(!blocked(&p, "/", &[("x-a", "a=1"), ("x-a", "b=2")]));
    let q = rule(r#"param_values(header("x-a")) == "2""#);
    assert!(blocked(&q, "/", &[("x-a", "a=1"), ("x-a", "b=2")]));
    let j = rule(r#"json_values(header("x-a")) == "y""#);
    assert!(blocked(
        &j,
        "/",
        &[("x-a", r#"{"k":"x"}"#), ("x-a", r#"{"k":"y"}"#)]
    ));
}
