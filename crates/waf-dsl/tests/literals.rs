use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Program, RequestView};
use waf_dsl::{compile_str, parse};

fn body_rule(lit: &str) -> String {
    format!("rule \"r\" {{ id 1 phase body when body contains {lit} {{ block }} }}")
}

fn blocks(prog: &Program, body: &[u8]) -> bool {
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
fn backslash_before_non_ascii_does_not_panic() {
    let prog = compile_str(&body_rule("\"\\\u{e9}t\u{e9}\"")).expect("compile");
    assert!(blocks(&prog, "\u{e9}t\u{e9}".as_bytes()));
    assert!(parse("rule \"\\\u{e9}\" { id 1 when true { block } }").is_ok());
    assert!(parse(&body_rule("\"\\\u{1F600}\"")).is_ok());
}

#[test]
fn hex_escape_is_a_raw_byte() {
    let prog = compile_str(&body_rule("\"a\\xffb\"")).expect("compile");
    assert!(blocks(&prog, b"xa\xffbx"));
    assert!(!blocks(&prog, "xa\u{ff}bx".as_bytes()));
    let nul = compile_str(&body_rule("\"\\x00\\x0a\"")).expect("compile");
    assert!(blocks(&nul, b"a\x00\nb"));
}

#[test]
fn any_of_accepts_raw_bytes() {
    let src = "rule \"r\" { id 1 phase body when any_of(body, [\"\\xc0\\xae\"]) { block } }";
    let prog = compile_str(src).expect("compile");
    assert!(blocks(&prog, b"..\xc0\xae/"));
    assert!(!blocks(&prog, b"plain"));
}

#[test]
fn text_fields_must_stay_utf8() {
    assert!(parse("rule \"r\" { id 1 msg \"bad\\xff\" when true { block } }").is_err());
    assert!(parse("rule \"r\" { id 1 msg \"ok\\x41\" when true { block } }").is_ok());
}

#[test]
fn id_and_score_out_of_range_are_refused() {
    for src in [
        "rule \"r\" { id -1 when true { block } }",
        "rule \"r\" { id 4294967296 when true { block } }",
        "rule \"r\" { id 1 when true { block score 2147483648 } }",
        "rule \"r\" { id 1 when true { block score -2147483649 } }",
    ] {
        assert!(parse(src).is_err(), "{src}");
    }
    assert!(parse("rule \"r\" { id 4294967295 when true { block score -5 } }").is_ok());
}
