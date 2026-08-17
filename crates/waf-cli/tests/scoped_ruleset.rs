use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Program, RequestView, Verdict};

const SCOPED_SQLI: &str = include_str!("../../../examples/rules/sqli.waf");

fn program() -> Program {
    waf_dsl::compile_str(SCOPED_SQLI).expect("compile scoped sqli ruleset")
}

fn scan_query(prog: &Program, uri: &str) -> Verdict {
    let request = RequestView::builder()
        .method(Bytes::from_static(b"GET"))
        .target(Bytes::from(uri.as_bytes().to_vec()))
        .build();
    prog.evaluate(&ExecutionContext::new(request, EngineConfig::default()))
}

fn scan_body(prog: &Program, body: &str) -> Verdict {
    let request = RequestView::builder()
        .method(Bytes::from_static(b"POST"))
        .target(Bytes::from_static(b"/api/login"))
        .header(
            Bytes::from_static(b"content-type"),
            Bytes::from_static(b"application/x-www-form-urlencoded"),
        )
        .body(Bytes::from(body.as_bytes().to_vec()))
        .build();
    prog.evaluate(&ExecutionContext::new(request, EngineConfig::default()))
}

fn blocked_by(verdict: &Verdict, rule_id: u32) -> bool {
    verdict.decision == Decision::Block && verdict.hits.iter().any(|h| h.rule_id == rule_id)
}

#[test]
fn comment_terminators_block_via_tautology_subrule() {
    let prog = program();

    let cases = [
        ("/api/login?user=admin%27%2F%2A&pass=x", "admin'/*"),
        ("/api/login?user=admin%27%20--%20&pass=x", "admin' -- "),
        ("/api/login?user=admin%27%23&pass=x", "admin'#"),
    ];
    for (uri, decoded) in cases {
        let v = scan_query(&prog, uri);
        assert!(
            blocked_by(&v, 942101),
            "query comment terminator {decoded:?} must block via tautology subrule 942101: {v:?}"
        );
    }

    let bodies = [
        ("user=admin%27%2F%2A&pass=x", "admin'/*"),
        ("user=admin%27%20--%20&pass=x", "admin' -- "),
    ];
    for (body, decoded) in bodies {
        let v = scan_body(&prog, body);
        assert!(
            blocked_by(&v, 942201),
            "body comment terminator {decoded:?} must block via tautology subrule 942201: {v:?}"
        );
    }
}

#[test]
fn numeric_boolean_chain_blocks_via_tautology_subrule() {
    let prog = program();
    let v = scan_query(&prog, "/api/products?id=0%20OR%201%20OR%200");
    assert!(
        blocked_by(&v, 942101),
        "numeric boolean chain must block via tautology subrule 942101: {v:?}"
    );
}

#[test]
fn benign_credit_union_select_passes_scoped_ruleset() {
    let prog = program();
    let v = scan_query(
        &prog,
        "/search?q=credit%20union%20select%20checking%20account&sort=name&order=asc&page=3",
    );
    assert_eq!(
        v.decision,
        Decision::Allow,
        "benign credit-union prose must pass the scoped ruleset: {v:?}"
    );
}
