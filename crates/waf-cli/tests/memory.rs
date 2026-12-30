use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Phase, RequestView};

const BODY: usize = 1_000_000;

fn field(boundary: usize) -> String {
    format!("--b{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n")
}

fn bodies() -> Vec<(&'static str, String)> {
    let plain = "ab 12 c, ".repeat(BODY / 9);
    let escaped = "ab+12%20c&amp;\\\\ ".repeat(BODY / 16);
    vec![
        ("json", format!("{{\"k\":\"{plain}\"}}")),
        ("escaped", format!("{{\"k\":\"{escaped}\"}}")),
        ("form", format!("k={escaped}")),
        ("multipart", format!("{}{plain}\r\n--b0--\r\n", field(0))),
        (
            "several boundaries",
            (0..8).map(field).collect::<String>() + &plain,
        ),
    ]
}

#[test]
fn large_bodies_are_inspected_within_the_scratch_limit() {
    let program = waf_dsl::compile_str(&waf_rules::source()).unwrap();
    assert!(program.decode_factor(Phase::Body) <= 5);
    for (name, body) in bodies() {
        let request = RequestView::builder()
            .method(Bytes::from_static(b"POST"))
            .target(Bytes::from_static(b"/upload"))
            .body(Bytes::from(body))
            .build();
        let ctx = ExecutionContext::new(request, EngineConfig::default());
        let limit = program.scratch_limit(Phase::Body, ctx.input_size(Phase::Body));
        let verdict = program.evaluate(&ctx);
        assert_eq!(verdict.decision, Decision::Allow, "{name}");
        assert!(ctx.scratch_bytes() >= BODY, "{name}");
        assert!(ctx.scratch_bytes() <= limit + limit / 50, "{name}");
    }
}
