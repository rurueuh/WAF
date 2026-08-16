use std::time::Instant;
use waf_core::bytes::Bytes;
use waf_core::{EngineConfig, ExecutionContext, Program, RequestView};

const RULES: &str = include_str!("../../../examples/owasp-core.waf");

fn make_ctx(target: &str, ua: &str, body: &str) -> ExecutionContext {
    let req = RequestView::builder()
        .method(Bytes::from_static(b"POST"))
        .target(Bytes::copy_from_slice(target.as_bytes()))
        .header(
            Bytes::from_static(b"User-Agent"),
            Bytes::copy_from_slice(ua.as_bytes()),
        )
        .header(
            Bytes::from_static(b"Content-Type"),
            Bytes::from_static(b"application/x-www-form-urlencoded"),
        )
        .body(Bytes::copy_from_slice(body.as_bytes()))
        .build();
    ExecutionContext::new(req, EngineConfig::default())
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

fn run(program: &Program, mut ctx: ExecutionContext, label: &str, iters: usize) {
    for _ in 0..2_000 {
        ctx.reset_scratch();
        std::hint::black_box(program.evaluate(&ctx));
    }

    let mut samples = Vec::with_capacity(iters);
    let start = Instant::now();
    for _ in 0..iters {
        ctx.reset_scratch();
        let t0 = Instant::now();
        let v = program.evaluate(&ctx);
        samples.push(t0.elapsed().as_nanos() as u64);
        std::hint::black_box(v);
    }
    let total = start.elapsed();

    samples.sort_unstable();
    let mean = total.as_nanos() as f64 / iters as f64;
    println!(
        "{label:<28} n={iters}  mean={mean:>7.0}ns  p50={:>6}ns  p90={:>6}ns  p99={:>6}ns  p999={:>7}ns  max={:>7}ns  ({:.2} M req/s)",
        percentile(&samples, 0.50),
        percentile(&samples, 0.90),
        percentile(&samples, 0.99),
        percentile(&samples, 0.999),
        samples.last().copied().unwrap_or(0),
        1_000.0 / mean,
    );
}

fn main() {
    let program = waf_dsl::compile_str(RULES).expect("compile ruleset");
    println!(
        "compiled {} rules -> {} instructions, max_stack={}\n",
        program.rules.len(),
        program.code.len(),
        program.max_stack
    );

    let iters = 300_000;
    run(
        &program,
        make_ctx(
            "/search?q=hello+world&page=2",
            "Mozilla/5.0",
            "name=alice&city=paris",
        ),
        "benign request",
        iters,
    );
    run(
        &program,
        make_ctx(
            "/product?id=1%27%20UNION%20SELECT%20pw%20FROM%20users",
            "Mozilla/5.0",
            "x=1",
        ),
        "sqli (query, blocked)",
        iters,
    );
    run(
        &program,
        make_ctx(
            "/c?t=%3Cscript%3Ealert(1)%3C/script%3E",
            "Mozilla/5.0",
            "comment=%3Cimg+src%3Dx+onerror%3Dalert(1)%3E",
        ),
        "xss (body, blocked)",
        iters,
    );
}
