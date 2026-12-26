# WAF

A web application firewall engine written in Rust. It reads an HTTP request, runs a set of rules on it
and says if the request should be blocked.

This repository contains the rule language, the detectors, the rules and a small command line. It does
not open any port. To protect a site, use [waf-gateway](https://github.com/rurueuh/waf-gateway), which
puts this engine behind Traefik, nginx or Envoy, or runs it as a reverse proxy.

## Try it

You need a recent stable Rust.

```sh
cargo run -p waf-cli -- scan --uri "/product?id=1"
cargo run -p waf-cli -- scan --uri "/product?id=1%27%20OR%201%3D1"
```

The first request passes. The second one is blocked, and the command exits with code 1.

Other useful options of `scan`:

| Option | Meaning |
|---|---|
| `--method`, `--header`, `--body` | the rest of the request |
| `--monitor` | show every rule that matches, not only the first |
| `--disable 942106,913200` | leave rules out |
| `--except 942100=/api/upload` | leave a rule out under one path |

`waf check` compiles rule files and reports errors. Both commands use the rules of this repository when
you give no file.

## Use it from Rust

```toml
[dependencies]
waf-core = { git = "https://github.com/rurueuh/WAF", tag = "v0.2.3" }
waf-dsl = { git = "https://github.com/rurueuh/WAF", tag = "v0.2.3" }
waf-rules = { git = "https://github.com/rurueuh/WAF", tag = "v0.2.3" }
```

```rust
use waf_core::{bytes::Bytes, EngineConfig, ExecutionContext, RequestView};

let program = waf_dsl::compile_str(&waf_rules::source())?;
let request = RequestView::builder()
    .method(Bytes::from_static(b"GET"))
    .target(Bytes::from_static(b"/search?q=shoes"))
    .build();
let verdict = program.evaluate(&ExecutionContext::new(request, EngineConfig::default()));
if verdict.is_blocking() {
    println!("blocked by {:?}", verdict.hits);
}
```

## What it detects

SQL injection, XSS, path traversal, SSRF, command injection, LDAP and NoSQL injection, template
injection, XXE, prototype pollution, requests for secret files such as `.env`, and known scanners.

The rules are in `crates/waf-rules/rules/`. A rule looks like this:

```
rule "sqli-query" {
    id 942100
    phase uri
    severity critical
    msg "SQL injection in the query"
    when sqli(param_values(query)) {
        block
        score 10
    }
}
```

## Documentation

- [Writing rules](docs/rules.md)
- [Detectors](docs/detectors.md)
- [How the engine works](docs/engine.md)
- [Contributing](CONTRIBUTING.md)

## Limits

- It inspects requests, not responses.
- It keeps nothing between two requests, so there is no rate limiting and no IP reputation.
- It can miss an attack or block a normal request. Keep fixing the application itself, and try new rules
  with `--monitor` first.

## License

Apache-2.0, see [LICENSE](LICENSE).
