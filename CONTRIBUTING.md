# Contributing

Before a commit:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p waf-cli -- check
```

- A change in a detector or a rule needs two tests: an attack that must be found and a similar normal value that
  must pass.
- Never write a rule for one exact attack. Look for what makes it dangerous.
- `unsafe` code is not allowed.
- Update `docs/` when the behaviour changes.

Tests against a running server are in [waf-gateway](https://github.com/rurueuh/waf-gateway). Run its
`scripts/e2e.sh` before you use a new version of the engine there.

## Where to change what

| To add | Change |
|---|---|
| a rule | `crates/waf-rules/rules/`. A new file must also be listed in `crates/waf-rules/src/lib.rs` |
| a detector | a new file in `crates/waf-parsers/src/`, then `Detector` in `lib.rs` there, then `detector_name` in `crates/waf-dsl/src/parser.rs` |
| a decoding function | `crates/waf-parsers/src/`, then `TransformOp` in `crates/waf-core/src/bytecode.rs`, `context.rs` there, and `transform_name` in `crates/waf-dsl/src/parser.rs` |

The rule language must stay without loops.
