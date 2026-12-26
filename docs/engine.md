# How the engine works

| Crate | Content |
|---|---|
| `waf-parsers` | decoding functions and detectors |
| `waf-core` | request, instructions and the machine that runs them |
| `waf-dsl` | reads rule files and compiles them |
| `waf-rules` | the rules, included as text |
| `waf-cli` | the `waf` command |

Rules are compiled once, at the start, into a list of simple instructions. `waf check --dump` prints them. The
rule language has no loops, so a rule always ends.

For each request, the engine runs the instructions of the `uri` phase, then `headers`, then `body`. It stops at the
first `block`, except in monitor mode. When no rule blocks, the request is still blocked if its score reaches the
limit.

## Using it in a server

`Program::evaluate` runs everything on a complete request. To block before you read the body, call
`execute_into` for each phase yourself, then `apply_anomaly_threshold` once at the end.

In monitor mode the verdict can still say `Block`. It is up to your program to let the request pass.

The engine does not limit the size of the body. Your server has to do it.

## Speed

The fields of a request are not copied. Decoded values go into a memory area that is freed after the request.

With the small rule file in `examples/`, a normal request takes about 2 microseconds, and the slowest 1% about 3. Large
bodies take longer: several milliseconds for 128 KiB with all the rules. To measure on your machine:

```sh
cargo run --release -p waf-dsl --example bench
```
