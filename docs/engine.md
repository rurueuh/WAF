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

The fields of a request are not copied. Decoded values go into a memory area that is reused for each part of a rule,
so its size does not grow with the number of rules. `Program::scratch_limit` gives its largest size for a body: about
5 times the body with the rules of this repository. Your own rules can change this number: it grows with the number of
decoding functions around one field. A server should count this memory for each body that it checks at the same time.

A body with many different multipart boundaries is read once for each group of boundaries, so it takes more time but
not more memory.

With the small rule file in `examples/`, a normal request takes about 2 microseconds, and the slowest 1% about 3. Large
bodies take longer: about 0.05 to 0.15 seconds for 1 MB with all the rules. A server should not do this work on the
threads that answer its connections. To measure on your machine:

```sh
cargo run --release -p waf-dsl --example bench
```
