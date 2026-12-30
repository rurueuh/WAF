# Writing rules

Rules are text files ending in `.waf`. You can pass one file or a folder. The files of a folder are loaded
in name order.

```
rule "admin-from-outside" {
    id 1000001
    phase uri
    severity high
    msg "Admin page requested from outside"
    when path startswith "/admin" and not remote_addr startswith "10." {
        block
    }
}
```

Only `when` is required. Comments start with `#` or `//`, or go between `/*` and `*/`.

## Settings of a rule

| Setting | Default | Meaning |
|---|---|---|
| `id` | a number from 900000 | shown in logs, used to disable the rule |
| `phase` | the earliest possible | `uri`, `headers` or `body` |
| `severity` | `medium` | sets the score when you give none: critical 10, high 5, medium 3, low 2, info 0 |
| `msg` | the rule name | description |
| `tags` | none | for information |

`uri` rules run first, then `headers`, then `body`. A request blocked early is blocked before its body is
read. A rule that uses the body always runs in the `body` phase, even if you wrote `phase uri`.

## What a rule can read

| Name | Content |
|---|---|
| `method`, `host`, `scheme`, `version` | text |
| `uri`, `path`, `query` | as sent by the client, still encoded |
| `body` | request body |
| `remote_addr` | client address, as text |
| `content_type`, `user_agent` | text, empty when missing |
| `content_length` | number, -1 when missing |
| `headers` | every header value |
| `header("Name")` | one header, all its values if it is sent several times |
| `cookie("name")` | one cookie |
| `param("name")` | a parameter of the query or the form body, so it runs in the `body` phase |

## Conditions

- `and`, `or`, `not`, parentheses
- `==`, `!=`, `<`, `<=`, `>`, `>=`
- `contains`, `startswith`, `endswith`
- `matches /regex/`
- `len(x)`: size in bytes
- `any_of(x, ["a", "b"])`: true when one of the texts is found. Faster than many `contains`.

## Detectors

`sqli(x)`, `xss(x)`, `traversal(x)`, `ssrf(x)`, `ldap(x)`, `nosql(x)` and `sensitive_file(x)` return a
number from 0 to 100. Alone in a condition, a detector matches from 50 (`--threshold` changes it). You can
also compare it yourself: `sqli(query) > 70`. See [detectors](detectors.md).

`sqli` has several parts, and a rule can use only one of them: `sqli.union(x)`. The parts are `union`,
`tautology`, `stacked`, `function`, `comment`, `timing`, `outfile` and `query`. To write one rule for each
part, use `inspect`:

```
inspect sqli on param_values(query) {
    phase uri
    subrule union     { id 942100 severity critical block score 10 }
    subrule tautology { id 942101 severity critical block score 10 }
    subrule comment   { id 942106 severity low score 3 }
}
```

## Decoding

Attackers hide their input behind encodings, so decode a value before you check it. The functions can be
nested: `xss(html_decode(url_decode(query)))`.

| Function | Effect |
|---|---|
| `param_values` | values of a query or form, decoded, without the names |
| `json_values` | text values of a JSON body |
| `multipart_values` | text fields of a multipart form, without the uploaded files |
| `url_decode`, `url_decode2` | decodes `%27`, once or twice |
| `form_decode` | the same, and `+` becomes a space |
| `html_decode` | decodes `&lt;` and `&#60;` |
| `json_unescape` | decodes `\u0024` anywhere in the text |
| `normalize_path` | replaces `\` with `/` |
| `strip_comments` | replaces SQL comments with a space |
| `lower`, `compress_ws`, `remove_ws`, `remove_nulls` | what the name says |

Use `param_values(query)` for `sqli`, not `query`. In a raw query, `id=id` looks like an SQL comparison.

`param_values`, `json_values` and `multipart_values` return a list. Each value is checked alone, so two
normal values cannot look like an attack together.

If `multipart_values` cannot read a body in a safe way, it returns the whole body as one value.

## Actions

| Action | Effect |
|---|---|
| `block` | blocks the request |
| `drop` | the same, kept separate for programs that want to close the connection |
| `log` | records the match, the request continues |
| `score 5` | adds 5 to the score of the request, which is blocked at 100 (`--anomaly`) |
| `pass` | skips the other rules of the same phase only |

A rule with no action blocks. A rule with only a `score` does not block by itself. `log` also adds the score
of the rule; write `score 0` if you do not want that.

## Exceptions

`--disable 942106` removes a rule. `--except 942100=/api/upload` keeps it everywhere except under that path.
An exception is ignored when the path is written in a strange way (`..`, `%`, `\`, `//`, `;`) or when the
request has an `X-Original-URL` or `X-Rewrite-URL` header, so it cannot be used to skip the rule elsewhere.

The path starts with `/`, is not `/` alone, has at most 256 characters, and only visible ASCII characters without
`?`, `#`, `%`, `\`, `;`, `//` or `/.`. A rule set can have 1000 exceptions.

## Limits

One rule set can have 64 different regular expressions (64 KiB in total) and 64 `any_of` lists (256 texts in a list,
2048 texts and 64 KiB in total). The same expression used in several rules counts once. The rules of this repository
are part of the count when you add yours to them. All path exceptions together use one expression.

## Test a rule

```sh
cargo run -p waf-cli -- check my-rules/
cargo run -p waf-cli -- scan my-rules/ --uri "/admin"
cargo run -p waf-cli -- check my-rules/ --dump
```

Test one request that must be blocked and one normal request that looks similar. `--dump` shows the phase of
each rule.
