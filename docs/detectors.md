# Detectors

A detector reads one value and returns a number from 0 to 100. It adds points for each suspicious thing it
finds. 50 is enough to match by default.

Detectors do not decode their input. The rule does it, see [decoding](rules.md#decoding).

## sqli

Cuts the value into SQL words, like a database would, and looks at how they follow each other. Single words
such as `select` or `union` in a normal sentence are not enough.

Databases do not all read quotes, backslashes and comments the same way. The value is read in each way that can
make a difference, and the highest result is kept.

| Part | Finds |
|---|---|
| `union` | `UNION SELECT` |
| `tautology` | conditions that are always true (`' OR '1'='1`), quotes closed before a comment, and a query used as a value (`= (SELECT COUNT(*) ...`) |
| `stacked` | a second query after `;` |
| `function` | dangerous functions such as `load_file(`, and database packages such as `DBMS_PIPE` |
| `comment` | MySQL comments that run as code (`/*! */`) |
| `timing` | `SLEEP`, `BENCHMARK`, `WAITFOR` |
| `outfile` | `INTO OUTFILE`, `INTO DUMPFILE` |
| `query` | `SELECT ... FROM` |

Known miss: a value that is only a column name (`?id=id`).

Ordinary text such as `size 10 or 11 < 50 euros` or `(select 2 options)` passes. A few texts still look like SQL, for
example `6'2" and 180`: use an [exception](rules.md#exceptions) for such a field.

## xss

Looks for HTML tags that can run code, event attributes such as `onerror=`, `javascript:` addresses, and calls such
as `alert(` or `document.cookie`. A call counts more when it leaves a quoted text (`'-alert(1)`) or is written in an
unusual way (`alert.call(`). A harmless tag alone is not enough, and `JavaScript: the basics` passes.

It does not run or parse JavaScript, so well hidden code can pass.

## traversal

Looks for `..` in a path, also when encoded, and for system files such as `/etc/passwd` or `win.ini`. `a/../b` is
blocked too, although it stays in the folder, because browsers do not send it. If your application needs it, use
`traversal(x) > 70` and test your paths, or an exception.

## ssrf

Finds addresses that would make your server call itself or its own network: local and private addresses,
cloud metadata services, and schemes such as `file:` or `gopher:`.

It understands the unusual ways to write an address: `127.1`, `2130706433`, `0x7f000001`, IPv6 forms,
`http:/127.0.0.1`, `http://trusted.com@127.0.0.1/` and special Unicode digits.

It does not ask the DNS. A public name that points to a private address is not found, so also limit the
outgoing connections of your server.

Use it on parameters, not on the address of the request itself.

## ldap

Finds values that close an LDAP filter and open another one, such as `*)(uid=*`, and matching rules (`:2.5.13.18:=`). Phone numbers and formulas
with parentheses pass.

## nosql

Finds MongoDB operators used as a key, such as `user[$ne]=1` or `{"$gt": ""}`. A `$` in a sentence passes. Give it
the whole body, because `json_values` removes the keys:

```
nosql(json_unescape(body))
```

## sensitive_file

Finds requests for files that should never be public. It compares whole parts of the path, so
`/.env.bak` matches but `/static/app.env.js` does not.

| Type | Examples |
|---|---|
| settings | `.env`, `wp-config.php`, `web.config`, `appsettings.json`, `docker-compose.yml` |
| code repositories | `.git`, `.svn`, `.gitlab-ci.yml` |
| passwords and keys | `.ssh/id_rsa`, `.aws/credentials`, `.npmrc`, `.htpasswd`, `privkey.pem` |
| cloud accounts | `service-account.json`, `credentials.json` |
| backups | `dump.sql`, `backup.zip`, `config.php.bak` |
| debug pages | `phpinfo`, `/actuator/env`, `/debug/pprof`, `server-status` |

`/config.json`, `/manifest.json` and `/actuator/health` pass, because many applications really serve them. The
full list is in `crates/waf-parsers/src/sensitive_file.rs`.
