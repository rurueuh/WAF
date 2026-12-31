use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Program, RequestView};

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

fn program() -> Program {
    waf_dsl::compile_str(&waf_rules::source()).expect("compile shipped ruleset")
}

fn blocked(prog: &Program, method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> bool {
    let mut request = RequestView::builder()
        .method(Bytes::from(method.as_bytes().to_vec()))
        .target(Bytes::from(uri.as_bytes().to_vec()));
    for (name, value) in headers {
        request = request.header(
            Bytes::from(name.as_bytes().to_vec()),
            Bytes::from(value.as_bytes().to_vec()),
        );
    }
    let request = request.body(Bytes::from(body.as_bytes().to_vec())).build();
    let verdict = prog.evaluate(&ExecutionContext::new(request, EngineConfig::default()));
    verdict.decision == Decision::Block
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn in_query(prog: &Program, text: &str) -> bool {
    blocked(
        prog,
        "GET",
        &format!("/s?page=2&q={}", encode(text)),
        &[],
        "",
    )
}

fn in_form(prog: &Program, text: &str) -> bool {
    let body = format!("a=1&t={}", encode(text));
    blocked(prog, "POST", "/f", &[("content-type", FORM)], &body)
}

fn in_json(prog: &Program, text: &str) -> bool {
    let text = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    let body = format!("{{\"a\":1,\"t\":\"{text}\"}}");
    blocked(prog, "POST", "/j", &[("content-type", JSON)], &body)
}

fn in_path(prog: &Program, text: &str) -> bool {
    blocked(prog, "GET", &format!("/files/{}", encode(text)), &[], "")
}

fn check(attacks: &[&str], harmless: &[&str]) {
    let prog = program();
    for text in attacks {
        assert!(in_query(&prog, text), "query passed: {text}");
        assert!(in_form(&prog, text), "form passed: {text}");
        assert!(in_json(&prog, text), "json passed: {text}");
    }
    for text in harmless {
        assert!(!in_query(&prog, text), "query blocked: {text}");
        assert!(!in_form(&prog, text), "form blocked: {text}");
        assert!(!in_json(&prog, text), "json blocked: {text}");
    }
}

#[test]
fn sql_values_and_conditions() {
    check(
        &[
            "x' UNION SELECT a || ':' || b FROM t",
            "1 AND 5=(SELECT COUNT(*) FROM a AS t1, b AS t2)",
            "1 WHERE 7=7 ORDER BY 3--",
            "x' ORDER BY 12#",
            "1; IF(3=4) SELECT 3 ELSE DROP FUNCTION f;--",
            "1 AND 12=12 AND JSON_DEPTH('{}') != 2",
            "1 AND 9=DBMS_PIPE.RECEIVE_MESSAGE('a',5)",
            "1 union select concat_ws(0x3a,a,b),2 from t",
            "x') OR (13=19) AND (('a'='a",
        ],
        &[
            "D'or 1st parfume",
            "or 2nd and 3rd place",
            "union select committee members from france",
            "x = (select one option)",
            "the order by 3 friends",
            "where a || b from c",
            "json_extract is a function",
            "a rock'n'roll night and 5 = 6",
            "ask dbms_output or utl_file questions",
        ],
    );
}

#[test]
fn script_calls() {
    check(
        &[
            "alert?.(1)",
            "confirm.call(null,1)",
            "(prompt)(1)",
            "x'-alert(1)//",
            "\" onwheel=go(1)",
            "document[\"cookie\"]",
        ],
        &[
            "JavaScript: Basics of JavaScript Language",
            "JavaScript: Basics (part 1)",
            "Use `alert` or `prompt` to ask",
            "use alert(1) to debug",
            "log('a'); alert('b');",
            "const s = 'x' + \"y\"; eval(s)",
            "please confirm(yes)",
            "online=true",
            "document[\"title\"]",
            "foo.call(null, 1)",
        ],
    );
}

#[test]
fn commands_and_objects() {
    check(
        &[
            "|getent hosts a.example",
            ";a$IFS$9b",
            "$(printf 'x'|rev)",
            "| set /a 3*7",
            "<!--#exec cmd=\"x\" -->",
            "!!python/object/new:a [b]",
            "& cat /srv/x",
        ],
        &[
            "Dog & Cat",
            "dogs & cat food",
            "perl & python",
            "Tom & php developer",
            "$(document).ready(f)",
            "$(host).show()",
            "<!-- # heading -->",
            "Hello!! python is great",
        ],
    );
}

#[test]
fn nosql_and_ldap() {
    check(
        &[
            "true, $where: '9 == 8'",
            "', $or: [ {}, { 'a':'b",
            "{ $ne: 1 }",
            "db.items.insert({a:1})",
            "userPassword:2.5.13.18:=123",
        ],
        &[
            "price, $all: 12",
            "{ $total: 5 }",
            "I have $5, $10: choose",
            "db.users is slow",
            "ratio 1:2.3.4.5",
            "x:=1.2.3",
        ],
    );
}

#[test]
fn request_path() {
    let prog = program();
    for text in [
        "1' OR '1'='1",
        "<svg onload=go(1)>",
        "; cat /srv/x",
        "`id`",
        "{{7*7}}",
        "${7*7}",
        "#{a(\"b\")}",
        "@id/x:`);import.meta.glob(1)",
        "a\r\nSet-Cookie: b=c",
        "\r\nRCPT TO: a@b.example\r\n",
    ] {
        assert!(in_path(&prog, text), "path passed: {text}");
        let twice = encode(&encode(text));
        let uri = format!("/files/{twice}");
        assert!(blocked(&prog, "GET", &uri, &[], ""), "twice passed: {text}");
    }
    for text in [
        "Dog & cat pictures.jpg",
        "report;id=5",
        "O'Brien.pdf",
        "{{name}}.html",
        "${n(l.logo)}",
        "import.meta.html",
        "a (1).txt",
        "100% cotton",
    ] {
        assert!(!in_path(&prog, text), "path blocked: {text}");
    }
}

#[test]
fn mail_commands_in_forms() {
    let prog = program();
    assert!(in_form(&prog, "a\r\nRCPT TO: b@c.example\r\n"));
    assert!(in_form(&prog, "a\r\nV100 CAPABILITY\r\n"));
    assert!(!in_form(
        &prog,
        "To: a@b.example\r\nSubject: hello\r\nPlease call"
    ));
    assert!(!in_form(
        &prog,
        "Rooms\r\nB100 LIST of things\r\nQUIT smoking today"
    ));
}

#[test]
fn system_files_in_a_query() {
    let prog = program();
    for text in [
        "/etc/php.d/a.ini",
        "/var/log/yum.log",
        "/usr/local/lib/php.ini",
    ] {
        assert!(in_query(&prog, text), "query passed: {text}");
        assert!(!in_form(&prog, text), "form blocked: {text}");
    }
    for text in [
        "/var/www/uploads/report.pdf",
        "etc/other",
        "/products/log/1",
    ] {
        assert!(!in_query(&prog, text), "query blocked: {text}");
    }
}

#[test]
fn headers() {
    let prog = program();
    let get = |name: &str, value: &str| blocked(&prog, "GET", "/", &[(name, value)], "");
    assert!(get("x-any", "() { :; }; x"));
    assert!(get("user-agent", "Mozilla/5.0 (X11, U; OpenVAS-VT 22.4.1)"));
    assert!(!get("x-any", "fn() { }"));
    assert!(!get(
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
    ));
}
