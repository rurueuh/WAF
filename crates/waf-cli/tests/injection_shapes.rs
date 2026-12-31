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
    let mut wrong = Vec::new();
    for (texts, expected) in [(attacks, true), (harmless, false)] {
        for text in texts {
            for (place, got) in [
                ("query", in_query(&prog, text)),
                ("form", in_form(&prog, text)),
                ("json", in_json(&prog, text)),
            ] {
                if got != expected {
                    wrong.push(format!("{place} blocked={got}: {text}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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

#[test]
fn ordinary_text_passes() {
    check(
        &[
            "1 and 5=(select 5 from t)",
            "1-(select 1)",
            "1 and (select 1)=1",
            "x' and 3<4",
            "x') and 3=4--",
            "x\" and 1",
            "admin'--",
            "admin' #",
            "admin' -- comment",
            "5'+(SELECT abcd WHERE 74=74 AND 98=86-- ",
            "1'); IF((80=70),SELECT 80,DROP FUNCTION f);#",
            "a' -- -",
            "`-alert`1`",
            "1\"-alert(1)",
        ],
        &[
            "Breakfast and (select 1 option)",
            "Menu = (select 2 dishes)",
            "Room type - (select 1)",
            "Delivery & (select 2 options)",
            "Full name / (select 1)",
            "Pizza + (select 3 toppings)",
            "Extras - (select (max 3) toppings)",
            "Kid's shoes 30 or 31 < 40",
            "men's size 10 or 11 < 50 euros",
            "That's 5 and 3 > 2",
            "The students' exam: 5 and 5 = 10",
            "filter where 5 = 5 stars",
            "where 2025 = 2025",
            "x = 1; if (0 == 0) return",
            "The Beatles' #1 hits",
            "Boys' -- cover.jpg",
            "kids'--shoes",
            "I'm 5'10\" and 160 lbs",
            "Monitor 24\", alert(s) by mail",
            "TV 55\", confirm(s) order",
            "The `system prompt`s and `user prompt`s",
            "See document [\"Cookie policy\"]",
            "Price 10\" x 12\", 5 pieces",
        ],
    );
}

#[test]
fn ordinary_words_that_are_also_commands() {
    check(
        &[
            "1;id",
            "1|id",
            "127.0.0.1 & id",
            "127.0.0.1 | id",
            "; id",
            "x && id",
            "x || ls",
            "1;ls -la",
            "a | cat /srv/x",
            "; cat hosts",
            "x; ping -c 3 a.example",
            "| php -r x",
            "1;nc a.example 4444",
            "x | whoami",
            "x|sh",
            "`id`",
            "`curl a.example`",
            "x`whoami`",
        ],
        &[
            "Java | Python | PHP",
            "Java|Python|PHP",
            "Passport & ID",
            "Passport & ID - both sides",
            "run `python main.py` first",
            "the `id` column",
            "`id` is required",
            "dog; cat",
            "dog; cat - 5 euros",
            "dogs; cat food",
            "| id | name |\n|----|------|\n| 1 | Ann |",
            "| name | id |\n|------|----|",
            "Linux | Bash",
            "tennis; ping pong",
            "Perl; PHP; Python",
            "zip; rm; bin",
            "You can use `curl` to call it",
            "```bash\n    --name=value\n```",
        ],
    );
}

#[test]
fn script_scheme_in_titles() {
    let prog = program();
    for uri in [
        "/s?q=JavaScript%3A+The+Good+Parts",
        "/s?q=JavaScript%3A%20The%20Good%20Parts&page=2",
        "/s?q=JavaScript%3A+The+Good+Parts&page=2&sort=asc",
    ] {
        assert!(!blocked(&prog, "GET", uri, &[], ""), "blocked: {uri}");
    }
    let form = [("content-type", FORM)];
    let body = "title=JavaScript%3A+The+Good+Parts&author=Bob";
    assert!(!blocked(&prog, "POST", "/f", &form, body));
    for uri in [
        "/s?q=javascript%3Aalert(1)&page=2",
        "/s?q=javascript%3A+alert(1)&page=2",
        "/s?q=javascript%3A%20a%3Dalert&page=2",
    ] {
        assert!(blocked(&prog, "GET", uri, &[], ""), "passed: {uri}");
    }
}

#[test]
fn ordinary_paths() {
    let prog = program();
    for text in [
        "kids'--shoes",
        "Boys' -- cover.jpg",
        "The Beatles' #1 hits",
        "globalThis.js",
        "globalThis.min.js",
        "globalThis.d.ts",
        "globalThis.html",
        "Dog & cat - garden.jpg",
    ] {
        assert!(!in_path(&prog, text), "path blocked: {text}");
    }
    for text in ["globalThis.process.exit()", "globalThis[a]", "admin'--"] {
        assert!(in_path(&prog, text), "path passed: {text}");
    }
}

#[test]
fn pasted_mail_text() {
    let prog = program();
    for text in [
        "Hello,\nMail from: client\nplease call",
        "Hello,\nMail from: anna@a.example\nplease call",
        "List\nRcpt to: Anna",
    ] {
        assert!(!in_form(&prog, text), "form blocked: {text}");
        assert!(!in_json(&prog, text), "json blocked: {text}");
        assert!(!in_path(&prog, text), "path blocked: {text}");
    }
    assert!(in_form(&prog, "a\r\nMAIL FROM:<b@c.example>\r\n"));
    assert!(in_form(&prog, "a\r\nmail from:<b@c.example>\r\n"));
}
