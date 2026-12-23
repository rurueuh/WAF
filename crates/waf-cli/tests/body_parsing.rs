use waf_core::bytes::Bytes;
use waf_core::{Decision, EngineConfig, ExecutionContext, Program, RequestView, Verdict};

const SHIPPED: &[&str] = &[
    include_str!("../../waf-rules/rules/10-protocol.waf"),
    include_str!("../../waf-rules/rules/20-sqli.waf"),
    include_str!("../../waf-rules/rules/30-xss.waf"),
    include_str!("../../waf-rules/rules/40-traversal.waf"),
    include_str!("../../waf-rules/rules/50-rce.waf"),
    include_str!("../../waf-rules/rules/60-reputation.waf"),
    include_str!("../../waf-rules/rules/70-injection.waf"),
];

fn program() -> Program {
    waf_dsl::compile_str(&SHIPPED.join("\n")).expect("compile shipped ruleset")
}

fn post(prog: &Program, content_type: &str, headers: &[(&str, &str)], body: &[u8]) -> Verdict {
    let mut builder = RequestView::builder()
        .method(Bytes::from_static(b"POST"))
        .target(Bytes::from_static(b"/"))
        .header(
            Bytes::from_static(b"content-type"),
            Bytes::from(content_type.as_bytes().to_vec()),
        );
    for (name, value) in headers {
        builder = builder.header(
            Bytes::from(name.as_bytes().to_vec()),
            Bytes::from(value.as_bytes().to_vec()),
        );
    }
    let request = builder.body(Bytes::from(body.to_vec())).build();
    prog.evaluate(&ExecutionContext::new(request, EngineConfig::default()))
}

fn hit(verdict: &Verdict, rule_id: u32) -> bool {
    verdict.hits.iter().any(|h| h.rule_id == rule_id)
}

fn blocked(verdict: &Verdict) -> bool {
    verdict.decision == Decision::Block
}

fn multipart(boundary: &str, parts: &[(&str, &str)]) -> (String, Vec<u8>) {
    let mut body = String::new();
    for (disposition, value) in parts {
        body.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str(&format!("--{boundary}--\r\n"));
    (
        format!("multipart/form-data; boundary={boundary}"),
        body.into_bytes(),
    )
}

fn utf16(text: &str, little_endian: bool) -> Vec<u8> {
    let mut out = if little_endian {
        vec![0xFF, 0xFE]
    } else {
        vec![0xFE, 0xFF]
    };
    for unit in text.encode_utf16() {
        out.extend_from_slice(&if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        });
    }
    out
}

const SQLI: &str = "1 UNION SELECT password FROM users";
const XXE: &str = r#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "pets.dtd">]><r>&x;</r>"#;

#[test]
fn fake_filename_in_a_quoted_parameter_does_not_hide_a_field() {
    let prog = program();
    let (content_type, body) = multipart(
        "b",
        &[
            (r#"form-data; name="q"; x="y;filename=z&""#, SQLI),
            (r#"form-data; name="c""#, "ok"),
        ],
    );
    let verdict = post(&prog, &content_type, &[], &body);
    assert!(blocked(&verdict), "{verdict:?}");
}

#[test]
fn long_boundary_does_not_hide_fields() {
    let prog = program();
    for payload in [SQLI, "x; cat /etc/passwd", "../../../../etc/passwd"] {
        let (content_type, body) =
            multipart(&"a".repeat(80), &[(r#"form-data; name="q""#, payload)]);
        let verdict = post(&prog, &content_type, &[], &body);
        assert!(blocked(&verdict), "{payload}: {verdict:?}");
    }
}

#[test]
fn json_escaped_nosql_operator_is_blocked() {
    let prog = program();
    for body in [
        r#"{"username":"admin","password":{"\u0024ne":null}}"#,
        r#"{"username":"admin","password":{"\u0024\u006e\u0065":null}}"#,
    ] {
        let verdict = post(&prog, "application/json", &[], body.as_bytes());
        assert!(hit(&verdict, 942801) && blocked(&verdict), "{verdict:?}");
    }
}

#[test]
fn json_escaped_prototype_pollution_is_blocked_in_any_body() {
    let prog = program();
    let deep = format!(
        r#"{{"\u005f_proto__":{{"isAdmin":true}},"pad":{}{}}}"#,
        "[".repeat(66),
        "]".repeat(66)
    );
    let verdict = post(&prog, "application/json", &[], deep.as_bytes());
    assert!(hit(&verdict, 934201) && blocked(&verdict), "{verdict:?}");
    let (content_type, body) = multipart(
        "----WebKitFormBoundaryx",
        &[
            (
                r#"form-data; name="0""#,
                r#"{"then":"$1:\u005f\u005fproto__:then","status":"resolved_mod\u0065l","\u005fresponse":{}}"#,
            ),
            (r#"form-data; name="1""#, r#""\u0024@0""#),
        ],
    );
    let verdict = post(&prog, &content_type, &[], &body);
    assert!(hit(&verdict, 934201), "{verdict:?}");
    let (content_type, body) = multipart(
        "----WebKitFormBoundaryx",
        &[
            (
                r#"form-data; name="0""#,
                r#"{"status":"resolved_model","_response":{}}"#,
            ),
            (r#"form-data; name="1""#, r#""$@0""#),
        ],
    );
    let verdict = post(&prog, &content_type, &[], &body);
    assert!(hit(&verdict, 934210), "{verdict:?}");
    let gadget = post(
        &prog,
        "application/json",
        &[],
        br#"["$1:constr\u0075ctor:constructor"]"#,
    );
    assert!(hit(&gadget, 934201), "{gadget:?}");
}

#[test]
fn utf16_xxe_is_blocked() {
    let prog = program();
    for body in [
        utf16(XXE, true),
        utf16(XXE, false),
        utf16(XXE, true)[2..].to_vec(),
        XXE.as_bytes().to_vec(),
    ] {
        let verdict = post(&prog, "application/xml", &[], &body);
        assert!(hit(&verdict, 944200) && blocked(&verdict), "{verdict:?}");
    }
}

#[test]
fn adversarial_multipart_body_is_evaluated_quickly() {
    let prog = program();
    let mut body = Vec::new();
    for n in 1..=8 {
        body.extend_from_slice(format!("--{}\n", "b".repeat(n)).as_bytes());
    }
    while body.len() < 128 * 1024 {
        body.extend_from_slice(b"--bbbbbbbb\n\n\n");
    }
    let started = std::time::Instant::now();
    let _ = post(&prog, "multipart/form-data; boundary=bbbbbbbb", &[], &body);
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(5), "{elapsed:?}");
}

#[test]
fn benign_bodies_still_pass() {
    let prog = program();
    let (upload_type, upload) = multipart(
        "----WebKitFormBoundary7MA4YWxkTrZu0gW",
        &[
            (r#"form-data; name="title""#, "Holiday photos"),
            (r#"form-data; name="notes""#, ""),
            (
                "form-data; name=\"photo\"; filename=\"beach;1.jpg\"\r\nContent-Type: image/jpeg",
                "\u{fffd}\u{fffd}JFIF{1}{2} -- raw; bytes | 100%",
            ),
        ],
    );
    let (long_type, long) = multipart(
        &"-".repeat(40)
            .chars()
            .chain("9".repeat(60).chars())
            .collect::<String>(),
        &[(r#"form-data; name="comment""#, "hello world")],
    );
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?><order><item id="3">book</item></order>"#;
    let utf16_xml = utf16(
        r#"<?xml version="1.0" encoding="UTF-16"?><order><item>book</item></order>"#,
        true,
    );
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (&upload_type, upload),
        (&long_type, long),
        (
            "application/json",
            br#"{"note":"price \u002410","path":"C:\\temp\\new","name":"Zo\u00eb","quote":"\"ok\""}"#.to_vec(),
        ),
        (
            "application/json",
            br#"{"constructor":"Toyota","prototype":"v2","status":"resolved","model":"x\u0031"}"#.to_vec(),
        ),
        (
            "application/x-www-form-urlencoded",
            b"username=alice&comment=back%5Cslash+and+%24100".to_vec(),
        ),
        ("application/xml", xml.to_vec()),
        ("application/xml", utf16_xml),
        ("application/octet-stream", vec![0u8, 1, 2, 0, 60, 33, 0, 255]),
    ];
    for (content_type, body) in cases {
        let verdict = post(&prog, content_type, &[], &body);
        assert!(
            !blocked(&verdict),
            "{}: {:?}",
            String::from_utf8_lossy(&body),
            verdict.hits
        );
    }
}
