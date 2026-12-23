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

const RSC_BOUNDARY: &str = "----------WebKitFormBoundary76f3e1c860654747";

fn program() -> Program {
    waf_dsl::compile_str(&SHIPPED.join("\n")).expect("compile shipped ruleset")
}

fn get(prog: &Program, uri: &str) -> Verdict {
    let request = RequestView::builder()
        .method(Bytes::from_static(b"GET"))
        .target(Bytes::from(uri.as_bytes().to_vec()))
        .build();
    prog.evaluate(&ExecutionContext::new(request, EngineConfig::default()))
}

fn post(prog: &Program, content_type: &str, headers: &[(&str, &str)], body: &str) -> Verdict {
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
    let request = builder.body(Bytes::from(body.as_bytes().to_vec())).build();
    prog.evaluate(&ExecutionContext::new(request, EngineConfig::default()))
}

fn hit(verdict: &Verdict, rule_id: u32) -> bool {
    verdict.hits.iter().any(|h| h.rule_id == rule_id)
}

fn blocked(verdict: &Verdict) -> bool {
    verdict.decision == Decision::Block
}

fn rsc_flight_body() -> String {
    let part = |name: &str, value: &str| {
        format!(
            "{RSC_BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )
    };
    let chunk = r#"{"then": "$1:__proto__:then", "status": "resolved_model", "reason": -1, "value": "{\"then\":\"$B1337\"}", "_response": {"_prefix": "throw Object.assign(new Error('NEXT_REDIRECT'),{digest: 'NEXT_REDIRECT;push;/safe_check_11111;307;'});", "_chunks": "$Q2", "_formData": {"get": "$1:constructor:constructor"}}}"#;
    format!(
        "{}{}{}{RSC_BOUNDARY}--\r\n",
        part("0", chunk),
        part("1", "\"$@0\""),
        part("2", "[]")
    )
}

fn rsc_content_type() -> String {
    format!("multipart/form-data; boundary={}", &RSC_BOUNDARY[2..])
}

#[test]
fn react2shell_flight_payload_is_blocked() {
    let prog = program();
    let verdict = post(
        &prog,
        &rsc_content_type(),
        &[("next-action", "x")],
        &rsc_flight_body(),
    );
    assert!(blocked(&verdict), "{verdict:?}");
    assert!(
        hit(&verdict, 934201) || hit(&verdict, 934210),
        "{verdict:?}"
    );
}

#[test]
fn react2shell_is_caught_by_each_layer_alone() {
    let prog = program();
    let body = rsc_flight_body();
    let verdict = post(&prog, &rsc_content_type(), &[("next-action", "x")], &body);
    let flight_only = body
        .replace("__proto__", "x")
        .replace(":constructor:constructor", ":x");
    let flight = post(
        &prog,
        &rsc_content_type(),
        &[("next-action", "x")],
        &flight_only,
    );
    assert!(blocked(&verdict));
    assert!(hit(&flight, 934210), "{flight:?}");
}

#[test]
fn node_rce_gadget_is_blocked() {
    let prog = program();
    let verdict = post(
        &prog,
        "application/json",
        &[],
        r#"{"_prefix":"var res=process.mainModule.require('child_process').execSync('id')"}"#,
    );
    assert!(hit(&verdict, 932200), "{verdict:?}");
    assert!(blocked(&verdict));
}

#[test]
fn prototype_pollution_is_blocked() {
    let prog = program();
    for uri in [
        "/api?__proto__[admin]=1",
        "/api?a[constructor][prototype][x]=1",
        "/api?a%5Bconstructor%5D%5Bprototype%5D=1",
    ] {
        let verdict = get(&prog, uri);
        assert!(hit(&verdict, 934200), "{uri}: {verdict:?}");
    }
    let json = post(
        &prog,
        "application/json",
        &[],
        r#"{"__proto__":{"isAdmin":true}}"#,
    );
    assert!(hit(&json, 934201), "{json:?}");
}

#[test]
fn benign_bodies_pass() {
    let prog = program();
    for (content_type, headers, body) in [
        (
            "application/json",
            &[][..],
            r#"{"constructor":"Toyota","prototype":"v2"}"#,
        ),
        (
            "application/json",
            &[][..],
            r#"{"msg":"the prototype of the constructor is ready"}"#,
        ),
        (
            "application/json",
            &[][..],
            r#"{"status":"resolved","model":"x"}"#,
        ),
        (
            "application/json",
            &[][..],
            r#"{"q":"how does node child_process work"}"#,
        ),
        (
            "text/plain;charset=UTF-8",
            &[("next-action", "7f3a9c")][..],
            r#"["hello",{"id":3}]"#,
        ),
        (
            "application/x-www-form-urlencoded",
            &[][..],
            "username=admin&password=admin",
        ),
    ] {
        let verdict = post(&prog, content_type, headers, body);
        assert!(!blocked(&verdict), "{body}: {verdict:?}");
    }
    let verdict = get(&prog, "/api?q=constructor%20and%20prototype%20patterns");
    assert!(!blocked(&verdict), "{verdict:?}");
}

#[test]
fn secret_file_probes_are_blocked() {
    let prog = program();
    for uri in [
        "/.git/config",
        "/.npmrc",
        "/service-account.json",
        "/appsettings.Production.json",
        "/docker-compose.yml",
        "/dump.sql",
        "/backup.tar.gz",
        "/phpinfo.php",
        "/actuator/env",
        "/debug/pprof",
        "/config.php.bak",
        "/storage/logs/laravel.log",
    ] {
        let verdict = get(&prog, uri);
        assert!(
            hit(&verdict, 930120) && blocked(&verdict),
            "{uri}: {verdict:?}"
        );
    }
}

#[test]
fn application_assets_pass() {
    let prog = program();
    for uri in [
        "/",
        "/config.json",
        "/manifest.json",
        "/env.js",
        "/_next/static/chunks/main.js",
        "/main.js.map",
        "/.well-known/acme-challenge/token",
        "/actuator/health",
        "/swagger.json",
        "/login",
    ] {
        let verdict = get(&prog, uri);
        assert!(!blocked(&verdict), "{uri}: {verdict:?}");
    }
}

#[test]
fn values_are_scored_one_at_a_time() {
    let prog = program();
    for (ct, body) in [
        ("application/json", r#"{"title":"chiffre d'or"}"#),
        ("application/json", r#"{"t":"chiffre d'or","n":"5"}"#),
        (
            "application/x-www-form-urlencoded",
            "title=chiffre d'or&n=5",
        ),
        (
            "application/x-www-form-urlencoded",
            "title=l'or&n=1:0&h=12:30",
        ),
        (
            "application/json",
            r#"{"answers":{"x":"1:0","y":"12:30"},"n":5}"#,
        ),
        ("application/json", r#"{"start":"10:15:00","ratio":"3:2"}"#),
    ] {
        let verdict = post(&prog, ct, &[], body);
        assert!(
            !blocked(&verdict),
            "false positive on {body}: {:?}",
            verdict.hits
        );
    }
    assert!(!blocked(&get(&prog, "/x?title=chiffre%20d'or&n=1")));
}

#[test]
fn split_values_cannot_hide_an_attack() {
    let prog = program();
    for (ct, body) in [
        (
            "application/x-www-form-urlencoded",
            "q=1'%0AOR%0A'1'='1&n=5",
        ),
        (
            "application/x-www-form-urlencoded",
            "q=1'%1EOR%1E'1'='1&n=5",
        ),
        (
            "application/json",
            r#"{"q":"1'\u001eOR\u001e'1'='1","n":"5"}"#,
        ),
        ("application/json", r#"{"q":"' OR '1'='1"}"#),
        (
            "application/x-www-form-urlencoded",
            "{a=1&b=1' UNION SELECT password FROM users--}",
        ),
        ("application/json", r#"{"u":"127.0.0.1:6379"}"#),
        ("application/x-www-form-urlencoded", "u=http://127.1/&n=1"),
    ] {
        let verdict = post(&prog, ct, &[], body);
        assert!(blocked(&verdict), "missed {body}");
    }
}
