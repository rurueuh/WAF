use crate::ast::{CmpOp, Expr, Rule};
use std::fmt;
use waf_core::FieldId;

pub const MAX_EXCEPTION_PATH: usize = 256;
pub const MAX_EXCEPTIONS: usize = 1000;

const UNCLEAN_PATH_MARKERS: [&[u8]; 5] = [b"/.", b"%", b"\\", b"//", b";"];

const NON_PRINTABLE_PATH: &str = r"(?-u)[^\x21-\x7e]";

const REROUTING_HEADERS: [&str; 2] = ["x-original-url", "x-rewrite-url"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathException {
    pub rule: u32,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionError(pub String);

impl fmt::Display for ExceptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ExceptionError {}

impl PathException {
    pub fn new(rule: u32, path: &str) -> Result<Self, ExceptionError> {
        validate_path(path)?;
        Ok(Self {
            rule,
            path: path.to_owned(),
        })
    }

    pub fn parse(spec: &str) -> Result<Self, ExceptionError> {
        let (id, path) = spec
            .split_once('=')
            .ok_or_else(|| ExceptionError(format!("exception '{spec}' must be RULE_ID=/path")))?;
        let rule = id
            .trim()
            .parse::<u32>()
            .map_err(|_| ExceptionError(format!("exception '{spec}': '{id}' is not a rule id")))?;
        Self::new(rule, path.trim())
    }

    fn covers(&self) -> Expr {
        let p = self.path.as_bytes();
        if p.ends_with(b"/") {
            Expr::StartsWith(path_field(), literal(p))
        } else {
            let mut nested = p.to_vec();
            nested.push(b'/');
            Expr::Or(
                Box::new(Expr::Compare(path_field(), CmpOp::Eq, literal(p))),
                Box::new(Expr::StartsWith(path_field(), literal(&nested))),
            )
        }
    }
}

fn unclean_path() -> Expr {
    let checks = UNCLEAN_PATH_MARKERS
        .iter()
        .map(|m| Expr::Contains(path_field(), literal(m)))
        .chain(std::iter::once(Expr::Matches(
            path_field(),
            NON_PRINTABLE_PATH.to_owned(),
        )))
        .chain(REROUTING_HEADERS.iter().map(|h| {
            Expr::Compare(
                Box::new(Expr::Len(Box::new(Expr::Header((*h).to_owned())))),
                CmpOp::Gt,
                Box::new(Expr::Int(0)),
            )
        }))
        .collect();
    any_of_these(checks)
}

fn any_of_these(mut checks: Vec<Expr>) -> Expr {
    while checks.len() > 1 {
        let mut pairs = Vec::with_capacity(checks.len().div_ceil(2));
        let mut rest = checks.into_iter();
        while let Some(a) = rest.next() {
            pairs.push(match rest.next() {
                Some(b) => Expr::Or(Box::new(a), Box::new(b)),
                None => a,
            });
        }
        checks = pairs;
    }
    checks.pop().unwrap_or(Expr::Bool(false))
}

fn path_field() -> Box<Expr> {
    Box::new(Expr::Field(FieldId::Path))
}

fn literal(bytes: &[u8]) -> Box<Expr> {
    Box::new(Expr::Str(bytes.to_vec()))
}

fn validate_path(path: &str) -> Result<(), ExceptionError> {
    let fail = |why: &str| Err(ExceptionError(format!("exception path '{path}' {why}")));
    if !path.starts_with('/') {
        return fail("must start with /");
    }
    if path == "/" {
        return fail("covers every path, disable the rule instead");
    }
    if path.len() > MAX_EXCEPTION_PATH {
        return fail("is too long");
    }
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        return fail("must be printable ASCII without spaces");
    }
    if path.contains('?') || path.contains('#') {
        return fail("must not contain a query or a fragment");
    }
    if UNCLEAN_PATH_MARKERS
        .iter()
        .any(|m| path.as_bytes().windows(m.len()).any(|w| w == *m))
    {
        return fail("must be a plain path without dot segments, encoding, backslashes, empty segments or ';'");
    }
    Ok(())
}

pub fn apply_exceptions(rules: &mut [Rule], exceptions: &[PathException]) {
    if exceptions.is_empty() {
        return;
    }
    for rule in rules.iter_mut() {
        let Some(id) = rule.id else { continue };
        let covered: Vec<Expr> = exceptions
            .iter()
            .filter(|e| e.rule == id)
            .map(PathException::covers)
            .collect();
        if covered.is_empty() {
            continue;
        }
        let exempt = Expr::And(
            Box::new(any_of_these(covered)),
            Box::new(Expr::Not(Box::new(unclean_path()))),
        );
        let condition = std::mem::replace(&mut rule.condition, Expr::Bool(false));
        rule.condition = Expr::And(Box::new(condition), Box::new(Expr::Not(Box::new(exempt))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_core::bytes::Bytes;
    use waf_core::{Decision, EngineConfig, ExecutionContext, RequestView};

    const RULES: &str = r#"
        rule "probe" {
            id 900001
            phase uri
            when query contains "attack" { block }
        }
        rule "other" {
            id 900002
            phase uri
            when query contains "evil" { block }
        }
    "#;

    fn decide(exceptions: &[PathException], path: &str, query: &str) -> Decision {
        let program = crate::compile_str_with_exceptions(RULES, 50, &[], exceptions).unwrap();
        let target = format!("{path}?{query}");
        let req = RequestView::builder()
            .method(Bytes::from_static(b"GET"))
            .target(Bytes::copy_from_slice(target.as_bytes()))
            .build();
        program
            .evaluate(&ExecutionContext::new(req, EngineConfig::default()))
            .decision
    }

    #[test]
    fn exception_scopes_one_rule_to_a_path() {
        let ex = [PathException::new(900001, "/api/upload").unwrap()];
        assert_eq!(decide(&[], "/api/upload", "attack"), Decision::Block);
        assert_eq!(decide(&ex, "/api/upload", "attack"), Decision::Allow);
        assert_eq!(decide(&ex, "/api/upload/part", "attack"), Decision::Allow);
        assert_eq!(decide(&ex, "/api/uploader", "attack"), Decision::Block);
        assert_eq!(decide(&ex, "/other", "attack"), Decision::Block);
        assert_eq!(decide(&ex, "/api/upload", "evil"), Decision::Block);
    }

    #[test]
    fn unclean_paths_keep_the_rule() {
        let ex = [PathException::new(900001, "/api/upload").unwrap()];
        for path in [
            "/api/upload/../admin",
            "/api/upload/%2e%2e/admin",
            "/api/upload;x/../admin",
            "/api/upload//admin",
            "/api/upload\\..\\admin",
            "/api/upload/.hidden",
        ] {
            assert_eq!(decide(&ex, path, "attack"), Decision::Block, "{path}");
        }
    }

    fn decide_with_header(exceptions: &[PathException], name: &'static str) -> Decision {
        let program = crate::compile_str_with_exceptions(RULES, 50, &[], exceptions).unwrap();
        let req = RequestView::builder()
            .method(Bytes::from_static(b"GET"))
            .target(Bytes::from_static(b"/api/upload?attack"))
            .header(
                Bytes::from_static(name.as_bytes()),
                Bytes::from_static(b"/admin"),
            )
            .build();
        program
            .evaluate(&ExecutionContext::new(req, EngineConfig::default()))
            .decision
    }

    #[test]
    fn rerouting_headers_keep_the_rule() {
        let ex = [PathException::new(900001, "/api/upload").unwrap()];
        assert_eq!(decide_with_header(&ex, "X-Original-URL"), Decision::Block);
        assert_eq!(decide_with_header(&ex, "x-rewrite-url"), Decision::Block);
        assert_eq!(decide_with_header(&ex, "X-Request-Id"), Decision::Allow);
    }

    #[test]
    fn non_printable_paths_keep_the_rule() {
        let ex = [PathException::new(900001, "/api/upload").unwrap()];
        assert_eq!(decide(&ex, "/api/upload/a\tb", "attack"), Decision::Block);
        assert_eq!(
            decide(&ex, "/api/upload/caf\u{e9}", "attack"),
            Decision::Block
        );
        assert_eq!(decide(&ex, "/api/upload/plain", "attack"), Decision::Allow);
    }

    #[test]
    fn trailing_slash_prefix_only_covers_children() {
        let ex = [PathException::new(900001, "/api/upload/").unwrap()];
        assert_eq!(decide(&ex, "/api/upload", "attack"), Decision::Block);
        assert_eq!(decide(&ex, "/api/upload/a", "attack"), Decision::Allow);
    }

    #[test]
    fn parse_rejects_bad_specs() {
        assert_eq!(
            PathException::parse("900001=/api").unwrap(),
            PathException {
                rule: 900001,
                path: "/api".into()
            }
        );
        for spec in [
            "900001",
            "x=/api",
            "900001=api",
            "900001=/",
            "900001=/a/../b",
            "900001=/a%2fb",
            "900001=/a b",
            "900001=/a?x=1",
            "900001=/a;b",
            "900001=//a",
        ] {
            assert!(PathException::parse(spec).is_err(), "{spec}");
        }
        let long = format!("900001=/{}", "a".repeat(MAX_EXCEPTION_PATH));
        assert!(PathException::parse(&long).is_err());
    }
}
