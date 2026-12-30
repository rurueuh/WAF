pub mod ast;
pub mod compiler;
pub mod error;
pub mod exceptions;
pub mod lexer;
pub mod parser;

pub use ast::{Expr, Rule, RuleSet};
pub use compiler::{
    compile, compile_filtered, compile_with, compile_with_exceptions, MAX_DFA_PATTERN_BYTES,
    MAX_PATTERNS, MAX_PATTERN_SETS, MAX_PATTERN_SET_BYTES, MAX_REGEXES, MAX_REGEX_SOURCE_BYTES,
    MAX_SET_PATTERNS,
};
pub use error::DslError;
pub use exceptions::{ExceptionError, PathException, MAX_EXCEPTIONS, MAX_EXCEPTION_PATH};
pub use parser::{MAX_NESTING, MAX_OPERANDS};

pub fn parse(src: &str) -> Result<RuleSet, DslError> {
    parser::reset_limits();
    let parsed = parser::ruleset(src);
    let limit = parser::limit_hit();
    parser::reset_limits();
    match parsed {
        Ok((rest, ruleset)) => {
            let (rest, _) = lexer::ws(rest).unwrap_or((rest, ()));
            if !rest.is_empty() {
                let (line, column, snippet) = error::locate(src, rest);
                return Err(DslError::Parse {
                    line,
                    column,
                    message: "unexpected trailing input".to_string(),
                    snippet,
                });
            }
            Ok(ruleset)
        }
        Err(nom::Err::Error(e)) | Err(nom::Err::Failure(e)) => {
            let (line, column, snippet) = error::locate(src, e.input);
            Err(DslError::Parse {
                line,
                column,
                message: limit.unwrap_or("unexpected token").to_string(),
                snippet,
            })
        }
        Err(nom::Err::Incomplete(_)) => Err(DslError::Parse {
            line: 0,
            column: 0,
            message: "unexpected end of input".to_string(),
            snippet: String::new(),
        }),
    }
}

pub fn compile_str(src: &str) -> Result<waf_core::Program, DslError> {
    let ruleset = parse(src)?;
    compile(&ruleset)
}

pub fn compile_str_filtered(
    src: &str,
    detector_threshold: i64,
    disabled: &[u32],
) -> Result<waf_core::Program, DslError> {
    compile_str_with_exceptions(src, detector_threshold, disabled, &[])
}

pub fn compile_str_with_exceptions(
    src: &str,
    detector_threshold: i64,
    disabled: &[u32],
    exceptions: &[PathException],
) -> Result<waf_core::Program, DslError> {
    let ruleset = parse(src)?;
    compile_with_exceptions(&ruleset, detector_threshold, disabled, exceptions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use waf_core::bytes::Bytes;
    use waf_core::{Decision, EngineConfig, ExecutionContext, Phase, RequestView};

    const RULES: &str = r#"
        rule "sqli-in-args" {
            id 942100
            phase uri
            severity critical
            msg "SQL injection in query arguments"
            tags ["sqli", "owasp-a03"]
            when sqli(url_decode(query)) or sqli(form_decode(body)) {
                block
                score 10
            }
        }

        rule "xss-in-args" {
            id 941100
            severity high
            when xss(url_decode(query)) {
                block
            }
        }

        rule "traversal-in-path" {
            id 930100
            severity high
            when traversal(url_decode(path)) {
                block
            }
        }

        rule "suspicious-agent" {
            phase headers
            severity low
            when lower(user_agent) contains "sqlmap" or lower(user_agent) contains "nikto" {
                block
            }
        }
    "#;

    fn ctx(target: &str, ua: &str) -> ExecutionContext {
        let req = RequestView::builder()
            .method(Bytes::from_static(b"GET"))
            .target(Bytes::copy_from_slice(target.as_bytes()))
            .header(
                Bytes::from_static(b"User-Agent"),
                Bytes::copy_from_slice(ua.as_bytes()),
            )
            .build();
        ExecutionContext::new(req, EngineConfig::default())
    }

    #[test]
    fn parses_and_compiles() {
        let program = compile_str(RULES).expect("compile");
        assert_eq!(program.rules.len(), 4);
        program.validate().expect("valid");
    }

    #[test]
    fn detects_sqli() {
        let program = compile_str(RULES).unwrap();
        let v = program.evaluate(&ctx("/s?q=1%27%20OR%20%271%27%3D%271", "curl/8"));
        assert_eq!(v.decision, Decision::Block);
    }

    #[test]
    fn detects_scanner_agent() {
        let program = compile_str(RULES).unwrap();
        let v = program.execute(Phase::Headers, &ctx("/", "sqlmap/1.7"));
        assert_eq!(v.decision, Decision::Block);
    }

    #[test]
    fn allows_benign() {
        let program = compile_str(RULES).unwrap();
        let v = program.evaluate(&ctx("/search?q=hello%20world", "Mozilla/5.0"));
        assert_eq!(v.decision, Decision::Allow);
    }

    #[test]
    fn reports_parse_errors() {
        assert!(matches!(
            compile_str("rule \"x\" { when path contains }"),
            Err(DslError::Parse { .. })
        ));
    }

    const INSPECT: &str = r#"
        inspect sqli on param_values(query) {
            phase uri
            subrule union     { id 942100 severity critical block score 10 }
            subrule tautology { id 942101 severity critical block score 10 }
            subrule comment   { id 942106 severity low      score 3        }
        }
    "#;

    #[test]
    fn inspect_block_expands_to_subrules() {
        let program = compile_str(INSPECT).expect("compile");
        assert_eq!(program.rules.len(), 3);
        assert!(program
            .rules
            .iter()
            .any(|r| r.id == 942100 && r.name == "sqli-union"));
        assert!(program
            .rules
            .iter()
            .any(|r| r.id == 942101 && r.name == "sqli-tautology"));
    }

    #[test]
    fn subrules_isolate_signals() {
        let union_only =
            compile_str("inspect sqli on param_values(query) { subrule union { block } }").unwrap();
        let union_req = ctx("/p?id=1%20UNION%20SELECT%20a%20FROM%20b", "curl/8");
        let taut_req = ctx("/p?id=1%27%20OR%20%271%27%3D%271", "curl/8");
        assert_eq!(union_only.evaluate(&union_req).decision, Decision::Block);
        assert_eq!(union_only.evaluate(&taut_req).decision, Decision::Allow);
    }

    #[test]
    fn dotted_predicate_selects_signal() {
        let prog = compile_str("rule \"t\" { when sqli.tautology(param_values(query)) { block } }")
            .unwrap();
        let taut = ctx("/p?id=1%27%20OR%20%271%27%3D%271", "curl/8");
        let union = ctx("/p?id=1%20UNION%20SELECT%20a%20FROM%20b", "curl/8");
        assert_eq!(prog.evaluate(&taut).decision, Decision::Block);
        assert_eq!(prog.evaluate(&union).decision, Decision::Allow);
    }

    #[test]
    fn unknown_signal_is_a_compile_error() {
        assert!(compile_str("inspect sqli on query { subrule bogus { block } }").is_err());
    }
}
