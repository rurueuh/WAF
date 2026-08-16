pub mod arena;
pub mod bytecode;
pub mod context;
pub mod error;
pub mod http;
pub mod value;
pub mod vm;

pub use arena::Scratch;
pub use bytecode::{
    Action, Const, Detector, FieldId, Inst, Phase, Program, RuleMeta, Severity, TransformOp,
    PHASE_COUNT, STACK_LIMIT,
};
pub use context::{EngineConfig, ExecutionContext, Mode};
pub use error::{Result, WafError};
pub use http::{eq_ignore_case, Header, HttpVersion, RequestBuilder, RequestView};
pub use value::Value;
pub use vm::{Decision, RuleHit, Verdict};

pub use bytes;
pub use waf_parsers;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn ctx(target: &str) -> ExecutionContext {
        let req = RequestView::builder()
            .method(Bytes::from_static(b"GET"))
            .target(Bytes::copy_from_slice(target.as_bytes()))
            .build();
        ExecutionContext::new(req, EngineConfig::default())
    }

    #[test]
    fn blocks_on_path_contains() {
        let consts = vec![Const::Bytes(Bytes::from_static(b"/admin"))];
        let code = vec![
            Inst::LoadField(FieldId::Path),
            Inst::PushConst(0),
            Inst::Contains,
            Inst::JumpIfFalse(5),
            Inst::Block(0),
        ];
        let rules = vec![RuleMeta {
            id: 1001,
            name: "admin-path".into(),
            phase: Phase::Uri,
            severity: Severity::High,
            action: Action::Block,
            score: 5,
            message: "admin path".into(),
            tags: vec![],
        }];
        let prog = Program {
            code,
            consts,
            regexes: vec![],
            sets: vec![],
            rules,
            phase_ranges: [(0, 5), (5, 5), (5, 5)],
            max_stack: 4,
        };
        prog.validate().unwrap();
        assert_eq!(
            prog.execute(Phase::Uri, &ctx("/admin/login")).decision,
            Decision::Block
        );
        assert_eq!(
            prog.execute(Phase::Uri, &ctx("/home")).decision,
            Decision::Allow
        );
    }

    #[test]
    fn blocks_sqli_in_query() {
        let consts = vec![Const::Int(50)];
        let code = vec![
            Inst::LoadField(FieldId::Query),
            Inst::Transform(TransformOp::FormDecode),
            Inst::Detect(Detector::Sqli, 0xFFFF),
            Inst::PushConst(0),
            Inst::Ge,
            Inst::JumpIfFalse(7),
            Inst::Block(0),
        ];
        let rules = vec![RuleMeta {
            id: 942100,
            name: "sqli-query".into(),
            phase: Phase::Uri,
            severity: Severity::Critical,
            action: Action::Block,
            score: 10,
            message: "SQLi in query".into(),
            tags: vec!["sqli".into()],
        }];
        let prog = Program {
            code,
            consts,
            regexes: vec![],
            sets: vec![],
            rules,
            phase_ranges: [(0, 7), (7, 7), (7, 7)],
            max_stack: 4,
        };
        prog.validate().unwrap();
        let malicious = prog.execute(
            Phase::Uri,
            &ctx("/s?q=1%20UNION%20SELECT%20pass%20FROM%20users"),
        );
        assert_eq!(malicious.decision, Decision::Block);
        let benign = prog.execute(Phase::Uri, &ctx("/s?q=hello%20world"));
        assert_eq!(benign.decision, Decision::Allow);
    }

    #[test]
    fn short_circuit_or_does_not_touch_body() {
        let consts = vec![Const::Bytes(Bytes::from_static(b"GET"))];
        let code = vec![
            Inst::LoadField(FieldId::Method),
            Inst::PushConst(0),
            Inst::Eq,
            Inst::JumpIfTrueOrPop(6),
            Inst::LoadField(FieldId::Body),
            Inst::Len,
            Inst::JumpIfFalse(8),
            Inst::Log(0),
        ];
        let rules = vec![RuleMeta {
            id: 1,
            name: "t".into(),
            phase: Phase::Uri,
            severity: Severity::Info,
            action: Action::Log,
            score: 0,
            message: String::new(),
            tags: vec![],
        }];
        let prog = Program {
            code,
            consts,
            regexes: vec![],
            sets: vec![],
            rules,
            phase_ranges: [(0, 8), (8, 8), (8, 8)],
            max_stack: 4,
        };
        prog.validate().unwrap();
        let v = prog.execute(Phase::Uri, &ctx("/x"));
        assert_eq!(v.hits.len(), 1);
    }
}
