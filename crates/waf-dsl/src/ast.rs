use waf_core::{Detector, FieldId, Phase, Severity, TransformOp};

#[derive(Debug, Clone)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub inspects: Vec<InspectBlock>,
}

#[derive(Debug, Clone)]
pub struct InspectBlock {
    pub detector: Detector,
    pub input: Expr,
    pub phase: Option<Phase>,
    pub subrules: Vec<SubRule>,
}

#[derive(Debug, Clone)]
pub struct SubRule {
    pub signal: String,
    pub id: Option<u32>,
    pub severity: Option<Severity>,
    pub msg: Option<String>,
    pub tags: Vec<String>,
    pub action: RuleAction,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    pub id: Option<u32>,
    pub phase: Option<Phase>,
    pub severity: Option<Severity>,
    pub msg: Option<String>,
    pub tags: Vec<String>,
    pub condition: Expr,
    pub action: RuleAction,
}

#[derive(Debug, Clone)]
pub struct RuleAction {
    pub disruptive: Disruptive,
    pub score: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disruptive {
    Block,
    Drop,
    Log,
    Pass,
    ScoreOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Compare(Box<Expr>, CmpOp, Box<Expr>),
    Contains(Box<Expr>, Box<Expr>),
    StartsWith(Box<Expr>, Box<Expr>),
    EndsWith(Box<Expr>, Box<Expr>),
    Matches(Box<Expr>, String),
    AnyOf(Box<Expr>, Vec<Vec<u8>>),
    Detector(Detector, u16, Box<Expr>),
    Transform(TransformOp, Box<Expr>),
    Len(Box<Expr>),
    Field(FieldId),
    Header(String),
    Param(String),
    Cookie(String),
    Str(Vec<u8>),
    Int(i64),
    Bool(bool),
}

impl Expr {
    pub fn required_phase(&self) -> Phase {
        let mut acc = Phase::Uri;
        self.walk_phase(&mut acc);
        acc
    }

    fn walk_phase(&self, acc: &mut Phase) {
        let bump = |acc: &mut Phase, p: Phase| {
            if p.index() > acc.index() {
                *acc = p;
            }
        };
        match self {
            Expr::Or(a, b)
            | Expr::And(a, b)
            | Expr::Compare(a, _, b)
            | Expr::Contains(a, b)
            | Expr::StartsWith(a, b)
            | Expr::EndsWith(a, b) => {
                a.walk_phase(acc);
                b.walk_phase(acc);
            }
            Expr::Not(a)
            | Expr::Matches(a, _)
            | Expr::AnyOf(a, _)
            | Expr::Detector(_, _, a)
            | Expr::Transform(_, a)
            | Expr::Len(a) => a.walk_phase(acc),
            Expr::Field(f) => bump(acc, field_phase(*f)),
            Expr::Header(_) | Expr::Cookie(_) => bump(acc, Phase::Headers),
            Expr::Param(_) => bump(acc, Phase::Body),
            Expr::Str(_) | Expr::Int(_) | Expr::Bool(_) => {}
        }
    }
}

fn field_phase(f: FieldId) -> Phase {
    match f {
        FieldId::Body => Phase::Body,
        FieldId::ContentType | FieldId::UserAgent | FieldId::ContentLength | FieldId::Headers => {
            Phase::Headers
        }
        _ => Phase::Uri,
    }
}
