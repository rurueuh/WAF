use crate::error::{Result, WafError};
use crate::value::Value;
use bytes::Bytes;
pub use waf_parsers::Detector;

pub const STACK_LIMIT: usize = 256;
pub const PHASE_COUNT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Phase {
    Uri,
    Headers,
    Body,
}

impl Phase {
    pub const ALL: [Phase; PHASE_COUNT] = [Phase::Uri, Phase::Headers, Phase::Body];

    #[inline]
    pub fn index(self) -> usize {
        match self {
            Phase::Uri => 0,
            Phase::Headers => 1,
            Phase::Body => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Phase::Uri => "uri",
            Phase::Headers => "headers",
            Phase::Body => "body",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldId {
    Method,
    Uri,
    Path,
    Query,
    Body,
    Host,
    Scheme,
    RemoteAddr,
    Version,
    ContentType,
    UserAgent,
    ContentLength,
    Headers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransformOp {
    Lowercase,
    PercentDecode,
    PercentDecodeTwice,
    FormDecode,
    ParamValues,
    HtmlEntityDecode,
    RemoveNulls,
    CompressWhitespace,
    RemoveWhitespace,
    StripComments,
    NormalizeSlashes,
    JsonValues,
    MultipartValues,
    JsonUnescape,
}

impl TransformOp {
    #[inline]
    pub fn yields_list(self) -> bool {
        matches!(
            self,
            TransformOp::ParamValues | TransformOp::JsonValues | TransformOp::MultipartValues
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Log,
    Score,
    Block,
    Drop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inst {
    PushConst(u32),
    PushBool(bool),
    LoadField(FieldId),
    LoadHeader(u32),
    LoadParam(u32),
    LoadCookie(u32),
    Transform(TransformOp),
    Detect(Detector, u16),
    Len,
    Contains,
    StartsWith,
    EndsWith,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Matches(u32),
    MatchAny(u32),
    Not,
    Jump(u32),
    JumpIfFalse(u32),
    JumpIfTrueOrPop(u32),
    JumpIfFalseOrPop(u32),
    Block(u32),
    Drop(u32),
    Log(u32),
    Score(u32),
    Halt,
}

#[derive(Clone, Debug)]
pub enum Const {
    Bytes(Bytes),
    Int(i64),
}

impl Const {
    #[inline]
    pub fn as_value(&self) -> Value<'_> {
        match self {
            Const::Bytes(b) => Value::Bytes(b),
            Const::Int(i) => Value::Int(*i),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RuleMeta {
    pub id: u32,
    pub name: String,
    pub phase: Phase,
    pub severity: Severity,
    pub action: Action,
    pub score: i32,
    pub message: String,
    pub tags: Vec<String>,
}

pub struct Program {
    pub code: Vec<Inst>,
    pub consts: Vec<Const>,
    pub regexes: Vec<regex::bytes::Regex>,
    pub sets: Vec<aho_corasick::AhoCorasick>,
    pub rules: Vec<RuleMeta>,
    pub phase_ranges: [(u32, u32); PHASE_COUNT],
    pub max_stack: usize,
}

impl Program {
    pub fn phase_slice(&self, phase: Phase) -> &[Inst] {
        let (start, end) = self.phase_ranges[phase.index()];
        &self.code[start as usize..end as usize]
    }

    pub fn phase_start(&self, phase: Phase) -> u32 {
        self.phase_ranges[phase.index()].0
    }

    pub fn rule(&self, idx: u32) -> Result<&RuleMeta> {
        self.rules.get(idx as usize).ok_or(WafError::BadRule(idx))
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_stack > STACK_LIMIT {
            return Err(WafError::StackTooDeep {
                depth: self.max_stack,
                limit: STACK_LIMIT,
            });
        }
        let code_len = self.code.len() as u32;
        for (start, end) in self.phase_ranges.iter() {
            if start > end || *end > code_len {
                return Err(WafError::BadPhaseRange);
            }
        }
        for inst in &self.code {
            match *inst {
                Inst::PushConst(i)
                | Inst::LoadHeader(i)
                | Inst::LoadParam(i)
                | Inst::LoadCookie(i)
                    if i as usize >= self.consts.len() =>
                {
                    return Err(WafError::BadConst(i));
                }
                Inst::Matches(i) if i as usize >= self.regexes.len() => {
                    return Err(WafError::BadRegex(i));
                }
                Inst::MatchAny(i) if i as usize >= self.sets.len() => {
                    return Err(WafError::BadSet(i));
                }
                Inst::Block(i) | Inst::Drop(i) | Inst::Log(i) | Inst::Score(i)
                    if i as usize >= self.rules.len() =>
                {
                    return Err(WafError::BadRule(i));
                }
                Inst::Jump(t)
                | Inst::JumpIfFalse(t)
                | Inst::JumpIfTrueOrPop(t)
                | Inst::JumpIfFalseOrPop(t)
                    if t > code_len =>
                {
                    return Err(WafError::BadJump(t));
                }
                _ => {}
            }
        }
        Ok(())
    }
}
