use crate::ast::*;
use crate::error::DslError;
use crate::exceptions::{apply_exceptions, PathException};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};
use bytes::Bytes;
use waf_core::{Action, Const, Detector, Inst, Phase, Program, RuleMeta, Severity, PHASE_COUNT};

pub fn compile(ruleset: &RuleSet) -> Result<Program, DslError> {
    compile_with(ruleset, waf_parsers::DEFAULT_THRESHOLD as i64)
}

pub fn compile_with(ruleset: &RuleSet, detector_threshold: i64) -> Result<Program, DslError> {
    compile_filtered(ruleset, detector_threshold, &[])
}

pub fn compile_filtered(
    ruleset: &RuleSet,
    detector_threshold: i64,
    disabled: &[u32],
) -> Result<Program, DslError> {
    compile_with_exceptions(ruleset, detector_threshold, disabled, &[])
}

pub fn compile_with_exceptions(
    ruleset: &RuleSet,
    detector_threshold: i64,
    disabled: &[u32],
    exceptions: &[PathException],
) -> Result<Program, DslError> {
    let mut c = Compiler {
        code: Vec::new(),
        consts: Vec::new(),
        regexes: Vec::new(),
        sets: Vec::new(),
        rules: Vec::new(),
        cur_depth: 0,
        max_depth: 0,
        detector_threshold,
        regex_bytes: 0,
        set_patterns: 0,
        set_bytes: 0,
        cur_rule: String::new(),
    };

    let mut all_rules: Vec<Rule> = ruleset.rules.clone();
    for block in &ruleset.inspects {
        all_rules.extend(expand_inspect(block)?);
    }
    all_rules.retain(|r| !r.id.is_some_and(|id| disabled.contains(&id)));
    apply_exceptions(&mut all_rules, exceptions);
    let mut seen = std::collections::HashSet::with_capacity(all_rules.len());
    for rule in &all_rules {
        if let Some(id) = rule.id {
            if !seen.insert(id) {
                return Err(DslError::Compile {
                    rule: rule.name.clone(),
                    message: format!("duplicate rule id {id}"),
                });
            }
        }
    }

    let mut phase_ranges = [(0u32, 0u32); PHASE_COUNT];
    for phase in Phase::ALL {
        let start = c.code.len() as u32;
        for rule in &all_rules {
            let required = rule.condition.required_phase();
            let rule_phase = match rule.phase {
                Some(p) if p.index() >= required.index() => p,
                _ => required,
            };
            if rule_phase != phase {
                continue;
            }
            let rule_idx = c.rules.len() as u32;
            c.rules.push(build_meta(rule, rule_idx, rule_phase));
            c.compile_rule(rule, rule_idx)?;
        }
        phase_ranges[phase.index()] = (start, c.code.len() as u32);
    }

    let max_stack = c.max_depth.max(0) as usize + 1;
    let program = Program {
        code: c.code,
        consts: c.consts,
        regexes: c.regexes,
        sets: c.sets,
        rules: c.rules,
        phase_ranges,
        max_stack,
    };
    program.validate()?;
    Ok(program)
}

fn expand_inspect(block: &InspectBlock) -> Result<Vec<Rule>, DslError> {
    let slug = detector_slug(block.detector);
    let mut out = Vec::with_capacity(block.subrules.len());
    for sub in &block.subrules {
        let mask = block
            .detector
            .signal_mask(sub.signal.as_bytes())
            .ok_or_else(|| DslError::Compile {
                rule: format!("{slug}.{}", sub.signal),
                message: format!("unknown {slug} signal '{}'", sub.signal),
            })?;
        out.push(Rule {
            name: format!("{slug}-{}", sub.signal),
            id: sub.id,
            phase: block.phase,
            severity: sub.severity,
            msg: sub.msg.clone(),
            tags: sub.tags.clone(),
            condition: Expr::Detector(block.detector, mask, Box::new(block.input.clone())),
            action: sub.action.clone(),
        });
    }
    Ok(out)
}

fn detector_slug(detector: Detector) -> &'static str {
    match detector {
        Detector::Sqli => "sqli",
        Detector::Xss => "xss",
        Detector::Traversal => "traversal",
        Detector::Ssrf => "ssrf",
        Detector::Ldap => "ldap",
        Detector::Nosql => "nosql",
        Detector::SensitiveFile => "sensitive_file",
    }
}

struct Compiler {
    code: Vec<Inst>,
    consts: Vec<Const>,
    regexes: Vec<regex::bytes::Regex>,
    sets: Vec<AhoCorasick>,
    rules: Vec<RuleMeta>,
    cur_depth: i32,
    max_depth: i32,
    detector_threshold: i64,
    regex_bytes: usize,
    set_patterns: usize,
    set_bytes: usize,
    cur_rule: String,
}

pub const MAX_REGEXES: usize = 64;
pub const MAX_REGEX_SOURCE_BYTES: usize = 64 * 1024;
pub const MAX_PATTERN_SETS: usize = 64;
pub const MAX_SET_PATTERNS: usize = 256;
pub const MAX_PATTERNS: usize = 2048;
pub const MAX_PATTERN_SET_BYTES: usize = 64 * 1024;
pub const MAX_DFA_PATTERN_BYTES: usize = 1024;

impl Compiler {
    fn emit(&mut self, inst: Inst) -> usize {
        self.cur_depth += stack_effect(inst);
        if self.cur_depth > self.max_depth {
            self.max_depth = self.cur_depth;
        }
        if self.cur_depth < 0 {
            self.cur_depth = 0;
        }
        let pos = self.code.len();
        self.code.push(inst);
        pos
    }

    fn patch_jump(&mut self, at: usize) {
        let target = self.code.len() as u32;
        self.code[at] = match self.code[at] {
            Inst::JumpIfFalse(_) => Inst::JumpIfFalse(target),
            Inst::JumpIfTrueOrPop(_) => Inst::JumpIfTrueOrPop(target),
            Inst::JumpIfFalseOrPop(_) => Inst::JumpIfFalseOrPop(target),
            Inst::Jump(_) => Inst::Jump(target),
            other => other,
        };
    }

    fn intern_bytes(&mut self, b: &[u8]) -> u32 {
        let idx = self.consts.len() as u32;
        self.consts.push(Const::Bytes(Bytes::copy_from_slice(b)));
        idx
    }

    fn intern_int(&mut self, v: i64) -> u32 {
        let idx = self.consts.len() as u32;
        self.consts.push(Const::Int(v));
        idx
    }

    fn intern_regex(&mut self, pattern: &str) -> Result<u32, DslError> {
        if self.regexes.len() >= MAX_REGEXES {
            return Err(DslError::Compile {
                rule: self.cur_rule.clone(),
                message: format!("more than {MAX_REGEXES} regular expressions"),
            });
        }
        self.regex_bytes += pattern.len();
        if self.regex_bytes > MAX_REGEX_SOURCE_BYTES {
            return Err(DslError::Compile {
                rule: self.cur_rule.clone(),
                message: format!(
                    "regular expressions exceed {MAX_REGEX_SOURCE_BYTES} bytes in total"
                ),
            });
        }
        let re = regex::bytes::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .map_err(|source| DslError::Regex {
                pattern: pattern.to_string(),
                source,
            })?;
        let idx = self.regexes.len() as u32;
        self.regexes.push(re);
        Ok(idx)
    }

    fn limit(&self, message: String) -> DslError {
        DslError::Compile {
            rule: self.cur_rule.clone(),
            message,
        }
    }

    fn intern_set(&mut self, patterns: &[Vec<u8>]) -> Result<u32, DslError> {
        if self.sets.len() >= MAX_PATTERN_SETS {
            return Err(self.limit(format!("more than {MAX_PATTERN_SETS} any_of pattern sets")));
        }
        if patterns.len() > MAX_SET_PATTERNS {
            return Err(self.limit(format!(
                "more than {MAX_SET_PATTERNS} patterns in one any_of set"
            )));
        }
        self.set_patterns += patterns.len();
        if self.set_patterns > MAX_PATTERNS {
            return Err(self.limit(format!("more than {MAX_PATTERNS} any_of patterns in total")));
        }
        self.set_bytes += patterns.iter().map(Vec::len).sum::<usize>();
        if self.set_bytes > MAX_PATTERN_SET_BYTES {
            return Err(self.limit(format!(
                "any_of patterns exceed {MAX_PATTERN_SET_BYTES} bytes in total"
            )));
        }
        let kind = if self.set_bytes <= MAX_DFA_PATTERN_BYTES {
            AhoCorasickKind::DFA
        } else {
            AhoCorasickKind::ContiguousNFA
        };
        let ac = AhoCorasickBuilder::new()
            .kind(Some(kind))
            .build(patterns)
            .map_err(|e| DslError::PatternSet(e.to_string()))?;
        let idx = self.sets.len() as u32;
        self.sets.push(ac);
        Ok(idx)
    }

    fn compile_rule(&mut self, rule: &Rule, rule_idx: u32) -> Result<(), DslError> {
        self.cur_depth = 0;
        self.cur_rule.clone_from(&rule.name);
        self.compile_bool(&rule.condition)?;
        let jf = self.emit(Inst::JumpIfFalse(0));
        let action = match rule.action.disruptive {
            Disruptive::Block => Inst::Block(rule_idx),
            Disruptive::Drop => Inst::Drop(rule_idx),
            Disruptive::Log => Inst::Log(rule_idx),
            Disruptive::ScoreOnly => Inst::Score(rule_idx),
            Disruptive::Pass => Inst::Halt,
        };
        self.emit(action);
        self.patch_jump(jf);
        Ok(())
    }

    fn compile_bool(&mut self, e: &Expr) -> Result<(), DslError> {
        match e {
            Expr::Detector(det, mask, inner) => {
                self.compile_value(inner)?;
                self.emit(Inst::Detect(*det, *mask));
                let threshold = self.detector_threshold;
                let c = self.intern_int(threshold);
                self.emit(Inst::PushConst(c));
                self.emit(Inst::Ge);
            }
            Expr::And(a, b) => {
                self.compile_bool(a)?;
                let j = self.emit(Inst::JumpIfFalseOrPop(0));
                self.compile_bool(b)?;
                self.patch_jump(j);
            }
            Expr::Or(a, b) => {
                self.compile_bool(a)?;
                let j = self.emit(Inst::JumpIfTrueOrPop(0));
                self.compile_bool(b)?;
                self.patch_jump(j);
            }
            Expr::Not(a) => {
                self.compile_bool(a)?;
                self.emit(Inst::Not);
            }
            other => self.compile_value(other)?,
        }
        Ok(())
    }

    fn compile_value(&mut self, e: &Expr) -> Result<(), DslError> {
        match e {
            Expr::Field(f) => {
                self.emit(Inst::LoadField(*f));
            }
            Expr::Header(name) => {
                let c = self.intern_bytes(name.as_bytes());
                self.emit(Inst::LoadHeader(c));
            }
            Expr::Param(name) => {
                let c = self.intern_bytes(name.as_bytes());
                self.emit(Inst::LoadParam(c));
            }
            Expr::Cookie(name) => {
                let c = self.intern_bytes(name.as_bytes());
                self.emit(Inst::LoadCookie(c));
            }
            Expr::Str(s) => {
                let c = self.intern_bytes(s);
                self.emit(Inst::PushConst(c));
            }
            Expr::Int(n) => {
                let c = self.intern_int(*n);
                self.emit(Inst::PushConst(c));
            }
            Expr::Bool(b) => {
                self.emit(Inst::PushBool(*b));
            }
            Expr::Transform(op, inner) => {
                self.compile_value(inner)?;
                self.emit(Inst::Transform(*op));
            }
            Expr::Detector(det, mask, inner) => {
                self.compile_value(inner)?;
                self.emit(Inst::Detect(*det, *mask));
            }
            Expr::Len(inner) => {
                self.compile_value(inner)?;
                self.emit(Inst::Len);
            }
            Expr::Contains(a, b) => {
                self.compile_value(a)?;
                self.compile_value(b)?;
                self.emit(Inst::Contains);
            }
            Expr::StartsWith(a, b) => {
                self.compile_value(a)?;
                self.compile_value(b)?;
                self.emit(Inst::StartsWith);
            }
            Expr::EndsWith(a, b) => {
                self.compile_value(a)?;
                self.compile_value(b)?;
                self.emit(Inst::EndsWith);
            }
            Expr::Matches(a, pattern) => {
                self.compile_value(a)?;
                let r = self.intern_regex(pattern)?;
                self.emit(Inst::Matches(r));
            }
            Expr::AnyOf(a, set) => {
                self.compile_value(a)?;
                let s = self.intern_set(set)?;
                self.emit(Inst::MatchAny(s));
            }
            Expr::Compare(a, op, b) => {
                self.compile_value(a)?;
                self.compile_value(b)?;
                self.emit(cmp_inst(*op));
            }
            Expr::Not(_) | Expr::And(_, _) | Expr::Or(_, _) => {
                self.compile_bool(e)?;
            }
        }
        Ok(())
    }
}

fn cmp_inst(op: CmpOp) -> Inst {
    match op {
        CmpOp::Eq => Inst::Eq,
        CmpOp::Ne => Inst::Ne,
        CmpOp::Lt => Inst::Lt,
        CmpOp::Le => Inst::Le,
        CmpOp::Gt => Inst::Gt,
        CmpOp::Ge => Inst::Ge,
    }
}

fn stack_effect(inst: Inst) -> i32 {
    match inst {
        Inst::PushConst(_)
        | Inst::PushBool(_)
        | Inst::LoadField(_)
        | Inst::LoadHeader(_)
        | Inst::LoadParam(_)
        | Inst::LoadCookie(_) => 1,
        Inst::Transform(_)
        | Inst::Detect(_, _)
        | Inst::Len
        | Inst::Not
        | Inst::Matches(_)
        | Inst::MatchAny(_) => 0,
        Inst::Contains
        | Inst::StartsWith
        | Inst::EndsWith
        | Inst::Eq
        | Inst::Ne
        | Inst::Lt
        | Inst::Le
        | Inst::Gt
        | Inst::Ge => -1,
        Inst::JumpIfFalse(_) | Inst::JumpIfTrueOrPop(_) | Inst::JumpIfFalseOrPop(_) => -1,
        Inst::Jump(_)
        | Inst::Block(_)
        | Inst::Drop(_)
        | Inst::Log(_)
        | Inst::Score(_)
        | Inst::Halt => 0,
    }
}

fn build_meta(rule: &Rule, rule_idx: u32, phase: Phase) -> RuleMeta {
    let severity = rule.severity.unwrap_or(Severity::Medium);
    let action = match rule.action.disruptive {
        Disruptive::Block => Action::Block,
        Disruptive::Drop => Action::Drop,
        Disruptive::Log => Action::Log,
        Disruptive::ScoreOnly => Action::Score,
        Disruptive::Pass => Action::Allow,
    };
    let score = rule.action.score.unwrap_or_else(|| default_score(severity));
    RuleMeta {
        id: rule.id.unwrap_or(900_000 + rule_idx),
        name: rule.name.clone(),
        phase,
        severity,
        action,
        score,
        message: rule.msg.clone().unwrap_or_else(|| rule.name.clone()),
        tags: rule.tags.clone(),
    }
}

fn default_score(severity: Severity) -> i32 {
    match severity {
        Severity::Critical => 10,
        Severity::High => 5,
        Severity::Medium => 3,
        Severity::Low => 2,
        Severity::Info => 0,
    }
}
