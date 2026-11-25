use crate::bytecode::{Action, Inst, Phase, Program, Severity, STACK_LIMIT};
use crate::context::{ExecutionContext, Mode};
use crate::value::Value;
use memchr::memmem;
use smallvec::SmallVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Decision {
    #[default]
    Allow,
    Block,
    Drop,
}

impl Decision {
    #[inline]
    fn rank(self) -> u8 {
        match self {
            Decision::Allow => 0,
            Decision::Block => 1,
            Decision::Drop => 2,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RuleHit {
    pub rule_id: u32,
    pub action: Action,
    pub severity: Severity,
    pub score: i32,
}

#[derive(Clone, Debug, Default)]
pub struct Verdict {
    pub decision: Decision,
    pub anomaly_score: i32,
    pub hits: SmallVec<[RuleHit; 8]>,
}

impl Verdict {
    #[inline]
    pub fn escalate(&mut self, decision: Decision) {
        if decision.rank() > self.decision.rank() {
            self.decision = decision;
        }
    }

    #[inline]
    pub fn is_blocking(&self) -> bool {
        self.decision != Decision::Allow
    }

    pub fn apply_anomaly_threshold(&mut self, threshold: i32) {
        if threshold > 0 && self.decision == Decision::Allow && self.anomaly_score >= threshold {
            self.decision = Decision::Block;
        }
    }

    pub fn top_severity(&self) -> Option<Severity> {
        self.hits.iter().map(|h| h.severity).max()
    }
}

struct Stack<'a> {
    data: [Value<'a>; STACK_LIMIT],
    top: usize,
}

impl<'a> Stack<'a> {
    #[inline]
    fn new() -> Self {
        Stack {
            data: [Value::Bool(false); STACK_LIMIT],
            top: 0,
        }
    }

    #[inline(always)]
    fn push(&mut self, v: Value<'a>) {
        if self.top < STACK_LIMIT {
            self.data[self.top] = v;
            self.top += 1;
        }
    }

    #[inline(always)]
    fn pop(&mut self) -> Value<'a> {
        if self.top > 0 {
            self.top -= 1;
            self.data[self.top]
        } else {
            Value::Bool(false)
        }
    }

    #[inline(always)]
    fn peek(&self) -> Value<'a> {
        if self.top > 0 {
            self.data[self.top - 1]
        } else {
            Value::Bool(false)
        }
    }

    #[inline(always)]
    fn drop1(&mut self) {
        self.top = self.top.saturating_sub(1);
    }
}

impl Program {
    pub fn evaluate(&self, ctx: &ExecutionContext) -> Verdict {
        let mut verdict = Verdict::default();
        for phase in Phase::ALL {
            self.execute_into(phase, ctx, &mut verdict);
            if verdict.is_blocking() {
                return verdict;
            }
        }
        verdict.apply_anomaly_threshold(ctx.config.anomaly_block_threshold);
        verdict
    }

    pub fn execute(&self, phase: Phase, ctx: &ExecutionContext) -> Verdict {
        let mut verdict = Verdict::default();
        self.execute_into(phase, ctx, &mut verdict);
        verdict
    }

    pub fn execute_into<'p>(
        &'p self,
        phase: Phase,
        ctx: &'p ExecutionContext,
        verdict: &mut Verdict,
    ) {
        let (start, end) = self.phase_ranges[phase.index()];
        let end = end as usize;
        let mut pc = start as usize;
        let mut stack = Stack::new();
        let code = &self.code;
        let enforce = ctx.config.mode == Mode::Enforce;

        while pc < end {
            match code[pc] {
                Inst::PushConst(i) => stack.push(self.consts[i as usize].as_value()),
                Inst::PushBool(b) => stack.push(Value::Bool(b)),
                Inst::LoadField(f) => stack.push(ctx.resolve_field(f)),
                Inst::LoadHeader(i) => {
                    let name = self.consts[i as usize].as_value().as_bytes();
                    stack.push(ctx.header(name));
                }
                Inst::LoadParam(i) => {
                    let name = self.consts[i as usize].as_value().as_bytes();
                    stack.push(ctx.param(name));
                }
                Inst::LoadCookie(i) => {
                    let name = self.consts[i as usize].as_value().as_bytes();
                    stack.push(ctx.cookie(name));
                }
                Inst::Transform(op) => {
                    let input = stack.pop();
                    let out = if op.yields_list() {
                        Value::List(ctx.transform(op, input.as_bytes()))
                    } else if input.is_list() {
                        Value::List(ctx.transform_each(op, input.as_bytes()))
                    } else {
                        Value::Bytes(ctx.transform(op, input.as_bytes()))
                    };
                    stack.push(out);
                }
                Inst::Detect(det, mask) => {
                    let input = stack.pop();
                    let confidence = if input.is_list() {
                        input
                            .as_bytes()
                            .split(|&c| c == waf_parsers::values::VALUE_SEP)
                            .map(|item| det.run_masked(item, mask).confidence)
                            .max()
                            .unwrap_or(0)
                    } else {
                        det.run_masked(input.as_bytes(), mask).confidence
                    };
                    stack.push(Value::Int(confidence as i64));
                }
                Inst::Len => {
                    let a = stack.pop().as_bytes();
                    stack.push(Value::Int(a.len() as i64));
                }
                Inst::Contains => {
                    let needle = stack.pop().as_bytes();
                    let hay = stack.pop().as_bytes();
                    stack.push(Value::Bool(memmem::find(hay, needle).is_some()));
                }
                Inst::StartsWith => {
                    let needle = stack.pop().as_bytes();
                    let hay = stack.pop().as_bytes();
                    stack.push(Value::Bool(hay.starts_with(needle)));
                }
                Inst::EndsWith => {
                    let needle = stack.pop().as_bytes();
                    let hay = stack.pop().as_bytes();
                    stack.push(Value::Bool(hay.ends_with(needle)));
                }
                Inst::Eq => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(Value::Bool(a.loose_eq(&b)));
                }
                Inst::Ne => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(Value::Bool(!a.loose_eq(&b)));
                }
                Inst::Lt => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(Value::Bool(a.ordering(&b).is_lt()));
                }
                Inst::Le => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(Value::Bool(a.ordering(&b).is_le()));
                }
                Inst::Gt => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(Value::Bool(a.ordering(&b).is_gt()));
                }
                Inst::Ge => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(Value::Bool(a.ordering(&b).is_ge()));
                }
                Inst::Matches(i) => {
                    let hay = stack.pop().as_bytes();
                    stack.push(Value::Bool(self.regexes[i as usize].is_match(hay)));
                }
                Inst::MatchAny(i) => {
                    let hay = stack.pop().as_bytes();
                    stack.push(Value::Bool(self.sets[i as usize].find(hay).is_some()));
                }
                Inst::Not => {
                    let a = stack.pop();
                    stack.push(Value::Bool(!a.truthy()));
                }
                Inst::Jump(t) => {
                    pc = t as usize;
                    continue;
                }
                Inst::JumpIfFalse(t) => {
                    if !stack.pop().truthy() {
                        pc = t as usize;
                        continue;
                    }
                }
                Inst::JumpIfTrueOrPop(t) => {
                    if stack.peek().truthy() {
                        pc = t as usize;
                        continue;
                    }
                    stack.drop1();
                }
                Inst::JumpIfFalseOrPop(t) => {
                    if !stack.peek().truthy() {
                        pc = t as usize;
                        continue;
                    }
                    stack.drop1();
                }
                Inst::Block(r) => {
                    self.apply_action(r, Action::Block, verdict);
                    if enforce {
                        verdict.escalate(Decision::Block);
                        return;
                    }
                }
                Inst::Drop(r) => {
                    self.apply_action(r, Action::Drop, verdict);
                    if enforce {
                        verdict.escalate(Decision::Drop);
                        return;
                    }
                }
                Inst::Log(r) => self.apply_action(r, Action::Log, verdict),
                Inst::Score(r) => self.apply_action(r, Action::Score, verdict),
                Inst::Halt => return,
            }
            pc += 1;
        }
    }

    #[inline]
    fn apply_action(&self, rule_idx: u32, action: Action, verdict: &mut Verdict) {
        if let Some(meta) = self.rules.get(rule_idx as usize) {
            verdict.anomaly_score = verdict.anomaly_score.saturating_add(meta.score);
            verdict.hits.push(RuleHit {
                rule_id: meta.id,
                action,
                severity: meta.severity,
                score: meta.score,
            });
        }
    }
}
