use crate::arena::Scratch;
use crate::bytecode::{
    Action, Detector, FieldId, Inst, Phase, Program, Severity, TransformOp, STACK_LIMIT,
};
use crate::context::{ExecutionContext, Mode};
use crate::value::Value;
use bumpalo::Bump;
use memchr::memmem;
use smallvec::SmallVec;
use waf_parsers::values::MultipartRounds;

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

const SMALL_REQUEST: usize = 1024;
const SCRATCH_MARGIN: usize = 256;
const SHARED_MASKS: usize = 8;

#[derive(Default)]
struct Shared {
    operand: (usize, usize),
    found: SmallVec<[(Detector, u16, u8); SHARED_MASKS]>,
}

struct Run {
    pc: usize,
    end: usize,
    overflowed: bool,
    shared: Shared,
}

pub(crate) struct Operand {
    start: usize,
    at: usize,
    next: usize,
    pub(crate) multipart: Option<usize>,
}

struct Stack<'a> {
    data: SmallVec<[Value<'a>; 8]>,
    overflowed: bool,
}

impl<'a> Stack<'a> {
    #[inline]
    fn new() -> Self {
        Stack {
            data: SmallVec::new(),
            overflowed: false,
        }
    }

    #[inline(always)]
    fn push(&mut self, v: Value<'a>) {
        if self.data.len() < STACK_LIMIT {
            self.data.push(v);
        } else {
            self.overflowed = true;
        }
    }

    #[inline(always)]
    fn pop(&mut self) -> Value<'a> {
        self.data.pop().unwrap_or(Value::Bool(false))
    }

    #[inline(always)]
    fn peek(&self) -> Value<'a> {
        self.data.last().copied().unwrap_or(Value::Bool(false))
    }

    #[inline(always)]
    fn drop1(&mut self) {
        self.data.pop();
    }

    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.data.is_empty()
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

    pub fn execute_into(&self, phase: Phase, ctx: &ExecutionContext, verdict: &mut Verdict) {
        let (start, end) = self.phase_ranges[phase.index()];
        let size = ctx.input_size(phase);
        let large = size > SMALL_REQUEST;
        let mut scratch = ctx.take_scratch(if large {
            self.scratch_limit(phase, size)
        } else {
            0
        });
        let mut run = Run {
            pc: start as usize,
            end: end as usize,
            overflowed: false,
            shared: Shared::default(),
        };
        while run.pc < run.end {
            let first = if large {
                self.known_result(&mut run, ctx, &mut scratch)
            } else {
                None
            };
            scratch.reset();
            self.execute_operand(&mut run, first, ctx, scratch.bump(), verdict);
        }
        ctx.return_scratch(scratch);

        if run.overflowed {
            verdict.escalate(Decision::Block);
        }
    }

    pub fn scratch_limit(&self, phase: Phase, input: usize) -> usize {
        input
            .saturating_mul(self.decode_factor(phase))
            .saturating_add(SCRATCH_MARGIN)
    }

    pub(crate) fn operand(&self, start: usize, end: usize) -> Option<Operand> {
        let code = &self.code[start..end];
        let mut list = match code.first()? {
            Inst::LoadField(FieldId::Headers | FieldId::UserAgent)
            | Inst::LoadHeader(_)
            | Inst::LoadParam(_) => true,
            Inst::LoadField(_) | Inst::LoadCookie(_) => false,
            _ => return None,
        };
        let mut multipart = None;
        let mut at = 1;
        while let Some(&Inst::Transform(op)) = code.get(at) {
            if op == TransformOp::MultipartValues && !list {
                multipart = Some(start + at);
            }
            list |= op.yields_list();
            at += 1;
        }
        let next = match (code.get(at)?, code.get(at + 1)) {
            (Inst::Detect(..) | Inst::Matches(_) | Inst::MatchAny(_) | Inst::Len, _) => at + 1,
            (
                Inst::PushConst(_),
                Some(
                    Inst::Contains
                    | Inst::StartsWith
                    | Inst::EndsWith
                    | Inst::Eq
                    | Inst::Ne
                    | Inst::Lt
                    | Inst::Le
                    | Inst::Gt
                    | Inst::Ge,
                ),
            ) => at + 2,
            _ => return None,
        };
        Some(Operand {
            start,
            at: start + at,
            next: start + next,
            multipart,
        })
    }

    fn load<'a>(&'a self, inst: Inst, ctx: &'a ExecutionContext, bump: &'a Bump) -> Value<'a> {
        let name = |i: u32| self.consts[i as usize].as_value().as_bytes();
        match inst {
            Inst::LoadField(f) => ctx.resolve_field(f, bump),
            Inst::LoadHeader(i) => ctx.header(name(i), bump),
            Inst::LoadParam(i) => ctx.param(name(i), bump),
            Inst::LoadCookie(i) => ctx.cookie(name(i)),
            _ => Value::Bool(false),
        }
    }

    fn for_each_round(
        &self,
        operand: &Operand,
        ctx: &ExecutionContext,
        scratch: &mut Scratch,
        mut inspect: impl FnMut(Value<'_>),
    ) {
        let mut rounds = MultipartRounds::default();
        loop {
            scratch.reset();
            let bump = scratch.bump();
            let mut value = self.load(self.code[operand.start], ctx, bump);
            for (at, inst) in self.code[..operand.at]
                .iter()
                .enumerate()
                .skip(operand.start + 1)
            {
                let &Inst::Transform(op) = inst else {
                    continue;
                };
                value = if operand.multipart == Some(at) {
                    Value::List(rounds.next_values(value.as_bytes(), bump))
                } else {
                    transformed(op, value, bump)
                };
            }
            inspect(value);
            if !rounds.more() {
                return;
            }
        }
    }

    fn known_result(
        &self,
        run: &mut Run,
        ctx: &ExecutionContext,
        scratch: &mut Scratch,
    ) -> Option<Value<'static>> {
        let operand = self.operand(run.pc, run.end)?;
        let result = match self.shared_confidence(&operand, run, ctx, scratch) {
            Some(confidence) => Value::Int(confidence),
            None => {
                operand.multipart?;
                self.result_of_rounds(&operand, ctx, scratch)
            }
        };
        run.pc = operand.next;
        Some(result)
    }

    fn result_of_rounds(
        &self,
        operand: &Operand,
        ctx: &ExecutionContext,
        scratch: &mut Scratch,
    ) -> Value<'static> {
        let constant = match self.code[operand.at] {
            Inst::PushConst(i) => self.consts[i as usize].as_value(),
            _ => Value::Bool(false),
        };
        let mut largest = 0i64;
        let mut any = false;
        let mut number = false;
        self.for_each_round(operand, ctx, scratch, |value| {
            match self.reduce(self.code[operand.next - 1], value, constant) {
                Value::Int(n) => {
                    number = true;
                    largest = largest.max(n);
                }
                other => any |= other.truthy(),
            }
        });
        if number {
            Value::Int(largest)
        } else {
            Value::Bool(any)
        }
    }

    #[inline(always)]
    fn reduce(&self, inst: Inst, a: Value<'_>, b: Value<'_>) -> Value<'static> {
        let holds = match inst {
            Inst::Detect(det, mask) => {
                let mut best = 0;
                any_item(a, |item| {
                    best = best.max(det.run_masked(item.as_bytes(), mask).confidence);
                    false
                });
                return Value::Int(i64::from(best));
            }
            Inst::Len => {
                let mut longest = 0;
                any_item(a, |item| {
                    longest = longest.max(item.as_bytes().len());
                    false
                });
                return Value::Int(longest as i64);
            }
            Inst::Matches(i) => {
                let re = &self.regexes[i as usize];
                any_item(a, |h| re.is_match(h.as_bytes()))
            }
            Inst::MatchAny(i) => {
                let set = &self.sets[i as usize];
                any_item(a, |h| set.find(h.as_bytes()).is_some())
            }
            Inst::Contains => any_pair(a, b, |h, n| {
                memmem::find(h.as_bytes(), n.as_bytes()).is_some()
            }),
            Inst::StartsWith => any_pair(a, b, |h, n| h.as_bytes().starts_with(n.as_bytes())),
            Inst::EndsWith => any_pair(a, b, |h, n| h.as_bytes().ends_with(n.as_bytes())),
            Inst::Eq => any_pair(a, b, |x, y| x.loose_eq(&y)),
            Inst::Ne => any_pair(a, b, |x, y| !x.loose_eq(&y)),
            Inst::Lt => any_pair(a, b, |x, y| x.ordering(&y).is_lt()),
            Inst::Le => any_pair(a, b, |x, y| x.ordering(&y).is_le()),
            Inst::Gt => any_pair(a, b, |x, y| x.ordering(&y).is_gt()),
            Inst::Ge => any_pair(a, b, |x, y| x.ordering(&y).is_ge()),
            _ => false,
        };
        Value::Bool(holds)
    }

    fn masks_on_same_operand(
        &self,
        (start, at): (usize, usize),
        end: usize,
        detector: Detector,
        mask: u16,
    ) -> SmallVec<[u16; SHARED_MASKS]> {
        let operand = &self.code[start..at];
        let mut masks = SmallVec::new();
        masks.push(mask);
        for next in at + 1..end {
            let Inst::Detect(d, m) = self.code[next] else {
                continue;
            };
            if d != detector || next - at <= operand.len() || !self.code[..next].ends_with(operand)
            {
                break;
            }
            if !masks.contains(&m) {
                masks.push(m);
            }
            if masks.len() == SHARED_MASKS {
                break;
            }
        }
        masks
    }

    fn shared_confidence(
        &self,
        operand: &Operand,
        run: &mut Run,
        ctx: &ExecutionContext,
        scratch: &mut Scratch,
    ) -> Option<i64> {
        let Inst::Detect(detector, mask) = self.code[operand.at] else {
            return None;
        };
        let (from, to) = run.shared.operand;
        if self.code[from..to] != self.code[operand.start..operand.at] {
            run.shared = Shared {
                operand: (operand.start, operand.at),
                found: SmallVec::new(),
            };
        }
        let known = |found: &[(Detector, u16, u8)]| {
            found
                .iter()
                .find(|(d, m, _)| *d == detector && *m == mask)
                .map(|(_, _, confidence)| i64::from(*confidence))
        };
        if let Some(confidence) = known(&run.shared.found) {
            return Some(confidence);
        }
        let masks =
            self.masks_on_same_operand((operand.start, operand.at), run.end, detector, mask);
        if masks.len() < 2 {
            return None;
        }
        let mut best: SmallVec<[u8; SHARED_MASKS]> = SmallVec::from_elem(0, masks.len());
        self.for_each_round(operand, ctx, scratch, |value| {
            any_item(value, |item| {
                detector.run_masks(item.as_bytes(), &masks, &mut best);
                false
            });
        });
        run.shared.found.extend(
            masks
                .iter()
                .zip(&best)
                .map(|(&m, &confidence)| (detector, m, confidence)),
        );
        known(&run.shared.found)
    }

    fn execute_operand<'p>(
        &'p self,
        run: &mut Run,
        first: Option<Value<'static>>,
        ctx: &'p ExecutionContext,
        bump: &'p Bump,
        verdict: &mut Verdict,
    ) {
        let mut stack = Stack::new();
        if let Some(first) = first {
            stack.push(first);
        }
        let end = run.end;
        let mut pc = run.pc;
        let code = &self.code;
        let enforce = ctx.config.mode == Mode::Enforce;

        while pc < end {
            match code[pc] {
                Inst::PushConst(i) => stack.push(self.consts[i as usize].as_value()),
                Inst::PushBool(b) => stack.push(Value::Bool(b)),
                inst @ (Inst::LoadField(_)
                | Inst::LoadHeader(_)
                | Inst::LoadParam(_)
                | Inst::LoadCookie(_)) => stack.push(self.load(inst, ctx, bump)),
                Inst::Transform(op) => {
                    let input = stack.pop();
                    stack.push(transformed(op, input, bump));
                }
                inst @ (Inst::Detect(..) | Inst::Len | Inst::Matches(_) | Inst::MatchAny(_)) => {
                    let input = stack.pop();
                    stack.push(self.reduce(inst, input, Value::Bool(false)));
                }
                inst @ (Inst::Contains
                | Inst::StartsWith
                | Inst::EndsWith
                | Inst::Eq
                | Inst::Ne
                | Inst::Lt
                | Inst::Le
                | Inst::Gt
                | Inst::Ge) => {
                    let b = stack.pop();
                    let a = stack.pop();
                    stack.push(self.reduce(inst, a, b));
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
                    pc = if stack.pop().truthy() {
                        pc + 1
                    } else {
                        t as usize
                    };
                    if stack.is_empty() {
                        break;
                    }
                    continue;
                }
                Inst::JumpIfTrueOrPop(t) => {
                    if stack.peek().truthy() {
                        pc = t as usize;
                        continue;
                    }
                    stack.drop1();
                    if stack.is_empty() {
                        pc += 1;
                        break;
                    }
                }
                Inst::JumpIfFalseOrPop(t) => {
                    if !stack.peek().truthy() {
                        pc = t as usize;
                        continue;
                    }
                    stack.drop1();
                    if stack.is_empty() {
                        pc += 1;
                        break;
                    }
                }
                Inst::Block(r) => {
                    self.apply_action(r, Action::Block, verdict);
                    if enforce {
                        verdict.escalate(Decision::Block);
                        pc = end;
                        break;
                    }
                    pc += 1;
                    break;
                }
                Inst::Drop(r) => {
                    self.apply_action(r, Action::Drop, verdict);
                    if enforce {
                        verdict.escalate(Decision::Drop);
                        pc = end;
                        break;
                    }
                    pc += 1;
                    break;
                }
                Inst::Log(r) => {
                    self.apply_action(r, Action::Log, verdict);
                    pc += 1;
                    break;
                }
                Inst::Score(r) => {
                    self.apply_action(r, Action::Score, verdict);
                    pc += 1;
                    break;
                }
                Inst::Halt => {
                    pc = end;
                    break;
                }
            }
            pc += 1;
        }
        run.pc = pc;
        run.overflowed |= stack.overflowed;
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

#[inline]
fn transformed<'a>(op: TransformOp, input: Value<'a>, bump: &'a Bump) -> Value<'a> {
    if input.is_list() {
        Value::List(op.apply_each(input.as_bytes(), bump))
    } else if op.yields_list() {
        Value::List(op.apply(input.as_bytes(), bump))
    } else {
        Value::Bytes(op.apply(input.as_bytes(), bump))
    }
}

#[inline]
fn any_item<'a>(v: Value<'a>, mut f: impl FnMut(Value<'a>) -> bool) -> bool {
    match v {
        Value::List(b) => b
            .split(|&c| c == waf_parsers::values::VALUE_SEP)
            .any(|item| f(Value::Bytes(item))),
        other => f(other),
    }
}

#[inline]
fn any_pair<'a, 'b>(
    a: Value<'a>,
    b: Value<'b>,
    mut f: impl FnMut(Value<'a>, Value<'b>) -> bool,
) -> bool {
    any_item(a, |x| any_item(b, |y| f(x, y)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_overflow_is_recorded() {
        let mut stack = Stack::new();
        for _ in 0..STACK_LIMIT {
            stack.push(Value::Bool(true));
        }
        assert!(!stack.overflowed);
        stack.push(Value::Bool(true));
        assert!(stack.overflowed);
        assert_eq!(stack.data.len(), STACK_LIMIT);
    }
}
