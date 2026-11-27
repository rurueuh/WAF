use crate::ast::*;
use crate::lexer::*;
use nom::branch::alt;
use nom::bytes::complete::tag;
use nom::combinator::value;
use nom::IResult;
use std::cell::Cell;
use waf_core::{Detector, FieldId, Phase, Severity, TransformOp};

pub const MAX_NESTING: usize = 16;
pub const MAX_OPERANDS: usize = 32;

thread_local! {
    static NESTING: Cell<usize> = const { Cell::new(0) };
    static LIMIT: Cell<Option<&'static str>> = const { Cell::new(None) };
}

pub(crate) fn reset_limits() {
    NESTING.with(|n| n.set(0));
    LIMIT.with(|l| l.set(None));
}

pub(crate) fn limit_hit() -> Option<&'static str> {
    LIMIT.with(|l| l.get())
}

fn over_limit<'a>(input: &'a str, why: &'static str) -> nom::Err<nom::error::Error<&'a str>> {
    LIMIT.with(|l| l.set(Some(why)));
    nom::Err::Failure(nom::error::Error::new(
        input,
        nom::error::ErrorKind::TooLarge,
    ))
}

struct Nest;

impl Drop for Nest {
    fn drop(&mut self) {
        NESTING.with(|n| n.set(n.get().saturating_sub(1)));
    }
}

fn nest(input: &str) -> Result<Nest, nom::Err<nom::error::Error<&str>>> {
    let depth = NESTING.with(|n| {
        let d = n.get() + 1;
        n.set(d);
        d
    });
    let guard = Nest;
    if depth > MAX_NESTING {
        return Err(over_limit(input, "expression nested too deeply"));
    }
    Ok(guard)
}

pub fn ruleset(input: &str) -> IResult<&str, RuleSet> {
    let mut rules = Vec::new();
    let mut inspects = Vec::new();
    let mut i = input;
    loop {
        let (rest, _) = ws(i)?;
        i = rest;
        if i.is_empty() {
            break;
        }
        if kw("inspect")(i).is_ok() {
            let (rest, block) = inspect_block(i)?;
            inspects.push(block);
            i = rest;
            continue;
        }
        let (rest, r) = rule(i)?;
        rules.push(r);
        i = rest;
    }
    Ok((i, RuleSet { rules, inspects }))
}

fn inspect_block(input: &str) -> IResult<&str, InspectBlock> {
    let (i, _) = kw("inspect")(input)?;
    let (i, det_name) = ident(i)?;
    let detector = detector_name(det_name).ok_or_else(|| perr(i))?;
    let (i, _) = kw("on")(i)?;
    let (i, input_expr) = expr(i)?;
    let (mut i, _) = sym("{")(i)?;

    let mut phase = None;
    let mut subrules = Vec::new();
    loop {
        if let Ok((rest, _)) = sym("}")(i) {
            i = rest;
            break;
        }
        if let Ok((rest, _)) = kw("phase")(i) {
            let (rest, p) = ident(rest)?;
            phase = Some(phase_name(p).ok_or_else(|| perr(rest))?);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("subrule")(i) {
            let (rest, sr) = subrule(rest)?;
            subrules.push(sr);
            i = rest;
            continue;
        }
        return Err(perr(i));
    }

    Ok((
        i,
        InspectBlock {
            detector,
            input: input_expr,
            phase,
            subrules,
        },
    ))
}

fn subrule(input: &str) -> IResult<&str, SubRule> {
    let (i, signal) = ident(input)?;
    let (mut i, _) = sym("{")(i)?;

    let mut id = None;
    let mut severity = None;
    let mut msg = None;
    let mut tags = Vec::new();
    let mut disruptive = None;
    let mut score = None;

    loop {
        if let Ok((rest, _)) = sym("}")(i) {
            i = rest;
            break;
        }
        if let Ok((rest, _)) = sym(";")(i) {
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("id")(i) {
            let (rest, n) = integer(rest)?;
            id = Some(u32::try_from(n).map_err(|_| perr(i))?);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("severity")(i) {
            let (rest, s) = ident(rest)?;
            severity = Some(severity_name(s).ok_or_else(|| perr(rest))?);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("msg")(i) {
            let (rest, s) = string_lit(rest)?;
            msg = Some(s);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("tags")(i) {
            let (rest, list) = string_list(rest)?;
            tags = list;
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("block")(i) {
            disruptive = Some(Disruptive::Block);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("drop")(i) {
            disruptive = Some(Disruptive::Drop);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("log")(i) {
            disruptive = Some(Disruptive::Log);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("pass")(i) {
            disruptive = Some(Disruptive::Pass);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("score")(i) {
            let (rest, n) = integer(rest)?;
            score = Some(i32::try_from(n).map_err(|_| perr(i))?);
            i = rest;
            continue;
        }
        return Err(perr(i));
    }

    let disruptive = disruptive.unwrap_or(if score.is_some() {
        Disruptive::ScoreOnly
    } else {
        Disruptive::Block
    });

    Ok((
        i,
        SubRule {
            signal: signal.to_string(),
            id,
            severity,
            msg,
            tags,
            action: RuleAction { disruptive, score },
        },
    ))
}

fn rule(input: &str) -> IResult<&str, Rule> {
    let (i, _) = kw("rule")(input)?;
    let (i, name) = string_lit(i)?;
    let (mut i, _) = sym("{")(i)?;

    let mut id = None;
    let mut phase = None;
    let mut severity = None;
    let mut msg = None;
    let mut tags = Vec::new();
    let mut condition = None;
    let mut action = None;

    loop {
        if let Ok((rest, _)) = sym("}")(i) {
            i = rest;
            break;
        }
        if let Ok((rest, _)) = kw("id")(i) {
            let (rest, n) = integer(rest)?;
            id = Some(u32::try_from(n).map_err(|_| perr(i))?);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("phase")(i) {
            let (rest, p) = ident(rest)?;
            phase = Some(phase_name(p).ok_or_else(|| perr(rest))?);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("severity")(i) {
            let (rest, s) = ident(rest)?;
            severity = Some(severity_name(s).ok_or_else(|| perr(rest))?);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("msg")(i) {
            let (rest, s) = string_lit(rest)?;
            msg = Some(s);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("tags")(i) {
            let (rest, list) = string_list(rest)?;
            tags = list;
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("when")(i) {
            let (rest, cond) = expr(rest)?;
            let (rest, act) = actions(rest)?;
            condition = Some(cond);
            action = Some(act);
            i = rest;
            continue;
        }
        return Err(perr(i));
    }

    let condition = condition.ok_or_else(|| perr(i))?;
    let action = action.ok_or_else(|| perr(i))?;
    Ok((
        i,
        Rule {
            name,
            id,
            phase,
            severity,
            msg,
            tags,
            condition,
            action,
        },
    ))
}

fn actions(input: &str) -> IResult<&str, RuleAction> {
    let (mut i, _) = sym("{")(input)?;
    let mut disruptive = None;
    let mut score = None;
    loop {
        if let Ok((rest, _)) = sym("}")(i) {
            i = rest;
            break;
        }
        if let Ok((rest, _)) = sym(";")(i) {
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("block")(i) {
            disruptive = Some(Disruptive::Block);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("drop")(i) {
            disruptive = Some(Disruptive::Drop);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("log")(i) {
            disruptive = Some(Disruptive::Log);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("pass")(i) {
            disruptive = Some(Disruptive::Pass);
            i = rest;
            continue;
        }
        if let Ok((rest, _)) = kw("score")(i) {
            let (rest, n) = integer(rest)?;
            score = Some(i32::try_from(n).map_err(|_| perr(i))?);
            i = rest;
            continue;
        }
        return Err(perr(i));
    }
    let disruptive = disruptive.unwrap_or(if score.is_some() {
        Disruptive::ScoreOnly
    } else {
        Disruptive::Block
    });
    Ok((i, RuleAction { disruptive, score }))
}

pub fn expr(input: &str) -> IResult<&str, Expr> {
    let _nest = nest(input)?;
    or_expr(input)
}

fn or_expr(input: &str) -> IResult<&str, Expr> {
    let (mut i, mut lhs) = and_expr(input)?;
    let mut operands = 1;
    while let Ok((rest, _)) = kw("or")(i) {
        operands += 1;
        if operands > MAX_OPERANDS {
            return Err(over_limit(i, "too many operands in one expression"));
        }
        let (rest, rhs) = and_expr(rest)?;
        lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        i = rest;
    }
    Ok((i, lhs))
}

fn and_expr(input: &str) -> IResult<&str, Expr> {
    let (mut i, mut lhs) = unary(input)?;
    let mut operands = 1;
    while let Ok((rest, _)) = kw("and")(i) {
        operands += 1;
        if operands > MAX_OPERANDS {
            return Err(over_limit(i, "too many operands in one expression"));
        }
        let (rest, rhs) = unary(rest)?;
        lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        i = rest;
    }
    Ok((i, lhs))
}

fn unary(input: &str) -> IResult<&str, Expr> {
    if let Ok((rest, _)) = kw("not")(input) {
        let _nest = nest(input)?;
        let (rest, e) = unary(rest)?;
        return Ok((rest, Expr::Not(Box::new(e))));
    }
    compare(input)
}

fn compare(input: &str) -> IResult<&str, Expr> {
    let (i, lhs) = primary(input)?;
    if let Ok((rest, _)) = kw("contains")(i) {
        let (rest, r) = primary(rest)?;
        return Ok((rest, Expr::Contains(Box::new(lhs), Box::new(r))));
    }
    if let Ok((rest, _)) = kw("startswith")(i) {
        let (rest, r) = primary(rest)?;
        return Ok((rest, Expr::StartsWith(Box::new(lhs), Box::new(r))));
    }
    if let Ok((rest, _)) = kw("endswith")(i) {
        let (rest, r) = primary(rest)?;
        return Ok((rest, Expr::EndsWith(Box::new(lhs), Box::new(r))));
    }
    if let Ok((rest, _)) = kw("matches")(i) {
        let (rest, pat) = regex_or_string(rest)?;
        return Ok((rest, Expr::Matches(Box::new(lhs), pat)));
    }
    if let Ok((rest, op)) = cmp_op(i) {
        let (rest, r) = primary(rest)?;
        return Ok((rest, Expr::Compare(Box::new(lhs), op, Box::new(r))));
    }
    Ok((i, lhs))
}

fn cmp_op(input: &str) -> IResult<&str, CmpOp> {
    let (input, _) = ws(input)?;
    alt((
        value(CmpOp::Le, tag("<=")),
        value(CmpOp::Ge, tag(">=")),
        value(CmpOp::Eq, tag("==")),
        value(CmpOp::Ne, tag("!=")),
        value(CmpOp::Lt, tag("<")),
        value(CmpOp::Gt, tag(">")),
    ))(input)
}

fn primary(input: &str) -> IResult<&str, Expr> {
    if let Ok((i, _)) = sym("(")(input) {
        let (i, e) = expr(i)?;
        let (i, _) = sym(")")(i)?;
        return Ok((i, e));
    }
    if let Ok((i, s)) = byte_string_lit(input) {
        return Ok((i, Expr::Str(s)));
    }
    if let Ok((i, n)) = integer(input) {
        return Ok((i, Expr::Int(n)));
    }
    let (i, id) = ident(input)?;
    if let Some(det) = detector_name(id) {
        if let Ok((i2, _)) = sym(".")(i) {
            let (i3, sig) = ident(i2)?;
            let (i4, _) = sym("(")(i3)?;
            let (i5, arg) = expr(i4)?;
            let (i5, _) = sym(")")(i5)?;
            let mask = det.signal_mask(sig.as_bytes()).ok_or_else(|| perr(i2))?;
            return Ok((i5, Expr::Detector(det, mask, Box::new(arg))));
        }
    }
    if let Ok((i2, _)) = sym("(")(i) {
        return call_tail(i2, id);
    }
    match id {
        "true" => Ok((i, Expr::Bool(true))),
        "false" => Ok((i, Expr::Bool(false))),
        other => match field_name(other) {
            Some(f) => Ok((i, Expr::Field(f))),
            None => Err(perr(input)),
        },
    }
}

fn call_tail<'a>(input: &'a str, name: &'a str) -> IResult<&'a str, Expr> {
    if let Some(d) = detector_name(name) {
        let (i, arg) = expr(input)?;
        let (i, _) = sym(")")(i)?;
        return Ok((
            i,
            Expr::Detector(d, waf_parsers::ALL_SIGNALS, Box::new(arg)),
        ));
    }
    if let Some(t) = transform_name(name) {
        let (i, arg) = expr(input)?;
        let (i, _) = sym(")")(i)?;
        return Ok((i, Expr::Transform(t, Box::new(arg))));
    }
    match name {
        "len" => {
            let (i, arg) = expr(input)?;
            let (i, _) = sym(")")(i)?;
            Ok((i, Expr::Len(Box::new(arg))))
        }
        "header" => {
            let (i, s) = string_lit(input)?;
            let (i, _) = sym(")")(i)?;
            Ok((i, Expr::Header(s)))
        }
        "param" | "arg" => {
            let (i, s) = string_lit(input)?;
            let (i, _) = sym(")")(i)?;
            Ok((i, Expr::Param(s)))
        }
        "cookie" => {
            let (i, s) = string_lit(input)?;
            let (i, _) = sym(")")(i)?;
            Ok((i, Expr::Cookie(s)))
        }
        "matches" => {
            let (i, a) = expr(input)?;
            let (i, _) = sym(",")(i)?;
            let (i, pat) = regex_or_string(i)?;
            let (i, _) = sym(")")(i)?;
            Ok((i, Expr::Matches(Box::new(a), pat)))
        }
        "any_of" => {
            let (i, a) = expr(input)?;
            let (i, _) = sym(",")(i)?;
            let (i, list) = literal_list(i, byte_string_lit)?;
            let (i, _) = sym(")")(i)?;
            Ok((i, Expr::AnyOf(Box::new(a), list)))
        }
        _ => Err(perr(input)),
    }
}

fn string_list(input: &str) -> IResult<&str, Vec<String>> {
    literal_list(input, string_lit)
}

fn literal_list<T>(input: &str, item: fn(&str) -> IResult<&str, T>) -> IResult<&str, Vec<T>> {
    let (mut i, _) = sym("[")(input)?;
    let mut out = Vec::new();
    if let Ok((rest, _)) = sym("]")(i) {
        return Ok((rest, out));
    }
    loop {
        let (rest, s) = item(i)?;
        out.push(s);
        i = rest;
        if let Ok((rest, _)) = sym(",")(i) {
            i = rest;
            if let Ok((rest, _)) = sym("]")(i) {
                return Ok((rest, out));
            }
            continue;
        }
        let (rest, _) = sym("]")(i)?;
        return Ok((rest, out));
    }
}

fn field_name(id: &str) -> Option<FieldId> {
    Some(match id {
        "method" => FieldId::Method,
        "uri" => FieldId::Uri,
        "path" => FieldId::Path,
        "query" => FieldId::Query,
        "body" => FieldId::Body,
        "host" => FieldId::Host,
        "scheme" => FieldId::Scheme,
        "remote_addr" => FieldId::RemoteAddr,
        "version" => FieldId::Version,
        "content_type" => FieldId::ContentType,
        "user_agent" => FieldId::UserAgent,
        "content_length" => FieldId::ContentLength,
        "headers" => FieldId::Headers,
        _ => return None,
    })
}

fn detector_name(id: &str) -> Option<Detector> {
    Some(match id {
        "sqli" => Detector::Sqli,
        "xss" => Detector::Xss,
        "traversal" => Detector::Traversal,
        "ssrf" => Detector::Ssrf,
        "ldap" => Detector::Ldap,
        "nosql" => Detector::Nosql,
        "sensitive_file" => Detector::SensitiveFile,
        _ => return None,
    })
}

fn transform_name(id: &str) -> Option<TransformOp> {
    Some(match id {
        "url_decode" => TransformOp::PercentDecode,
        "url_decode2" => TransformOp::PercentDecodeTwice,
        "form_decode" => TransformOp::FormDecode,
        "param_values" => TransformOp::ParamValues,
        "lower" | "lowercase" => TransformOp::Lowercase,
        "html_decode" => TransformOp::HtmlEntityDecode,
        "remove_nulls" => TransformOp::RemoveNulls,
        "compress_ws" => TransformOp::CompressWhitespace,
        "remove_ws" => TransformOp::RemoveWhitespace,
        "strip_comments" => TransformOp::StripComments,
        "normalize_path" | "normalize_slashes" => TransformOp::NormalizeSlashes,
        "json_values" => TransformOp::JsonValues,
        "multipart_values" => TransformOp::MultipartValues,
        "json_unescape" => TransformOp::JsonUnescape,
        _ => return None,
    })
}

fn phase_name(id: &str) -> Option<Phase> {
    Some(match id {
        "uri" | "request_line" => Phase::Uri,
        "headers" => Phase::Headers,
        "body" => Phase::Body,
        _ => return None,
    })
}

fn severity_name(id: &str) -> Option<Severity> {
    Some(match id {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => return None,
    })
}
