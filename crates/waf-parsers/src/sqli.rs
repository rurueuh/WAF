use crate::Detection;

const MAX_TOKENS: usize = 512;
const KW_BUF: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tk {
    Num,
    Str,
    Word,
    Keyword,
    Logic,
    Union,
    DangerFn,
    Op,
    Cmp,
    Comment,
    VersionedComment,
    LParen,
    RParen,
    Comma,
    Semi,
    Var,
}

#[derive(Clone, Copy)]
struct Token {
    kind: Tk,
    start: u32,
    end: u32,
}

const EMPTY: Token = Token {
    kind: Tk::Word,
    start: 0,
    end: 0,
};

struct TokenStream {
    buf: [Token; MAX_TOKENS],
    len: usize,
    truncated: bool,
}

impl TokenStream {
    #[inline]
    fn push(&mut self, kind: Tk, start: usize, end: usize) {
        if self.len < MAX_TOKENS {
            self.buf[self.len] = Token {
                kind,
                start: start as u32,
                end: end as u32,
            };
            self.len += 1;
        } else {
            self.truncated = true;
        }
    }

    #[inline]
    fn kinds(&self) -> &[Token] {
        &self.buf[..self.len]
    }
}

pub fn detect(input: &[u8]) -> Detection {
    let mut best = Detection::NONE;
    for initial in [None, Some(b'\''), Some(b'"')] {
        for backslash_escapes in [true, false] {
            let ts = tokenize(input, initial, backslash_escapes);
            let d = score(input, &ts);
            if d.confidence > best.confidence {
                best = d;
            }
        }
    }
    best
}

fn tokenize(input: &[u8], initial: Option<u8>, backslash_escapes: bool) -> TokenStream {
    let mut ts = TokenStream {
        buf: [EMPTY; MAX_TOKENS],
        len: 0,
        truncated: false,
    };
    let n = input.len();
    let mut i = 0;
    if let Some(q) = initial {
        while i < n {
            if backslash_escapes && input[i] == b'\\' {
                i += 2;
                continue;
            }
            if input[i] == q {
                i += 1;
                break;
            }
            i += 1;
        }
        ts.push(Tk::Str, 0, i.min(n));
    }
    while i < n {
        let c = input[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C => {
                i += 1;
            }
            b'\'' | b'"' => {
                let start = i;
                let quote = c;
                i += 1;
                while i < n {
                    if backslash_escapes && input[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if input[i] == quote {
                        if i + 1 < n && input[i + 1] == quote {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                ts.push(Tk::Str, start, i);
            }
            b'`' => {
                let start = i;
                i += 1;
                while i < n && input[i] != b'`' {
                    i += 1;
                }
                i += 1;
                ts.push(Tk::Word, start, i.min(n));
            }
            b'0'..=b'9' => {
                let start = i;
                if c == b'0' && i + 1 < n && (input[i + 1] | 0x20) == b'x' {
                    i += 2;
                    while i < n && input[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < n && (input[i].is_ascii_digit() || input[i] == b'.') {
                        i += 1;
                    }
                    if i < n && (input[i] | 0x20) == b'e' {
                        i += 1;
                        if i < n && (input[i] == b'+' || input[i] == b'-') {
                            i += 1;
                        }
                        while i < n && input[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                }
                ts.push(Tk::Num, start, i);
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < n
                    && (input[i].is_ascii_alphanumeric() || input[i] == b'_' || input[i] == b'$')
                {
                    i += 1;
                }
                let word = &input[start..i];
                let followed_by_paren = {
                    let mut j = i;
                    while j < n && matches!(input[j], b' ' | b'\t' | b'\n' | b'\r') {
                        j += 1;
                    }
                    j < n && input[j] == b'('
                };
                ts.push(classify_word(word, followed_by_paren), start, i);
            }
            b'@' | b':' | b'$' | b'?' => {
                let start = i;
                i += 1;
                while i < n && (input[i] == b'@' || input[i] == b'$') {
                    i += 1;
                }
                while i < n && (input[i].is_ascii_alphanumeric() || input[i] == b'_') {
                    i += 1;
                }
                ts.push(Tk::Var, start, i);
            }
            b'-' if i + 1 < n && input[i + 1] == b'-' => {
                let start = i;
                while i < n && input[i] != b'\n' {
                    i += 1;
                }
                ts.push(Tk::Comment, start, i);
            }
            b'#' => {
                let start = i;
                while i < n && input[i] != b'\n' {
                    i += 1;
                }
                ts.push(Tk::Comment, start, i);
            }
            b'/' if i + 1 < n && input[i + 1] == b'*' => {
                let start = i;
                let versioned = i + 2 < n && input[i + 2] == b'!';
                i += 2;
                while i + 1 < n && !(input[i] == b'*' && input[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(n);
                let kind = if versioned {
                    Tk::VersionedComment
                } else {
                    Tk::Comment
                };
                ts.push(kind, start, i);
            }
            b'(' => {
                ts.push(Tk::LParen, i, i + 1);
                i += 1;
            }
            b')' => {
                ts.push(Tk::RParen, i, i + 1);
                i += 1;
            }
            b',' => {
                ts.push(Tk::Comma, i, i + 1);
                i += 1;
            }
            b';' => {
                ts.push(Tk::Semi, i, i + 1);
                i += 1;
            }
            b'=' | b'<' | b'>' | b'!' => {
                let start = i;
                i += 1;
                while i < n && matches!(input[i], b'=' | b'<' | b'>') {
                    i += 1;
                }
                ts.push(Tk::Cmp, start, i);
            }
            b'|' if i + 1 < n && input[i + 1] == b'|' => {
                ts.push(Tk::Logic, i, i + 2);
                i += 2;
            }
            b'&' if i + 1 < n && input[i + 1] == b'&' => {
                ts.push(Tk::Logic, i, i + 2);
                i += 2;
            }
            b'+' | b'*' | b'/' | b'%' | b'^' | b'~' | b'|' | b'&' | b'-' => {
                ts.push(Tk::Op, i, i + 1);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    ts
}

fn classify_word(word: &[u8], followed_by_paren: bool) -> Tk {
    if word.len() >= KW_BUF {
        return Tk::Word;
    }
    let mut buf = [0u8; KW_BUF];
    for (dst, &src) in buf.iter_mut().zip(word.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let lw = &buf[..word.len()];
    match lw {
        b"and" | b"or" | b"xor" => return Tk::Logic,
        b"union" => return Tk::Union,
        b"like" | b"rlike" | b"regexp" | b"sounds" | b"is" | b"in" | b"between" => return Tk::Cmp,
        _ => {}
    }
    if followed_by_paren && is_danger_fn(lw) {
        return Tk::DangerFn;
    }
    if is_keyword(lw) {
        return Tk::Keyword;
    }
    Tk::Word
}

fn is_keyword(w: &[u8]) -> bool {
    matches!(
        w,
        b"select"
            | b"from"
            | b"where"
            | b"insert"
            | b"into"
            | b"values"
            | b"update"
            | b"set"
            | b"delete"
            | b"drop"
            | b"table"
            | b"database"
            | b"schema"
            | b"create"
            | b"alter"
            | b"grant"
            | b"revoke"
            | b"exec"
            | b"execute"
            | b"declare"
            | b"cast"
            | b"convert"
            | b"having"
            | b"group"
            | b"order"
            | b"limit"
            | b"offset"
            | b"procedure"
            | b"outfile"
            | b"dumpfile"
            | b"join"
            | b"case"
            | b"when"
            | b"then"
            | b"else"
            | b"null"
            | b"true"
            | b"false"
            | b"information_schema"
            | b"sysobjects"
            | b"sysusers"
            | b"waitfor"
            | b"delay"
    )
}

fn is_danger_fn(w: &[u8]) -> bool {
    matches!(
        w,
        b"sleep"
            | b"benchmark"
            | b"pg_sleep"
            | b"updatexml"
            | b"extractvalue"
            | b"load_file"
            | b"make_set"
            | b"elt"
            | b"exp"
            | b"floor"
            | b"rand"
            | b"concat"
            | b"group_concat"
            | b"char"
            | b"unhex"
            | b"ord"
            | b"ascii"
            | b"substring"
            | b"version"
            | b"database"
            | b"current_user"
    )
}

fn score(input: &[u8], ts: &TokenStream) -> Detection {
    let toks = ts.kinds();
    if toks.is_empty() {
        return Detection::NONE;
    }
    let mut confidence: u32 = 0;
    let mut signature = "sqli/heuristic";

    let mut has_select = false;
    let mut has_from = false;
    let mut has_comment = false;
    let mut has_versioned = false;

    for (idx, t) in toks.iter().enumerate() {
        match t.kind {
            Tk::Union => {
                if let Some(next) = next_significant(toks, idx) {
                    if next.kind == Tk::Keyword && slice_eq_ic(input, &next, b"select") {
                        confidence += 75;
                        signature = "sqli/union-select";
                    } else {
                        confidence += 45;
                        signature = "sqli/union";
                    }
                } else {
                    confidence += 45;
                }
            }
            Tk::DangerFn => {
                confidence += 65;
                signature = "sqli/dangerous-function";
            }
            Tk::VersionedComment => {
                has_versioned = true;
            }
            Tk::Comment => {
                has_comment = true;
            }
            Tk::Keyword => {
                if slice_eq_ic(input, t, b"select") {
                    has_select = true;
                } else if slice_eq_ic(input, t, b"from") {
                    has_from = true;
                } else if slice_eq_ic(input, t, b"outfile") || slice_eq_ic(input, t, b"dumpfile") {
                    confidence += 70;
                    signature = "sqli/into-outfile";
                } else if slice_eq_ic(input, t, b"waitfor") || slice_eq_ic(input, t, b"delay") {
                    confidence += 55;
                    signature = "sqli/time-based";
                }
            }
            Tk::Semi => {
                if let Some(next) = next_significant(toks, idx) {
                    if next.kind == Tk::Keyword || next.kind == Tk::DangerFn {
                        confidence += 60;
                        signature = "sqli/stacked-query";
                    }
                }
            }
            Tk::Logic => {
                if let Some(taut) = tautology_after(toks, idx) {
                    confidence += taut;
                    if taut >= 45 {
                        signature = "sqli/tautology";
                    }
                }
            }
            _ => {}
        }
    }

    if has_select && has_from {
        confidence += 30;
    }
    if has_versioned {
        confidence += 50;
        signature = "sqli/versioned-comment";
    }
    if has_comment && trailing_comment(toks) {
        confidence += 35;
    }
    if has_tautology_comparison(input, toks) {
        confidence += 55;
        if signature == "sqli/heuristic" {
            signature = "sqli/tautology";
        }
    }
    if unbalanced_quote(input) && confidence > 0 {
        confidence += 15;
    }

    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn tautology_after(toks: &[Token], logic_idx: usize) -> Option<u32> {
    let a = next_index(toks, logic_idx)?;
    let ta = toks[a];
    if !is_operand(ta.kind) {
        return None;
    }
    let b = next_index(toks, a)?;
    let tb = toks[b];
    if tb.kind != Tk::Cmp {
        if is_operand(tb.kind) {
            return Some(20);
        }
        return Some(15);
    }
    let c = next_index(toks, b)?;
    if is_operand(toks[c].kind) {
        Some(55)
    } else {
        Some(25)
    }
}

#[inline]
fn is_operand(k: Tk) -> bool {
    matches!(k, Tk::Num | Tk::Str | Tk::Word | Tk::Var)
}

fn next_index(toks: &[Token], from: usize) -> Option<usize> {
    let mut j = from + 1;
    while j < toks.len() {
        if !matches!(toks[j].kind, Tk::Comment | Tk::VersionedComment) {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn prev_index(toks: &[Token], from: usize) -> Option<usize> {
    let mut j = from;
    while j > 0 {
        j -= 1;
        if !matches!(toks[j].kind, Tk::Comment | Tk::VersionedComment) {
            return Some(j);
        }
    }
    None
}

fn has_tautology_comparison(input: &[u8], toks: &[Token]) -> bool {
    for idx in 0..toks.len() {
        if toks[idx].kind != Tk::Cmp {
            continue;
        }
        let (Some(l), Some(r)) = (prev_index(toks, idx), next_index(toks, idx)) else {
            continue;
        };
        let lt = toks[l];
        let rt = toks[r];
        if !is_operand(lt.kind) || !is_operand(rt.kind) {
            continue;
        }
        let both_literals =
            matches!(lt.kind, Tk::Num | Tk::Str) && matches!(rt.kind, Tk::Num | Tk::Str);
        if both_literals || token_eq_ic(input, &lt, &rt) {
            return true;
        }
    }
    false
}

fn token_eq_ic(input: &[u8], a: &Token, b: &Token) -> bool {
    let sa = &input[a.start as usize..a.end as usize];
    let sb = &input[b.start as usize..b.end as usize];
    sa.eq_ignore_ascii_case(sb)
}

fn next_significant(toks: &[Token], from: usize) -> Option<Token> {
    next_index(toks, from).map(|i| toks[i])
}

fn trailing_comment(toks: &[Token]) -> bool {
    toks.last()
        .map(|t| matches!(t.kind, Tk::Comment | Tk::VersionedComment))
        .unwrap_or(false)
}

fn unbalanced_quote(input: &[u8]) -> bool {
    let mut single = 0u32;
    let mut double = 0u32;
    for &b in input {
        match b {
            b'\'' => single += 1,
            b'"' => double += 1,
            _ => {}
        }
    }
    single % 2 == 1 || double % 2 == 1
}

fn slice_eq_ic(input: &[u8], t: &Token, needle: &[u8]) -> bool {
    let s = &input[t.start as usize..t.end as usize];
    s.len() == needle.len()
        && s.iter()
            .zip(needle.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}
