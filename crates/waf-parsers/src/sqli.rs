use crate::Detection;
use memchr::memchr;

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

pub mod signals {
    pub const UNION: u16 = 1 << 0;
    pub const TAUTOLOGY: u16 = 1 << 1;
    pub const STACKED: u16 = 1 << 2;
    pub const FUNCTION: u16 = 1 << 3;
    pub const COMMENT: u16 = 1 << 4;
    pub const TIMING: u16 = 1 << 5;
    pub const OUTFILE: u16 = 1 << 6;
    pub const QUERY: u16 = 1 << 7;
    pub const ALL: u16 = 0xFFFF;
}

pub fn signal_mask(name: &[u8]) -> Option<u16> {
    Some(match name {
        b"union" => signals::UNION,
        b"tautology" => signals::TAUTOLOGY,
        b"stacked" => signals::STACKED,
        b"function" | b"func" => signals::FUNCTION,
        b"comment" => signals::COMMENT,
        b"timing" | b"time" => signals::TIMING,
        b"outfile" => signals::OUTFILE,
        b"query" | b"select" => signals::QUERY,
        b"all" => signals::ALL,
        _ => return None,
    })
}

pub fn detect(input: &[u8]) -> Detection {
    detect_masked(input, signals::ALL)
}

const WINDOW_OVERLAP: usize = 32;

pub fn detect_masked(input: &[u8], mask: u16) -> Detection {
    let mut best = Detection::NONE;
    let mut ts = TokenStream {
        buf: [EMPTY; MAX_TOKENS],
        len: 0,
        truncated: false,
    };
    let mut offset = 0;
    while offset < input.len() {
        let (d, resume) = detect_window(&mut ts, &input[offset..], mask);
        if d.confidence > best.confidence {
            best = d;
        }
        match resume {
            Some(r) if r > 0 => offset += r,
            _ => break,
        }
    }
    best
}

fn detect_window(ts: &mut TokenStream, input: &[u8], mask: u16) -> (Detection, Option<usize>) {
    let mut best = Detection::NONE;
    let mut resume: Option<usize> = None;
    let has_backslash = memchr(b'\\', input).is_some();
    for initial in [None, Some(b'\''), Some(b'"')] {
        if let Some(q) = initial {
            if memchr(q, input).is_none() {
                continue;
            }
        }
        for backslash_escapes in [true, false] {
            if !backslash_escapes && !has_backslash {
                continue;
            }
            tokenize_into(ts, input, initial, backslash_escapes);
            if ts.truncated {
                let at = ts.buf[MAX_TOKENS - WINDOW_OVERLAP].start as usize;
                resume = Some(resume.map_or(at, |r| r.min(at)));
            }
            let d = score(input, ts, initial.is_some(), mask);
            if d.confidence > best.confidence {
                best = d;
            }
        }
    }
    (best, resume)
}

#[cfg(test)]
pub(crate) fn detect_all_passes(input: &[u8]) -> Detection {
    let mut best = Detection::NONE;
    let mut ts = TokenStream {
        buf: [EMPTY; MAX_TOKENS],
        len: 0,
        truncated: false,
    };
    for initial in [None, Some(b'\''), Some(b'"')] {
        for backslash_escapes in [true, false] {
            tokenize_into(&mut ts, input, initial, backslash_escapes);
            let d = score(input, &ts, initial.is_some(), signals::ALL);
            if d.confidence > best.confidence {
                best = d;
            }
        }
    }
    best
}

fn tokenize_into(ts: &mut TokenStream, input: &[u8], initial: Option<u8>, backslash_escapes: bool) {
    ts.len = 0;
    ts.truncated = false;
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
    while i < n && !ts.truncated {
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
                i = i.min(n);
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
                let followed_by_paren = i < n && input[i] == b'(';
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
    is_hard_danger_fn(w) || is_soft_danger_fn(w)
}

fn is_hard_danger_fn(w: &[u8]) -> bool {
    matches!(
        w,
        b"sleep"
            | b"benchmark"
            | b"pg_sleep"
            | b"updatexml"
            | b"extractvalue"
            | b"load_file"
            | b"make_set"
            | b"group_concat"
            | b"unhex"
            | b"current_user"
            | b"gtid_subset"
            | b"json_keys"
            | b"json_arrayagg"
            | b"name_const"
            | b"uuid_to_bin"
    )
}

fn is_hard_timing_fn(w: &[u8]) -> bool {
    matches!(w, b"sleep" | b"benchmark" | b"pg_sleep")
}

fn is_soft_danger_fn(w: &[u8]) -> bool {
    matches!(
        w,
        b"elt"
            | b"exp"
            | b"floor"
            | b"rand"
            | b"concat"
            | b"char"
            | b"ord"
            | b"ascii"
            | b"substring"
            | b"version"
            | b"database"
    )
}

fn select_with_timing_call(input: &[u8], toks: &[Token]) -> bool {
    let mut has_select = false;
    let mut has_timing = false;
    for t in toks {
        match t.kind {
            Tk::Keyword if slice_eq_ic(input, t, b"select") => has_select = true,
            Tk::DangerFn if token_is_hard_timing_fn(input, t) => has_timing = true,
            _ => {}
        }
    }
    has_select && has_timing
}

fn token_is_hard_timing_fn(input: &[u8], t: &Token) -> bool {
    let s = &input[t.start as usize..t.end as usize];
    if s.len() >= KW_BUF {
        return false;
    }
    let mut buf = [0u8; KW_BUF];
    for (dst, &src) in buf.iter_mut().zip(s.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    is_hard_timing_fn(&buf[..s.len()])
}

fn token_is_hard_danger_fn(input: &[u8], t: &Token) -> bool {
    let s = &input[t.start as usize..t.end as usize];
    if s.len() >= KW_BUF {
        return false;
    }
    let mut buf = [0u8; KW_BUF];
    for (dst, &src) in buf.iter_mut().zip(s.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    is_hard_danger_fn(&buf[..s.len()])
}

fn score(input: &[u8], ts: &TokenStream, broke_out: bool, mask: u16) -> Detection {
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

    let stacked = stacked_query(input, toks);
    let structured = has_hard_sql_structure(input, toks, broke_out, stacked);

    for (idx, t) in toks.iter().enumerate() {
        match t.kind {
            Tk::Union if mask & signals::UNION != 0 => {
                if union_select_adjacent(input, toks, idx) {
                    confidence += 75;
                    signature = "sqli/union-select";
                } else if structured {
                    confidence += 45;
                    signature = "sqli/union";
                }
            }
            Tk::DangerFn if mask & signals::FUNCTION != 0 => {
                if structured || hard_danger_call(input, toks, idx) {
                    confidence += 65;
                    signature = "sqli/dangerous-function";
                }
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
                    if mask & signals::OUTFILE != 0 {
                        confidence += 70;
                        signature = "sqli/into-outfile";
                    }
                } else if slice_eq_ic(input, t, b"waitfor") && mask & signals::TIMING != 0 {
                    confidence += 55;
                    signature = "sqli/time-based";
                }
            }
            Tk::Logic if mask & signals::TAUTOLOGY != 0 => {
                if let Some(taut) = tautology_after(input, toks, idx, broke_out, structured) {
                    confidence += taut;
                    if taut >= 45 {
                        signature = "sqli/tautology";
                    }
                }
            }
            _ => {}
        }
    }

    if mask & signals::STACKED != 0 && stacked {
        confidence += 60;
        signature = "sqli/stacked-query";
    }
    if mask & signals::TAUTOLOGY != 0 {
        if let Some(taut) = head_tautology(input, toks, structured) {
            confidence += taut;
            signature = "sqli/tautology";
        }
    }
    if mask & signals::QUERY != 0
        && has_select
        && has_from
        && select_has_sql_projection(input, toks)
    {
        confidence += 30;
    }
    if mask & signals::COMMENT != 0 && has_versioned {
        confidence += 50;
        signature = "sqli/versioned-comment";
    }
    if mask & signals::TAUTOLOGY != 0
        && has_comment
        && line_comment_to_segment_end(input, toks)
        && structured
    {
        confidence += 35;
        signature = "sqli/comment-terminator";
    }
    if mask & signals::TAUTOLOGY != 0 && broke_out && breakout_into_comment(toks) {
        confidence += 55;
        signature = "sqli/comment-terminator";
    }
    if mask & signals::TAUTOLOGY != 0 && numeric_boolean_chain(input, toks) {
        confidence += 55;
        signature = "sqli/tautology";
    }
    if mask & signals::TAUTOLOGY != 0
        && broke_out
        && unbalanced_quote(input)
        && or_truthy_head(input, toks)
    {
        confidence += 55;
        signature = "sqli/tautology";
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

fn has_hard_sql_structure(input: &[u8], toks: &[Token], broke_out: bool, stacked: bool) -> bool {
    if stacked || breakout_is_structural(input, toks, broke_out) {
        return true;
    }
    if select_with_timing_call(input, toks) {
        return true;
    }
    for (idx, t) in toks.iter().enumerate() {
        match t.kind {
            Tk::VersionedComment => return true,
            Tk::Union => {
                if union_select_adjacent(input, toks, idx) {
                    return true;
                }
            }
            Tk::DangerFn => {
                if hard_danger_call(input, toks, idx) {
                    return true;
                }
            }
            Tk::Var => {
                if input[t.start as usize..t.end as usize].starts_with(b"@@") {
                    return true;
                }
            }
            Tk::Keyword
                if slice_eq_ic(input, t, b"information_schema")
                    || slice_eq_ic(input, t, b"sysobjects")
                    || slice_eq_ic(input, t, b"sysusers")
                    || slice_eq_ic(input, t, b"outfile")
                    || slice_eq_ic(input, t, b"dumpfile")
                    || slice_eq_ic(input, t, b"waitfor") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn breakout_is_structural(input: &[u8], toks: &[Token], broke_out: bool) -> bool {
    if !broke_out || !unbalanced_quote(input) || toks.is_empty() {
        return false;
    }
    if toks.len() < 2 {
        return false;
    }
    matches!(
        toks[1].kind,
        Tk::Logic | Tk::Semi | Tk::Cmp | Tk::Comment | Tk::VersionedComment | Tk::RParen
    )
}

fn union_select_adjacent(input: &[u8], toks: &[Token], union_idx: usize) -> bool {
    for (k, t) in toks.iter().enumerate().skip(union_idx + 1) {
        match t.kind {
            Tk::Comment | Tk::VersionedComment | Tk::LParen => continue,
            Tk::Word if slice_eq_ic(input, t, b"all") || slice_eq_ic(input, t, b"distinct") => {
                continue
            }
            Tk::Keyword if slice_eq_ic(input, t, b"select") => {
                return select_has_sql_projection(input, &toks[k..]);
            }
            _ => return false,
        }
    }
    false
}

fn hard_danger_call(input: &[u8], toks: &[Token], idx: usize) -> bool {
    if idx == 0 || !token_is_hard_danger_fn(input, &toks[idx]) {
        return false;
    }
    let prev = toks[idx - 1];
    match prev.kind {
        Tk::Logic | Tk::Op | Tk::Cmp => literal_operand_before(toks, idx - 1),
        Tk::Semi => true,
        Tk::Keyword => !slice_eq_ic(input, &prev, b"delay"),
        _ => false,
    }
}

fn literal_operand_before(toks: &[Token], mut j: usize) -> bool {
    while j > 0 {
        j -= 1;
        match toks[j].kind {
            Tk::LParen | Tk::RParen | Tk::Comment | Tk::VersionedComment => continue,
            Tk::Num | Tk::Str | Tk::Var => return true,
            _ => return false,
        }
    }
    false
}

fn is_statement_keyword(input: &[u8], t: &Token) -> bool {
    [
        b"select".as_slice(),
        b"insert",
        b"update",
        b"delete",
        b"drop",
        b"create",
        b"alter",
        b"exec",
        b"execute",
        b"declare",
        b"grant",
        b"revoke",
        b"waitfor",
    ]
    .iter()
    .any(|kw| slice_eq_ic(input, t, kw))
}

fn stacked_query(input: &[u8], toks: &[Token]) -> bool {
    for idx in 0..toks.len() {
        if toks[idx].kind != Tk::Semi {
            continue;
        }
        let Some(k) = next_index(toks, idx) else {
            continue;
        };
        let head = toks[k];
        if head.kind == Tk::DangerFn {
            if hard_danger_call(input, toks, k) {
                return true;
            }
            continue;
        }
        if head.kind != Tk::Keyword || !is_statement_keyword(input, &head) {
            continue;
        }
        if statement_is_sql_shaped(input, toks, k) {
            return true;
        }
    }
    false
}

fn statement_end(toks: &[Token], kw: usize) -> usize {
    match toks[kw..].iter().position(|t| t.kind == Tk::Semi) {
        Some(p) => kw + p,
        None => toks.len(),
    }
}

fn statement_is_sql_shaped(input: &[u8], toks: &[Token], kw: usize) -> bool {
    let toks = &toks[..statement_end(toks, kw)];
    let Some(j) = next_index(toks, kw) else {
        return false;
    };
    let next = toks[j];
    if next.kind == Tk::LParen {
        return false;
    }
    if slice_eq_ic(input, &toks[kw], b"select") {
        return select_has_sql_projection(input, &toks[kw..])
            || follows_with_keyword(input, toks, j, b"from");
    }
    if slice_eq_ic(input, &toks[kw], b"delete") {
        return next.kind == Tk::Keyword && slice_eq_ic(input, &next, b"from");
    }
    if slice_eq_ic(input, &toks[kw], b"insert") {
        return next.kind == Tk::Keyword && slice_eq_ic(input, &next, b"into");
    }
    if slice_eq_ic(input, &toks[kw], b"update") {
        return follows_with_keyword(input, toks, j, b"set");
    }
    if slice_eq_ic(input, &toks[kw], b"drop")
        || slice_eq_ic(input, &toks[kw], b"create")
        || slice_eq_ic(input, &toks[kw], b"alter")
    {
        return next.kind == Tk::Keyword
            && (slice_eq_ic(input, &next, b"table")
                || slice_eq_ic(input, &next, b"database")
                || slice_eq_ic(input, &next, b"schema")
                || slice_eq_ic(input, &next, b"procedure"));
    }
    if slice_eq_ic(input, &toks[kw], b"declare") {
        return next.kind == Tk::Var;
    }
    matches!(next.kind, Tk::Word | Tk::Var | Tk::Str | Tk::Keyword)
}

fn follows_with_keyword(input: &[u8], toks: &[Token], from: usize, kw: &[u8]) -> bool {
    toks[from..]
        .iter()
        .any(|t| t.kind == Tk::Keyword && slice_eq_ic(input, t, kw))
}

fn select_has_sql_projection(input: &[u8], toks: &[Token]) -> bool {
    let Some(sel) = toks
        .iter()
        .position(|t| t.kind == Tk::Keyword && slice_eq_ic(input, t, b"select"))
    else {
        return false;
    };
    let mut idx = sel + 1;
    let first = loop {
        match toks.get(idx) {
            None => return false,
            Some(t) => match t.kind {
                Tk::Comment | Tk::VersionedComment => idx += 1,
                Tk::Word if slice_eq_ic(input, t, b"all") || slice_eq_ic(input, t, b"distinct") => {
                    idx += 1
                }
                _ => break *t,
            },
        }
    };
    match first.kind {
        Tk::Num | Tk::Str | Tk::Var | Tk::DangerFn | Tk::LParen => return true,
        Tk::Op if input[first.start as usize..first.end as usize] == *b"*" => return true,
        _ => {}
    }
    let column_head = matches!(first.kind, Tk::Word | Tk::Keyword | Tk::Union);
    for t in &toks[idx + 1..] {
        match t.kind {
            Tk::Comment | Tk::VersionedComment | Tk::LParen | Tk::RParen => {}
            Tk::Comma => return true,
            Tk::Keyword if slice_eq_ic(input, t, b"from") => return column_head,
            _ => return false,
        }
    }
    false
}

fn head_tautology(input: &[u8], toks: &[Token], structured: bool) -> Option<u32> {
    let a = toks
        .iter()
        .position(|t| !matches!(t.kind, Tk::Comment | Tk::VersionedComment | Tk::LParen))?;
    let ta = toks[a];
    if !is_operand(ta.kind) {
        return None;
    }
    let b = next_meaningful(toks, a)?;
    let tb = toks[b];
    if tb.kind != Tk::Cmp || !is_equality_cmp(input, &tb) {
        return None;
    }
    let c = next_meaningful(toks, b)?;
    let tc = toks[c];
    if !is_operand(tc.kind) || !operands_always_equal(input, &ta, &tc) {
        return None;
    }
    if next_meaningful(toks, c).is_some() {
        return None;
    }
    if !structured
        && !(matches!(ta.kind, Tk::Num | Tk::Str) && matches!(tc.kind, Tk::Num | Tk::Str))
    {
        return None;
    }
    Some(55)
}

fn tautology_after(
    input: &[u8],
    toks: &[Token],
    logic_idx: usize,
    broke_out: bool,
    structured: bool,
) -> Option<u32> {
    let a = next_meaningful(toks, logic_idx)?;
    let ta = toks[a];
    if !is_operand(ta.kind) {
        return None;
    }
    let Some(b) = next_meaningful(toks, a) else {
        if let Some(s) = breakout_operand_score(input, &ta, broke_out) {
            return Some(s);
        }
        return truthy_operand_score(input, &ta, structured);
    };
    let tb = toks[b];
    if tb.kind != Tk::Cmp {
        if let Some(s) = breakout_operand_score(input, &ta, broke_out) {
            return Some(s);
        }
        return structured.then_some(20);
    }
    let c = next_meaningful(toks, b)?;
    let tc = toks[c];
    if !is_operand(tc.kind) {
        return structured.then_some(25);
    }
    if is_equality_cmp(input, &tb) && operands_always_equal(input, &ta, &tc) {
        if structured || next_meaningful(toks, c).is_none() {
            Some(55)
        } else {
            Some(25)
        }
    } else {
        structured.then_some(20)
    }
}

fn truthy_operand_score(input: &[u8], ta: &Token, structured: bool) -> Option<u32> {
    if !structured
        || ta.kind != Tk::Num
        || !num_is_truthy(&input[ta.start as usize..ta.end as usize])
    {
        return None;
    }
    Some(55)
}

fn breakout_operand_score(input: &[u8], ta: &Token, broke_out: bool) -> Option<u32> {
    if broke_out && ta.kind == Tk::Str && is_open_string(input, ta) {
        return Some(55);
    }
    None
}

fn breakout_into_comment(toks: &[Token]) -> bool {
    toks.len() >= 2
        && toks[0].kind == Tk::Str
        && matches!(toks[1].kind, Tk::Comment | Tk::VersionedComment)
}

fn numeric_boolean_chain(input: &[u8], toks: &[Token]) -> bool {
    let mut logic = 0usize;
    let mut nums = 0usize;
    let mut truthy = false;
    let mut expect_operand = true;
    for t in toks {
        match t.kind {
            Tk::LParen | Tk::RParen | Tk::Comment | Tk::VersionedComment => {}
            Tk::Num if expect_operand => {
                nums += 1;
                if num_is_truthy(&input[t.start as usize..t.end as usize]) {
                    truthy = true;
                }
                expect_operand = false;
            }
            Tk::Logic if !expect_operand => {
                logic += 1;
                expect_operand = true;
            }
            _ => return false,
        }
    }
    !expect_operand && logic >= 2 && nums >= 3 && truthy
}

fn or_truthy_head(input: &[u8], toks: &[Token]) -> bool {
    toks.len() >= 3
        && toks[0].kind == Tk::Str
        && toks[1].kind == Tk::Logic
        && toks[2].kind == Tk::Num
        && num_is_truthy(&input[toks[2].start as usize..toks[2].end as usize])
}

fn num_is_truthy(s: &[u8]) -> bool {
    s.iter().any(|&b| b.is_ascii_hexdigit() && b != b'0')
}

fn is_open_string(input: &[u8], t: &Token) -> bool {
    let s = &input[t.start as usize..t.end as usize];
    let (Some(&first), Some(&last)) = (s.first(), s.last()) else {
        return false;
    };
    if first != b'\'' && first != b'"' {
        return false;
    }
    s.len() == 1 || last != first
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

fn next_meaningful(toks: &[Token], from: usize) -> Option<usize> {
    let mut j = from + 1;
    while j < toks.len() {
        if !matches!(
            toks[j].kind,
            Tk::Comment | Tk::VersionedComment | Tk::LParen | Tk::RParen
        ) {
            return Some(j);
        }
        j += 1;
    }
    None
}

fn is_equality_cmp(input: &[u8], t: &Token) -> bool {
    matches!(
        &input[t.start as usize..t.end as usize],
        b"=" | b"==" | b"<>" | b"!=" | b"<=>"
    )
}

fn operands_always_equal(input: &[u8], a: &Token, c: &Token) -> bool {
    literal_body(input, a).eq_ignore_ascii_case(literal_body(input, c))
}

fn literal_body<'a>(input: &'a [u8], t: &Token) -> &'a [u8] {
    let s = &input[t.start as usize..t.end as usize];
    if t.kind != Tk::Str {
        return s;
    }
    let s = s
        .strip_prefix(b"'")
        .or_else(|| s.strip_prefix(b"\""))
        .unwrap_or(s);
    s.strip_suffix(b"'")
        .or_else(|| s.strip_suffix(b"\""))
        .unwrap_or(s)
}

fn line_comment_to_segment_end(input: &[u8], toks: &[Token]) -> bool {
    toks.iter().any(|t| {
        t.kind == Tk::Comment
            && matches!(input.get(t.start as usize), Some(b'-') | Some(b'#'))
            && (t.end as usize == input.len() || input[t.end as usize] == b'\n')
    })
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
