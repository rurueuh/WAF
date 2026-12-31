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

const MASKS_AT_ONCE: usize = 8;
const WINDOW_OVERLAP: usize = 32;
const VERSION_DIGITS_MIN: usize = 5;
const VERSION_DIGITS_MAX: usize = 6;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dialect {
    Generic,
    MySql,
    MySqlOpaque,
    Postgres,
}

const DIALECTS: [Dialect; 4] = [
    Dialect::Generic,
    Dialect::MySql,
    Dialect::MySqlOpaque,
    Dialect::Postgres,
];

const INITIALS: [Option<u8>; 3] = [None, Some(b'\''), Some(b'"')];

impl Dialect {
    #[inline]
    fn strict_dash(self) -> bool {
        matches!(self, Dialect::MySql | Dialect::MySqlOpaque)
    }

    #[inline]
    fn hash_operator(self) -> bool {
        self == Dialect::Postgres
    }

    #[inline]
    fn versioned_body(self) -> bool {
        self == Dialect::MySql
    }
}

#[derive(Clone, Copy)]
struct Mode {
    dialect: Dialect,
    initial: Option<u8>,
    backslash_escapes: bool,
}

#[derive(Clone, Copy, Default)]
struct Facts {
    backslash: bool,
    single: bool,
    double: bool,
    unbalanced: bool,
    bare_dash: bool,
    hash: bool,
    versioned: bool,
}

impl Facts {
    fn scan(input: &[u8]) -> Facts {
        let mut f = Facts::default();
        let mut single = 0usize;
        let mut double = 0usize;
        for (i, &b) in input.iter().enumerate() {
            match b {
                b'\\' => f.backslash = true,
                b'\'' => single += 1,
                b'"' => double += 1,
                b'#' => f.hash = true,
                b'-' if !f.bare_dash => {
                    let rest = &input[i + 1..];
                    f.bare_dash =
                        rest.first() == Some(&b'-') && rest.get(1).is_some_and(|&c| !ends_dash(c));
                }
                b'/' if !f.versioned => f.versioned = versioned_opener(&input[i..]) > 0,
                _ => {}
            }
        }
        f.single = single > 0;
        f.double = double > 0;
        f.unbalanced = single % 2 == 1 || double % 2 == 1;
        f
    }

    #[inline]
    fn wants_dialect(&self, dialect: Dialect) -> bool {
        match dialect {
            Dialect::Generic => true,
            Dialect::MySql => self.bare_dash || self.versioned,
            Dialect::MySqlOpaque => self.bare_dash && self.versioned,
            Dialect::Postgres => self.hash,
        }
    }

    #[inline]
    fn wants_initial(&self, initial: Option<u8>) -> bool {
        match initial {
            None => true,
            Some(b'\'') => self.single,
            Some(_) => self.double,
        }
    }
}

#[inline]
fn ends_dash(b: u8) -> bool {
    b <= b' ' || b == 0x7F
}

#[inline]
fn versioned_opener(s: &[u8]) -> usize {
    if s.starts_with(b"/*!") {
        3
    } else if s.starts_with(b"/*M!") {
        4
    } else {
        0
    }
}

pub fn detect_masked(input: &[u8], mask: u16) -> Detection {
    let mut best = [Detection::NONE];
    detect_into(input, &[mask], &mut best);
    best[0]
}

pub fn detect_masks(input: &[u8], masks: &[u16], confidences: &mut [u8]) {
    for (masks, confidences) in masks
        .chunks(MASKS_AT_ONCE)
        .zip(confidences.chunks_mut(MASKS_AT_ONCE))
    {
        let mut best = [Detection::NONE; MASKS_AT_ONCE];
        detect_into(input, masks, &mut best[..masks.len()]);
        for (confidence, found) in confidences.iter_mut().zip(&best) {
            *confidence = found.confidence.max(*confidence);
        }
    }
}

fn detect_into(input: &[u8], masks: &[u16], best: &mut [Detection]) {
    let facts = Facts::scan(input);
    let mut ts = TokenStream {
        buf: [EMPTY; MAX_TOKENS],
        len: 0,
        truncated: false,
    };
    for dialect in DIALECTS {
        if !facts.wants_dialect(dialect) {
            continue;
        }
        for initial in INITIALS {
            if !facts.wants_initial(initial) {
                continue;
            }
            for backslash_escapes in [true, false] {
                if !backslash_escapes && !facts.backslash {
                    continue;
                }
                let mode = Mode {
                    dialect,
                    initial,
                    backslash_escapes,
                };
                detect_chain(&mut ts, input, mode, facts.unbalanced, masks, best);
                if best.iter().all(|b| b.confidence == 100) {
                    return;
                }
            }
        }
    }
}

fn detect_chain(
    ts: &mut TokenStream,
    input: &[u8],
    mode: Mode,
    unbalanced: bool,
    masks: &[u16],
    best: &mut [Detection],
) {
    let mut offset = 0;
    loop {
        let lead = if offset == 0 { mode.initial } else { None };
        tokenize_into(ts, input, offset, lead, mode);
        let truncated = ts.truncated;
        let resume = ts.buf[MAX_TOKENS - WINDOW_OVERLAP].start as usize;
        let end = if truncated {
            ts.buf[MAX_TOKENS - 1].end as usize
        } else {
            input.len()
        };
        score_masks(input, ts, lead.is_some(), unbalanced, masks, best);
        if offset > 0 && mode.initial.is_none() {
            let window = &input[..end];
            for quote in *b"'\"" {
                if memchr(quote, &window[offset..]).is_none() {
                    continue;
                }
                tokenize_into(ts, window, offset, Some(quote), mode);
                score_masks(window, ts, true, unbalanced, masks, best);
            }
        }
        if !truncated {
            break;
        }
        if resume <= offset {
            break;
        }
        offset = resume;
    }
}

fn score_masks(
    input: &[u8],
    ts: &TokenStream,
    broke_out: bool,
    unbalanced: bool,
    masks: &[u16],
    best: &mut [Detection],
) {
    let shape = Shape::of(input, ts.kinds(), broke_out && unbalanced);
    for (&mask, best) in masks.iter().zip(best) {
        let found = score(input, ts, broke_out, unbalanced, mask, shape);
        if found.confidence > best.confidence {
            *best = found;
        }
    }
}

#[cfg(test)]
pub(crate) fn detect_all_passes(input: &[u8]) -> Detection {
    let unbalanced = Facts::scan(input).unbalanced;
    let mut best = [Detection::NONE];
    let mut ts = TokenStream {
        buf: [EMPTY; MAX_TOKENS],
        len: 0,
        truncated: false,
    };
    for dialect in DIALECTS {
        for initial in INITIALS {
            for backslash_escapes in [true, false] {
                let mode = Mode {
                    dialect,
                    initial,
                    backslash_escapes,
                };
                tokenize_into(&mut ts, input, 0, initial, mode);
                score_masks(
                    input,
                    &ts,
                    initial.is_some(),
                    unbalanced,
                    &[signals::ALL],
                    &mut best,
                );
            }
        }
    }
    best[0]
}

fn tokenize_into(ts: &mut TokenStream, input: &[u8], from: usize, lead: Option<u8>, mode: Mode) {
    ts.len = 0;
    ts.truncated = false;
    let backslash_escapes = mode.backslash_escapes;
    let strict_dash = mode.dialect.strict_dash();
    let hash_operator = mode.dialect.hash_operator();
    let versioned_body = mode.dialect.versioned_body();
    let mut in_versioned = false;
    let n = input.len();
    let mut i = from;
    if let Some(q) = lead {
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
        ts.push(Tk::Str, from, i.min(n));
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
                if ordinal_suffix(&input[start..i], &input[i..]) {
                    i += 2;
                    ts.push(Tk::Word, start, i);
                } else {
                    ts.push(Tk::Num, start, i);
                }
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
            b'-' if i + 1 < n
                && input[i + 1] == b'-'
                && (!strict_dash || i + 2 >= n || ends_dash(input[i + 2])) =>
            {
                let start = i;
                while i < n && input[i] != b'\n' {
                    i += 1;
                }
                ts.push(Tk::Comment, start, i);
            }
            b'#' if !hash_operator => {
                let start = i;
                while i < n && input[i] != b'\n' {
                    i += 1;
                }
                ts.push(Tk::Comment, start, i);
            }
            b'/' if i + 1 < n && input[i + 1] == b'*' => {
                let start = i;
                let opener = versioned_opener(&input[i..]);
                if opener > 0 && versioned_body {
                    i += opener;
                    let digits = input[i..]
                        .iter()
                        .take(VERSION_DIGITS_MAX)
                        .take_while(|b| b.is_ascii_digit())
                        .count();
                    if digits >= VERSION_DIGITS_MIN {
                        i += digits;
                    }
                    in_versioned = true;
                    ts.push(Tk::Comment, start, i);
                } else {
                    i += 2;
                    while i + 1 < n && !(input[i] == b'*' && input[i + 1] == b'/') {
                        i += 1;
                    }
                    i = (i + 2).min(n);
                    let kind = if opener > 0 {
                        Tk::VersionedComment
                    } else {
                        Tk::Comment
                    };
                    ts.push(kind, start, i);
                }
            }
            b'*' if in_versioned && i + 1 < n && input[i + 1] == b'/' => {
                in_versioned = false;
                i += 2;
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
            b'+' | b'*' | b'/' | b'%' | b'^' | b'~' | b'|' | b'&' | b'-' | b'#' => {
                ts.push(Tk::Op, i, i + 1);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
}

fn ordinal_suffix(number: &[u8], rest: &[u8]) -> bool {
    number.iter().all(u8::is_ascii_digit)
        && rest.len() >= 2
        && [b"st", b"nd", b"rd", b"th"]
            .iter()
            .any(|suffix| rest[..2].eq_ignore_ascii_case(*suffix))
        && !rest
            .get(2)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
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
            | b"json_depth"
            | b"json_extract"
            | b"json_length"
            | b"json_storage_size"
            | b"json_value"
            | b"json_arrayagg"
            | b"name_const"
            | b"uuid_to_bin"
            | b"randomblob"
    )
}

fn is_hard_timing_fn(w: &[u8]) -> bool {
    matches!(w, b"sleep" | b"benchmark" | b"pg_sleep" | b"randomblob")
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

fn timing_injection(input: &[u8], toks: &[Token]) -> bool {
    let mut order_by = false;
    let mut prev: Option<usize> = None;
    let mut meaningful = 0usize;
    for (i, t) in toks.iter().enumerate() {
        if matches!(
            t.kind,
            Tk::Comment | Tk::VersionedComment | Tk::LParen | Tk::RParen
        ) {
            continue;
        }
        if t.kind == Tk::DangerFn && token_is_hard_timing_fn(input, t) {
            let leading = match prev {
                None => call_is_cut_off(input, toks, i),
                Some(p) => {
                    meaningful == 1 && toks[p].kind == Tk::Logic && call_ends_condition(toks, i)
                }
            };
            if order_by || leading {
                return true;
            }
        }
        if t.kind == Tk::Word && slice_eq_ic(input, t, b"by") {
            order_by |= prev.is_some_and(|p| slice_eq_ic(input, &toks[p], b"order"));
        }
        prev = Some(i);
        meaningful += 1;
    }
    false
}

fn call_end(toks: &[Token], idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, t) in toks.iter().enumerate().skip(idx + 1) {
        match t.kind {
            Tk::LParen => depth += 1,
            Tk::RParen if depth <= 1 => return Some(i + 1),
            Tk::RParen => depth -= 1,
            _ if depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn call_ends_condition(toks: &[Token], idx: usize) -> bool {
    call_end(toks, idx).is_some_and(|end| {
        toks.get(end).is_none_or(|t| {
            matches!(
                t.kind,
                Tk::Comment | Tk::VersionedComment | Tk::Logic | Tk::Semi | Tk::RParen
            )
        })
    })
}

fn call_is_cut_off(input: &[u8], toks: &[Token], idx: usize) -> bool {
    let Some(end) = call_end(toks, idx) else {
        return false;
    };
    match &toks[end..] {
        [c] if c.kind == Tk::Comment => !input[c.start as usize..c.end as usize]
            .iter()
            .any(u8::is_ascii_alphanumeric),
        [.., s] if s.kind == Tk::Str => is_open_string(input, s) && s.end - s.start == 1,
        _ => false,
    }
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

#[derive(Clone, Copy)]
struct Shape {
    stacked: bool,
    structured: bool,
}

impl Shape {
    fn of(input: &[u8], toks: &[Token], open_breakout: bool) -> Self {
        let stacked = stacked_query(input, toks);
        Self {
            stacked,
            structured: has_hard_sql_structure(input, toks, open_breakout, stacked),
        }
    }
}

fn score(
    input: &[u8],
    ts: &TokenStream,
    broke_out: bool,
    unbalanced: bool,
    mask: u16,
    Shape {
        stacked,
        structured,
    }: Shape,
) -> Detection {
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
    if mask & signals::TAUTOLOGY != 0 && broke_out && breakout_into_comment(input, toks) {
        confidence += 55;
        signature = "sqli/comment-terminator";
    }
    if mask & signals::TIMING != 0 && timing_injection(input, toks) {
        confidence += 55;
        signature = "sqli/time-based";
    }
    if mask & signals::TAUTOLOGY != 0 && numeric_boolean_chain(input, toks) {
        confidence += 55;
        signature = "sqli/tautology";
    }
    if mask & signals::TAUTOLOGY != 0 && broke_out && unbalanced && or_truthy_head(input, toks) {
        confidence += 55;
        signature = "sqli/tautology";
    }
    if mask & signals::TAUTOLOGY != 0 {
        let breakout = broke_out && unbalanced;
        if let Some(weight) = condition_probe(input, toks, breakout) {
            confidence += weight;
            signature = "sqli/condition";
        }
    }
    if mask & signals::FUNCTION != 0 && calls_database_package(input, toks) {
        confidence += 65;
        signature = "sqli/database-package";
    }
    if unbalanced && confidence > 0 {
        confidence += 15;
    }

    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn condition_probe(input: &[u8], toks: &[Token], breakout: bool) -> Option<u32> {
    let mut best = None;
    for (idx, t) in toks.iter().enumerate() {
        let weight = match t.kind {
            Tk::LParen if subquery_as_operand(input, toks, idx) => 60,
            Tk::Keyword if filters_on_literals(input, toks, idx) => 55,
            Tk::Keyword if breakout && idx == 1 && orders_by_number(input, toks, idx) => 45,
            Tk::Logic
                if breakout
                    && idx <= 4
                    && only_literals(&toks[..idx])
                    && compares_numbers(toks, idx) =>
            {
                45
            }
            Tk::Logic if probes_function(input, toks, idx) => 55,
            _ => continue,
        };
        best = best.max(Some(weight));
    }
    best
}

fn subquery_as_operand(input: &[u8], toks: &[Token], open: usize) -> bool {
    let Some(sel) = next_index(toks, open) else {
        return false;
    };
    if toks[sel].kind != Tk::Keyword || !slice_eq_ic(input, &toks[sel], b"select") {
        return false;
    }
    let Some(first) = next_index(toks, sel) else {
        return false;
    };
    let Some(operator) = toks[..open]
        .iter()
        .rposition(|t| !matches!(t.kind, Tk::LParen | Tk::Comment | Tk::VersionedComment))
        .filter(|&at| matches!(toks[at].kind, Tk::Op | Tk::Cmp | Tk::Logic))
    else {
        return false;
    };
    match toks[first].kind {
        Tk::Var | Tk::DangerFn => true,
        Tk::Num | Tk::Str | Tk::LParen => {
            selects_literals(toks, first, literal_operand_before(toks, operator))
        }
        Tk::Op => {
            slice_eq_ic(input, &toks[first], b"*")
                && next_index(toks, first).is_some_and(|t| toks[t].kind == Tk::Keyword)
        }
        Tk::Keyword => {
            slice_eq_ic(input, &toks[first], b"case")
                && next_index(toks, first)
                    .is_some_and(|t| toks[t].kind != Tk::Word || word_is(input, &toks[t], b"when"))
        }
        Tk::Word => calls_with_arguments(input, &toks[first]),
        _ => false,
    }
}

fn selects_literals(toks: &[Token], first: usize, compared: bool) -> bool {
    let mut depth = 1usize;
    for (at, t) in toks.iter().enumerate().skip(first) {
        match t.kind {
            Tk::Num | Tk::Str | Tk::Comma | Tk::Op | Tk::Comment | Tk::VersionedComment => {}
            Tk::LParen => depth += 1,
            Tk::RParen => {
                depth -= 1;
                if depth == 0 {
                    return compared
                        || next_index(toks, at).is_some_and(|n| toks[n].kind == Tk::Cmp);
                }
            }
            Tk::Keyword | Tk::Cmp | Tk::Var | Tk::DangerFn => return true,
            _ => return false,
        }
    }
    compared
}

fn word_is(input: &[u8], t: &Token, word: &[u8]) -> bool {
    input[t.start as usize..t.end as usize].eq_ignore_ascii_case(word)
}

fn only_literals(toks: &[Token]) -> bool {
    toks.iter().all(|t| {
        matches!(
            t.kind,
            Tk::Str | Tk::Num | Tk::LParen | Tk::RParen | Tk::Comment | Tk::VersionedComment
        )
    })
}

fn filters_on_literals(input: &[u8], toks: &[Token], idx: usize) -> bool {
    if !slice_eq_ic(input, &toks[idx], b"where") || !compares_equal(input, toks, idx) {
        return false;
    }
    let after = after_comparison(toks, idx)
        .and_then(|end| toks.get(end))
        .map(|t| t.kind);
    let operand_before = idx > 0 && matches!(toks[idx - 1].kind, Tk::Num | Tk::Str | Tk::RParen)
        || idx > 1 && slice_eq_ic(input, &toks[idx - 2], b"select");
    match after {
        Some(Tk::Word) => false,
        Some(Tk::Keyword | Tk::Comment | Tk::VersionedComment | Tk::RParen) => true,
        _ => operand_before,
    }
}

fn calls_with_arguments(input: &[u8], name: &Token) -> bool {
    let rest = &input[name.end as usize..];
    rest.first() == Some(&b'(') && !rest[1..].starts_with(b"s)") && !rest[1..].starts_with(b"es)")
}

fn literal_comparison(toks: &[Token], idx: usize) -> Option<(&Token, &Token, &Token)> {
    let a = next_meaningful(toks, idx)?;
    let b = next_meaningful(toks, a)?;
    let c = next_meaningful(toks, b)?;
    let literal = |t: &Token| matches!(t.kind, Tk::Num | Tk::Str);
    (literal(&toks[a]) && toks[b].kind == Tk::Cmp && literal(&toks[c]))
        .then_some((&toks[a], &toks[b], &toks[c]))
}

fn compares_equal(input: &[u8], toks: &[Token], idx: usize) -> bool {
    literal_comparison(toks, idx).is_some_and(|(a, cmp, c)| {
        is_equality_cmp(input, cmp) && operands_always_equal(input, a, c)
    })
}

fn compares_numbers(toks: &[Token], idx: usize) -> bool {
    literal_comparison(toks, idx).is_some_and(|(a, _, c)| a.kind == Tk::Num && c.kind == Tk::Num)
}

fn orders_by_number(input: &[u8], toks: &[Token], idx: usize) -> bool {
    let (Some(by), Some(number)) = (toks.get(idx + 1), toks.get(idx + 2)) else {
        return false;
    };
    slice_eq_ic(input, &toks[idx], b"order")
        && slice_eq_ic(input, by, b"by")
        && number.kind == Tk::Num
        && toks
            .get(idx + 3)
            .is_none_or(|t| matches!(t.kind, Tk::Comment | Tk::VersionedComment))
}

fn probes_function(input: &[u8], toks: &[Token], idx: usize) -> bool {
    let Some(call) = next_meaningful(toks, idx) else {
        return false;
    };
    toks[call].kind == Tk::DangerFn
        && literal_operand_before(toks, idx)
        && calls_with_arguments(input, &toks[call])
        && call_end(toks, call)
            .and_then(|end| toks.get(end))
            .is_some_and(|t| t.kind == Tk::Cmp)
}

fn calls_database_package(input: &[u8], toks: &[Token]) -> bool {
    toks.iter().any(|t| {
        if t.kind != Tk::Word {
            return false;
        }
        let name = &input[t.start as usize..t.end as usize];
        let member = input.get(t.end as usize) == Some(&b'.');
        let package = [b"dbms_".as_slice(), b"utl_", b"ctxsys"]
            .iter()
            .any(|p| name.len() >= p.len() && name[..p.len()].eq_ignore_ascii_case(p));
        (member && package)
            || [b"xp_cmdshell".as_slice(), b"xp_dirtree", b"xp_regread"]
                .iter()
                .any(|p| name.eq_ignore_ascii_case(p))
    })
}

fn opens_stacked_condition(input: &[u8], toks: &[Token], idx: usize) -> bool {
    slice_eq_ic(input, &toks[idx], b"if")
        && toks.get(idx + 1).is_some_and(|t| t.kind == Tk::LParen)
        && compares_numbers(toks, idx)
        && after_comparison(toks, idx).is_some_and(|end| {
            toks[end..]
                .iter()
                .find(|t| !matches!(t.kind, Tk::RParen | Tk::Comma))
                .is_some_and(|t| is_statement_keyword(input, t))
        })
}

fn after_comparison(toks: &[Token], idx: usize) -> Option<usize> {
    let left = next_meaningful(toks, idx)?;
    let operator = next_meaningful(toks, left)?;
    Some(next_meaningful(toks, operator)? + 1)
}

fn has_hard_sql_structure(
    input: &[u8],
    toks: &[Token],
    open_breakout: bool,
    stacked: bool,
) -> bool {
    if stacked || breakout_is_structural(input, toks, open_breakout) {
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

fn breakout_is_structural(input: &[u8], toks: &[Token], open_breakout: bool) -> bool {
    if !open_breakout || toks.len() < 2 || dash_after_plural(input, toks) {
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
                return select_has_sql_projection(input, &toks[k..])
                    || next_index(toks, k).is_some_and(|j| {
                        toks[j].kind == Tk::Word && calls_with_arguments(input, &toks[j])
                    });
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
    let Some(p) = prev_meaningful(toks, idx) else {
        return false;
    };
    let prev = toks[p];
    match prev.kind {
        Tk::Logic | Tk::Op | Tk::Cmp => literal_operand_before(toks, p),
        Tk::Semi => true,
        Tk::Keyword => !slice_eq_ic(input, &prev, b"delay"),
        _ => false,
    }
}

fn literal_operand_before(toks: &[Token], mut j: usize) -> bool {
    while j > 0 {
        j -= 1;
        match toks[j].kind {
            Tk::LParen | Tk::RParen | Tk::Comment | Tk::VersionedComment | Tk::Op => continue,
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
        if head.kind == Tk::Word && opens_stacked_condition(input, toks, k) {
            return true;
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
        Tk::Keyword if is_literal_keyword(input, &first) => {
            return toks
                .get(idx + 1)
                .is_none_or(|t| !matches!(t.kind, Tk::Word | Tk::Keyword | Tk::Logic))
                || follows_with_keyword(input, toks, idx, b"from");
        }
        Tk::Word if is_empty_call(toks, idx) => return true,
        _ => {}
    }
    let column_head = matches!(first.kind, Tk::Word | Tk::Keyword | Tk::Union);
    let concatenated = toks
        .get(idx + 1)
        .is_some_and(|t| &input[t.start as usize..t.end as usize] == b"||");
    if first.kind == Tk::Word && concatenated {
        return follows_with_keyword(input, toks, idx, b"from");
    }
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
    if wildcard_match_all(input, &tb, &tc)
        && (broke_out || structured || literal_operand_before(toks, logic_idx))
    {
        return Some(55);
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

fn wildcard_match_all(input: &[u8], cmp: &Token, rhs: &Token) -> bool {
    if rhs.kind != Tk::Str {
        return false;
    }
    let body = literal_body(input, rhs);
    if slice_eq_ic(input, cmp, b"like") {
        return !body.is_empty() && body.iter().all(|b| matches!(b, b'%' | b'_'));
    }
    (slice_eq_ic(input, cmp, b"rlike") || slice_eq_ic(input, cmp, b"regexp"))
        && matches!(body, b"." | b".*" | b"^" | b"$" | b"^.*" | b".*$" | b"^.*$")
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

fn breakout_into_comment(input: &[u8], toks: &[Token]) -> bool {
    toks.len() >= 2
        && toks[0].kind == Tk::Str
        && matches!(toks[1].kind, Tk::Comment | Tk::VersionedComment)
        && !dash_after_plural(input, toks)
}

fn dash_after_plural(input: &[u8], toks: &[Token]) -> bool {
    let quote = (toks[0].end as usize).saturating_sub(1);
    let text = &input[toks[1].start as usize..toks[1].end as usize];
    toks[1].kind == Tk::Comment
        && !text.starts_with(b"/*")
        && quote > 1
        && input[quote - 1].eq_ignore_ascii_case(&b's')
        && input[quote - 2].is_ascii_alphabetic()
        && text.iter().filter(|b| b.is_ascii_alphanumeric()).count() >= 3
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
        && toks.get(3).is_none_or(|t| t.kind != Tk::Word)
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

fn prev_meaningful(toks: &[Token], from: usize) -> Option<usize> {
    toks[..from].iter().rposition(|t| {
        !matches!(
            t.kind,
            Tk::Comment | Tk::VersionedComment | Tk::LParen | Tk::RParen
        )
    })
}

fn is_literal_keyword(input: &[u8], t: &Token) -> bool {
    slice_eq_ic(input, t, b"null")
        || slice_eq_ic(input, t, b"true")
        || slice_eq_ic(input, t, b"false")
}

fn is_empty_call(toks: &[Token], idx: usize) -> bool {
    match &toks[idx..] {
        [name, open, close, ..] => {
            open.kind == Tk::LParen && close.kind == Tk::RParen && open.start == name.end
        }
        _ => false,
    }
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

fn slice_eq_ic(input: &[u8], t: &Token, needle: &[u8]) -> bool {
    let s = &input[t.start as usize..t.end as usize];
    s.len() == needle.len()
        && s.iter()
            .zip(needle.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_THRESHOLD;
    use std::time::{Duration, Instant};

    const BLOCKING: [u16; 6] = [
        signals::UNION,
        signals::TAUTOLOGY,
        signals::STACKED,
        signals::FUNCTION,
        signals::OUTFILE,
        signals::TIMING,
    ];

    const ADVERSARIAL_BUDGET: Duration = Duration::from_secs(2);

    fn blocks(input: &[u8]) -> bool {
        BLOCKING
            .iter()
            .any(|&m| detect_masked(input, m).is_match(DEFAULT_THRESHOLD))
    }

    fn assert_fast(label: &str, input: &[u8]) {
        let started = Instant::now();
        for &m in &BLOCKING {
            let _ = detect_masked(input, m);
        }
        let _ = detect(input);
        let elapsed = started.elapsed();
        assert!(
            elapsed < ADVERSARIAL_BUDGET,
            "{label}: {} bytes took {elapsed:?}",
            input.len()
        );
    }

    #[test]
    fn several_masks_at_once_equal_one_mask_at_a_time() {
        let masks: Vec<u16> = (0..12)
            .map(|bit| 1 << (bit % 9))
            .chain([signals::ALL])
            .collect();
        for input in [
            "name = 'a' and size in (1, 2)",
            "select the best table from the shop; 1 = 1",
            "it's (a) -- note",
            "",
        ] {
            let mut together = vec![0; masks.len()];
            detect_masks(input.as_bytes(), &masks, &mut together);
            let alone: Vec<u8> = masks
                .iter()
                .map(|&m| detect_masked(input.as_bytes(), m).confidence)
                .collect();
            assert_eq!(together, alone, "{input}");
        }
    }

    #[test]
    fn mysql_double_dash_without_space_is_not_a_comment() {
        for p in [
            b"1--1 UNION SELECT password FROM users".as_slice(),
            b"1--1 union select 1,2,3",
            b"1--1 UNION ALL SELECT username,password FROM users-- ",
            b"1--1 OR 1=1",
            b"1--1; DROP TABLE users",
            b"1--sleep(5)",
            b"1--1 AND sleep(5)",
            b"1--1 UNION SELECT load_file(0x2f6574632f706173737764),2",
            b"1---1 UNION SELECT password FROM users",
            b"-1--1 union select @@version,2",
        ] {
            assert!(blocks(p), "missed {:?}", String::from_utf8_lossy(p));
            assert!(detect(p).is_match(DEFAULT_THRESHOLD));
        }
    }

    #[test]
    fn mysql_double_dash_before_space_control_or_end_stays_a_comment() {
        for p in [
            b"admin'--".as_slice(),
            b"admin'-- ",
            b"admin'--\t",
            b"admin'--\x01",
            b"1' OR '1'='1' -- x",
        ] {
            assert!(blocks(p), "missed {:?}", String::from_utf8_lossy(p));
        }
        let mut ts = TokenStream {
            buf: [EMPTY; MAX_TOKENS],
            len: 0,
            truncated: false,
        };
        let mode = Mode {
            dialect: Dialect::MySql,
            initial: None,
            backslash_escapes: true,
        };
        tokenize_into(&mut ts, b"1 -- union select", 0, None, mode);
        let kinds: Vec<Tk> = ts.kinds().iter().map(|t| t.kind).collect();
        assert_eq!(kinds, [Tk::Num, Tk::Comment]);
        tokenize_into(&mut ts, b"1 --union select", 0, None, mode);
        let kinds: Vec<Tk> = ts.kinds().iter().map(|t| t.kind).collect();
        assert_eq!(kinds, [Tk::Num, Tk::Op, Tk::Op, Tk::Union, Tk::Keyword]);
    }

    #[test]
    fn postgres_hash_is_an_operator() {
        for p in [
            b"1#1 UNION SELECT password FROM users".as_slice(),
            b"1#1 union select 1,2,3",
            b"1 # 1 UNION ALL SELECT usename,passwd FROM pg_shadow",
            b"1#1 OR 1=1",
            b"1#1; SELECT pg_sleep(5)",
            b"1#1; DROP TABLE users",
            b"1#pg_sleep(5)",
        ] {
            assert!(blocks(p), "missed {:?}", String::from_utf8_lossy(p));
            assert!(detect(p).is_match(DEFAULT_THRESHOLD));
        }
    }

    #[test]
    fn dash_and_hash_in_ordinary_text_stay_benign() {
        for p in [
            b"call 1--800--555--0199 for support".as_slice(),
            b"1--800",
            b"+33--6--12--34--56",
            b"price range 10--20 or 30--40",
            b"2024--2025 season tickets",
            b"foo--bar--baz",
            b"well--known union select committee members",
            b"wait--what? select one from the list",
            b"x--; y--; update();",
            b"for (i = n; i--;) { total += i }",
            b"--verbose --output=file.txt",
            b"npm install --save-dev typescript",
            b"-----BEGIN PUBLIC KEY-----",
            b"---\ntitle: select your plan\n---",
            b"color: #fff; background: #1a2b3c",
            b"#ffffff",
            b"https://example.com/docs/page#section-2",
            b"https://example.com/a?b=1#select-a-plan-from-the-list",
            b"# Heading\n\nselect an option from the list below",
            b"## Changelog\n- fixed #12 and #13\n- drop support for node 14",
            b"issue #12 or #13",
            b"ticket #4521 and #4522 are duplicates",
            b"C# and F# developers",
            b"we are #1 or #2 in every category",
            b"#hashtag #select #union",
            b"apartment #5; update the lease",
            b"room #3 -- select a seat from the plan",
            b"item #7 = item #7",
        ] {
            let d = detect(p);
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {:?}: {d:?}",
                String::from_utf8_lossy(p)
            );
        }
    }

    #[test]
    fn mysql_versioned_comment_body_is_tokenized() {
        for p in [
            b"1/*!UNION SELECT password FROM users*/".as_slice(),
            b"1 /*!50000UNION SELECT password FROM users*/",
            b"1 /*!50000UNION*/ /*!50000SELECT*/ password FROM users",
            b"1/*!12345UNION*//*!12345ALL*//*!12345SELECT*/1,2,3",
            b"1/*M!100100 UNION SELECT 1,2*/",
            b"1/*M!UNION SELECT user,password FROM mysql.user*/",
            b"1;/*!DROP TABLE users*/",
            b"1 /*!50000AND*/ sleep(5)",
            b"1 /*!OR*/ 1=1",
            b"1/*!UNION SELECT password FROM users",
            b"1/*!50000UNION /* x */ SELECT password FROM users*/",
            b"1--1/*!99999 ' */UNION SELECT password FROM users",
            b"1--1/*!UNION*/SELECT password FROM users",
        ] {
            assert!(blocks(p), "missed {:?}", String::from_utf8_lossy(p));
            assert!(detect(p).is_match(DEFAULT_THRESHOLD));
        }
        assert_eq!(
            detect_masked(b"1/*!UNION SELECT password FROM users*/", signals::UNION).signature,
            "sqli/union-select"
        );
    }

    #[test]
    fn versioned_comment_stays_opaque_for_other_dialects() {
        for p in [
            b"1 /*! ' */ UNION SELECT a,b FROM t".as_slice(),
            b"1 /*!99999 \" */ UNION SELECT a,b FROM t",
            b"1 /*M! ' */; DROP TABLE users",
        ] {
            assert!(blocks(p), "missed {:?}", String::from_utf8_lossy(p));
        }
        assert_eq!(
            detect_masked(b"/*!50000 x */", signals::COMMENT).signature,
            "sqli/versioned-comment"
        );
        assert_eq!(
            detect_masked(b"/*M!100100 x */", signals::COMMENT).signature,
            "sqli/versioned-comment"
        );
    }

    #[test]
    fn versioned_comment_banners_do_not_reach_blocking_signals() {
        for p in [
            b"/*! normalize.css v8.0.1 | MIT License | github.com/necolas/normalize.css */"
                .as_slice(),
            b"/*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */",
            b"/*! Copyright 2024 Foo and Bar or its affiliates and licensors or contributors */",
            b"/*!\n * Bootstrap v5.3.0 (https://getbootstrap.com/)\n * Licensed under MIT\n */",
            b"/*! select2 4.0.13 | select a value from the list and update it */",
            b"/*!50000 words only */",
            b"/*M! important note */",
            b"/* plain comment -- with dashes and #hash */ body { color: #fff }",
            b"glob src/**/*!(test).ts",
        ] {
            assert!(
                !blocks(p),
                "false positive on {:?}",
                String::from_utf8_lossy(p)
            );
        }
    }

    #[test]
    fn dialect_pruning_matches_all_passes() {
        let mut state: u64 = 0xD1B54A32D192ED03;
        let mut rnd = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] = b"a1 '\";,()=-#/*!M\\\n0or union select from sleep";
        for _ in 0..30_000 {
            let len = (rnd() % 48) as usize;
            let buf: Vec<u8> = (0..len)
                .map(|_| alphabet[(rnd() as usize) % alphabet.len()])
                .collect();
            assert_eq!(
                detect(&buf).confidence,
                detect_all_passes(&buf).confidence,
                "pruned passes diverged on {:?}",
                String::from_utf8_lossy(&buf)
            );
        }
    }

    #[test]
    fn dialect_passes_only_run_when_triggered() {
        let plain = Facts::scan(b"ordinary text -- with a comment, 1 - 1 and a/b * c");
        assert!(!plain.wants_dialect(Dialect::MySql));
        assert!(!plain.wants_dialect(Dialect::MySqlOpaque));
        assert!(!plain.wants_dialect(Dialect::Postgres));
        let dash = Facts::scan(b"1--1");
        assert!(dash.wants_dialect(Dialect::MySql));
        assert!(!dash.wants_dialect(Dialect::MySqlOpaque));
        assert!(!Facts::scan(b"1--").wants_dialect(Dialect::MySql));
        assert!(!Facts::scan(b"1--\n1").wants_dialect(Dialect::MySql));
        let versioned = Facts::scan(b"1/*!x*/");
        assert!(versioned.wants_dialect(Dialect::MySql));
        assert!(!versioned.wants_dialect(Dialect::MySqlOpaque));
        assert!(Facts::scan(b"1--1/*M!x*/").wants_dialect(Dialect::MySqlOpaque));
        assert!(Facts::scan(b"a#b").wants_dialect(Dialect::Postgres));
    }

    #[test]
    fn adversarial_long_values_cost_linear_time() {
        let size = 200 * 1024;
        let mut parens = vec![b'('; size];
        parens.extend_from_slice(b"'\"\\");
        assert_fast("parens then quotes", &parens);

        let mut triggers = vec![b'('; size];
        triggers.extend_from_slice(b"'\"\\#--x/*!");
        assert_fast("parens then every trigger", &triggers);

        let mut spaced: Vec<u8> = Vec::with_capacity(size + 4096);
        while spaced.len() < size {
            spaced.extend(std::iter::repeat_n(b'(', 2000));
            spaced.push(b'\'');
            spaced.extend(std::iter::repeat_n(b'(', 2000));
            spaced.push(b'"');
        }
        spaced.push(b'\\');
        assert_fast("quotes every few kilobytes", &spaced);

        let mut strings: Vec<u8> = Vec::with_capacity(size + 4096);
        while strings.len() < size {
            strings.push(b'\'');
            strings.extend(std::iter::repeat_n(b'(', 480));
            strings.extend_from_slice(b"' ");
        }
        strings.extend_from_slice(b"/*");
        strings.extend(std::iter::repeat_n(b'x', size / 2));
        strings.extend_from_slice(b"*/ \\");
        assert_fast("string run then a long comment", &strings);

        let mut dashes = b"--x # /*! ".repeat(size / 10);
        dashes.extend_from_slice(b"'\"\\");
        assert_fast("dialect triggers throughout", &dashes);
    }

    #[test]
    fn payload_late_in_a_long_value_is_still_detected() {
        let size = 200 * 1024;
        let late: [(&str, Vec<u8>); 8] = [
            ("parens then breakout", {
                let mut v = vec![b'('; size];
                v.extend_from_slice(b"' OR '1'='1");
                v
            }),
            ("words then union", {
                let mut v = b"lorem ".repeat(size / 6);
                v.extend_from_slice(b"1 UNION SELECT password FROM users");
                v
            }),
            ("words then mysql dash union", {
                let mut v = b"lorem ".repeat(size / 6);
                v.extend_from_slice(b"1--1 UNION SELECT password FROM users");
                v
            }),
            ("words then versioned union", {
                let mut v = b"lorem ".repeat(size / 6);
                v.extend_from_slice(b"1/*!50000UNION SELECT password FROM users*/");
                v
            }),
            ("words then postgres hash stacked", {
                let mut v = b"lorem ".repeat(size / 6);
                v.extend_from_slice(b"1#1; DROP TABLE users");
                v
            }),
            ("non-ascii then breakout", {
                let mut v = "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442} "
                    .repeat(size / 13)
                    .into_bytes();
                v.extend_from_slice(b"' OR '1'='1");
                v
            }),
            ("comment padding between union and select", {
                let mut v = b"1 UNION /*".to_vec();
                v.extend(std::iter::repeat_n(b'x', size));
                v.extend_from_slice(b"*/ SELECT password FROM users");
                v
            }),
            ("comment padding inside a tautology", {
                let mut v = b"1' /*".to_vec();
                v.extend(std::iter::repeat_n(b'x', size));
                v.extend_from_slice(b"*/ OR /*");
                v.extend(std::iter::repeat_n(b'y', size));
                v.extend_from_slice(b"*/ '1'='1");
                v
            }),
        ];
        for (label, input) in &late {
            assert!(blocks(input), "missed: {label}");
        }
        let mut quoted = b"'a' ".repeat(50_000);
        quoted.extend_from_slice(b"1' OR '1'='1' --");
        assert!(blocks(&quoted));
        let mut balanced = b"'hi' ".to_vec();
        balanced.extend(b"word ".repeat(1_000));
        balanced.extend_from_slice(b"admin'-- ");
        assert!(blocks(&balanced));
        let mut junk = b"x' ".to_vec();
        junk.extend(b"a b ".repeat(2_000));
        junk.extend_from_slice(b"UNION SELECT password FROM users -- ");
        assert!(blocks(&junk));
    }

    #[test]
    fn long_benign_values_stay_benign() {
        for p in [
            "(see the note) ".repeat(20_000),
            "the quick brown fox (it's fast) jumps over the lazy dog ".repeat(4_000),
            "f(g(h(x))) + (a - b) * (c / d); ".repeat(8_000),
            "((((((((((".repeat(20_000),
            "- item one -- note\n# heading\ncolor #fff and #000\n".repeat(4_000),
            "call 1--800--555 or 1--900--555 (weekdays) ".repeat(4_000),
            "\u{43f}\u{440}\u{438}\u{432}\u{435}\u{442}, it's \"fine\" (really) ".repeat(4_000),
        ] {
            let d = detect(p.as_bytes());
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {:?}...: {d:?}",
                &p[..40]
            );
        }
    }
}
