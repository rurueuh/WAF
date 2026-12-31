use crate::values::VALUE_SEP;
use bumpalo::collections::Vec as BVec;
use bumpalo::Bump;
use memchr::{memchr, memchr2, memchr3};

#[inline(always)]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub(crate) fn push_codepoint(out: &mut BVec<'_, u8>, cp: u32) {
    let c = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

#[inline]
fn decode_percent<'b>(input: &'b [u8], bump: &'b Bump, plus_as_space: bool) -> &'b [u8] {
    let has_pct = memchr(b'%', input).is_some();
    let has_plus = plus_as_space && memchr(b'+', input).is_some();
    if !has_pct && !has_plus {
        return input;
    }
    let mut out = BVec::with_capacity_in(input.len(), bump);
    decode_percent_into(input, &mut out, plus_as_space);
    out.into_bump_slice()
}

fn decode_percent_into(input: &[u8], out: &mut BVec<'_, u8>, plus_as_space: bool) {
    let n = input.len();
    let mut i = 0;
    while i < n {
        let c = input[i];
        if c == b'%' {
            if i + 2 < n {
                if let (Some(h), Some(l)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
            }
            if i + 5 < n && (input[i + 1] | 0x20) == b'u' {
                if let (Some(a), Some(b1), Some(c1), Some(d)) = (
                    hex_val(input[i + 2]),
                    hex_val(input[i + 3]),
                    hex_val(input[i + 4]),
                    hex_val(input[i + 5]),
                ) {
                    let cp =
                        ((a as u32) << 12) | ((b1 as u32) << 8) | ((c1 as u32) << 4) | (d as u32);
                    push_codepoint(out, cp);
                    i += 6;
                    continue;
                }
            }
            out.push(c);
            i += 1;
        } else if plus_as_space && c == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
}

fn push_form_value(out: &mut BVec<'_, u8>, value: &[u8]) {
    if value.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push(VALUE_SEP);
    }
    let start = out.len();
    decode_percent_into(value, out, true);
    for b in &mut out[start..] {
        if *b == VALUE_SEP {
            *b = b' ';
        }
    }
}

pub fn percent_decode<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    decode_percent(input, bump, false)
}

pub fn form_decode<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    decode_percent(input, bump, true)
}

pub fn param_values<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    let mut out = BVec::with_capacity_in(input.len(), bump);
    if crate::values::is_json(input) {
        let list = crate::values::json_keys_and_values(input, bump);
        for value in list.split(|&b| b == VALUE_SEP) {
            push_form_value(&mut out, value);
        }
        return out.into_bump_slice();
    }
    for seg in input.split(|&b| b == b'&') {
        let value = match memchr(b'=', seg) {
            Some(p) => &seg[p + 1..],
            None => seg,
        };
        push_form_value(&mut out, value);
    }
    out.into_bump_slice()
}

pub fn percent_decode_twice<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    percent_decode(percent_decode(input, bump), bump)
}

pub fn html_entity_decode<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if memchr(b'&', input).is_none() {
        return input;
    }
    let n = input.len();
    let mut out = BVec::with_capacity_in(n, bump);
    let mut i = 0;
    while i < n {
        if input[i] != b'&' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        let rest = &input[i..];
        if let Some((cp, used)) = numeric_reference(rest) {
            push_codepoint(&mut out, cp);
            i += used;
            continue;
        }
        if let Some(semi) = memchr(b';', &rest[..rest.len().min(12)]) {
            let entity = &rest[1..semi];
            if let Some(cp) = named_entity(entity) {
                push_codepoint(&mut out, cp);
                i += semi + 1;
                continue;
            }
            if entity.first() == Some(&b'#') {
                if let Some(cp) = numeric_entity(&entity[1..]) {
                    push_codepoint(&mut out, cp);
                    i += semi + 1;
                    continue;
                }
            }
        }
        out.push(b'&');
        i += 1;
    }
    out.into_bump_slice()
}

fn numeric_reference(rest: &[u8]) -> Option<(u32, usize)> {
    if rest.len() < 3 || rest[0] != b'&' || rest[1] != b'#' {
        return None;
    }
    let hex = (rest[2] | 0x20) == b'x';
    let start = if hex { 3 } else { 2 };
    let mut j = start;
    let mut cp: u32 = 0;
    while j < rest.len() {
        let d = match rest[j] {
            b'0'..=b'9' => (rest[j] - b'0') as u32,
            b'a'..=b'f' | b'A'..=b'F' if hex => ((rest[j] | 0x20) - b'a' + 10) as u32,
            _ => break,
        };
        cp = cp
            .saturating_mul(if hex { 16 } else { 10 })
            .saturating_add(d);
        j += 1;
    }
    if j == start || cp > 0x10FFFF {
        return None;
    }
    if rest.get(j) == Some(&b';') {
        j += 1;
    }
    Some((cp, j))
}

#[inline]
fn numeric_entity(body: &[u8]) -> Option<u32> {
    if body.is_empty() {
        return None;
    }
    if (body[0] | 0x20) == b'x' {
        let mut cp: u32 = 0;
        for &b in &body[1..] {
            cp = cp.checked_mul(16)?.checked_add(hex_val(b)? as u32)?;
            if cp > 0x10FFFF {
                return None;
            }
        }
        if body.len() > 1 {
            Some(cp)
        } else {
            None
        }
    } else {
        let mut cp: u32 = 0;
        for &b in body {
            if !b.is_ascii_digit() {
                return None;
            }
            cp = cp.checked_mul(10)?.checked_add((b - b'0') as u32)?;
            if cp > 0x10FFFF {
                return None;
            }
        }
        Some(cp)
    }
}

#[inline]
fn named_entity(name: &[u8]) -> Option<u32> {
    match name {
        b"lt" => Some(0x3C),
        b"gt" => Some(0x3E),
        b"amp" => Some(0x26),
        b"quot" => Some(0x22),
        b"apos" => Some(0x27),
        b"nbsp" => Some(0x20),
        b"colon" => Some(0x3A),
        b"lpar" => Some(0x28),
        b"rpar" => Some(0x29),
        b"sol" => Some(0x2F),
        b"equals" => Some(0x3D),
        b"grave" => Some(0x60),
        b"period" => Some(0x2E),
        b"semi" => Some(0x3B),
        b"lsqb" | b"lbrack" => Some(0x5B),
        b"rsqb" | b"rbrack" => Some(0x5D),
        b"NewLine" => Some(0x0A),
        b"Tab" => Some(0x09),
        _ => None,
    }
}

pub fn to_lower<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if !input.iter().any(|b| b.is_ascii_uppercase()) {
        return input;
    }
    let mut out = BVec::with_capacity_in(input.len(), bump);
    out.extend(input.iter().map(|b| b.to_ascii_lowercase()));
    out.into_bump_slice()
}

pub fn remove_nulls<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if memchr(0, input).is_none() {
        return input;
    }
    let mut out = BVec::with_capacity_in(input.len(), bump);
    out.extend(input.iter().copied().filter(|&b| b != 0));
    out.into_bump_slice()
}

pub fn compress_whitespace<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    let needs = input.windows(2).any(|w| is_space(w[0]) && is_space(w[1]))
        || input.iter().any(|&b| is_space(b) && b != b' ');
    if !needs {
        return input;
    }
    let mut out = BVec::with_capacity_in(input.len(), bump);
    let mut prev_space = false;
    for &b in input {
        if is_space(b) {
            if !prev_space {
                out.push(b' ');
            }
            prev_space = true;
        } else {
            out.push(b);
            prev_space = false;
        }
    }
    out.into_bump_slice()
}

pub fn remove_whitespace<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if !input.iter().any(|&b| is_space(b)) {
        return input;
    }
    let mut out = BVec::with_capacity_in(input.len(), bump);
    out.extend(input.iter().copied().filter(|&b| !is_space(b)));
    out.into_bump_slice()
}

pub fn strip_comments<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if memchr3(b'/', b'-', b'#', input).is_none() {
        return input;
    }
    let n = input.len();
    let mut out = BVec::with_capacity_in(n, bump);
    let mut i = 0;
    while i < n {
        if i + 1 < n && input[i] == b'/' && input[i + 1] == b'*' {
            let opener = if input[i..].starts_with(b"/*!") {
                3
            } else if input[i..].starts_with(b"/*M!") {
                4
            } else {
                0
            };
            if opener > 0 {
                i += opener;
                let digits = input[i..].iter().take_while(|b| b.is_ascii_digit()).count();
                if (5..=6).contains(&digits) {
                    i += digits;
                }
                while i < n && !(input[i] == b'*' && i + 1 < n && input[i + 1] == b'/') {
                    out.push(input[i]);
                    i += 1;
                }
                i += 2;
                continue;
            }
            i += 2;
            while i + 1 < n && !(input[i] == b'*' && input[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            out.push(b' ');
            continue;
        }
        if i + 1 < n && input[i] == b'-' && input[i + 1] == b'-' {
            while i < n && input[i] != b'\n' {
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        if input[i] == b'#' {
            while i < n && input[i] != b'\n' {
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out.into_bump_slice()
}

#[inline(always)]
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

pub fn contains_encoded_traversal(input: &[u8]) -> bool {
    memchr2(b'%', b'\\', input).is_some() && {
        let mut i = 0;
        while i + 2 < input.len() {
            if input[i] == b'%' {
                match (
                    input[i + 1].to_ascii_lowercase(),
                    input[i + 2].to_ascii_lowercase(),
                ) {
                    (b'2', b'e') | (b'2', b'f') | (b'5', b'c') => return true,
                    _ => {}
                }
            }
            i += 1;
        }
        false
    }
}
