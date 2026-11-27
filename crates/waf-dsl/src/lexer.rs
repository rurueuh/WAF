use nom::branch::alt;
use nom::bytes::complete::tag;
use nom::character::complete::{alpha1, alphanumeric1, char, digit1, multispace0};
use nom::combinator::recognize;
use nom::error::{Error, ErrorKind};
use nom::multi::many0;
use nom::sequence::pair;
use nom::{Err, IResult};

pub fn perr(i: &str) -> Err<Error<&str>> {
    Err::Error(Error::new(i, ErrorKind::Verify))
}

pub fn ws(mut input: &str) -> IResult<&str, ()> {
    loop {
        let (rest, _) = multispace0(input)?;
        input = rest;
        if let Some(rest) = input.strip_prefix("//").or_else(|| input.strip_prefix('#')) {
            let end = rest.find('\n').map(|p| p + 1).unwrap_or(rest.len());
            input = &rest[end..];
            continue;
        }
        if let Some(rest) = input.strip_prefix("/*") {
            match rest.find("*/") {
                Some(p) => input = &rest[p + 2..],
                None => input = &rest[rest.len()..],
            }
            continue;
        }
        break;
    }
    Ok((input, ()))
}

fn raw_ident(input: &str) -> IResult<&str, &str> {
    recognize(pair(
        alt((alpha1, tag("_"))),
        many0(alt((alphanumeric1, tag("_")))),
    ))(input)
}

pub fn ident(input: &str) -> IResult<&str, &str> {
    let (input, _) = ws(input)?;
    raw_ident(input)
}

pub fn kw<'a>(k: &'static str) -> impl Fn(&'a str) -> IResult<&'a str, &'a str> {
    move |input: &'a str| {
        let (input, _) = ws(input)?;
        let (rest, id) = raw_ident(input)?;
        if id == k {
            Ok((rest, id))
        } else {
            Err(perr(input))
        }
    }
}

pub fn sym<'a>(s: &'static str) -> impl Fn(&'a str) -> IResult<&'a str, &'a str> {
    move |input: &'a str| {
        let (input, _) = ws(input)?;
        tag(s)(input)
    }
}

pub fn integer(input: &str) -> IResult<&str, i64> {
    let (input, _) = ws(input)?;
    let (rest, sign) = nom::combinator::opt(char('-'))(input)?;
    let (rest, digits) = digit1(rest)?;
    let mut value: i64 = digits.parse().map_err(|_| perr(input))?;
    if sign.is_some() {
        value = -value;
    }
    Ok((rest, value))
}

#[inline]
fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn byte_string_lit(input: &str) -> IResult<&str, Vec<u8>> {
    let (input, _) = ws(input)?;
    if !input.starts_with('"') {
        return Err(perr(input));
    }
    let s = &input[1..];
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut run = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                out.extend_from_slice(&b[run..i]);
                return Ok((&s[i + 1..], out));
            }
            b'\\' => {
                out.extend_from_slice(&b[run..i]);
                i += 1;
                if i >= b.len() {
                    break;
                }
                match b[i] {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'0' => out.push(0),
                    b'x' if i + 2 < b.len() => {
                        if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                            out.push((h << 4) | l);
                            i += 2;
                        } else {
                            out.push(b'x');
                        }
                    }
                    other if other.is_ascii() => out.push(other),
                    _ => {
                        run = i;
                        continue;
                    }
                }
                i += 1;
                run = i;
            }
            _ => i += 1,
        }
    }
    Err(perr(input))
}

pub fn string_lit(input: &str) -> IResult<&str, String> {
    let (rest, bytes) = byte_string_lit(input)?;
    match String::from_utf8(bytes) {
        Ok(s) => Ok((rest, s)),
        Err(_) => Err(perr(input)),
    }
}

pub fn regex_lit(input: &str) -> IResult<&str, String> {
    let (input, _) = ws(input)?;
    if !input.starts_with('/') {
        return Err(perr(input));
    }
    let s = &input[1..];
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let mut run = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() && b[i + 1] == b'/' {
            out.push_str(&s[run..i]);
            out.push('/');
            i += 2;
            run = i;
            continue;
        }
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'/' {
            out.push_str(&s[run..i]);
            return Ok((&s[i + 1..], out));
        }
        i += 1;
    }
    Err(perr(input))
}

pub fn regex_or_string(input: &str) -> IResult<&str, String> {
    alt((regex_lit, string_lit))(input)
}
