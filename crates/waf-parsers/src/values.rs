use bumpalo::collections::Vec as BVec;
use bumpalo::Bump;
use memchr::{memchr, memmem};

#[inline]
fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

#[inline]
fn push_utf8(out: &mut BVec<'_, u8>, cp: u32) {
    match cp {
        0x0000..=0x007F => out.push(cp as u8),
        0x0080..=0x07FF => {
            out.push(0xC0 | (cp >> 6) as u8);
            out.push(0x80 | (cp & 0x3F) as u8);
        }
        0x0800..=0xFFFF => {
            out.push(0xE0 | (cp >> 12) as u8);
            out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
            out.push(0x80 | (cp & 0x3F) as u8);
        }
        _ => {
            out.push(0xF0 | (cp >> 18) as u8);
            out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
            out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
            out.push(0x80 | (cp & 0x3F) as u8);
        }
    }
}

pub const VALUE_SEP: u8 = 0x1E;

pub fn push_value(out: &mut BVec<'_, u8>, value: &[u8]) {
    if !out.is_empty() {
        out.push(VALUE_SEP);
    }
    out.extend(value.iter().map(|&b| if b == VALUE_SEP { b' ' } else { b }));
}

#[inline]
fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn hex4(s: &[u8], at: usize) -> Option<u32> {
    if at + 4 > s.len() {
        return None;
    }
    let mut v = 0u32;
    for k in 0..4 {
        v = (v << 4) | hex_val(s[at + k])?;
    }
    Some(v)
}

fn decode_json_string<'b>(s: &[u8], start: usize, out: &mut BVec<'b, u8>) -> usize {
    let n = s.len();
    let mut i = start;
    while i < n {
        match s[i] {
            b'"' => return i + 1,
            b'\\' if i + 1 < n => {
                i += 1;
                match s[i] {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0C),
                    b'u' => {
                        if let Some(hi) = hex4(s, i + 1) {
                            i += 4;
                            let mut cp = hi;
                            if (0xD800..=0xDBFF).contains(&hi)
                                && i + 2 < n
                                && s[i + 1] == b'\\'
                                && s[i + 2] == b'u'
                            {
                                if let Some(lo) = hex4(s, i + 3) {
                                    if (0xDC00..=0xDFFF).contains(&lo) {
                                        cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                        i += 6;
                                    }
                                }
                            }
                            push_utf8(out, cp);
                        } else {
                            out.push(b'u');
                        }
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    n
}

pub fn is_json(input: &[u8]) -> bool {
    let start = skip_ws(input, 0);
    if !matches!(input.get(start), Some(b'{') | Some(b'[')) {
        return false;
    }
    match json_value(input, start, 0) {
        Some(end) => skip_ws(input, end) == input.len(),
        None => false,
    }
}

fn json_value(s: &[u8], i: usize, depth: usize) -> Option<usize> {
    if depth > 64 {
        return None;
    }
    let i = skip_ws(s, i);
    match *s.get(i)? {
        b'{' => {
            let mut j = skip_ws(s, i + 1);
            if s.get(j) == Some(&b'}') {
                return Some(j + 1);
            }
            loop {
                if s.get(j) != Some(&b'"') {
                    return None;
                }
                j = skip_ws(s, json_string(s, j)?);
                if s.get(j) != Some(&b':') {
                    return None;
                }
                j = skip_ws(s, json_value(s, j + 1, depth + 1)?);
                match s.get(j) {
                    Some(b',') => j = skip_ws(s, j + 1),
                    Some(b'}') => return Some(j + 1),
                    _ => return None,
                }
            }
        }
        b'[' => {
            let mut j = skip_ws(s, i + 1);
            if s.get(j) == Some(&b']') {
                return Some(j + 1);
            }
            loop {
                j = skip_ws(s, json_value(s, j, depth + 1)?);
                match s.get(j) {
                    Some(b',') => j += 1,
                    Some(b']') => return Some(j + 1),
                    _ => return None,
                }
            }
        }
        b'"' => json_string(s, i),
        b't' if s[i..].starts_with(b"true") => Some(i + 4),
        b'f' if s[i..].starts_with(b"false") => Some(i + 5),
        b'n' if s[i..].starts_with(b"null") => Some(i + 4),
        b'-' | b'0'..=b'9' => {
            let mut j = i + 1;
            while j < s.len() && matches!(s[j], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                j += 1;
            }
            Some(j)
        }
        _ => None,
    }
}

fn json_string(s: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while j < s.len() {
        match s[j] {
            b'"' => return Some(j + 1),
            b'\\' => j += 2,
            c if c < 0x20 => return None,
            _ => j += 1,
        }
    }
    None
}

pub fn json_values<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    let first = skip_ws(input, 0);
    if !matches!(input.get(first), Some(b'{') | Some(b'[')) {
        return &input[..0];
    }
    let s = input;
    let n = s.len();
    let mut out = BVec::with_capacity_in(n, bump);
    let mut i = first;
    while i < n {
        if s[i] != b'"' {
            i += 1;
            continue;
        }
        let mark = out.len();
        if !out.is_empty() {
            out.push(VALUE_SEP);
        }
        let start = out.len();
        let end = decode_json_string(s, i + 1, &mut out);
        for b in &mut out[start..] {
            if *b == VALUE_SEP {
                *b = b' ';
            }
        }
        let after = skip_ws(s, end);
        if s.get(after) == Some(&b':') || out.len() == mark + usize::from(mark > 0) {
            out.truncate(mark);
        }
        i = end;
    }
    out.into_bump_slice()
}

#[inline]
fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn trim_cr(s: &[u8]) -> &[u8] {
    match s {
        [rest @ .., b'\r'] => rest,
        _ => s,
    }
}

pub fn multipart_values<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    let start = skip_ws(input, 0);
    let s = &input[start..];
    if !s.starts_with(b"--") {
        return &input[..0];
    }
    let line_end = memchr(b'\n', s).unwrap_or(s.len());
    let boundary = trim_cr(&s[..line_end]);
    if boundary.len() <= 2 {
        return &input[..0];
    }
    let finder = memmem::Finder::new(boundary);
    let mut out = BVec::with_capacity_in(s.len(), bump);
    let mut pos = line_end + 1;
    while pos < s.len() {
        let (hdr_end, sep) = match memmem::find(&s[pos..], b"\r\n\r\n") {
            Some(p) => (pos + p, 4),
            None => match memmem::find(&s[pos..], b"\n\n") {
                Some(p) => (pos + p, 2),
                None => break,
            },
        };
        let headers = &s[pos..hdr_end];
        let body_start = hdr_end + sep;
        if body_start > s.len() {
            break;
        }
        let (body_end, next) = match finder.find(&s[body_start..]) {
            Some(p) => (body_start + p, Some(body_start + p + boundary.len())),
            None => (s.len(), None),
        };
        let mut body = &s[body_start..body_end];
        body = trim_cr(match body {
            [rest @ .., b'\n'] => rest,
            _ => body,
        });
        if !contains_ci(headers, b"filename=") && !body.is_empty() {
            push_value(&mut out, body);
        }
        match next {
            Some(after) => {
                if s[after..].starts_with(b"--") {
                    break;
                }
                pos = match memchr(b'\n', &s[after..]) {
                    Some(p) => after + p + 1,
                    None => break,
                };
            }
            None => break,
        }
    }
    out.into_bump_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_extracts_string_values_only() {
        let b = Bump::new();
        let v = json_values(
            br#"{"user":"admin' OR 1=1--","n":5,"nested":{"k":"v\"q"},"arr":["x",true,"yA"]}"#,
            &b,
        );
        assert_eq!(v, b"admin' OR 1=1--\x1ev\"q\x1ex\x1eyA");
    }

    #[test]
    fn is_json_accepts_documents_only() {
        assert!(is_json(
            br#"{"title":"chiffre d'or","n":-1.5e3,"a":[true,false,null,{}],"e":"\"x\""}"#
        ));
        assert!(is_json(b" [1, \"a\"] "));
        assert!(!is_json(b"{a=1&b=' or 1=1}"));
        assert!(!is_json(br#"{"a":1}&b=' or 1=1"#));
        assert!(!is_json(br#"{"a":"x"#));
        assert!(!is_json(b"user=admin"));
        assert!(!is_json(b""));
    }

    #[test]
    fn json_ignores_non_json() {
        let b = Bump::new();
        assert_eq!(json_values(b"user=admin&pass=x", &b), b"");
        assert_eq!(json_values(b"   ", &b), b"");
    }

    #[test]
    fn json_decodes_surrogate_pairs_and_escapes() {
        let b = Bump::new();
        let v = json_values(b"[\"\\ud83d\\ude00\", \"a\\nb\", \"\\/\"]", &b);
        assert_eq!(v, "😀\x1ea\nb\x1e/".as_bytes());
    }

    #[test]
    fn multipart_extracts_text_fields_and_skips_files() {
        let b = Bump::new();
        let body = b"--x\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' OR 1=1--\r\n--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\nBINARY<script>\r\n--x\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\nhello\r\n--x--\r\n";
        assert_eq!(multipart_values(body, &b), b"1' OR 1=1--\x1ehello");
    }

    #[test]
    fn multipart_ignores_non_multipart() {
        let b = Bump::new();
        assert_eq!(multipart_values(b"{\"a\":1}", &b), b"");
        assert_eq!(multipart_values(b"--\r\n", &b), b"");
    }
}
