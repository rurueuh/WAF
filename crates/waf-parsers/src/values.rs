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
                            crate::decode::push_codepoint(out, cp);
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
    json_strings(input, bump, false)
}

pub fn json_keys_and_values<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    json_strings(input, bump, true)
}

fn json_strings<'b>(input: &'b [u8], bump: &'b Bump, keep_keys: bool) -> &'b [u8] {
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
        let is_key = s.get(after) == Some(&b':');
        if (is_key && !keep_keys) || out.len() == mark + usize::from(mark > 0) {
            out.truncate(mark);
        }
        i = end;
    }
    out.into_bump_slice()
}

pub fn json_unescape<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if memchr(b'\\', input).is_none() || !is_json(input) {
        return input;
    }
    let n = input.len();
    let mut out = BVec::with_capacity_in(n, bump);
    let mut text = BVec::new_in(bump);
    let mut i = 0;
    while i < n {
        if input[i] != b'"' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        text.clear();
        i = decode_json_string(input, i + 1, &mut text);
        out.push(b'"');
        for &c in text.iter() {
            if matches!(c, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(c);
        }
        out.push(b'"');
    }
    out.into_bump_slice()
}

fn trim_cr(s: &[u8]) -> &[u8] {
    match s {
        [rest @ .., b'\r'] => rest,
        _ => s,
    }
}

const MAX_BOUNDARY_CANDIDATES: usize = 8;

fn line_starts(s: &[u8]) -> impl Iterator<Item = usize> + '_ {
    std::iter::once(0).chain(memchr::memchr_iter(b'\n', s).map(|p| p + 1))
}

fn boundary_candidates(s: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out: Vec<&[u8]> = Vec::new();
    for start in line_starts(s) {
        if start >= s.len() || !s[start..].starts_with(b"--") {
            continue;
        }
        let end = memchr(b'\n', &s[start..]).map_or(s.len(), |p| start + p);
        let mut line = trim_cr(&s[start..end]);
        if line.len() > 4 && line.ends_with(b"--") {
            line = &line[..line.len() - 2];
        }
        if line.len() <= 2 || line.len() > 74 || line[2..].iter().any(|&b| b < b' ') {
            continue;
        }
        if !out.contains(&line) {
            if out.len() == MAX_BOUNDARY_CANDIDATES {
                return None;
            }
            out.push(line);
        }
    }
    Some(out)
}

fn is_form_field(headers: &[u8]) -> bool {
    let mut disposition = false;
    for line in headers.split(|&b| b == b'\n') {
        let line = trim_cr(line);
        let Some(colon) = memchr(b':', line) else {
            continue;
        };
        if !line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"content-disposition")
        {
            continue;
        }
        disposition = true;
        for param in line[colon + 1..].split(|&b| b == b';').skip(1) {
            let Some(eq) = memchr(b'=', param) else {
                continue;
            };
            let name = param[..eq].trim_ascii();
            if name.eq_ignore_ascii_case(b"filename") || name.eq_ignore_ascii_case(b"filename*") {
                return false;
            }
        }
    }
    disposition
}

fn delimiter_at_line_start(s: &[u8], from: usize, finder: &memmem::Finder<'_>) -> Option<usize> {
    let mut at = from;
    while let Some(p) = finder.find(&s[at..]) {
        let pos = at + p;
        if pos == from || s[pos - 1] == b'\n' {
            return Some(pos);
        }
        at = pos + 1;
    }
    None
}

fn parts_with_boundary(s: &[u8], boundary: &[u8], out: &mut BVec<'_, u8>) {
    let Some(first) = line_starts(s).find(|&p| p < s.len() && s[p..].starts_with(boundary)) else {
        return;
    };
    let finder = memmem::Finder::new(boundary);
    let mut pos = match memchr(b'\n', &s[first..]) {
        Some(p) => first + p + 1,
        None => return,
    };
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
        let (body_end, next) = match delimiter_at_line_start(s, body_start, &finder) {
            Some(p) => (p, Some(p + boundary.len())),
            None => (s.len(), None),
        };
        let mut body = &s[body_start..body_end];
        body = trim_cr(match body {
            [rest @ .., b'\n'] => rest,
            _ => body,
        });
        if is_form_field(headers) && !body.is_empty() {
            push_value(out, body);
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
}

pub fn multipart_values<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    let mut out = BVec::with_capacity_in(input.len(), bump);
    match boundary_candidates(input) {
        Some(candidates) => {
            for boundary in candidates {
                parts_with_boundary(input, boundary, &mut out);
            }
        }
        None => push_value(&mut out, input),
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
    fn multipart_boundary_inside_a_value_does_not_cut_it() {
        let b = Bump::new();
        let body = b"--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nsafe --xyz then 1' OR 1=1--\r\n--xyz--\r\n";
        assert_eq!(
            multipart_values(body, &b),
            &b"safe --xyz then 1' OR 1=1--"[..]
        );
    }

    #[test]
    fn multipart_ignores_non_multipart() {
        let b = Bump::new();
        assert_eq!(multipart_values(b"{\"a\":1}", &b), b"");
        assert_eq!(multipart_values(b"--\r\n", &b), b"");
    }

    #[test]
    fn multipart_skips_preamble_and_follows_every_boundary() {
        let b = Bump::new();
        let preamble = b"ignored preamble\r\n--REAL\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\npayload\r\n--REAL--\r\n";
        assert_eq!(multipart_values(preamble, &b), b"payload");
        let decoy = b"--FAKE\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--FAKE--\r\n--REAL\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\npayload\r\n--REAL--\r\n";
        let v = multipart_values(decoy, &b);
        assert!(
            v.split(|&c| c == VALUE_SEP).any(|x| x == b"payload"),
            "{:?}",
            String::from_utf8_lossy(v)
        );
    }

    #[test]
    fn multipart_only_real_filename_parameters_mark_files() {
        let b = Bump::new();
        let fake_header = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX-Note: filename=a.txt\r\n\r\npayload\r\n--b--\r\n";
        assert_eq!(multipart_values(fake_header, &b), b"payload");
        let fake_param = b"--b\r\nContent-Disposition: form-data; name=\"q\"; x=\"filename=a\"\r\n\r\npayload\r\n--b--\r\n";
        assert_eq!(multipart_values(fake_param, &b), b"payload");
        let real_file = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\nBINARY\r\n--b--\r\n";
        assert_eq!(multipart_values(real_file, &b), b"");
        let encoded_name = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''a.bin\r\n\r\nBINARY\r\n--b--\r\n";
        assert_eq!(multipart_values(encoded_name, &b), b"");
    }

    #[test]
    fn multipart_needs_content_disposition_and_caps_candidates() {
        let b = Bump::new();
        assert_eq!(multipart_values(b"---\nnotes\n\nmore\n---\n", &b), b"");
        let mut many = Vec::new();
        for i in 0..=MAX_BOUNDARY_CANDIDATES {
            many.extend_from_slice(format!("--decoy{i}\r\n").as_bytes());
        }
        assert_eq!(multipart_values(&many, &b), &many[..]);
    }

    #[test]
    fn json_unescape_decodes_keys_and_keeps_structure() {
        let b = Bump::new();
        assert_eq!(
            json_unescape(br#"{"__proto__":{"a":"q\"x\\y"}}"#, &b),
            br#"{"__proto__":{"a":"q\"x\\y"}}"#
        );
        assert_eq!(json_unescape(b"a=\\u0041", &b), b"a=\\u0041");
    }

    #[test]
    fn json_keys_and_values_keeps_keys() {
        let b = Bump::new();
        assert_eq!(
            json_keys_and_values(br#"{"a&id=1":"v","n":1}"#, &b),
            b"a&id=1\x1ev\x1en"
        );
    }
}
