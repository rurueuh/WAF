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
pub const MULTIPART_OUTPUT_FACTOR: usize = MAX_BOUNDARY_CANDIDATES + 1;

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

fn decode_json_escape(s: &[u8], at: usize, out: &mut BVec<'_, u8>) -> usize {
    let n = s.len();
    let mut i = at;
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
    i + 1
}

fn decode_json_string(s: &[u8], start: usize, out: &mut BVec<'_, u8>) -> usize {
    let n = s.len();
    let mut i = start;
    while i < n {
        match s[i] {
            b'"' => return i + 1,
            b'\\' if i + 1 < n => i = decode_json_escape(s, i + 1, out),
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
    if memchr(b'\\', input).is_none() {
        return input;
    }
    let n = input.len();
    let mut out = BVec::with_capacity_in(n, bump);
    let mut i = 0;
    while let Some(p) = memchr(b'\\', &input[i..]) {
        let at = i + p;
        out.extend_from_slice(&input[i..at]);
        i = at;
        if at + 1 == n {
            break;
        }
        let mark = out.len();
        i = decode_json_escape(input, at + 1, &mut out);
        if out.len() == mark + 1 && matches!(out[mark], b'"' | b'\\') {
            out.insert(mark, b'\\');
        }
    }
    out.extend_from_slice(&input[i..]);
    out.into_bump_slice()
}

fn trim_cr(s: &[u8]) -> &[u8] {
    match s {
        [rest @ .., b'\r'] => rest,
        _ => s,
    }
}

const MAX_BOUNDARY_CANDIDATES: usize = 8;
const MAX_PART_HEADER_BYTES: usize = 8 * 1024;
const MAX_PARTS_PER_BOUNDARY: usize = 1024;
const DISPOSITION: &[u8] = b"content-disposition";

fn line_starts(s: &[u8]) -> impl Iterator<Item = usize> + '_ {
    std::iter::once(0).chain(memchr::memchr_iter(b'\n', s).map(|p| p + 1))
}

struct Candidates<'a> {
    lines: [&'a [u8]; MAX_BOUNDARY_CANDIDATES],
    len: usize,
}

impl<'a> Candidates<'a> {
    fn as_slice(&self) -> &[&'a [u8]] {
        &self.lines[..self.len]
    }
}

fn boundary_candidates(s: &[u8]) -> Option<Candidates<'_>> {
    let mut out = Candidates {
        lines: [&[]; MAX_BOUNDARY_CANDIDATES],
        len: 0,
    };
    for start in line_starts(s) {
        if !s[start..].starts_with(b"--") {
            continue;
        }
        let end = memchr(b'\n', &s[start..]).map_or(s.len(), |p| start + p);
        let mut line = trim_cr(&s[start..end]);
        if line.len() > 4 && line.ends_with(b"--") {
            line = &line[..line.len() - 2];
        }
        if line.len() <= 2 || out.as_slice().contains(&line) {
            continue;
        }
        if out.len == MAX_BOUNDARY_CANDIDATES {
            return None;
        }
        out.lines[out.len] = line;
        out.len += 1;
    }
    Some(out)
}

fn parameter_end(value: &[u8], from: usize, escapes: bool) -> usize {
    let mut quoted = false;
    let mut i = from;
    while i < value.len() {
        match value[i] {
            b'\\' if quoted && escapes => i += 1,
            b'"' => quoted = !quoted,
            b';' if !quoted => return i,
            _ => {}
        }
        i += 1;
    }
    value.len()
}

fn names_file(value: &[u8], escapes: bool) -> bool {
    let mut named = false;
    let mut at = parameter_end(value, 0, escapes) + 1;
    while at < value.len() {
        let end = parameter_end(value, at, escapes);
        let parameter = &value[at..end];
        at = end + 1;
        let Some(eq) = memchr(b'=', parameter) else {
            continue;
        };
        let name = parameter[..eq].trim_ascii();
        let extended = name.eq_ignore_ascii_case(b"filename*");
        if !extended && !name.eq_ignore_ascii_case(b"filename") {
            continue;
        }
        let mut text = parameter[eq + 1..].trim_ascii();
        if let Some(inner) = text.strip_prefix(b"\"") {
            text = inner.strip_suffix(b"\"").unwrap_or(inner);
        }
        if extended {
            text = text.rsplit(|&b| b == b'\'').next().unwrap_or(text);
        }
        if text.is_empty() {
            return false;
        }
        named = true;
    }
    named
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartKind {
    Unnamed,
    Field,
    File,
}

fn part_kind(headers: &[u8]) -> PartKind {
    let mut kind = PartKind::Unnamed;
    for line in headers.split(|&b| b == b'\n') {
        let line = trim_cr(line);
        let Some(colon) = memchr(b':', line) else {
            continue;
        };
        if !line[..colon].trim_ascii().eq_ignore_ascii_case(DISPOSITION) {
            continue;
        }
        let value = &line[colon + 1..];
        if !(names_file(value, true) && names_file(value, false)) {
            return PartKind::Field;
        }
        kind = PartKind::File;
    }
    kind
}

fn mentions_disposition(s: &[u8]) -> bool {
    memchr::memchr_iter(b':', s).any(|colon| {
        let name = s[..colon].trim_ascii_end();
        name.len() >= DISPOSITION.len()
            && name[name.len() - DISPOSITION.len()..].eq_ignore_ascii_case(DISPOSITION)
    })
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

enum HeaderEnd {
    Blank {
        headers_end: usize,
        body_start: usize,
    },
    Boundary(usize),
    Truncated,
    TooLong,
}

fn header_end(s: &[u8], from: usize, boundary: &[u8]) -> HeaderEnd {
    let limit = s.len().min(from + MAX_PART_HEADER_BYTES);
    let mut line = from;
    while line < limit {
        if s[line..].starts_with(boundary) {
            return HeaderEnd::Boundary(line);
        }
        let Some(p) = memchr(b'\n', &s[line..limit]) else {
            break;
        };
        let end = line + p;
        if trim_cr(&s[line..end]).is_empty() {
            return HeaderEnd::Blank {
                headers_end: line,
                body_start: end + 1,
            };
        }
        line = end + 1;
    }
    if limit < s.len() {
        HeaderEnd::TooLong
    } else {
        HeaderEnd::Truncated
    }
}

struct PartScan {
    named: bool,
    incomplete: bool,
    full: bool,
}

fn parts_with_boundary(s: &[u8], boundary: &[u8], scan: &mut PartScan, out: &mut BVec<'_, u8>) {
    let Some(mut at) = line_starts(s).find(|&p| s[p..].starts_with(boundary)) else {
        return;
    };
    let finder = memmem::Finder::new(boundary);
    for _ in 0..MAX_PARTS_PER_BOUNDARY {
        let Some(newline) = memchr(b'\n', &s[at..]) else {
            return;
        };
        let pos = at + newline + 1;
        match header_end(s, pos, boundary) {
            HeaderEnd::Truncated => return,
            HeaderEnd::TooLong => {
                scan.incomplete = true;
                return;
            }
            HeaderEnd::Boundary(next) => {
                if part_kind(&s[pos..next]) != PartKind::Unnamed {
                    scan.incomplete = true;
                    return;
                }
                at = next;
            }
            HeaderEnd::Blank {
                headers_end,
                body_start,
            } => {
                let next = delimiter_at_line_start(s, body_start, &finder);
                let body = &s[body_start..next.unwrap_or(s.len())];
                let body = trim_cr(match body {
                    [rest @ .., b'\n'] => rest,
                    _ => body,
                });
                match part_kind(&s[pos..headers_end]) {
                    PartKind::Unnamed => {}
                    PartKind::File => scan.named = true,
                    PartKind::Field => {
                        scan.named = true;
                        if !body.is_empty() {
                            if out.len() + usize::from(!out.is_empty()) + body.len() > s.len() {
                                scan.full = true;
                                return;
                            }
                            push_value(out, body);
                        }
                    }
                }
                let Some(next) = next else {
                    return;
                };
                at = next;
            }
        }
    }
    scan.incomplete = true;
}

#[derive(Default)]
pub struct MultipartRounds {
    next: usize,
    named: bool,
    incomplete: bool,
    raw: bool,
    more: bool,
}

impl MultipartRounds {
    pub fn more(&self) -> bool {
        self.more
    }

    pub fn next_values<'b>(&mut self, input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
        let mut out = BVec::with_capacity_in(input.len(), bump);
        self.more = false;
        if self.raw {
            push_value(&mut out, input);
            return out.into_bump_slice();
        }
        let Some(candidates) = boundary_candidates(input) else {
            push_value(&mut out, input);
            return out.into_bump_slice();
        };
        while self.next < candidates.len {
            let mut scan = PartScan {
                named: false,
                incomplete: false,
                full: false,
            };
            let before = out.len();
            parts_with_boundary(input, candidates.lines[self.next], &mut scan, &mut out);
            if scan.full && before == 0 {
                scan.incomplete = true;
            } else if scan.full {
                out.truncate(before);
                self.more = true;
                return out.into_bump_slice();
            }
            self.named |= scan.named;
            self.incomplete |= scan.incomplete;
            self.next += 1;
        }
        let unparsed = !self.named && candidates.len > 0 && mentions_disposition(input);
        if self.incomplete || unparsed {
            if out.is_empty() {
                push_value(&mut out, input);
            } else {
                self.raw = true;
                self.more = true;
            }
        }
        out.into_bump_slice()
    }
}

pub fn multipart_values<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    let mut rounds = MultipartRounds::default();
    let first = rounds.next_values(input, bump);
    if !rounds.more() {
        return first;
    }
    let mut out = BVec::with_capacity_in(first.len() + input.len() + 1, bump);
    out.extend_from_slice(first);
    while rounds.more() {
        let values = rounds.next_values(input, bump);
        if !values.is_empty() {
            out.push(VALUE_SEP);
            out.extend_from_slice(values);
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
        assert_eq!(json_unescape(b"a=\\u0041", &b), b"a=A");
    }

    #[test]
    fn json_keys_and_values_keeps_keys() {
        let b = Bump::new();
        assert_eq!(
            json_keys_and_values(br#"{"a&id=1":"v","n":1}"#, &b),
            b"a&id=1\x1ev\x1en"
        );
    }

    fn field(disposition: &str, value: &str) -> Vec<u8> {
        format!("--b\r\nContent-Disposition: {disposition}\r\n\r\n{value}\r\n--b--\r\n")
            .into_bytes()
    }

    #[test]
    fn multipart_quoted_parameter_cannot_fake_a_filename() {
        let b = Bump::new();
        let hidden = b"--b\r\nContent-Disposition: form-data; name=\"q\"; x=\"y;filename=z&\"\r\n\r\n1 UNION SELECT password FROM users\r\n--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\nok\r\n--b--\r\n";
        assert_eq!(
            multipart_values(hidden, &b),
            b"1 UNION SELECT password FROM users\x1eok"
        );
        for disposition in [
            r#"form-data; name="q"; x="a\"; filename=\"z""#,
            r#"form-data; name="q"; x="y\"; filename="z""#,
            r#"form-data; name="q"; x="y\\"; y="; filename=z""#,
            r#"form-data; name="q"; filename="""#,
            r#"form-data; name="q"; filename="#,
            r#"form-data; name="q"; filename*=UTF-8''"#,
            r#"form-data; name="q"; filename="a.bin"; filename="""#,
            r#""form-data; filename=z"; name="q""#,
            r#"form-data; name="q; filename="z"#,
        ] {
            let body = field(disposition, "payload");
            assert_eq!(multipart_values(&body, &b), b"payload", "{disposition}");
        }
        let two_headers = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Disposition: form-data; name=\"q\"; filename=\"z\"\r\n\r\npayload\r\n--b--\r\n";
        assert_eq!(multipart_values(two_headers, &b), b"payload");
    }

    #[test]
    fn multipart_real_file_parts_stay_skipped() {
        let b = Bump::new();
        for disposition in [
            r#"form-data; name="f"; filename="a.bin""#,
            r#"form-data; name="f"; filename="a;b.bin""#,
            r#"form-data; name="f"; filename="a\"b.bin""#,
            r#"form-data; name="f"; filename="C:\dir\a.bin""#,
            r#"form-data; name="f"; filename=a.bin"#,
            r#"form-data; name="f"; FileName = "A.BIN""#,
            r#"form-data; filename="a.bin"; name="f""#,
            r#"form-data; name="f"; filename*=UTF-8''a%20b.bin"#,
            r#"form-data; name="f"; filename="a.bin"; filename*=UTF-8''a.bin"#,
        ] {
            let body = field(disposition, "BINARY' OR 1=1--<script>");
            assert_eq!(multipart_values(&body, &b), b"", "{disposition}");
        }
        let upload = b"--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nholiday\r\n--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"p.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0' OR 1=1--\r\n--b--\r\n";
        assert_eq!(multipart_values(upload, &b), b"holiday");
    }

    #[test]
    fn multipart_accepts_long_and_unusual_boundaries() {
        let b = Bump::new();
        for boundary in ["a".repeat(80), "a".repeat(250), "x\ty z".to_string()] {
            let body = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' OR 1=1--\r\n--{boundary}--\r\n"
            );
            assert_eq!(
                multipart_values(body.as_bytes(), &b),
                b"1' OR 1=1--",
                "boundary of {} bytes",
                boundary.len()
            );
        }
    }

    #[test]
    fn multipart_that_cannot_be_parsed_is_inspected_raw() {
        let b = Bump::new();
        let no_blank_line =
            b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n1' OR 1=1--\r\n--b--\r\n";
        assert_eq!(multipart_values(no_blank_line, &b), &no_blank_line[..]);
        let long_headers = format!(
            "--b\r\nContent-Disposition: form-data; name=\"q\"\r\nX-Pad: {}\r\n\r\n1' OR 1=1--\r\n--b--\r\n",
            "a".repeat(MAX_PART_HEADER_BYTES)
        );
        assert_eq!(
            multipart_values(long_headers.as_bytes(), &b),
            long_headers.as_bytes()
        );
        let mut many = String::new();
        for i in 0..MAX_PARTS_PER_BOUNDARY + 10 {
            many.push_str(&format!(
                "--b\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv{i}\r\n"
            ));
        }
        many.push_str(
            "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' OR 1=1--\r\n--b--\r\n",
        );
        let values = multipart_values(many.as_bytes(), &b);
        assert!(values.ends_with(many.as_bytes()));
        assert!(values.starts_with(b"v0\x1ev1\x1e"));
    }

    #[test]
    fn multipart_benign_bodies_do_not_fall_back_to_raw() {
        let b = Bump::new();
        let file_only = field(r#"form-data; name="f"; filename="a.bin""#, "BINARY");
        assert_eq!(multipart_values(&file_only, &b), b"");
        let empty_field = field(r#"form-data; name="q""#, "");
        assert_eq!(multipart_values(&empty_field, &b), b"");
        let prose = b"--- notes\nContent-Disposition is a header\n\nmore\n";
        assert_eq!(multipart_values(prose, &b), b"");
        let no_boundary = b"Content-Disposition: form-data; name=\"q\"\r\n\r\nvalue";
        assert_eq!(multipart_values(no_boundary, &b), b"");
    }

    #[test]
    fn multipart_closing_delimiter_does_not_end_parsing() {
        let b = Bump::new();
        let body = b"--x--\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--x--\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\npayload\r\n";
        assert_eq!(multipart_values(body, &b), b"hello\x1epayload");
    }

    #[test]
    fn multipart_part_without_blank_line_does_not_swallow_the_next() {
        let b = Bump::new();
        let body =
            b"--b\nX-Empty: 1\n--b\nContent-Disposition: form-data; name=\"q\"\n\npayload\n--b--\n";
        assert_eq!(multipart_values(body, &b), b"payload");
    }

    fn timed(body: &[u8]) -> (std::time::Duration, usize) {
        let b = Bump::new();
        let started = std::time::Instant::now();
        let len = multipart_values(body, &b).len();
        (started.elapsed(), len)
    }

    #[test]
    fn multipart_adversarial_bodies_parse_in_linear_time() {
        let mut ladder = Vec::new();
        for n in 1..=MAX_BOUNDARY_CANDIDATES {
            ladder.extend_from_slice(format!("--{}\n", "b".repeat(n)).as_bytes());
        }
        let mut blank_parts = ladder.clone();
        while blank_parts.len() < 128 * 1024 {
            blank_parts.extend_from_slice(b"--bbbbbbbb\n\n\n");
        }
        let mut unterminated = ladder.clone();
        while unterminated.len() < 128 * 1024 {
            unterminated.extend_from_slice(b"--bbbbbbbb\nX: y\n");
        }
        let mut one_long_header = ladder;
        while one_long_header.len() < 128 * 1024 {
            one_long_header.extend_from_slice(b"--bbbbbbbb\r\nX: y\r\n\r\nv\n\n");
        }
        for body in [&blank_parts, &unterminated, &one_long_header] {
            let (elapsed, len) = timed(body);
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "{elapsed:?}"
            );
            assert_eq!(len, body.len());
        }
    }

    #[test]
    fn json_unescape_does_not_need_a_valid_document() {
        let b = Bump::new();
        let has = |hay: &[u8], needle: &[u8]| memmem::find(hay, needle).is_some();
        let deep = format!(
            r#"{{"\u005f_proto__":{{"isAdmin":true}},"pad":{}{}}}"#,
            "[".repeat(66),
            "]".repeat(66)
        );
        assert!(has(json_unescape(deep.as_bytes(), &b), b"\"__proto__\""));
        let multipart = b"--b\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n{\"\\u005F\\u005fproto__\":{\"x\":1},\"status\":\"resolved_mod\\u0065l\"}\r\n--b--\r\n";
        let decoded = json_unescape(multipart, &b);
        assert!(has(decoded, b"{\"__proto__\":{\"x\":1}"));
        assert!(has(decoded, b"\"resolved_model\""));
        let stray_quote = br#"x" {"\u005f_proto__":1}"#;
        assert!(has(json_unescape(stray_quote, &b), b"\"__proto__\""));
        assert_eq!(
            json_unescape(br#"{"constr\u0075ctor":{"prototype":{}}}"#, &b),
            br#"{"constructor":{"prototype":{}}}"#
        );
        assert_eq!(json_unescape(b"tail\\", &b), b"tail\\");
    }

    #[test]
    fn json_unescape_keeps_literal_text_literal() {
        let b = Bump::new();
        let plain = br#"{"name":"constructor","kind":"prototype"}"#;
        assert!(std::ptr::eq(json_unescape(plain, &b), &plain[..]));
        let escaped_backslash = br#"{"doc":"write \\u005f_proto__ to escape","q":"a\"b"}"#;
        assert_eq!(json_unescape(escaped_backslash, &b), escaped_backslash);
        assert_eq!(
            json_unescape(br#"{"a":"x\u0022:{\u0022prototype\u0022"}"#, &b),
            br#"{"a":"x\":{\"prototype\""}"#
        );
    }
}
