use crate::Detection;
use memchr::memchr;

pub fn detect(input: &[u8]) -> Detection {
    let mut confidence: u32 = 0;
    let mut signature = "xss/heuristic";

    let mut i = 0;
    let n = input.len();
    while i < n {
        match memchr(b'<', &input[i..]) {
            Some(rel) => {
                let p = i + rel;
                let (weight, sig, advance) = inspect_tag(input, p);
                if weight > confidence {
                    signature = sig;
                }
                confidence += weight;
                i = p + advance.max(1);
            }
            None => break,
        }
    }

    if has_event_handler(input) {
        confidence += 45;
        if confidence == 45 {
            signature = "xss/event-handler";
        }
    }

    for (needle, weight, sig) in SCHEMES {
        if find_url_ci(input, needle) {
            confidence += *weight;
            signature = sig;
        }
    }

    let mut sinks = 0u32;
    for needle in JS_SINKS {
        if find_ci(input, needle).is_some() {
            sinks += 1;
        }
    }
    if sinks > 0 {
        confidence += 20 + (sinks - 1) * 10;
        if confidence <= 40 {
            signature = "xss/js-sink";
        }
    }

    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn inspect_tag(input: &[u8], lt: usize) -> (u32, &'static str, usize) {
    let n = input.len();
    let mut j = lt + 1;
    if j < n && (input[j] == b'/' || input[j] == b'!') {
        j += 1;
    }
    let name_start = j;
    while j < n && (input[j].is_ascii_alphanumeric() || input[j] == b'-') {
        j += 1;
    }
    let name = &input[name_start..j];
    if name.is_empty() {
        return (0, "", 1);
    }

    let close = memchr(b'>', &input[j..]).map(|r| j + r).unwrap_or(n);
    let body = &input[j..close];

    let base = tag_weight(name);
    let mut weight = base;
    let mut sig = tag_signature(name);

    if attr_is_dangerous(body) {
        weight += 45;
        sig = "xss/tag-with-handler";
    }

    (weight, sig, close - lt + 1)
}

fn tag_weight(name: &[u8]) -> u32 {
    let mut buf = [0u8; 16];
    if name.len() > buf.len() {
        return 0;
    }
    for (d, &s) in buf.iter_mut().zip(name.iter()) {
        *d = s.to_ascii_lowercase();
    }
    let lname = &buf[..name.len()];
    match lname {
        b"script" => 85,
        b"iframe" | b"object" | b"embed" | b"frame" | b"frameset" => 60,
        b"svg" | b"math" | b"form" | b"isindex" | b"base" => 40,
        b"img" | b"image" | b"video" | b"audio" | b"source" | b"body" | b"style" | b"link"
        | b"meta" | b"input" | b"details" | b"marquee" | b"select" | b"textarea" | b"template"
        | b"a" | b"div" | b"table" | b"td" | b"button" | b"keygen" => 20,
        _ => 0,
    }
}

fn tag_signature(name: &[u8]) -> &'static str {
    let mut buf = [0u8; 16];
    if name.len() > buf.len() {
        return "xss/tag";
    }
    for (d, &s) in buf.iter_mut().zip(name.iter()) {
        *d = s.to_ascii_lowercase();
    }
    match &buf[..name.len()] {
        b"script" => "xss/script-tag",
        b"iframe" | b"object" | b"embed" => "xss/embed-tag",
        b"svg" => "xss/svg-tag",
        _ => "xss/tag",
    }
}

fn attr_is_dangerous(body: &[u8]) -> bool {
    has_event_handler(body)
        || find_url_ci(body, b"javascript:")
        || find_url_ci(body, b"vbscript:")
        || find_ci(body, b"srcdoc").is_some()
        || find_ci(body, b"formaction").is_some()
        || find_ci(body, b"xlink:href").is_some()
        || find_ci(body, b"expression(").is_some()
}

fn has_event_handler(input: &[u8]) -> bool {
    let n = input.len();
    let mut i = 0;
    while i + 3 < n {
        let boundary = i == 0 || !input[i - 1].is_ascii_alphanumeric();
        if boundary && (input[i] | 0x20) == b'o' && (input[i + 1] | 0x20) == b'n' {
            let mut j = i + 2;
            let mut alpha = 0;
            while j < n && (input[j] | 0x20).is_ascii_lowercase() {
                j += 1;
                alpha += 1;
            }
            if alpha >= 1 {
                while j < n && matches!(input[j], b' ' | b'\t' | b'\n' | b'\r' | 0x0C) {
                    j += 1;
                }
                if j < n && input[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn find_url_ci(hay: &[u8], needle: &[u8]) -> bool {
    if !hay.iter().any(|&b| matches!(b, b'\t' | b'\n' | b'\r')) {
        return find_ci(hay, needle).is_some();
    }
    let first = needle[0];
    'start: for i in 0..hay.len() {
        if !hay[i].eq_ignore_ascii_case(&first) {
            continue;
        }
        let mut j = i;
        for &want in needle {
            while j < hay.len() && matches!(hay[j], b'\t' | b'\n' | b'\r') {
                j += 1;
            }
            if j >= hay.len() || !hay[j].eq_ignore_ascii_case(&want) {
                continue 'start;
            }
            j += 1;
        }
        return true;
    }
    false
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        if hay[i].eq_ignore_ascii_case(&first)
            && hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

const SCHEMES: &[(&[u8], u32, &str)] = &[
    (b"javascript:", 50, "xss/javascript-uri"),
    (b"vbscript:", 50, "xss/vbscript-uri"),
    (b"data:text/html", 45, "xss/data-uri"),
    (b"data:application/x", 30, "xss/data-uri"),
];

const JS_SINKS: &[&[u8]] = &[
    b"eval(",
    b"alert(",
    b"prompt(",
    b"confirm(",
    b"document.cookie",
    b"document.write",
    b"window.location",
    b"fromcharcode",
    b"settimeout(",
    b"setinterval(",
    b"onerror",
    b"innerhtml",
];
