use crate::Detection;
use memchr::{memchr, memchr2_iter, memchr_iter};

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

    match event_handler(input) {
        Handler::None => {}
        found => {
            if confidence == 0 {
                signature = "xss/event-handler";
            }
            confidence += if found == Handler::Call { 60 } else { 45 };
        }
    }

    for (needle, weight, sig) in SCHEMES {
        if find_url_ci(input, needle) && !(*needle == SCRIPT_SCHEME && scheme_is_prose(input)) {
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

    if let Some((weight, sig)) = script_call(input) {
        if confidence < 50 {
            signature = sig;
        }
        confidence += weight;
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
    event_handler(body) != Handler::None
        || find_url_ci(body, b"javascript:")
        || find_url_ci(body, b"vbscript:")
        || find_ci(body, b"srcdoc").is_some()
        || find_ci(body, b"formaction").is_some()
        || find_ci(body, b"xlink:href").is_some()
        || find_ci(body, b"expression(").is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Handler {
    None,
    Attribute,
    Call,
}

fn event_handler(input: &[u8]) -> Handler {
    let n = input.len();
    let mut found = Handler::None;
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
                    if is_known_event(&input[i + 2..i + 2 + alpha]) && value_calls(&input[j + 1..])
                    {
                        return Handler::Call;
                    }
                    found = Handler::Attribute;
                }
            }
        }
        i += 1;
    }
    found
}

fn is_known_event(name: &[u8]) -> bool {
    EVENTS
        .iter()
        .any(|e| name.len() >= e.len() && name[..e.len()].eq_ignore_ascii_case(e))
}

fn value_calls(value: &[u8]) -> bool {
    value
        .iter()
        .take(HANDLER_REACH)
        .take_while(|b| !matches!(b, b'&' | b'>'))
        .any(|b| matches!(b, b'(' | b'`'))
}

fn scheme_is_prose(input: &[u8]) -> bool {
    let Some(first) = find_ci(input, SCRIPT_SCHEME) else {
        return false;
    };
    let mut rest = &input[first + SCRIPT_SCHEME.len()..];
    loop {
        let next = find_ci(rest, SCRIPT_SCHEME);
        let text = &rest[..next.unwrap_or(rest.len())];
        if !matches!(text.first(), Some(b' ' | b'+')) || looks_like_code(&text[..value_end(text)]) {
            return false;
        }
        match next {
            Some(at) => rest = &rest[at + SCRIPT_SCHEME.len()..],
            None => return true,
        }
    }
}

fn looks_like_code(text: &[u8]) -> bool {
    text.iter()
        .any(|b| matches!(b, b'`' | b'=' | b'{' | b'$' | b'[' | b'\\'))
        || text
            .windows(2)
            .any(|w| w[1] == b'(' && (w[0].is_ascii_alphanumeric() || w[0] == b'_') || w == b"()")
}

fn value_end(rest: &[u8]) -> usize {
    memchr_iter(b'&', rest)
        .find(|&at| {
            let name = rest[at + 1..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                .count();
            name > 0 && rest.get(at + 1 + name) == Some(&b'=')
        })
        .unwrap_or(rest.len())
}

fn script_call(input: &[u8]) -> Option<(u32, &'static str)> {
    let breakouts = quote_breakouts(input);
    let mut best: Option<(u32, &'static str)> = None;
    let (mut ticks, mut counted) = (0, 0);
    let mut i = 0;
    while i < input.len() {
        let starts = is_name_byte(input[i]) && (i == 0 || !is_name_byte(input[i - 1]));
        if !starts {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < input.len() && is_name_byte(input[end]) {
            end += 1;
        }
        let name = &input[i..end];
        let rest = &input[end..];
        if name.eq_ignore_ascii_case(b"document") && reads_cookie(rest) {
            return Some((60, "xss/cookie-access"));
        }
        if CALLABLE.iter().any(|c| name.eq_ignore_ascii_case(c)) {
            ticks += memchr_iter(b'`', &input[counted..i]).count();
            counted = i;
            if calls_indirectly(input, i, rest, ticks % 2 == 1) {
                return Some((60, "xss/indirect-call"));
            }
            if rest.first() == Some(&b'(') {
                if name.eq_ignore_ascii_case(b"eval") && decodes_text(rest) {
                    return Some((60, "xss/decoded-script"));
                }
                if breakouts.reach(i) && !is_plural_ending(rest) {
                    best = Some((40, "xss/quote-breakout"));
                }
            }
        }
        i = end;
    }
    best
}

fn is_plural_ending(rest: &[u8]) -> bool {
    rest.starts_with(b"(s)") || rest.starts_with(b"(es)")
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

fn calls_indirectly(input: &[u8], start: usize, rest: &[u8], in_span: bool) -> bool {
    let before = start.checked_sub(1).map(|p| input[p]);
    if INDIRECT.iter().any(|form| rest.starts_with(form)) {
        return true;
    }
    if before == Some(b'(') && rest.starts_with(b")(") {
        return true;
    }
    let closes_span = in_span && before == Some(b' ');
    before != Some(b'`')
        && !closes_span
        && rest.first() == Some(&b'`')
        && rest
            .get(1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'$')
        && memchr(b'`', &rest[1..rest.len().min(HANDLER_REACH)]).is_some()
}

fn reads_cookie(rest: &[u8]) -> bool {
    let mut inner = rest.iter().filter(|b| **b > b' ');
    inner.next() == Some(&b'[')
        && matches!(inner.next(), Some(b'\'' | b'"' | b'`'))
        && b"cookie"
            .iter()
            .all(|want| inner.next().is_some_and(|b| b.eq_ignore_ascii_case(want)))
        && matches!(inner.next(), Some(b'\'' | b'"' | b'`'))
}

fn decodes_text(rest: &[u8]) -> bool {
    let near = &rest[..rest.len().min(HANDLER_REACH)];
    find_ci(near, b"atob(").is_some() || find_ci(near, b"fromcharcode").is_some()
}

struct Breakouts([usize; 4], usize);

impl Breakouts {
    fn reach(&self, call: usize) -> bool {
        self.0[..self.1.min(self.0.len())]
            .iter()
            .any(|at| *at < call && call - at <= BREAKOUT_REACH)
    }
}

fn quote_breakouts(input: &[u8]) -> Breakouts {
    let mut found = Breakouts([0; 4], 0);
    let mut open = [false; 2];
    let json = matches!(input.iter().find(|b| **b > b' '), Some(b'{' | b'['));
    for at in memchr2_iter(b'\'', b'"', input) {
        if json && at > 0 && input[at - 1] == b'\\' {
            continue;
        }
        let side = usize::from(input[at] == b'"');
        if !open[side] && leaves_quote(&input[at + 1..]) {
            found.0[found.1 % 4] = at;
            found.1 += 1;
        }
        open[side] = !open[side];
    }
    found
}

fn leaves_quote(rest: &[u8]) -> bool {
    match rest {
        [b'-', b' ', ..] => false,
        [first, ..] => matches!(
            first,
            b'-' | b'+' | b'*' | b'/' | b'|' | b'&' | b'^' | b';' | b',' | b')' | b'}' | b']'
        ),
        [] => false,
    }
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

const SCRIPT_SCHEME: &[u8] = b"javascript:";
const HANDLER_REACH: usize = 96;
const BREAKOUT_REACH: usize = 48;

const CALLABLE: &[&[u8]] = &[
    b"alert",
    b"prompt",
    b"confirm",
    b"eval",
    b"settimeout",
    b"setinterval",
];

const INDIRECT: &[&[u8]] = &[b"?.(", b".call(", b".apply(", b".bind("];

const EVENTS: &[&[u8]] = &[
    b"abort",
    b"after",
    b"animation",
    b"auxclick",
    b"before",
    b"begin",
    b"blur",
    b"canplay",
    b"change",
    b"click",
    b"close",
    b"contextmenu",
    b"copy",
    b"cut",
    b"dblclick",
    b"drag",
    b"drop",
    b"end",
    b"error",
    b"focus",
    b"fullscreen",
    b"gotpointer",
    b"hashchange",
    b"input",
    b"invalid",
    b"key",
    b"load",
    b"lostpointer",
    b"message",
    b"mouse",
    b"page",
    b"paste",
    b"play",
    b"pointer",
    b"popstate",
    b"progress",
    b"repeat",
    b"reset",
    b"resize",
    b"scroll",
    b"search",
    b"seek",
    b"select",
    b"show",
    b"start",
    b"submit",
    b"timeupdate",
    b"toggle",
    b"touch",
    b"transition",
    b"unhandledrejection",
    b"unload",
    b"volumechange",
    b"waiting",
    b"webkit",
    b"wheel",
];

const SCHEMES: &[(&[u8], u32, &str)] = &[
    (SCRIPT_SCHEME, 50, "xss/javascript-uri"),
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
