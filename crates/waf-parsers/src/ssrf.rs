use crate::Detection;
use memchr::{memchr, memchr3, memmem};

const DANGEROUS_SCHEMES: &[&[u8]] = &[
    b"file", b"gopher", b"dict", b"ldap", b"ldaps", b"tftp", b"ftp", b"sftp", b"jar", b"netdoc",
    b"php", b"expect", b"data",
];

const WILDCARD_DNS: &[&[u8]] = &[
    b".localtest.me",
    b".nip.io",
    b".sslip.io",
    b".xip.io",
    b".lvh.me",
    b".vcap.me",
];

const SPECIAL_SCHEMES: &[&[u8]] = &[b"http", b"https", b"ws", b"wss", b"ftp"];

const SCHEME_SCRATCH: usize = 8;
const HOST_SCRATCH: usize = 512;
const OBFUSCATED_HOST: (u32, &str) = (50, "ssrf/obfuscated-host");

struct Target<'a> {
    dangerous: bool,
    anchored: bool,
    rest: &'a [u8],
}

pub fn detect(input: &[u8]) -> Detection {
    let s = trim(input);
    if s.is_empty() {
        return Detection::NONE;
    }
    let target = locate(s);
    let mut confidence: u32 = 0;
    let mut signature = "ssrf/heuristic";
    if target.dangerous {
        confidence += 70;
        signature = "ssrf/scheme";
    }

    let rest = target.rest;
    let authority_end = memchr3(b'/', b'?', b'#', rest).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if !target.anchored && memchr3(b'.', b':', b'[', authority).is_none() {
        return finish(confidence, signature);
    }
    let mut best = score_authority(authority, !target.anchored);
    if let Some(backslash) = memchr(b'\\', authority) {
        let whatwg = score_authority(&authority[..backslash], !target.anchored);
        if whatwg.0 > best.0 {
            best = whatwg;
        }
    }
    if best.0 > 0 {
        confidence += best.0;
        if signature == "ssrf/heuristic" || best.1 != "ssrf/userinfo" {
            signature = best.1;
        }
    }
    finish(confidence, signature)
}

fn locate(s: &[u8]) -> Target<'_> {
    if let Some((scheme, len, after)) = leading_scheme(s) {
        let scheme = &scheme[..len];
        let special = SPECIAL_SCHEMES.contains(&scheme);
        let dangerous = DANGEROUS_SCHEMES.contains(&scheme);
        let (slashes, first_two, end) = slash_run(s, after, special);
        if special {
            return Target {
                dangerous: dangerous && slashes > 0,
                anchored: true,
                rest: &s[end..],
            };
        }
        if slashes >= 2 {
            return Target {
                dangerous,
                anchored: true,
                rest: &s[first_two..],
            };
        }
        if dangerous && slashes == 1 {
            return Target {
                dangerous,
                anchored: true,
                rest: &s[s.len()..],
            };
        }
    }
    match memmem::find(s, b"://") {
        Some(p) => Target {
            dangerous: DANGEROUS_SCHEMES
                .iter()
                .any(|d| s[..p].eq_ignore_ascii_case(d)),
            anchored: true,
            rest: &s[p + 3..],
        },
        None if s.starts_with(b"//") => Target {
            dangerous: false,
            anchored: true,
            rest: &s[2..],
        },
        None => Target {
            dangerous: false,
            anchored: false,
            rest: s,
        },
    }
}

fn is_url_whitespace(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r')
}

fn leading_scheme(s: &[u8]) -> Option<([u8; SCHEME_SCRATCH], usize, usize)> {
    let mut name = [0u8; SCHEME_SCRATCH];
    let mut len = 0;
    for (i, &b) in s.iter().enumerate() {
        if is_url_whitespace(b) {
            continue;
        }
        if b == b':' {
            return (len > 0).then_some((name, len, i + 1));
        }
        let allowed = b.is_ascii_alphabetic()
            || (len > 0 && (b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')));
        if !allowed || len == SCHEME_SCRATCH {
            return None;
        }
        name[len] = b.to_ascii_lowercase();
        len += 1;
    }
    None
}

fn slash_run(s: &[u8], from: usize, backslash: bool) -> (usize, usize, usize) {
    let mut count = 0;
    let mut first_two = from;
    let mut i = from;
    while let Some(&b) = s.get(i) {
        let slash = b == b'/' || (backslash && b == b'\\');
        if !slash && !is_url_whitespace(b) {
            break;
        }
        i += 1;
        if slash {
            count += 1;
            if count == 2 {
                first_two = i;
            }
        }
    }
    (count, first_two, i)
}

fn score_authority(authority: &[u8], schemeless: bool) -> (u32, &'static str) {
    if authority.is_empty() || memchr(b' ', authority).is_some() {
        return (0, "");
    }
    let (userinfo, host_port) = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => (15, &authority[at + 1..]),
        None => (0, authority),
    };
    let lead = host_port
        .iter()
        .position(|&b| !is_url_whitespace(b))
        .unwrap_or(host_port.len());
    let host_port = &host_port[lead..];
    let (host, bracketed) = if host_port.starts_with(b"[") {
        match memchr(b']', host_port) {
            Some(e) => (&host_port[1..e], true),
            None => (&host_port[1..], true),
        }
    } else {
        match memchr(b':', host_port) {
            Some(c) => (&host_port[..c], false),
            None => (host_port, false),
        }
    };
    let (weight, sig) = score_host(host, bracketed, schemeless);
    if weight > 0 {
        (userinfo + weight, sig)
    } else if userinfo > 0 {
        (userinfo, "ssrf/userinfo")
    } else {
        (0, "")
    }
}

fn score_host(host: &[u8], bracketed: bool, schemeless: bool) -> (u32, &'static str) {
    let plain = host
        .iter()
        .all(|&b| b.is_ascii() && b != b'%' && !is_url_whitespace(b));
    if plain {
        return score_canonical_host(host, schemeless);
    }
    let mut scratch = [0u8; HOST_SCRATCH];
    let Some(decoded) = decode_host(host, !bracketed, &mut scratch) else {
        return if schemeless { (0, "") } else { OBFUSCATED_HOST };
    };
    let (len, styled) = if bracketed {
        (decoded, false)
    } else {
        map_unicode(&mut scratch, decoded)
    };
    let scored = score_canonical_host(&scratch[..len], schemeless);
    if scored.0 == 0 && styled && !schemeless {
        return OBFUSCATED_HOST;
    }
    scored
}

fn score_canonical_host(host: &[u8], schemeless: bool) -> (u32, &'static str) {
    let host = host.strip_suffix(b".").unwrap_or(host);
    if schemeless && host.iter().filter(|&&b| b == b'.').count() != 3 && parse_ipv4(host).is_some()
    {
        return (0, "");
    }
    classify_host(host)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_host(host: &[u8], percent: bool, out: &mut [u8; HOST_SCRATCH]) -> Option<usize> {
    let mut len = 0;
    let mut i = 0;
    while i < host.len() {
        let b = host[i];
        i += 1;
        if is_url_whitespace(b) {
            continue;
        }
        let mut byte = b;
        if percent && b == b'%' {
            let hi = host.get(i).copied().and_then(hex_value);
            let lo = host.get(i + 1).copied().and_then(hex_value);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                byte = (hi << 4) | lo;
                i += 2;
            }
        }
        *out.get_mut(len)? = byte;
        len += 1;
    }
    Some(len)
}

enum Mapped {
    Keep,
    Drop,
    Styled,
    One(u8),
    Two(u8, u8),
}

fn map_code_point(c: u32) -> Mapped {
    let offset = |base: u32, first: u8| Mapped::One(first + (c - base) as u8);
    match c {
        0xFF01..=0xFF5E => offset(0xFF01, b'!'),
        0x3002 | 0xFF61 | 0x2024 | 0xFE52 => Mapped::One(b'.'),
        0x24EA | 0x2070 => Mapped::One(b'0'),
        0x00B9 => Mapped::One(b'1'),
        0x00B2 | 0x00B3 => offset(0x00B2, b'2'),
        0x2074..=0x2079 => offset(0x2074, b'4'),
        0x2080..=0x2089 => offset(0x2080, b'0'),
        0x2460..=0x2468 => offset(0x2460, b'1'),
        0x2469..=0x2473 => {
            let n = (c - 0x2469 + 10) as u8;
            Mapped::Two(b'0' + n / 10, b'0' + n % 10)
        }
        0x24B6..=0x24CF => offset(0x24B6, b'a'),
        0x24D0..=0x24E9 => offset(0x24D0, b'a'),
        0x1D7CE..=0x1D7FF => Mapped::One(b'0' + ((c - 0x1D7CE) % 10) as u8),
        0x1FBF0..=0x1FBF9 => offset(0x1FBF0, b'0'),
        0x017F => Mapped::One(b's'),
        0x212A => Mapped::One(b'k'),
        0x00AD
        | 0x034F
        | 0x180B..=0x180F
        | 0x200B..=0x200D
        | 0x2060..=0x2064
        | 0xFE00..=0xFE0F
        | 0xFEFF => Mapped::Drop,
        0x2071..=0x209F
        | 0x2100..=0x218F
        | 0x2474..=0x24FF
        | 0x3200..=0x33FF
        | 0x1D400..=0x1D7CD
        | 0x1F100..=0x1F1FF => Mapped::Styled,
        _ => Mapped::Keep,
    }
}

fn decode_utf8(s: &[u8]) -> Option<(u32, usize)> {
    let first = *s.first()?;
    let (len, init) = match first {
        0xC2..=0xDF => (2, (first & 0x1F) as u32),
        0xE0..=0xEF => (3, (first & 0x0F) as u32),
        0xF0..=0xF4 => (4, (first & 0x07) as u32),
        _ => return None,
    };
    let tail = s.get(1..len)?;
    let mut c = init;
    for &b in tail {
        if b & 0xC0 != 0x80 {
            return None;
        }
        c = (c << 6) | (b & 0x3F) as u32;
    }
    Some((c, len))
}

fn map_unicode(buf: &mut [u8; HOST_SCRATCH], len: usize) -> (usize, bool) {
    let mut styled = false;
    let mut read = 0;
    let mut write = 0;
    while read < len {
        let Some((c, width)) = decode_utf8(&buf[read..len]) else {
            buf[write] = buf[read];
            read += 1;
            write += 1;
            continue;
        };
        match map_code_point(c) {
            Mapped::One(a) => {
                buf[write] = a;
                write += 1;
            }
            Mapped::Two(a, b) => {
                buf[write] = a;
                buf[write + 1] = b;
                write += 2;
            }
            Mapped::Drop => {}
            kept => {
                styled |= matches!(kept, Mapped::Styled);
                buf.copy_within(read..read + width, write);
                write += width;
            }
        }
        read += width;
    }
    (write, styled)
}

fn finish(confidence: u32, signature: &'static str) -> Detection {
    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if *first <= b' ' {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if *last <= b' ' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn ends_with_ci(s: &[u8], suffix: &[u8]) -> bool {
    s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

pub fn classify_host(host: &[u8]) -> (u32, &'static str) {
    let host = host.strip_suffix(b".").unwrap_or(host);
    if host.is_empty() {
        return (0, "");
    }
    if host.eq_ignore_ascii_case(b"localhost") || ends_with_ci(host, b".localhost") {
        return (70, "ssrf/loopback");
    }
    if host.eq_ignore_ascii_case(b"metadata.google.internal")
        || host.eq_ignore_ascii_case(b"metadata")
        || host.eq_ignore_ascii_case(b"instance-data")
        || host.eq_ignore_ascii_case(b"kubernetes.default.svc")
        || ends_with_ci(host, b".internal")
    {
        return (90, "ssrf/metadata");
    }
    if WILDCARD_DNS.iter().any(|d| ends_with_ci(host, d)) {
        return (60, "ssrf/wildcard-dns");
    }
    if memchr(b':', host).is_some() {
        return classify_ipv6(host);
    }
    if let Some(ip) = parse_ipv4(host) {
        return classify_ipv4(ip);
    }
    (0, "")
}

fn classify_ipv4(ip: u32) -> (u32, &'static str) {
    let a = (ip >> 24) & 0xFF;
    let b = (ip >> 16) & 0xFF;
    if a == 169 && b == 254 {
        return (90, "ssrf/metadata");
    }
    if ip == 0x6464_64C8 {
        return (90, "ssrf/metadata");
    }
    if a == 127 || a == 0 {
        return (70, "ssrf/loopback");
    }
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return (60, "ssrf/private");
    }
    if a == 100 && (64..=127).contains(&b) {
        return (60, "ssrf/private");
    }
    (0, "")
}

fn classify_ipv6(host: &[u8]) -> (u32, &'static str) {
    let bare = match memchr(b'%', host) {
        Some(p) => &host[..p],
        None => host,
    };
    let parsed = core::str::from_utf8(bare)
        .ok()
        .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok());
    let Some(addr) = parsed else {
        return classify_ipv6_text(host);
    };
    let seg = addr.segments();
    let v4 = |s: [u16; 8]| ((s[6] as u32) << 16) | s[7] as u32;
    if addr.is_loopback() || addr.is_unspecified() {
        return (70, "ssrf/loopback");
    }
    let mapped = seg[..5] == [0; 5] && seg[5] == 0xffff;
    let compatible = seg[..6] == [0; 6];
    let nat64 = seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    if mapped || compatible || nat64 {
        let (score, sig) = classify_ipv4(v4(seg));
        return if score >= 50 {
            (score, sig)
        } else {
            (50, "ssrf/mapped-ipv4")
        };
    }
    match seg[0] & 0xffc0 {
        0xfe80 => return (60, "ssrf/link-local"),
        0xfec0 => return (60, "ssrf/private"),
        _ => {}
    }
    if seg[0] & 0xfe00 == 0xfc00 {
        return (60, "ssrf/private");
    }
    (0, "")
}

fn classify_ipv6_text(h: &[u8]) -> (u32, &'static str) {
    if h.len() >= 7 && h[..7].eq_ignore_ascii_case(b"::ffff:") {
        return match parse_ipv4(&h[7..]) {
            Some(ip) => classify_ipv4(ip),
            None => (50, "ssrf/mapped-ipv4"),
        };
    }
    if h.len() >= 5 && h[..5].eq_ignore_ascii_case(b"fe80:") {
        return (60, "ssrf/link-local");
    }
    if h.len() >= 2 && (h[..2].eq_ignore_ascii_case(b"fd") || h[..2].eq_ignore_ascii_case(b"fc")) {
        return (60, "ssrf/private");
    }
    (0, "")
}

fn parse_part(p: &[u8]) -> Option<u64> {
    if p.is_empty() {
        return None;
    }
    let (digits, radix) = if p.len() > 2 && (p[1] | 0x20) == b'x' && p[0] == b'0' {
        (&p[2..], 16u64)
    } else if p.len() > 1 && p[0] == b'0' {
        (&p[1..], 8u64)
    } else {
        (p, 10u64)
    };
    if digits.is_empty() {
        return Some(0);
    }
    let mut v: u64 = 0;
    for &c in digits {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'f' | b'A'..=b'F' if radix == 16 => ((c | 0x20) - b'a' + 10) as u64,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        v = v.checked_mul(radix)?.checked_add(d)?;
        if v > u32::MAX as u64 {
            return None;
        }
    }
    Some(v)
}

pub fn parse_ipv4(host: &[u8]) -> Option<u32> {
    let mut parts = [0u64; 4];
    let mut n = 0;
    for p in host.split(|&b| b == b'.') {
        if n == 4 {
            return None;
        }
        parts[n] = parse_part(p)?;
        n += 1;
    }
    let ip = match n {
        1 => parts[0],
        2 => {
            if parts[0] > 255 || parts[1] > 0xFF_FFFF {
                return None;
            }
            (parts[0] << 24) | parts[1]
        }
        3 => {
            if parts[0] > 255 || parts[1] > 255 || parts[2] > 0xFFFF {
                return None;
            }
            (parts[0] << 24) | (parts[1] << 16) | parts[2]
        }
        4 => {
            if parts.iter().any(|&p| p > 255) {
                return None;
            }
            (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        }
        _ => return None,
    };
    if ip > u32::MAX as u64 {
        return None;
    }
    Some(ip as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_THRESHOLD;

    fn hit(s: &[u8]) -> bool {
        detect(s).is_match(DEFAULT_THRESHOLD)
    }

    #[test]
    fn whatwg_slash_and_backslash_forms() {
        for p in [
            &b"http:///169.254.169.254/latest/meta-data/"[..],
            b"http:////////127.0.0.1/",
            b"http:/127.0.0.1/admin",
            b"http:127.0.0.1/",
            b"https:localhost",
            b"HTTP:\\\\127.0.0.1\\admin",
            b"http:\\\\metadata.google.internal\\path",
            b"http://169.254.169.254\\latest\\meta-data\\",
            b"http:/\\169.254.169.254/",
            b"ws:\\/10.0.0.5:8080/socket",
            b"wss:/localhost/",
            b"ftp:\\10.0.0.5\\pub",
            b"http://127.0.0.1\\@example.com/",
            b"http://example.com\\@127.0.0.1/",
            b"//127.0.0.1\\x",
            b"http:2130706433",
            b"file:/etc/passwd",
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn whatwg_forms_of_public_hosts_pass() {
        for p in [
            &b"https://example.com/a?b=c#frag"[..],
            b"http:///example.com/",
            b"http:/example.com/path",
            b"https:example.com",
            b"http:\\\\example.com\\path",
            b"https://example.com\\path\\to",
            b"https://my-app-01.example.co.uk:8443/a\\b",
            b"wss://stream.example.com/socket",
            b"http: error 500",
            b"https:",
            b"http://",
            b"C:\\Users\\alice\\report.txt",
            b"\\\\fileserver.example.com\\share",
            b"data:image/png;base64,iVBORw0KGgo=",
            b"file:report.pdf",
            b"ftp: connection refused",
            b"urn:isbn:0451450523",
            b"tel:+33123456789",
        ] {
            assert!(!hit(p), "false positive {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn tab_and_newline_are_removed_like_a_url_parser() {
        for p in [
            &b"http://169.254.169\t.254/latest/meta-data/"[..],
            b"http://local\thost/",
            b"http://127.0.\r\n0.1/",
            b"ht\ttp://127.0.0.1/",
            b"http:\t//127.0.0.1/",
            b"http:/\n/127.0.0.1/",
            b"http://\t[::1]/",
            b"http://[::\t1]/",
            b"http://user@\t10.0.0.5/",
            b"\x00\x01http://127.0.0.1/\x1f",
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
        assert!(!hit(b"https://exa\tmple.com/a\tb"));
        assert!(!hit(b"line one\nline two: 12:30"));
    }

    #[test]
    fn percent_encoded_hosts_are_decoded() {
        for p in [
            &b"http://%31%36%39.254.169.254/latest/"[..],
            b"http://%6c%6F%63alhost/",
            b"http://127.0.0%2e1/",
            b"http://%EF%BC%91%EF%BC%92%EF%BC%97.0.0.1/",
            b"//%31%30.0.0.5/",
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
        for p in [
            &b"https://example.com/%31%32%37.0.0.1"[..],
            b"https://ex%61mple.com/",
            b"https://example.com/?q=100%25",
            b"100%.done",
            b"http://[2606:4700:4700::1111%25eth0]/",
        ] {
            assert!(!hit(p), "false positive {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn unicode_digit_and_dot_forms_are_mapped() {
        for p in [
            "http://①②⑦.⓪.⓪.①/",
            "http://１２７．０．０．１/",
            "http://169。254。169。254/latest/",
            "http://127｡0｡0｡1/",
            "http://⑩.0.0.5/",
            "http://ｌｏｃａｌｈｏｓｔ/",
            "http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ:8080/",
            "http://localho\u{17F}t/",
            "http://1\u{AD}27.0.0.1/",
            "http://127.0.0.1\u{200B}/",
            "http://𝟏𝟐𝟕.𝟎.𝟎.𝟏/",
            "http://¹²⁷.₀.₀.₁/",
            "http://metadata.google.internal。/",
            "http://ｍetadata/",
        ] {
            assert!(hit(p.as_bytes()), "missed {p}");
        }
        assert_eq!(
            detect("http://①②⑦.⓪.⓪.①/".as_bytes()).signature,
            "ssrf/loopback"
        );
    }

    #[test]
    fn hosts_that_cannot_be_canonicalised_are_suspicious() {
        let styled = detect("http://𝐥𝐨𝐜𝐚𝐥𝐡𝐨𝐬𝐭/".as_bytes());
        assert_eq!(styled.signature, "ssrf/obfuscated-host");
        assert!(styled.is_match(DEFAULT_THRESHOLD));
        let mut long = b"http://".to_vec();
        for _ in 0..600 {
            long.extend_from_slice(b"%30");
        }
        long.extend_from_slice(b"177.0.0.1/");
        assert!(hit(&long));
        let mut zeros = b"http://".to_vec();
        zeros.extend(std::iter::repeat_n(b'0', 600));
        zeros.extend_from_slice(b"177.0.0.1/");
        assert_eq!(detect(&zeros).signature, "ssrf/loopback");
    }

    #[test]
    fn public_idn_hosts_pass() {
        for p in [
            "https://bücher.example/katalog",
            "https://例え.jp/",
            "https://пример.рф/страница",
            "https://xn--bcher-kva.example/",
            "https://ｅｘａｍｐｌｅ．ｃｏｍ/",
            "https://café-01.example.com:8443/",
            "https://example.com/①②⑦.⓪.⓪.①",
            "https://example.com/?next=１２７．０．０．１",
            "prix: 10€ · café.au.lait",
            "x².y",
            "①.第一章",
        ] {
            assert!(!hit(p.as_bytes()), "false positive {p}");
        }
    }

    #[test]
    fn long_userinfo_does_not_hide_the_host() {
        let mut p = b"http://".to_vec();
        p.extend(std::iter::repeat_n(b'a', 5000));
        p.extend_from_slice(b"@169.254.169.254/");
        assert!(hit(&p));
        let mut benign = b"http://".to_vec();
        benign.extend(std::iter::repeat_n(b'a', 5000));
        benign.extend_from_slice(b"@example.com/");
        assert!(!hit(&benign));
    }

    #[test]
    fn trailing_dot_hosts() {
        for p in [
            &b"http://127.0.0.1./"[..],
            b"http://localhost./admin",
            b"http://169.254.169.254./latest",
            b"http://metadata.google.internal./",
            b"http://[::1]./",
        ] {
            assert!(hit(p), "{}", String::from_utf8_lossy(p));
        }
        assert!(!hit(b"http://example.com./"));
    }

    #[test]
    fn metadata_and_loopback_targets() {
        for p in [
            &b"http://169.254.169.254/latest/meta-data/"[..],
            b"http://metadata.google.internal/computeMetadata/v1/",
            b"http://127.0.0.1:8080/admin",
            b"http://localhost/",
            b"http://[::1]/",
            b"http://2130706433/",
            b"http://0x7f000001/",
            b"http://017700000001/",
            b"http://127.1/",
            b"http://0/",
            b"http://evil.com@127.0.0.1/",
            b"http://[::ffff:127.0.0.1]/",
            b"http://169.254.169.254.nip.io/",
            b"http://10.0.0.5/internal",
            b"//127.0.0.1/",
            b"127.0.0.1:6379",
            b"10.0.0.5:22",
            b"localhost:8080",
            b"//2130706433/",
            b"http://127.1:80/",
            b"http://[::ffff:7f00:1]:8080/admin",
            b"http://[::ffff:a00:5]/",
            b"http://[0:0:0:0:0:ffff:127.0.0.1]/",
            b"http://[0000::1]/",
            b"http://[::0:1]/",
            b"http://[::127.0.0.1]/",
            b"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
            b"http://[fe80::1%25eth0]/",
            b"http://[fd00::5]/",
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn dangerous_schemes() {
        for p in [
            &b"file:///etc/passwd"[..],
            b"gopher://127.0.0.1:6379/_SET",
            b"dict://localhost:11211/stats",
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn benign_urls_pass() {
        for p in [
            &b"https://example.com/page?x=1"[..],
            b"https://cdn.jsdelivr.net/npm/react@18/umd/react.js",
            b"http://93.184.216.34/",
            b"http://[2606:4700:4700::1111]/",
            b"https://[2a00:1450:4007:80e::200e]/search",
            b"https://api.github.com/repos/a/b",
            b"hello world",
            b"https://example.com/?next=/dashboard",
            b"mailto:someone@example.com",
            b"8.8.8.8",
            b"2",
            b"0",
            b"4294967295",
            b"1:0",
            b"2:1",
            b"12:30",
            b"0:00",
            b"10:15:00",
            b"1.5:3",
            b"ratio 3:2",
        ] {
            assert!(!hit(p), "false positive {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn ipv4_forms() {
        assert_eq!(parse_ipv4(b"127.0.0.1"), Some(0x7F00_0001));
        assert_eq!(parse_ipv4(b"2130706433"), Some(0x7F00_0001));
        assert_eq!(parse_ipv4(b"0x7f.1"), Some(0x7F00_0001));
        assert_eq!(parse_ipv4(b"example.com"), None);
        assert_eq!(parse_ipv4(b"256.1.1.1"), None);
    }
}
