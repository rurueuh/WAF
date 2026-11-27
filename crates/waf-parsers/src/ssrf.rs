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

pub fn detect(input: &[u8]) -> Detection {
    let s = trim(input);
    if s.is_empty() {
        return Detection::NONE;
    }
    let mut confidence: u32 = 0;
    let mut signature = "ssrf/heuristic";

    let (scheme, rest) = match memmem::find(s, b"://") {
        Some(p) => (&s[..p], &s[p + 3..]),
        None if s.starts_with(b"//") => (&s[..0], &s[2..]),
        None => (&s[..0], s),
    };
    if !scheme.is_empty()
        && DANGEROUS_SCHEMES
            .iter()
            .any(|d| scheme.eq_ignore_ascii_case(d))
    {
        confidence += 70;
        signature = "ssrf/scheme";
    }

    let authority_end = memchr3(b'/', b'?', b'#', rest).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if scheme.is_empty() && !s.starts_with(b"//") && memchr3(b'.', b':', b'[', authority).is_none()
    {
        return finish(confidence, signature);
    }
    if authority.is_empty() || memchr(b' ', authority).is_some() {
        return finish(confidence, signature);
    }
    let host_port = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => {
            confidence += 15;
            if signature == "ssrf/heuristic" {
                signature = "ssrf/userinfo";
            }
            &authority[at + 1..]
        }
        None => authority,
    };
    let host = if host_port.starts_with(b"[") {
        match memchr(b']', host_port) {
            Some(e) => &host_port[1..e],
            None => &host_port[1..],
        }
    } else {
        match memchr(b':', host_port) {
            Some(c) => &host_port[..c],
            None => host_port,
        }
    };
    let host = host.strip_suffix(b".").unwrap_or(host);
    let schemeless = scheme.is_empty() && !s.starts_with(b"//");
    if schemeless && host.iter().filter(|&&b| b == b'.').count() != 3 && parse_ipv4(host).is_some()
    {
        return finish(confidence, signature);
    }
    let (weight, sig) = classify_host(host);
    if weight > 0 {
        confidence += weight;
        signature = sig;
    }
    finish(confidence, signature)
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
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if last.is_ascii_whitespace() {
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
