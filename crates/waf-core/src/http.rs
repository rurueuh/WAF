use bytes::Bytes;
use memchr::memchr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
    Http2,
    Http3,
}

impl HttpVersion {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            HttpVersion::Http10 => b"HTTP/1.0",
            HttpVersion::Http11 => b"HTTP/1.1",
            HttpVersion::Http2 => b"HTTP/2",
            HttpVersion::Http3 => b"HTTP/3",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Header {
    pub name: Bytes,
    pub value: Bytes,
}

#[derive(Clone, Debug)]
pub struct RequestView {
    method: Bytes,
    uri: Bytes,
    path: Bytes,
    query: Bytes,
    host: Bytes,
    scheme: Bytes,
    remote_addr: Bytes,
    version: HttpVersion,
    headers: Vec<Header>,
    body: Bytes,
}

impl RequestView {
    pub fn builder() -> RequestBuilder {
        RequestBuilder::default()
    }

    #[inline]
    pub fn method(&self) -> &[u8] {
        &self.method
    }
    #[inline]
    pub fn uri(&self) -> &[u8] {
        &self.uri
    }
    #[inline]
    pub fn path(&self) -> &[u8] {
        &self.path
    }
    #[inline]
    pub fn query(&self) -> &[u8] {
        &self.query
    }
    #[inline]
    pub fn host(&self) -> &[u8] {
        &self.host
    }
    #[inline]
    pub fn scheme(&self) -> &[u8] {
        &self.scheme
    }
    #[inline]
    pub fn remote_addr(&self) -> &[u8] {
        &self.remote_addr
    }
    #[inline]
    pub fn version(&self) -> HttpVersion {
        self.version
    }
    #[inline]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    #[inline]
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    pub fn head_size(&self) -> usize {
        let headers: usize = self.headers.iter().map(|h| h.value.len() + 1).sum();
        self.uri.len() + headers
    }

    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|h| eq_ignore_case(&h.name, name))
            .map(|h| h.value.as_ref())
    }

    pub fn header_values<'s, 'n>(
        &'s self,
        name: &'n [u8],
    ) -> impl Iterator<Item = &'s [u8]> + use<'s, 'n> {
        self.headers
            .iter()
            .filter(move |h| eq_ignore_case(&h.name, name))
            .map(|h| h.value.as_ref())
    }

    pub fn header_count(&self, name: &[u8]) -> usize {
        self.headers
            .iter()
            .filter(|h| eq_ignore_case(&h.name, name))
            .count()
    }

    pub fn content_type(&self) -> Option<&[u8]> {
        self.header(b"content-type")
    }

    pub fn user_agent(&self) -> Option<&[u8]> {
        self.header(b"user-agent")
    }

    pub fn content_length(&self) -> Option<usize> {
        let v = self.header(b"content-length")?;
        core::str::from_utf8(v).ok()?.trim().parse().ok()
    }

    pub fn query_param(&self, name: &[u8]) -> Option<&[u8]> {
        param_lookup(&self.query, name)
    }

    pub fn form_param(&self, name: &[u8]) -> Option<&[u8]> {
        if self
            .content_type()
            .map(|ct| starts_with_ignore_case(ct, b"application/x-www-form-urlencoded"))
            .unwrap_or(false)
        {
            param_lookup(&self.body, name)
        } else {
            None
        }
    }

    pub fn param_values<'s, 'n>(
        &'s self,
        name: &'n [u8],
    ) -> impl Iterator<Item = &'s [u8]> + use<'s, 'n> {
        let form = self
            .content_type()
            .map(|ct| starts_with_ignore_case(ct, b"application/x-www-form-urlencoded"))
            .unwrap_or(false);
        let body: &'s [u8] = if form { &self.body } else { &[] };
        param_values_in(&self.query, name).chain(param_values_in(body, name))
    }

    pub fn cookie(&self, name: &[u8]) -> Option<&[u8]> {
        for raw in self.header_values(b"cookie") {
            if let Some(v) = cookie_in(raw, name) {
                return Some(v);
            }
        }
        None
    }
}

fn cookie_in<'a>(raw: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for pair in raw.split(|&b| b == b';') {
        let pair = trim(pair);
        if let Some(eq) = memchr(b'=', pair) {
            let (k, v) = pair.split_at(eq);
            if trim(k) == name {
                return Some(trim(&v[1..]));
            }
        }
    }
    None
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn form_key_eq(raw: &[u8], name: &[u8]) -> bool {
    let mut i = 0;
    let mut k = 0;
    while i < raw.len() {
        let (b, used) = match raw[i] {
            b'+' => (b' ', 1),
            b'%' if i + 2 < raw.len() => match (hex_digit(raw[i + 1]), hex_digit(raw[i + 2])) {
                (Some(h), Some(l)) => ((h << 4) | l, 3),
                _ => (b'%', 1),
            },
            c => (c, 1),
        };
        if k >= name.len() || name[k] != b {
            return false;
        }
        k += 1;
        i += used;
    }
    k == name.len()
}

fn param_values_in<'a, 'n>(
    buf: &'a [u8],
    name: &'n [u8],
) -> impl Iterator<Item = &'a [u8]> + use<'a, 'n> {
    buf.split(|&b| b == b'&').filter_map(move |pair| {
        if pair.is_empty() {
            return None;
        }
        match memchr(b'=', pair) {
            Some(eq) => {
                let (k, v) = pair.split_at(eq);
                form_key_eq(k, name).then_some(&v[1..])
            }
            None => form_key_eq(pair, name).then_some(&pair[..0]),
        }
    })
}

fn param_lookup<'a>(buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for pair in buf.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        match memchr(b'=', pair) {
            Some(eq) => {
                let (k, v) = pair.split_at(eq);
                if form_key_eq(k, name) {
                    return Some(&v[1..]);
                }
            }
            None => {
                if form_key_eq(pair, name) {
                    return Some(&[]);
                }
            }
        }
    }
    None
}

#[derive(Default)]
pub struct RequestBuilder {
    method: Bytes,
    uri: Bytes,
    host: Bytes,
    scheme: Bytes,
    remote_addr: Bytes,
    version: Option<HttpVersion>,
    headers: Vec<Header>,
    body: Bytes,
}

impl RequestBuilder {
    pub fn method(mut self, v: Bytes) -> Self {
        self.method = v;
        self
    }

    pub fn target(mut self, uri: Bytes) -> Self {
        self.uri = uri;
        self
    }

    pub fn scheme(mut self, v: Bytes) -> Self {
        self.scheme = v;
        self
    }

    pub fn host(mut self, v: Bytes) -> Self {
        self.host = v;
        self
    }

    pub fn remote_addr(mut self, v: Bytes) -> Self {
        self.remote_addr = v;
        self
    }

    pub fn version(mut self, v: HttpVersion) -> Self {
        self.version = Some(v);
        self
    }

    pub fn header(mut self, name: Bytes, value: Bytes) -> Self {
        self.headers.push(Header { name, value });
        self
    }

    pub fn body(mut self, v: Bytes) -> Self {
        self.body = v;
        self
    }

    pub fn build(self) -> RequestView {
        let (path, query) = split_target(&self.uri);
        RequestView {
            method: self.method,
            path,
            query,
            host: self.host,
            scheme: self.scheme,
            remote_addr: self.remote_addr,
            version: self.version.unwrap_or(HttpVersion::Http11),
            headers: self.headers,
            body: self.body,
            uri: self.uri,
        }
    }
}

fn split_target(uri: &Bytes) -> (Bytes, Bytes) {
    match memchr(b'?', uri) {
        Some(pos) => (uri.slice(0..pos), uri.slice(pos + 1..)),
        None => (uri.clone(), Bytes::new()),
    }
}

#[inline]
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[inline]
fn starts_with_ignore_case(hay: &[u8], prefix: &[u8]) -> bool {
    hay.len() >= prefix.len() && eq_ignore_case(&hay[..prefix.len()], prefix)
}

#[inline]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_does_not_end_the_query() {
        let req = RequestView::builder()
            .target(Bytes::from_static(b"/search?x=1#&q=1'+UNION+SELECT+1--"))
            .build();
        assert_eq!(req.path(), b"/search");
        assert_eq!(req.query(), b"x=1#&q=1'+UNION+SELECT+1--");
        assert_eq!(req.query_param(b"q"), Some(&b"1'+UNION+SELECT+1--"[..]));
    }

    #[test]
    fn hash_in_the_path_stays_in_the_path() {
        let req = RequestView::builder()
            .target(Bytes::from_static(b"/a#/../etc/passwd?id=2#x"))
            .build();
        assert_eq!(req.path(), b"/a#/../etc/passwd");
        assert_eq!(req.query(), b"id=2#x");
        let bare = RequestView::builder()
            .target(Bytes::from_static(b"/docs#section"))
            .build();
        assert_eq!(bare.path(), b"/docs#section");
        assert!(bare.query().is_empty());
    }

    #[test]
    fn ordinary_targets_split_at_the_first_question_mark() {
        let req = RequestView::builder()
            .target(Bytes::from_static(b"/a/b?b=c&d=e?f"))
            .build();
        assert_eq!(req.path(), b"/a/b");
        assert_eq!(req.query(), b"b=c&d=e?f");
        assert_eq!(req.query_param(b"b"), Some(&b"c"[..]));
        let plain = RequestView::builder()
            .target(Bytes::from_static(b"/index.html"))
            .build();
        assert_eq!(plain.path(), b"/index.html");
        assert!(plain.query().is_empty());
        assert_eq!(plain.uri(), b"/index.html");
    }

    #[test]
    fn cookie_lookup_reads_every_cookie_header() {
        let req = RequestView::builder()
            .header(Bytes::from_static(b"Cookie"), Bytes::from_static(b"a=1"))
            .header(
                Bytes::from_static(b"cookie"),
                Bytes::from_static(b"b=2; c=3"),
            )
            .build();
        assert_eq!(req.cookie(b"a"), Some(&b"1"[..]));
        assert_eq!(req.cookie(b"c"), Some(&b"3"[..]));
        assert_eq!(req.cookie(b"d"), None);
        assert_eq!(req.header_values(b"COOKIE").count(), 2);
    }
}
