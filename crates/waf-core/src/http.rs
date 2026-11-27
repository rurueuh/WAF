use bytes::Bytes;
use memchr::{memchr, memchr2};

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

fn param_lookup<'a>(buf: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for pair in buf.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        match memchr(b'=', pair) {
            Some(eq) => {
                let (k, v) = pair.split_at(eq);
                if k == name {
                    return Some(&v[1..]);
                }
            }
            None => {
                if pair == name {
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
    match memchr2(b'?', b'#', uri) {
        Some(pos) if uri[pos] == b'?' => {
            let path = uri.slice(0..pos);
            let after = uri.slice(pos + 1..);
            let query = match memchr(b'#', &after) {
                Some(h) => after.slice(0..h),
                None => after,
            };
            (path, query)
        }
        Some(pos) => (uri.slice(0..pos), Bytes::new()),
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
