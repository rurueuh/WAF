pub mod decode;
pub mod normalize;
pub mod sqli;
pub mod traversal;
pub mod xss;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detection {
    pub confidence: u8,
    pub signature: &'static str,
}

impl Detection {
    pub const NONE: Detection = Detection {
        confidence: 0,
        signature: "",
    };

    #[inline]
    pub fn is_match(&self, threshold: u8) -> bool {
        self.confidence >= threshold
    }
}

pub const DEFAULT_THRESHOLD: u8 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detector {
    Sqli,
    Xss,
    Traversal,
}

impl Detector {
    #[inline]
    pub fn run(self, input: &[u8]) -> Detection {
        match self {
            Detector::Sqli => sqli::detect(input),
            Detector::Xss => xss::detect(input),
            Detector::Traversal => traversal::detect(input),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bumpalo::Bump;

    #[test]
    fn sqli_union_select() {
        let d = sqli::detect(b"1 UNION SELECT username,password FROM users");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn sqli_tautology() {
        let d = sqli::detect(b"admin' OR '1'='1");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn sqli_benign() {
        let d = sqli::detect(b"my ordinary search phrase");
        assert!(!d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn sqli_backslash_escape_bypass() {
        let d = sqli::detect(b"\\' OR password=password OR '");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn sqli_paren_tautology() {
        let d = sqli::detect(b"') OR ('1'='1");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn sqli_benign_query_string() {
        for q in [
            &b"id=42&sort=name&order=asc"[..],
            &b"redirect=/home&next=/dashboard"[..],
            &b"q=how to escape a quote in rust"[..],
            &b"filename=my.report.2024.pdf"[..],
        ] {
            let d = sqli::detect(q);
            assert!(!d.is_match(DEFAULT_THRESHOLD), "false positive on {:?}: {:?}", q, d);
        }
    }

    #[test]
    fn xss_script() {
        let d = xss::detect(b"<script>alert(document.cookie)</script>");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn xss_img_onerror() {
        let d = xss::detect(b"<img src=x onerror=alert(1)>");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn traversal_escape() {
        let d = traversal::detect(b"../../../../etc/passwd");
        assert!(d.is_match(DEFAULT_THRESHOLD), "{:?}", d);
    }

    #[test]
    fn decode_roundtrip() {
        let bump = Bump::new();
        let out = decode::percent_decode(b"%2e%2e%2fetc", &bump);
        assert_eq!(out, b"../etc");
    }
}
