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
    fn sqli_head_tautology_without_logic() {
        for p in [&b"1=1"[..], &b"'a'='a'"[..], &b"1 = 1"[..], &b"x=x"[..]] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed head tautology {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn sqli_or_truthy_literal() {
        for p in [&b"1 or 1"[..], &b"1 OR 2"[..]] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed or-truthy {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn sqli_benign_prose_and_code() {
        for p in [
            b"flight delay compensation".as_slice(),
            b"shipping delay on my order".as_slice(),
            b"password reset delay explained".as_slice(),
            b"Math.floor(3.7)".as_slice(),
            b"str.substring(0, 5)".as_slice(),
            b"rand() % 6".as_slice(),
            b"exp(2)".as_slice(),
            b"char(65)".as_slice(),
            b"latest version (2.0)".as_slice(),
            b"2nd floor (near the elevator)".as_slice(),
            b"sleep (hours)".as_slice(),
            b"database (PostgreSQL)".as_slice(),
            b"ascii (art)".as_slice(),
            b"workers' union rights".as_slice(),
            b"students' union membership fees".as_slice(),
            b"union station parking".as_slice(),
            b"x = 1; update();".as_slice(),
            b"break; case 2: return;".as_slice(),
            b"2 = 2 and 3 = 3 are both true".as_slice(),
            b"1 = 2 and that is false".as_slice(),
            b"select a gift from our catalog -- free shipping".as_slice(),
            b"you're right -- select whatever you like from the menu".as_slice(),
            b"please select your size from the list below".as_slice(),
            b"book 1 or 2 nights".as_slice(),
            b"call me at 1 or 2 pm".as_slice(),
            b"id=42&sort=name".as_slice(),
            b"my.report.2024.pdf".as_slice(),
            b"O'Brien and Sons".as_slice(),
        ] {
            let d = sqli::detect(p);
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn param_values_isolates_query_parameters() {
        let bump = Bump::new();
        let out = decode::param_values(b"id=id&sort=name", &bump);
        assert_eq!(out, b"id\nname");
        assert!(!sqli::detect(out).is_match(DEFAULT_THRESHOLD));

        let out = decode::param_values(b"id=1+or+1%3D1", &bump);
        assert_eq!(out, b"1 or 1=1");
        assert!(sqli::detect(out).is_match(DEFAULT_THRESHOLD));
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
    fn sqli_truthy_operand_breakout() {
        for p in [
            &b"' OR '1"[..],
            &b"' OR 'x"[..],
            &b"' OR username OR '"[..],
            &b"' OR('x')OR'"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed breakout {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_truthy_number_breakout() {
        for p in [
            &b"' OR 1 OR "[..],
            &b"' OR 2 OR "[..],
            &b"' OR 9 OR "[..],
            &b"' OR 1 OR 1 OR "[..],
            &b"' OR 1#"[..],
            &b"user=admin&pass=' OR 1 OR "[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed numeric breakout {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_benign_quoted_numbers_and_or() {
        for q in [
            &b"note='5 or fewer items'"[..],
            &b"comment=' or 5 things happened here'"[..],
            &b"label='plan 1 or plan 2'"[..],
            &b"desc=buy 1 or 2 or 3 today"[..],
            &b"quantity=1 or 2 units"[..],
        ] {
            let d = sqli::detect(q);
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {:?}: {:?}",
                q,
                d
            );
        }
    }

    #[test]
    fn sqli_benign_apostrophes_and_conjunctions() {
        for q in [
            &b"pass=secret123"[..],
            &b"note=this or that"[..],
            &b"comment=I can't decide, tea or coffee"[..],
            &b"search=cats or 'dogs'"[..],
            &b"q=how to escape a quote in rust or python"[..],
            &b"title=Rock 'n' Roll and Jazz"[..],
        ] {
            let d = sqli::detect(q);
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {:?}: {:?}",
                q,
                d
            );
        }
    }

    #[test]
    fn sqli_benign_math_logic_and_code() {
        for q in [
            &b"5 > 3 is a true statement"[..],
            &b"price < 100 and rating > 4 stars"[..],
            &b"the identity 1=1 is a tautology"[..],
            &b"Q&A session with the team"[..],
            &b"arr.map(x => x * 2).filter(y => y > 0)"[..],
            &b"color=red and size=42 in stock"[..],
        ] {
            let d = sqli::detect(q);
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {:?}: {:?}",
                q,
                d
            );
        }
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
            assert!(
                !d.is_match(DEFAULT_THRESHOLD),
                "false positive on {:?}: {:?}",
                q,
                d
            );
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
