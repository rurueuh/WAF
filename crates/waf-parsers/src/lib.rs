pub mod decode;
pub mod ldap;
pub mod normalize;
pub mod nosql;
pub mod sensitive_file;
pub mod sqli;
pub mod ssrf;
pub mod traversal;
pub mod values;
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
    Ssrf,
    Ldap,
    Nosql,
    SensitiveFile,
}

impl Detector {
    #[inline]
    pub fn run(self, input: &[u8]) -> Detection {
        self.run_masked(input, ALL_SIGNALS)
    }

    #[inline]
    pub fn run_masked(self, input: &[u8], mask: u16) -> Detection {
        match self {
            Detector::Sqli => sqli::detect_masked(input, mask),
            Detector::Xss => xss::detect(input),
            Detector::Traversal => traversal::detect(input),
            Detector::Ssrf => ssrf::detect(input),
            Detector::Ldap => ldap::detect(input),
            Detector::Nosql => nosql::detect(input),
            Detector::SensitiveFile => sensitive_file::detect(input),
        }
    }

    pub fn run_masks(self, input: &[u8], masks: &[u16], best: &mut [u8]) {
        match self {
            Detector::Sqli => sqli::detect_masks(input, masks, best),
            _ => {
                let confidence = self.run(input).confidence;
                for b in best {
                    *b = confidence.max(*b);
                }
            }
        }
    }

    pub fn signal_mask(self, name: &[u8]) -> Option<u16> {
        match self {
            Detector::Sqli => sqli::signal_mask(name),
            Detector::Xss
            | Detector::Traversal
            | Detector::Ssrf
            | Detector::Ldap
            | Detector::Nosql
            | Detector::SensitiveFile => (name == b"all").then_some(ALL_SIGNALS),
        }
    }
}

pub const ALL_SIGNALS: u16 = 0xFFFF;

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
        for p in [
            &b"1=1"[..],
            &b"'a'='a'"[..],
            &b"1 = 1"[..],
            &b"' or ''='"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed head tautology {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn sqli_stacked_query_shapes() {
        for p in [
            &b"1; DROP TABLE users"[..],
            &b"1; DELETE FROM users"[..],
            &b"1; INSERT INTO logs VALUES(1)"[..],
            &b"1; UPDATE users SET role='admin'"[..],
            &b"1; SELECT * FROM users"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed stacked query {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn sqli_time_based_in_sql_position() {
        for p in [
            &b"1' AND SLEEP(5)--"[..],
            &b"1 AND SLEEP(5)"[..],
            &b"1 OR pg_sleep(5)--"[..],
            &b"1; SELECT SLEEP(5)"[..],
            &b"1 AND BENCHMARK(10000000,MD5(1))--"[..],
            &b"1) AND SLEEP(5)--"[..],
            &b"1' AND (SELECT SLEEP(5))--"[..],
            &b"1 AND UPDATEXML(1,CONCAT(0x7e,USER()),1)--"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed time-based {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn sqli_union_select_adjacency() {
        for p in [
            &b"-1 UNION SELECT username,password FROM users"[..],
            &b"1 UNION ALL SELECT NULL,@@version--"[..],
            &b"1 UNION/**/SELECT 1,2"[..],
            &b"1 UNION DISTINCT SELECT 1"[..],
            &b"1 UNION SELECT password FROM users"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed union-select {p:?}: {d:?}"
            );
        }
    }

    #[test]
    fn sqli_no_panic_on_truncated_escape() {
        for p in [
            &b"\"\\"[..],
            &b"'\\"[..],
            &b"r=\"c>t(<,@#*\\"[..],
            &b"n='f)o @b &\"1sr,#ciae\\"[..],
            &b"|n\".e&& \"'>\\"[..],
        ] {
            let _ = sqli::detect(p);
        }
    }

    #[test]
    fn sqli_fast_path_matches_all_passes() {
        let mut state: u64 = 0x9E3779B97F4A7C15;
        let mut rnd = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet: &[u8] = b"ab1 '\";,()=<>-#/*|&@.orandselctfromuni\\";
        for _ in 0..40_000 {
            let len = (rnd() % 64) as usize;
            let buf: Vec<u8> = (0..len)
                .map(|_| alphabet[(rnd() as usize) % alphabet.len()])
                .collect();
            assert_eq!(
                sqli::detect(&buf),
                sqli::detect_all_passes(&buf),
                "fast path diverged on {:?}",
                String::from_utf8_lossy(&buf)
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
            b"union members select from three options".as_slice(),
            b"the union will select delegates from each region".as_slice(),
            b"clear your cache; update your browser".as_slice(),
            b"thanks for stopping by; drop me a line".as_slice(),
            b"delete the app; create a new account".as_slice(),
            b"int* p; delete p;".as_slice(),
            b"await sleep(1000) in javascript".as_slice(),
            b"pg_sleep(0.5) in prose".as_slice(),
            b"2 or 3".as_slice(),
            b"coffee or 2".as_slice(),
            b"between 5 o'clock and 6".as_slice(),
            b"x = x".as_slice(),
            b"select 1 or 2 from the menu".as_slice(),
            b"select 2, 3 from aisle 5 -- ask staff".as_slice(),
            b"credit union select checking account".as_slice(),
            b"labor union select committee members".as_slice(),
            b"teachers union select their new president".as_slice(),
            b"union square select shops".as_slice(),
            b"retail union selects a new logo".as_slice(),
            b"benchmark(results)".as_slice(),
            b"group_concat(names)".as_slice(),
            b"sleep(8)".as_slice(),
            b"unhex(data)".as_slice(),
            b"current_user(profile)".as_slice(),
            b"print(sleep(1000)) in the loop".as_slice(),
            b"while(sleep(500)) retry".as_slice(),
            b"await(sleep(1000))".as_slice(),
            b"(sleep(1000))".as_slice(),
            b"eat, sleep(8), repeat daily".as_slice(),
            b"foo, sleep(5)".as_slice(),
            b"work hard and sleep(8) well".as_slice(),
            b"you need food and sleep(8) daily".as_slice(),
            b"diet or sleep(8) matters most".as_slice(),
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
        assert_eq!(out, b"id\x1ename");
        assert!(!sqli::detect(out).is_match(DEFAULT_THRESHOLD));

        let out = decode::param_values(b"id=1+or+1%3D1", &bump);
        assert_eq!(out, b"1 or 1=1");
        assert!(sqli::detect(out).is_match(DEFAULT_THRESHOLD));
    }

    #[test]
    fn sqli_after_512_quoted_tokens_is_still_scored() {
        let input = format!("{}1' OR '1'='1' --", "'a' ".repeat(600));
        assert!(sqli::detect(input.as_bytes()).is_match(DEFAULT_THRESHOLD));
        let prose = "the quick brown fox jumps over the lazy dog ".repeat(200);
        assert!(!sqli::detect(prose.as_bytes()).is_match(DEFAULT_THRESHOLD));
    }

    #[test]
    fn absolute_sensitive_paths_are_canonicalized() {
        for p in [
            &b"/etc/passwd"[..],
            b"/etc//passwd",
            b"/etc/./passwd",
            b"/proc/./self/environ",
            b"//proc//self//cmdline",
            b"C:\\Windows\\.\\win.ini",
            b"/ETC/PASSWD",
            b"/etc/passwd.bak",
        ] {
            assert!(
                traversal::detect(p).is_match(DEFAULT_THRESHOLD),
                "missed {}",
                String::from_utf8_lossy(p)
            );
        }
        for p in [
            &b"etc/passwd is the user database"[..],
            b"/docs/etc/notes",
            b"/var/www/passwords.html",
            b"/proc/selfie",
        ] {
            assert!(
                !traversal::detect(p).is_match(DEFAULT_THRESHOLD),
                "false positive {}",
                String::from_utf8_lossy(p)
            );
        }
    }

    #[test]
    fn size_caps_no_longer_hide_attacks() {
        let pad = "a".repeat(10_000);
        assert!(
            nosql::detect(format!(r#"{{"p":"{pad}","u":{{"$ne":null}}}}"#).as_bytes())
                .is_match(DEFAULT_THRESHOLD)
        );
        assert!(
            ssrf::detect(format!("http://169.254.169.254/latest/?{pad}").as_bytes())
                .is_match(DEFAULT_THRESHOLD)
        );
        assert!(
            ldap::detect(format!("*)(|(objectClass=*)(cn={pad})").as_bytes())
                .is_match(DEFAULT_THRESHOLD)
        );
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
    fn sqli_comment_terminator_breakout() {
        for p in [
            &b"admin'/*"[..],
            &b"admin'#"[..],
            &b"admin' --"[..],
            &b"x'/*!50000*/"[..],
            &b"user=admin&pass=admin'/*"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed comment terminator {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_numeric_boolean_chain() {
        for p in [
            &b"0 OR 1 OR 0"[..],
            &b"1 OR 1 OR 1"[..],
            &b"0 or 1 or 0"[..],
            &b"0\tOR\t1\tOR\t0"[..],
            &b"0 OR (1) OR 0"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed numeric boolean chain {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_comment_terminator_gated_under_tautology() {
        for p in [
            &b"admin'/*"[..],
            &b"admin' --"[..],
            &b"admin'#"[..],
            &b"admin' -- comment"[..],
        ] {
            let taut = sqli::detect_masked(p, sqli::signals::TAUTOLOGY);
            assert!(
                taut.is_match(DEFAULT_THRESHOLD),
                "tautology mask must catch comment terminator {:?}: {:?}",
                p,
                taut
            );
            let comment = sqli::detect_masked(p, sqli::signals::COMMENT);
            assert!(
                !comment.is_match(DEFAULT_THRESHOLD),
                "comment mask must not block comment terminator {:?}: {:?}",
                p,
                comment
            );
        }
    }

    #[test]
    fn sqli_time_based_extended_positions() {
        for p in [
            &b"1 RLIKE SLEEP(5)"[..],
            &b"1 AND (SELECT 1337 FROM (SELECT(SLEEP(10))) x)"[..],
            &b"1 AND IF(ASCII(SUBSTRING((SELECT USER()),1,1))>=100,1,SLEEP(3))"[..],
            &b"admin' RLIKE SLEEP(5)-- "[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed time-based {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_error_based_functions() {
        for p in [
            &b"1 AND GTID_SUBSET(CONCAT(0x7e,(SELECT version()),0x7e),1337)"[..],
            &b"1 AND JSON_KEYS((SELECT CONVERT((SELECT CONCAT(0x7e,version())) USING utf8)))"[..],
            &b"1 AND UUID_TO_BIN(version())"[..],
            &b"1 AND (SELECT * FROM (SELECT NAME_CONST(version(),1),NAME_CONST(version(),1))x)"[..],
            &b"0 UNION SELECT json_arrayagg(concat_ws(0x3a,table_schema,table_name)) FROM information_schema.tables"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed error-based function {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_benign_sleep_and_benchmark_prose() {
        for q in [
            &b"eat, sleep(8), repeat daily"[..],
            &b"print(sleep(1000)) in the loop"[..],
            &b"while(sleep(500)) retry"[..],
            &b"you need food and sleep(8) daily"[..],
            &b"work hard and sleep(8) well"[..],
            &b"diet or sleep(8) matters most"[..],
            &b"benchmark(results)"[..],
            &b"group_concat(names)"[..],
            &b"select the best plan for me"[..],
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
    fn sqli_benign_union_select_prose() {
        for q in [
            &b"credit union select checking account"[..],
            &b"credit union select checking account\nname\nasc\n3"[..],
            &b"the union will select delegates from each region"[..],
            &b"union square select the freshest produce from stalls"[..],
            &b"labor union select committee members from the floor"[..],
            &b"please select checking or savings from the menu"[..],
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
    fn sqli_union_select_projection_shapes() {
        for p in [
            &b"0 UNION SELECT username,password,secret FROM users"[..],
            &b"0 UNION SELECT NULL,NULL,NULL --"[..],
            &b"1 UNION SELECT password FROM users"[..],
            &b"1 UNION ALL SELECT 1,2,3"[..],
            &b"1 UNION SELECT * FROM users"[..],
            &b"1 UNION SELECT @@version"[..],
        ] {
            let d = sqli::detect(p);
            assert!(
                d.is_match(DEFAULT_THRESHOLD),
                "missed union-select projection {:?}: {:?}",
                p,
                d
            );
        }
    }

    #[test]
    fn sqli_benign_comment_and_numeric_chain() {
        for q in [
            &b"tom's hardware store"[..],
            &b"you're right -- select whatever you like from the menu"[..],
            &b"guns n' roses #1 greatest hits"[..],
            &b"workers' union rights matter"[..],
            &b"pick 1 or 2 or 3 from the list today"[..],
            &b"binary is 0 or 1"[..],
            &b"2 or 3"[..],
            &b"clear your cache; update your browser"[..],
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

    fn assert_sqli(payloads: &[&str], expected: bool) {
        for p in payloads {
            let d = sqli::detect(p.as_bytes());
            assert_eq!(d.is_match(DEFAULT_THRESHOLD), expected, "{p:?}: {d:?}");
        }
    }

    #[test]
    fn sqli_comments_and_parens_do_not_hide_a_danger_call() {
        assert_sqli(
            &[
                "1/**/OR/**/SLEEP(5)/**/--/**/",
                "1/**/RLIKE/**/SLEEP(5)",
                "1/**/AND/**/extractvalue(1,concat(0x7e,version()))/**/--/**/",
                "1/**/AND/**/UUID_TO_BIN(version())",
                "1/**/AND/**/GTID_SUBSET(CONCAT(0x7e,(SELECT/**/version()),0x7e),1337)",
                "1/*x*/OR/*y*/pg_sleep(5)",
                "1 AND (SLEEP(5))",
                "1;/**/SLEEP(5)",
            ],
            true,
        );
    }

    #[test]
    fn sqli_timing_call_in_sql_position() {
        assert_sqli(
            &[
                "SLEEP(5)#",
                "SLEEP(5)--",
                "SLEEP(5)-- -",
                "or SLEEP(5)",
                "AnD SLEEP(5)",
                "&&SLEEP(5)",
                "||pg_sleep(5)--",
                "ORDER BY SLEEP(5)",
                "ORDER BY 1,SLEEP(5),BENCHMARK(1000000,MD5('A'))",
                "benchmark(50000000,MD5(1))#",
                "SLEEP(5)=\"",
            ],
            true,
        );
    }

    #[test]
    fn sqli_union_select_literal_and_empty_call() {
        assert_sqli(
            &[
                "0 UNION ALL SELECT NULL-- ",
                "0 UNION ALL SELECT NULL,NULL,NULL-- ",
                "0 UNION ALL SELECT USER()-- ",
                "-1 UNION SELECT TRUE-- ",
                "0 UNION SELECT NULL FROM users",
            ],
            true,
        );
    }

    #[test]
    fn sqli_wildcard_only_pattern_is_a_tautology() {
        assert_sqli(
            &[
                "' or username like '%",
                "' or uid like '%",
                "admin' or user like '%'-- ",
                "' or x like '_%",
                "' or x rlike '.*",
                "0 or username like '%'",
            ],
            true,
        );
    }

    #[test]
    fn sqli_new_shapes_keep_ordinary_text() {
        assert_sqli(
            &[
                "await sleep(1000) in javascript",
                "time.sleep(5)  # wait for the server",
                "sleep(5) # wait five seconds",
                "sleep(5) -- wait five seconds",
                "- sleep(5)",
                "and sleep(8) hours a night",
                "if (x) sleep(5)",
                "foo(sleep(1))",
                "setTimeout(() => sleep(200))",
                "please sleep(8) hours",
                "/* comment */ sleep(5)",
                "retry(sleep(1))",
                "print(sleep(1000))",
                "in order to sleep(8) hours",
                "search results like '%discount%' today",
                "products like '%sale%'",
                "the value is null in this record",
                "select true or false in the dropdown",
                "credit union select committee(s) meeting",
                "the trade union select true leaders",
                "order by phone or online",
                "it's cold or rainy like 'winter'",
            ],
            false,
        );
    }

    #[test]
    fn strip_comments_drops_the_version_number() {
        let bump = Bump::new();
        for (input, want) in [
            ("/*!50000UNION*/", "UNION"),
            ("/*!080036UNION*/", "UNION"),
            ("/*M!100100UNION*/", "UNION"),
            ("/*!1+1*/", "1+1"),
            ("/*!UNION*/", "UNION"),
            ("a/*x*/b", "a b"),
        ] {
            let out = decode::strip_comments(input.as_bytes(), &bump);
            assert_eq!(out, want.as_bytes(), "{input}");
        }
        let out = decode::strip_comments(
            b"1 /*!50000UNION*/ /*!50000SELECT*/ username,password FROM users",
            &bump,
        );
        assert!(sqli::detect(out).is_match(DEFAULT_THRESHOLD));
    }

    #[test]
    fn traversal_target_survives_padding() {
        let pad = "x".repeat(4000);
        for p in [
            format!("/etc/passwd&pad={pad}"),
            format!("{pad}/etc/passwd"),
        ] {
            assert!(traversal::detect(p.as_bytes()).is_match(DEFAULT_THRESHOLD));
        }
    }
}
