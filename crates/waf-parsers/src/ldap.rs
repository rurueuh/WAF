use crate::Detection;
use memchr::{memchr, memmem};

pub fn detect(input: &[u8]) -> Detection {
    if memchr(b'(', input).is_none() && memchr(b')', input).is_none() {
        if has_matching_rule(input) {
            return Detection {
                confidence: 60,
                signature: "ldap/matching-rule",
            };
        }
        return Detection::NONE;
    }
    let mut confidence: u32 = 0;
    let mut signature = "ldap/heuristic";
    let n = input.len();
    let mut close_open_operator = false;
    let mut wildcard_break = false;
    let mut nested_operator = false;
    let mut plain_close_open = false;

    let mut i = 0;
    while i < n {
        let c = input[i];
        if c == b')' {
            let j = skip_ws(input, i + 1);
            if j < n && input[j] == b'(' {
                let k = skip_ws(input, j + 1);
                if k < n && matches!(input[k], b'|' | b'&' | b'!') {
                    close_open_operator = true;
                } else {
                    plain_close_open = true;
                }
            }
        }
        if c == b'*' {
            let j = skip_ws(input, i + 1);
            if j < n && input[j] == b')' {
                let k = skip_ws(input, j + 1);
                if k < n && input[k] == b'(' {
                    wildcard_break = true;
                }
            }
        }
        if c == b'(' {
            let j = skip_ws(input, i + 1);
            if j < n && matches!(input[j], b'|' | b'&' | b'!') {
                let k = skip_ws(input, j + 1);
                if k < n && input[k] == b'(' {
                    nested_operator = true;
                }
            }
        }
        i += 1;
    }

    if close_open_operator {
        confidence += 60;
        signature = "ldap/filter-injection";
    }
    if wildcard_break {
        confidence += 60;
        if signature == "ldap/heuristic" {
            signature = "ldap/wildcard-break";
        }
    }
    if nested_operator {
        confidence += 45;
        if signature == "ldap/heuristic" {
            signature = "ldap/nested-operator";
        }
    }
    if plain_close_open && confidence == 0 && has_eq_wildcard(input) {
        confidence += 40;
        signature = "ldap/wildcard-filter";
    }
    if has_eq_wildcard(input) && confidence > 0 {
        confidence += 15;
    }
    if memchr(0, input).is_some() || input.windows(3).any(|w| w == b"\\00") {
        confidence += 20;
    }

    if has_matching_rule(input) {
        confidence += 60;
        signature = "ldap/matching-rule";
    }

    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn has_matching_rule(input: &[u8]) -> bool {
    memmem::find_iter(input, b":=").any(|end| {
        let oid = input[..end]
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_digit() || **b == b'.')
            .count();
        let start = end - oid;
        let dots = input[start..end].iter().filter(|b| **b == b'.').count();
        dots >= 3
            && start >= 2
            && input[start - 1] == b':'
            && input[start - 2].is_ascii_alphanumeric()
    })
}

#[inline]
fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn has_eq_wildcard(input: &[u8]) -> bool {
    input.windows(2).any(|w| w == b"=*")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_THRESHOLD;

    fn hit(s: &[u8]) -> bool {
        detect(s).is_match(DEFAULT_THRESHOLD)
    }

    #[test]
    fn ldap_injection_shapes() {
        for p in [
            &b"*)(uid=*))(|(uid=*"[..],
            b"admin)(&(password=*)",
            b"*)(|(objectClass=*)",
            b"x)(!(cn=admin",
            b"(|(uid=*)(cn=*))",
            b"admin*)((|userpassword=*)",
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn benign_parentheses_pass() {
        for p in [
            &b"(555) 123-4567 (home)"[..],
            b"f(x)(y) = z",
            b"John (Sales)",
            b"search term",
            b"(2+3)*(4-1)",
            b"user@example.com",
            b"cn=John Smith",
        ] {
            assert!(!hit(p), "false positive {}", String::from_utf8_lossy(p));
        }
    }
}
