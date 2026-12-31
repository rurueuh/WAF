use crate::Detection;
use memchr::memchr_iter;

const JS_OPERATORS: &[&[u8]] = &[b"where", b"function", b"regex", b"expr", b"accumulator"];

const QUERY_OPERATORS: &[&[u8]] = &[
    b"gt",
    b"gte",
    b"lt",
    b"lte",
    b"ne",
    b"nin",
    b"in",
    b"exists",
    b"or",
    b"and",
    b"not",
    b"nor",
    b"type",
    b"size",
    b"mod",
    b"all",
    b"elemmatch",
    b"text",
    b"jsonschema",
    b"comment",
];

pub fn detect(input: &[u8]) -> Detection {
    let mut confidence: u32 = 0;
    let mut signature = "nosql/heuristic";
    let mut operators = 0u32;
    let mut js = false;

    for p in memchr_iter(b'$', input) {
        let prev = if p == 0 { b'[' } else { input[p - 1] };
        let key = matches!(prev, b'[' | b'"' | b'\'' | b'{');
        if !key && !matches!(last_visible(&input[..p]), Some(b',' | b'{')) {
            continue;
        }
        let mut end = p + 1;
        while end < input.len() && input[end].is_ascii_alphabetic() {
            end += 1;
        }
        let name = &input[p + 1..end];
        if name.is_empty() {
            continue;
        }
        let next = input.get(end).copied().unwrap_or(b' ');
        if !matches!(next, b']' | b'"' | b'\'' | b':' | b' ' | b'=' | b'%') {
            continue;
        }
        let in_object = last_visible(&input[..p]) == Some(b'{');
        if !key && !starts_operator_value(&input[end..], in_object) {
            continue;
        }
        if JS_OPERATORS.iter().any(|o| name.eq_ignore_ascii_case(o)) {
            js = true;
            operators += 1;
        } else if QUERY_OPERATORS.iter().any(|o| name.eq_ignore_ascii_case(o)) {
            operators += 1;
        }
    }

    if js {
        confidence += 80;
        signature = "nosql/js-operator";
        if contains_ci(input, b"this.")
            || contains_ci(input, b"function")
            || contains_ci(input, b"sleep(")
        {
            confidence += 20;
        }
    } else if operators > 0 {
        confidence += 60;
        signature = "nosql/operator";
    }
    if operators > 1 {
        confidence += 10 * (operators - 1).min(3);
    }

    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn last_visible(input: &[u8]) -> Option<u8> {
    input.iter().rev().copied().find(|b| *b > b' ')
}

fn starts_operator_value(input: &[u8], in_object: bool) -> bool {
    let mut visible = input.iter().copied().filter(|b| *b > b' ');
    visible.next() == Some(b':')
        && (in_object || matches!(visible.next(), Some(b'{' | b'[' | b'\'' | b'"' | b'/')))
}

#[inline]
fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_THRESHOLD;

    fn hit(s: &[u8]) -> bool {
        detect(s).is_match(DEFAULT_THRESHOLD)
    }

    #[test]
    fn nosql_operator_shapes() {
        for p in [
            &br#"{"user":{"$gt":""},"pass":{"$gt":""}}"#[..],
            b"user[$ne]=1&pass[$ne]=1",
            b"{$where: \"this.password.length > 0\"}",
            br#"{"username":{"$regex":"^adm"}}"#,
            b"user[$in][]=admin",
            br#"{"$or":[{"a":1},{"b":2}]}"#,
        ] {
            assert!(hit(p), "missed {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn benign_dollars_pass() {
        for p in [
            &b"price is $100"[..],
            b"I paid $in cash",
            br#"{"total":"$42","note":"gte"}"#,
            b"user=alice&pass=s3cret",
            b"{\"name\":\"Mr. $mith\"}",
            b"$HOME/bin",
        ] {
            assert!(!hit(p), "false positive {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn json_escaped_operator_keys_are_found_after_json_unescape() {
        let bump = bumpalo::Bump::new();
        for p in [
            &br#"{"username":"admin","password":{"\u0024ne":null}}"#[..],
            br#"{"password":{"\u0024\u006ee":null}}"#,
            br#"{"user":{"\U0024gt":""},"pass":{"$\u0067t":""}}"#,
            br#"{"a":{"\u0024where":"this.a == 1"}}"#,
            b"--b\r\nContent-Disposition: form-data; name=\"filter\"\r\n\r\n{\"password\":{\"\\u0024ne\":null}}\r\n--b--\r\n",
        ] {
            let decoded = crate::values::json_unescape(p, &bump);
            assert!(hit(decoded), "missed {}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn json_escapes_in_benign_bodies_pass_after_json_unescape() {
        let bump = bumpalo::Bump::new();
        for p in [
            &br#"{"note":"price \u0024100","path":"C:\\Users\\$ne"}"#[..],
            br#"{"text":"caf\u00e9 \u0024 5","tab":"a\tb"}"#,
            br#"{"quote":"he said \"hi\" for \u002442"}"#,
            b"comment=back\\slash+%24gt",
        ] {
            let decoded = crate::values::json_unescape(p, &bump);
            assert!(
                !hit(decoded),
                "false positive {}",
                String::from_utf8_lossy(p)
            );
        }
    }
}
