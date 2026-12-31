use crate::decode::contains_encoded_traversal;
use crate::normalize::{analyze_path, is_sensitive_target};
use crate::Detection;
use memchr::{memchr, memmem};

pub fn detect(input: &[u8]) -> Detection {
    let analysis = analyze_path(input);
    let mut confidence: u32 = 0;
    let mut signature = "traversal/heuristic";

    if analysis.escapes_root {
        confidence += 80;
        signature = "traversal/escape-root";
    } else if analysis.had_traversal_token {
        confidence += 45;
        signature = "traversal/backreference";
    }

    if has_traversal_sequence(input) {
        confidence += 60;
        if signature == "traversal/heuristic" {
            signature = "traversal/dotdot";
        }
    }

    if contains_encoded_traversal(input) {
        confidence += 40;
        if confidence == 40 {
            signature = "traversal/encoded";
        }
    }

    if has_overlong_traversal(input) {
        confidence += 60;
        signature = "traversal/overlong";
    }

    if is_sensitive_target(input) {
        confidence += 55;
        signature = "traversal/sensitive-target";
    }

    if memchr(0, input).is_some() {
        confidence += 25;
    }

    let confidence = confidence.min(100) as u8;
    Detection {
        confidence,
        signature: if confidence == 0 { "" } else { signature },
    }
}

fn has_overlong_traversal(input: &[u8]) -> bool {
    memmem::find_iter(input, OVERLONG_DOTS).any(|at| {
        let rest = &input[at + OVERLONG_DOTS.len()..];
        rest.starts_with(OVERLONG_SLASH) || matches!(rest.first(), Some(b'/' | b'\\'))
    })
}

const OVERLONG_DOTS: &[u8] = b"\xC0\xAE\xC0\xAE";
const OVERLONG_SLASH: &[u8] = b"\xC0\xAF";

fn has_traversal_sequence(input: &[u8]) -> bool {
    let n = input.len();
    let mut i = 0;
    while i + 1 < n {
        if input[i] == b'.' && input[i + 1] == b'.' {
            let before_ok = i == 0
                || matches!(
                    input[i - 1],
                    b'/' | b'\\' | b'=' | b'?' | b'&' | b';' | b',' | b':'
                );
            let after_ok = matches!(input.get(i + 2), Some(b'/') | Some(b'\\') | None);
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}
