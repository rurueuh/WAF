use crate::Detection;

const SEPARATORS: &[u8] = b"/\\=&?;";
const BACKUP_SUFFIX_START: &[u8] = b".~: \0";
const SSH_KEYS: &[&[u8]] = &[b"id_rsa", b"id_dsa", b"id_ecdsa", b"id_ed25519"];

pub fn detect(input: &[u8]) -> Detection {
    let mut prev: &[u8] = b"";
    for segment in input.split(|b| SEPARATORS.contains(b)) {
        if segment.is_empty() {
            continue;
        }
        if let Some(signature) = classify(prev, segment) {
            return Detection {
                confidence: 90,
                signature,
            };
        }
        prev = segment;
    }
    Detection::NONE
}

fn classify(prev: &[u8], segment: &[u8]) -> Option<&'static str> {
    if named(segment, b".env") {
        return Some("sensitive-file/env");
    }
    if named(segment, b"wp-config.php") {
        return Some("sensitive-file/wp-config");
    }
    if named(segment, b"web.config") {
        return Some("sensitive-file/web-config");
    }
    if prev.eq_ignore_ascii_case(b".ssh") && SSH_KEYS.iter().any(|k| named(segment, k)) {
        return Some("sensitive-file/ssh-key");
    }
    if prev.eq_ignore_ascii_case(b".aws") && named(segment, b"credentials") {
        return Some("sensitive-file/aws-credentials");
    }
    None
}

fn named(segment: &[u8], name: &[u8]) -> bool {
    if segment.len() < name.len() || !segment[..name.len()].eq_ignore_ascii_case(name) {
        return false;
    }
    match segment.get(name.len()) {
        None => true,
        Some(b) => BACKUP_SUFFIX_START.contains(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_THRESHOLD;

    fn hit(s: &[u8]) -> bool {
        detect(s).is_match(DEFAULT_THRESHOLD)
    }

    #[test]
    fn secret_files_in_paths() {
        for p in [
            &b"/.env"[..],
            b"/.ENV",
            b"/app/.env.local",
            b"/.env.production",
            b"/.env~",
            b"/wp-config.php",
            b"/blog/wp-config.php.bak",
            b"/wp-config.php~",
            b"/wp-config.php.old",
            b"/web.config",
            b"/Web.Config::$DATA",
            b"/home/deploy/.ssh/id_rsa",
            b"/.ssh/id_ed25519.pub",
            b"/.aws/credentials",
            b"\\inetpub\\wwwroot\\web.config",
            b"/.env\0.png",
        ] {
            assert!(hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn secret_files_in_query_values() {
        for p in [
            &b"file=.env"[..],
            b"page=1&path=/var/www/.env",
            b"download=wp-config.php.bak",
            b"f=.aws/credentials",
        ] {
            assert!(hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn signatures_name_the_file() {
        assert_eq!(detect(b"/.env").signature, "sensitive-file/env");
        assert_eq!(
            detect(b"/wp-config.php.old").signature,
            "sensitive-file/wp-config"
        );
        assert_eq!(
            detect(b"/web.config").signature,
            "sensitive-file/web-config"
        );
        assert_eq!(detect(b"/.ssh/id_rsa").signature, "sensitive-file/ssh-key");
        assert_eq!(
            detect(b"/.aws/credentials").signature,
            "sensitive-file/aws-credentials"
        );
    }

    #[test]
    fn benign_paths_that_only_contain_the_names() {
        for p in [
            &b"/static/app.env.js"[..],
            b"/docs/.environment",
            b"/.envrc-guide",
            b"/blog/web.config-tips",
            b"/blog/how-to-protect-your-.env-file",
            b"/api/getenv",
            b"/wp-config-sample-explained",
            b"/credentials",
            b"/aws/credentials",
            b"/ssh/id_rsa",
            b"/.ssh/known_hosts",
            b"q=how to hide .env files",
            b"",
        ] {
            assert!(!hit(p), "{:?}", String::from_utf8_lossy(p));
        }
    }
}
