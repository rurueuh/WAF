use bumpalo::collections::Vec as BVec;
use bumpalo::Bump;

pub fn normalize_slashes<'b>(input: &'b [u8], bump: &'b Bump) -> &'b [u8] {
    if !input.contains(&b'\\') {
        return input;
    }
    let mut out = BVec::with_capacity_in(input.len(), bump);
    out.extend(input.iter().map(|&b| if b == b'\\' { b'/' } else { b }));
    out.into_bump_slice()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathAnalysis {
    pub escapes_root: bool,
    pub max_backrefs: u16,
    pub had_traversal_token: bool,
    pub had_current_dir: bool,
    pub min_depth: i32,
}

pub fn analyze_path(input: &[u8]) -> PathAnalysis {
    let mut depth: i32 = 0;
    let mut min_depth: i32 = 0;
    let mut backrefs: u16 = 0;
    let mut had_traversal = false;
    let mut had_current = false;

    for segment in input.split(|&b| b == b'/' || b == b'\\') {
        if segment.is_empty() {
            continue;
        }
        if is_dotdot(segment) {
            had_traversal = true;
            backrefs = backrefs.saturating_add(1);
            depth -= 1;
            if depth < min_depth {
                min_depth = depth;
            }
        } else if segment == b"." {
            had_current = true;
        } else {
            depth += 1;
        }
    }

    PathAnalysis {
        escapes_root: min_depth < 0,
        max_backrefs: backrefs,
        had_traversal_token: had_traversal,
        had_current_dir: had_current,
        min_depth,
    }
}

#[inline]
fn is_dotdot(segment: &[u8]) -> bool {
    if segment == b".." {
        return true;
    }
    if segment.len() >= 2 && segment.iter().all(|&b| b == b'.') {
        return segment.len() > 2;
    }
    false
}

pub fn is_sensitive_target(path: &[u8]) -> bool {
    const NEEDLES: &[&[u8]] = &[
        b"/etc/passwd",
        b"/etc/shadow",
        b"/etc/hosts",
        b"/proc/self/environ",
        b"/proc/self/cmdline",
        b"/windows/win.ini",
        b"/boot.ini",
        b"/wp-config.php",
        b".ssh/id_rsa",
        b".aws/credentials",
        b"web.config",
        b".env",
    ];
    let lower_last = path.len().min(256);
    let window = &path[path.len() - lower_last..];
    let mut buf = [0u8; 256];
    for (i, &b) in window.iter().enumerate() {
        buf[i] = b.to_ascii_lowercase();
    }
    let hay = &buf[..window.len()];
    NEEDLES.iter().any(|needle| contains(hay, needle))
}

#[inline]
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return needle.is_empty();
    }
    hay.windows(needle.len()).any(|w| w == needle)
}
