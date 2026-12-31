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

const SENSITIVE_TARGETS: &[&[&[u8]]] = &[
    &[b"etc", b"passwd"],
    &[b"etc", b"shadow"],
    &[b"etc", b"hosts"],
    &[b"proc", b"self", b"environ"],
    &[b"proc", b"self", b"cmdline"],
    &[b"windows", b"win.ini"],
    &[b"boot.ini"],
    &[b"ntuser.dat"],
];

#[derive(Clone)]
struct Segments<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Segments<'a> {
    type Item = (bool, &'a [u8]);

    fn next(&mut self) -> Option<(bool, &'a [u8])> {
        loop {
            if self.pos >= self.s.len() {
                return None;
            }
            let start = self.pos;
            let end = self.s[start..]
                .iter()
                .position(|&b| b == b'/' || b == b'\\')
                .map_or(self.s.len(), |p| start + p);
            self.pos = end + 1;
            let seg = &self.s[start..end];
            if seg.is_empty() || seg == b"." {
                continue;
            }
            return Some((start > 0, seg));
        }
    }
}

pub fn is_sensitive_target(path: &[u8]) -> bool {
    let segs = Segments { s: path, pos: 0 };
    let mut rest = segs.clone();
    while let Some((after_sep, first)) = rest.next() {
        if !after_sep {
            continue;
        }
        'targets: for target in SENSITIVE_TARGETS {
            if !first.eq_ignore_ascii_case(target[0]) && target.len() > 1 {
                continue;
            }
            if target.len() == 1 {
                if starts_with_ci(first, target[0]) {
                    return true;
                }
                continue;
            }
            let mut tail = rest.clone();
            for (k, want) in target.iter().enumerate().skip(1) {
                match tail.next() {
                    Some((_, seg)) if k == target.len() - 1 && starts_with_ci(seg, want) => {
                        return true;
                    }
                    Some((_, seg)) if seg.eq_ignore_ascii_case(want) => {}
                    _ => continue 'targets,
                }
            }
        }
    }
    false
}

#[inline]
fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}
