use thiserror::Error;

#[derive(Debug, Error)]
pub enum DslError {
    #[error("parse error at line {line}, column {column}: {message}\n  {snippet}")]
    Parse {
        line: usize,
        column: usize,
        message: String,
        snippet: String,
    },

    #[error("compile error in rule '{rule}': {message}")]
    Compile { rule: String, message: String },

    #[error("invalid regular expression '{pattern}': {source}")]
    Regex {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("{0} path exceptions, at most {max} are allowed", max = crate::MAX_EXCEPTIONS)]
    TooManyExceptions(usize),

    #[error("invalid pattern set: {0}")]
    PatternSet(String),

    #[error(transparent)]
    Core(#[from] waf_core::WafError),
}

pub(crate) fn locate(src: &str, remaining: &str) -> (usize, usize, String) {
    let consumed = src.len().saturating_sub(remaining.len());
    let prefix = &src[..consumed.min(src.len())];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let column = consumed - prefix.rfind('\n').map(|p| p + 1).unwrap_or(0) + 1;
    let snippet_line = remaining.lines().next().unwrap_or("").trim_end();
    let snippet = snippet_line.chars().take(72).collect::<String>();
    (line, column, snippet)
}
