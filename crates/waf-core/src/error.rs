use thiserror::Error;

#[derive(Debug, Error)]
pub enum WafError {
    #[error("bytecode stack depth {depth} exceeds limit {limit}")]
    StackTooDeep { depth: usize, limit: usize },

    #[error("constant index {0} out of range")]
    BadConst(u32),

    #[error("regex index {0} out of range")]
    BadRegex(u32),

    #[error("pattern-set index {0} out of range")]
    BadSet(u32),

    #[error("rule index {0} out of range")]
    BadRule(u32),

    #[error("jump target {0} out of range for its phase")]
    BadJump(u32),

    #[error("phase segment boundaries are invalid")]
    BadPhaseRange,

    #[error("request body of {size} bytes exceeds inspection limit of {limit} bytes")]
    BodyTooLarge { size: usize, limit: usize },

    #[error("malformed request: {0}")]
    MalformedRequest(&'static str),

    #[error(transparent)]
    Regex(#[from] regex::Error),
}

pub type Result<T> = core::result::Result<T, WafError>;
