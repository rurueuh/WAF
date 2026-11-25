use core::cmp::Ordering;

#[derive(Clone, Copy, Debug)]
pub enum Value<'a> {
    Bool(bool),
    Int(i64),
    Bytes(&'a [u8]),
    List(&'a [u8]),
}

impl<'a> Value<'a> {
    pub const EMPTY: Value<'static> = Value::Bytes(&[]);

    #[inline(always)]
    pub fn truthy(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Bytes(b) | Value::List(b) => !b.is_empty(),
        }
    }

    #[inline(always)]
    pub fn is_list(&self) -> bool {
        matches!(self, Value::List(_))
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &'a [u8] {
        match self {
            Value::Bytes(b) | Value::List(b) => b,
            _ => &[],
        }
    }

    #[inline]
    pub fn as_int(&self) -> i64 {
        match self {
            Value::Int(i) => *i,
            Value::Bool(b) => *b as i64,
            Value::Bytes(b) | Value::List(b) => parse_int(b).unwrap_or(0),
        }
    }

    #[inline]
    pub fn loose_eq(&self, other: &Value<'_>) -> bool {
        match (self, other) {
            (Value::Bytes(a) | Value::List(a), Value::Bytes(b) | Value::List(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Int(a), Value::Int(b)) => a == b,
            _ => self.as_int() == other.as_int(),
        }
    }

    #[inline]
    pub fn ordering(&self, other: &Value<'_>) -> Ordering {
        match (self, other) {
            (Value::Bytes(a) | Value::List(a), Value::Bytes(b) | Value::List(b)) => a.cmp(b),
            _ => self.as_int().cmp(&other.as_int()),
        }
    }
}

#[inline]
fn parse_int(b: &[u8]) -> Option<i64> {
    let s = core::str::from_utf8(b).ok()?;
    s.trim().parse::<i64>().ok()
}
