use crate::arena::Scratch;
use crate::bytecode::{FieldId, Phase, TransformOp};
use crate::http::RequestView;
use crate::value::Value;
use bumpalo::Bump;
use std::cell::RefCell;
use waf_parsers::{decode, normalize, values};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce,
    Monitor,
}

#[derive(Clone, Copy, Debug)]
pub struct EngineConfig {
    pub detector_threshold: u8,
    pub anomaly_block_threshold: i32,
    pub max_body_inspect: usize,
    pub mode: Mode,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            detector_threshold: waf_parsers::DEFAULT_THRESHOLD,
            anomaly_block_threshold: 100,
            max_body_inspect: 128 * 1024,
            mode: Mode::Enforce,
        }
    }
}

pub struct ExecutionContext {
    pub request: RequestView,
    pub config: EngineConfig,
    scratch: RefCell<Scratch>,
}

impl ExecutionContext {
    pub fn new(request: RequestView, config: EngineConfig) -> Self {
        Self {
            request,
            config,
            scratch: RefCell::new(Scratch::with_capacity(4096)),
        }
    }

    pub fn scratch_bytes(&self) -> usize {
        self.scratch.borrow().allocated_bytes()
    }

    pub fn input_size(&self, phase: Phase) -> usize {
        let body = match phase {
            Phase::Body => self.request.body().len(),
            _ => 0,
        };
        self.request.head_size() + body
    }

    pub(crate) fn take_scratch(&self, bytes: usize) -> Scratch {
        let mut scratch = self.scratch.take();
        scratch.reserve(bytes);
        scratch
    }

    pub(crate) fn return_scratch(&self, scratch: Scratch) {
        self.scratch.replace(scratch);
    }

    #[inline]
    pub fn resolve_field<'c>(&'c self, field: FieldId, bump: &'c Bump) -> Value<'c> {
        match field {
            FieldId::Method => Value::Bytes(self.request.method()),
            FieldId::Uri => Value::Bytes(self.request.uri()),
            FieldId::Path => Value::Bytes(self.request.path()),
            FieldId::Query => Value::Bytes(self.request.query()),
            FieldId::Body => Value::Bytes(self.request.body()),
            FieldId::Host => Value::Bytes(self.request.host()),
            FieldId::Scheme => Value::Bytes(self.request.scheme()),
            FieldId::RemoteAddr => Value::Bytes(self.request.remote_addr()),
            FieldId::Version => Value::Bytes(self.request.version().as_bytes()),
            FieldId::ContentType => Value::Bytes(self.request.content_type().unwrap_or(&[])),
            FieldId::UserAgent => self.header(b"user-agent", bump),
            FieldId::Headers => self.all_header_values(bump),
            FieldId::ContentLength => Value::Int(
                self.request
                    .content_length()
                    .map(|v| v as i64)
                    .unwrap_or(-1),
            ),
        }
    }

    pub fn all_header_values<'c>(&'c self, bump: &'c Bump) -> Value<'c> {
        let headers = self.request.headers();
        if headers.is_empty() {
            return Value::Bytes(&[]);
        }
        let total = headers.iter().map(|h| h.value.len() + 1).sum();
        joined(headers.iter().map(|h| h.value.as_ref()), total, bump)
    }

    pub fn header<'c>(&'c self, name: &[u8], bump: &'c Bump) -> Value<'c> {
        let total = self.request.header_values(name).map(|v| v.len() + 1).sum();
        let mut values = self.request.header_values(name);
        let Some(first) = values.next() else {
            return Value::Bytes(&[]);
        };
        let Some(second) = values.next() else {
            return Value::Bytes(first);
        };
        joined([first, second].into_iter().chain(values), total, bump)
    }

    pub fn param<'c>(&'c self, name: &[u8], bump: &'c Bump) -> Value<'c> {
        let total = self.request.param_values(name).map(|v| v.len() + 1).sum();
        let mut values = self.request.param_values(name);
        let Some(first) = values.next() else {
            return Value::Bytes(&[]);
        };
        let Some(second) = values.next() else {
            return Value::Bytes(first);
        };
        joined([first, second].into_iter().chain(values), total, bump)
    }

    #[inline]
    pub fn cookie(&self, name: &[u8]) -> Value<'_> {
        Value::Bytes(self.request.cookie(name).unwrap_or(&[]))
    }
}

fn joined<'c>(values: impl Iterator<Item = &'c [u8]>, total: usize, bump: &'c Bump) -> Value<'c> {
    let mut out = bumpalo::collections::Vec::with_capacity_in(total, bump);
    for v in values {
        values::push_value(&mut out, v);
    }
    Value::List(out.into_bump_slice())
}

impl TransformOp {
    #[inline]
    pub fn apply<'c>(self, input: &'c [u8], b: &'c Bump) -> &'c [u8] {
        match self {
            TransformOp::Lowercase => decode::to_lower(input, b),
            TransformOp::PercentDecode => decode::percent_decode(input, b),
            TransformOp::PercentDecodeTwice => decode::percent_decode_twice(input, b),
            TransformOp::FormDecode => decode::form_decode(input, b),
            TransformOp::ParamValues => decode::param_values(input, b),
            TransformOp::HtmlEntityDecode => decode::html_entity_decode(input, b),
            TransformOp::RemoveNulls => decode::remove_nulls(input, b),
            TransformOp::CompressWhitespace => decode::compress_whitespace(input, b),
            TransformOp::RemoveWhitespace => decode::remove_whitespace(input, b),
            TransformOp::StripComments => decode::strip_comments(input, b),
            TransformOp::NormalizeSlashes => normalize::normalize_slashes(input, b),
            TransformOp::JsonValues => values::json_values(input, b),
            TransformOp::MultipartValues => values::multipart_values(input, b),
            TransformOp::JsonUnescape => values::json_unescape(input, b),
        }
    }

    pub fn apply_each<'c>(self, list: &'c [u8], b: &'c Bump) -> &'c [u8] {
        let mut out =
            bumpalo::collections::Vec::with_capacity_in(list.len() * self.output_factor(), b);
        for item in list.split(|&c| c == values::VALUE_SEP) {
            let item_out = self.apply(item, b);
            if item_out.is_empty() {
                continue;
            }
            if self.yields_list() {
                if !out.is_empty() {
                    out.push(values::VALUE_SEP);
                }
                out.extend_from_slice(item_out);
            } else {
                values::push_value(&mut out, item_out);
            }
        }
        out.into_bump_slice()
    }
}
