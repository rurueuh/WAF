use crate::arena::Scratch;
use crate::bytecode::{FieldId, TransformOp};
use crate::http::RequestView;
use crate::value::Value;
use bumpalo::Bump;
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
    scratch: Scratch,
}

impl ExecutionContext {
    pub fn new(request: RequestView, config: EngineConfig) -> Self {
        Self {
            request,
            config,
            scratch: Scratch::with_capacity(4096),
        }
    }

    #[inline]
    pub fn bump(&self) -> &Bump {
        self.scratch.bump()
    }

    pub fn reset_scratch(&mut self) {
        self.scratch.reset();
    }

    pub fn scratch_bytes(&self) -> usize {
        self.scratch.allocated_bytes()
    }

    #[inline]
    pub fn resolve_field(&self, field: FieldId) -> Value<'_> {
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
            FieldId::UserAgent => self.header(b"user-agent"),
            FieldId::Headers => self.all_header_values(),
            FieldId::ContentLength => Value::Int(
                self.request
                    .content_length()
                    .map(|v| v as i64)
                    .unwrap_or(-1),
            ),
        }
    }

    pub fn all_header_values(&self) -> Value<'_> {
        let headers = self.request.headers();
        if headers.is_empty() {
            return Value::Bytes(&[]);
        }
        let mut out = bumpalo::collections::Vec::new_in(self.scratch.bump());
        for h in headers {
            values::push_value(&mut out, &h.value);
        }
        Value::List(out.into_bump_slice())
    }

    pub fn header(&self, name: &[u8]) -> Value<'_> {
        let mut values = self.request.header_values(name);
        let Some(first) = values.next() else {
            return Value::Bytes(&[]);
        };
        let Some(second) = values.next() else {
            return Value::Bytes(first);
        };
        let mut out = bumpalo::collections::Vec::new_in(self.scratch.bump());
        values::push_value(&mut out, first);
        values::push_value(&mut out, second);
        for v in values {
            values::push_value(&mut out, v);
        }
        Value::List(out.into_bump_slice())
    }

    pub fn param(&self, name: &[u8]) -> Value<'_> {
        let mut values = self.request.param_values(name);
        let Some(first) = values.next() else {
            return Value::Bytes(&[]);
        };
        let Some(second) = values.next() else {
            return Value::Bytes(first);
        };
        let mut out = bumpalo::collections::Vec::new_in(self.scratch.bump());
        values::push_value(&mut out, first);
        values::push_value(&mut out, second);
        for v in values {
            values::push_value(&mut out, v);
        }
        Value::List(out.into_bump_slice())
    }

    #[inline]
    pub fn cookie(&self, name: &[u8]) -> Value<'_> {
        Value::Bytes(self.request.cookie(name).unwrap_or(&[]))
    }

    #[inline]
    pub fn transform<'c>(&'c self, op: TransformOp, input: &'c [u8]) -> &'c [u8] {
        let b = self.scratch.bump();
        match op {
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

    pub fn transform_each<'c>(&'c self, op: TransformOp, list: &'c [u8]) -> &'c [u8] {
        let b = self.scratch.bump();
        let mut out = bumpalo::collections::Vec::with_capacity_in(list.len(), b);
        for item in list.split(|&c| c == values::VALUE_SEP) {
            let item_out = self.transform(op, item);
            if item_out.is_empty() {
                continue;
            }
            if op.yields_list() {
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
