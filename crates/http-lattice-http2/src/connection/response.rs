use http_lattice_model::{
    Headers, Method, Response, Version,
    semantics::{BodyRule, content_length, response_body_rule},
};

use crate::{SessionError, hpack::Field, message};

pub(super) struct Pending {
    method: Method,
    max: usize,
    informational: usize,
    response: Option<Response>,
    expected: Option<usize>,
    rule: BodyRule,
}

impl Pending {
    pub(super) fn new(method: Method, max: usize) -> Self {
        Self {
            method,
            max,
            informational: 0,
            response: None,
            expected: None,
            rule: BodyRule::Allowed,
        }
    }

    pub(super) fn fields(&mut self, fields: Vec<Field>, end: bool) -> Result<(), SessionError> {
        let (status, headers) = message::decode_fields(fields, self.response.is_some())?;
        if let Some(response) = &mut self.response {
            if !end {
                return Err(SessionError::Message);
            }
            response.trailers = headers;
            return Ok(());
        }
        let status = status.ok_or(SessionError::Message)?;
        let length = content_length(&headers).map_err(|_| SessionError::Message)?;
        let rule = response_body_rule(self.method.as_str(), status);
        if status.as_u16() == 101 || (rule == BodyRule::Forbidden && length.is_some()) {
            return Err(SessionError::Message);
        }
        if status.as_u16() < 200 {
            self.informational += 1;
            if end || self.informational > 8 {
                return Err(SessionError::Message);
            }
            return Ok(());
        }
        self.expected = if rule == BodyRule::Allowed {
            length
        } else {
            Some(0)
        };
        if self.expected.is_some_and(|count| count > self.max) {
            return Err(SessionError::Limit);
        }
        self.rule = rule;
        self.response = Some(Response {
            version: Version::Http2,
            status,
            headers,
            trailers: Headers::default(),
            body: Vec::new(),
        });
        Ok(())
    }

    pub(super) fn data(&mut self, data: &[u8]) -> Result<(), SessionError> {
        let response = self.response.as_mut().ok_or(SessionError::Message)?;
        if self.rule != BodyRule::Allowed && !data.is_empty() {
            return Err(SessionError::Message);
        }
        if data.len() > self.max - response.body.len() {
            return Err(SessionError::Limit);
        }
        if self
            .expected
            .is_some_and(|count| data.len() > count - response.body.len())
        {
            return Err(SessionError::Message);
        }
        response.body.extend_from_slice(data);
        Ok(())
    }

    pub(super) fn finish(self) -> Result<Response, SessionError> {
        let response = self.response.ok_or(SessionError::Message)?;
        if self
            .expected
            .is_some_and(|count| response.body.len() != count)
        {
            return Err(SessionError::Message);
        }
        Ok(response)
    }
}
