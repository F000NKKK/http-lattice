//! HTTP/2 server-side message semantics, independent of transport.

use http_lattice_model::{
    Header, Headers, Method, Request, RequestTarget, Response, Version,
    semantics::{
        BodyRule, authority, content_length, response_body_rule, trim_ows, valid_authority,
    },
};

use crate::{
    Config, Scheme, SessionError, hpack,
    message::{borrowed, encode_bounded, forbidden},
};

/// A validated HTTP/2 request head pending an end-of-stream body.
pub struct RequestHead {
    request: Request,
    content_length: Option<usize>,
    max_body_bytes: usize,
}

impl RequestHead {
    /// Canonical request values with an empty body.
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// Length advertised by the client, when present.
    pub fn content_length(&self) -> Option<usize> {
        self.content_length
    }

    /// Attaches the complete DATA body, checking both declared and local limits.
    /// The connection driver must enforce the same limits while receiving.
    pub fn finish(mut self, body: Vec<u8>) -> Result<Request, SessionError> {
        if body.len() > self.max_body_bytes {
            return Err(SessionError::Limit);
        }
        if self
            .content_length
            .is_some_and(|length| length != body.len())
        {
            return Err(SessionError::Message);
        }
        self.request.body = body;
        Ok(self.request)
    }
}

/// Bounded server-side HPACK and message codec.
/// Keep one instance per connection and supply complete header blocks in
/// wire order. Framing, continuation sequencing and flow control are separate.
pub struct ServerMessageCodec {
    decoder: hpack::Decoder,
    max_block: usize,
    max_list: usize,
}

impl ServerMessageCodec {
    /// Creates a codec for a single peer compression context.
    pub fn new(config: Config) -> Self {
        let max_block = config.max_header_block;
        let max_list = config.max_header_list as usize;
        Self {
            decoder: hpack::Decoder::new(4096, max_block, max_list),
            max_block,
            max_list,
        }
    }

    /// Decodes one complete, origin-form request header block.
    /// The connection scheme is explicit; CONNECT and upgrade are unsupported.
    pub fn decode_request_head(
        &mut self,
        block: &[u8],
        scheme: Scheme,
        max_body_bytes: usize,
    ) -> Result<RequestHead, SessionError> {
        let fields = self
            .decoder
            .decode(block)
            .map_err(SessionError::Compression)?;
        let mut method = None;
        let mut path = None;
        let mut scheme_seen = None;
        let mut peer_authority = None;
        let mut headers = Headers::default();
        let mut regular = false;
        for field in fields {
            if field.name.starts_with(b":") {
                if regular {
                    return Err(SessionError::Message);
                }
                let slot = match field.name.as_slice() {
                    b":method" => &mut method,
                    b":scheme" => &mut scheme_seen,
                    b":authority" => &mut peer_authority,
                    b":path" => &mut path,
                    _ => return Err(SessionError::Message),
                };
                if slot.replace(field.value).is_some() {
                    return Err(SessionError::Message);
                }
                continue;
            }

            regular = true;
            if forbidden(&field.name)
                || matches!(field.name.as_slice(), b"expect" | b"trailer")
                || (field.name == b"te" && !field.value.eq_ignore_ascii_case(b"trailers"))
                || trim_ows(&field.value) != field.value
            {
                return Err(SessionError::Message);
            }
            let name = String::from_utf8(field.name).map_err(|_| SessionError::Message)?;
            let header =
                Header::from_lowercase(name, field.value).map_err(|_| SessionError::Message)?;
            headers.append(header);
        }
        if scheme_seen.as_deref() != Some(scheme.bytes()) {
            return Err(SessionError::Message);
        }
        let peer_authority = peer_authority
            .filter(|value| valid_authority(value))
            .ok_or(SessionError::Message)?;
        if headers.get("host").is_some() {
            if !authority(&headers)
                .map_err(|_| SessionError::Message)?
                .eq_ignore_ascii_case(&peer_authority)
            {
                return Err(SessionError::Message);
            }
        } else {
            headers
                .insert("host", peer_authority)
                .map_err(|_| SessionError::Message)?;
        }
        let method = Method::new(text(method)?).map_err(|_| SessionError::Message)?;
        if method.as_str() == "CONNECT" {
            return Err(SessionError::Message);
        }
        let target = RequestTarget::new(text(path)?).map_err(|_| SessionError::Message)?;
        let length = content_length(&headers).map_err(|_| SessionError::Message)?;
        if length.is_some_and(|length| length > max_body_bytes) {
            return Err(SessionError::Limit);
        }
        Ok(RequestHead {
            request: Request {
                method,
                target,
                headers,
                body: Vec::new(),
            },
            content_length: length,
            max_body_bytes,
        })
    }

    /// Encodes the head of a final response with no trailers.
    /// The connection driver still owns fragmentation, DATA and END_STREAM.
    pub fn encode_response_head(
        &self,
        method: &Method,
        response: &Response,
    ) -> Result<Vec<u8>, SessionError> {
        let code = response.status.as_u16();
        if response.version != Version::Http2
            || code < 200
            || response.trailers.iter().next().is_some()
        {
            return Err(SessionError::Message);
        }
        for field in response.headers.iter() {
            let name = field.name().as_bytes();
            if forbidden(name)
                || matches!(name, b"te" | b"trailer")
                || trim_ows(field.value()) != field.value()
            {
                return Err(SessionError::Message);
            }
        }
        let supplied_length =
            content_length(&response.headers).map_err(|_| SessionError::Message)?;
        let length = match response_body_rule(method.as_str(), response.status) {
            BodyRule::Forbidden => {
                if supplied_length.is_some() || !response.body.is_empty() {
                    return Err(SessionError::Message);
                }
                None
            }
            BodyRule::MetadataOnly => {
                if !response.body.is_empty() {
                    return Err(SessionError::Message);
                }
                supplied_length
            }
            BodyRule::Allowed => {
                let actual = response.body.len();
                if supplied_length.is_some_and(|length| length != actual)
                    || (code == 205 && actual != 0)
                {
                    return Err(SessionError::Message);
                }
                Some(actual)
            }
        };
        let status = code.to_string();
        let length = length.map(|length| length.to_string());
        let fields = || {
            std::iter::once(borrowed(b":status", status.as_bytes()))
                .chain(
                    length
                        .as_ref()
                        .map(|value| borrowed(b"content-length", value.as_bytes())),
                )
                .chain(
                    response
                        .headers
                        .iter()
                        .filter(|field| field.name() != "content-length")
                        .map(|field| borrowed(field.name().as_bytes(), field.value())),
                )
        };
        encode_bounded(fields, self.max_block, self.max_list)
    }
}

fn text(field: Option<Vec<u8>>) -> Result<String, SessionError> {
    String::from_utf8(field.ok_or(SessionError::Message)?).map_err(|_| SessionError::Message)
}

#[cfg(test)]
mod tests;
