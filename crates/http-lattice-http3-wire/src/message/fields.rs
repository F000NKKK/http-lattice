//! HTTP/3 field syntax and pseudo-field handling.

use std::borrow::Cow;

use super::{
    Error, Header, Headers, Method, RequestTarget, StatusCode, malformed, qpack, semantics,
};

const INVALID: Error = Error::MalformedMessage;

#[derive(Default)]
struct Section<'a> {
    method: Option<Cow<'a, [u8]>>,
    scheme: Option<Cow<'a, [u8]>>,
    authority: Option<Cow<'a, [u8]>>,
    path: Option<Cow<'a, [u8]>>,
    status: Option<Cow<'a, [u8]>>,
    regular: Headers,
}

impl<'a> Section<'a> {
    fn decode(fields: Vec<qpack::Field<'a>>, request: bool) -> Result<Self, Error> {
        let mut section = Self::default();
        let mut regular_started = false;
        for field in fields {
            if field.name.starts_with(b":") {
                if regular_started {
                    return Err(INVALID);
                }
                let destination = match field.name.as_ref() {
                    b":method" => &mut section.method,
                    b":scheme" => &mut section.scheme,
                    b":authority" => &mut section.authority,
                    b":path" => &mut section.path,
                    b":status" => &mut section.status,
                    _ => return Err(INVALID),
                };
                if destination.replace(field.value).is_some() {
                    return Err(INVALID);
                }
            } else {
                regular_started = true;
                section.regular.append(regular(field, request)?);
            }
        }
        Ok(section)
    }
}

fn regular(field: qpack::Field<'_>, request: bool) -> Result<Header, Error> {
    if !semantics::valid_multiplexed_field(&field.name, &field.value, request) {
        return Err(INVALID);
    }
    let name = String::from_utf8(field.name.into_owned()).map_err(|_| INVALID)?;
    Header::from_lowercase(name, field.value.into_owned()).map_err(malformed)
}

fn text(value: Option<Cow<'_, [u8]>>) -> Result<String, Error> {
    String::from_utf8(value.ok_or(INVALID)?.into_owned()).map_err(|_| INVALID)
}

pub(super) fn request(
    fields: Vec<qpack::Field<'_>>,
) -> Result<(Method, RequestTarget, Headers), Error> {
    let section = Section::decode(fields, true)?;
    if section.status.is_some() || section.scheme.as_deref() != Some(b"https") {
        return Err(INVALID);
    }
    let method = Method::new(text(section.method)?).map_err(malformed)?;
    if method.as_str() == "CONNECT" {
        return Err(INVALID);
    }
    let target = RequestTarget::new(text(section.path)?).map_err(malformed)?;
    let mut headers = section.regular;
    if let Some(authority) = section.authority {
        if !semantics::valid_authority(&authority) {
            return Err(INVALID);
        }
        if headers.get("host").is_some() {
            if !semantics::authority(&headers)
                .map_err(malformed)?
                .eq_ignore_ascii_case(&authority)
            {
                return Err(INVALID);
            }
        } else {
            // HTTP's shared representation names the authority Host.
            headers
                .insert("host", authority.into_owned())
                .map_err(malformed)?;
        }
    } else {
        semantics::authority(&headers).map_err(malformed)?;
    }
    Ok((method, target, headers))
}

pub(super) fn response(fields: Vec<qpack::Field<'_>>) -> Result<(StatusCode, Headers), Error> {
    let section = Section::decode(fields, false)?;
    if section.method.is_some()
        || section.scheme.is_some()
        || section.authority.is_some()
        || section.path.is_some()
    {
        return Err(INVALID);
    }
    let status = StatusCode::parse(section.status.as_deref().ok_or(INVALID)?).map_err(malformed)?;
    if status.as_u16() == 101 {
        return Err(INVALID);
    }
    Ok((status, section.regular))
}

pub(super) fn trailers(fields: Vec<qpack::Field<'_>>) -> Result<Headers, Error> {
    let mut headers = Headers::default();
    for field in fields {
        headers.append(regular(field, false)?);
    }
    semantics::validate_trailers(&headers).map_err(malformed)?;
    Ok(headers)
}
