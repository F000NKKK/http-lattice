use super::*;
use crate::{SessionError, hpack, message};
use http_lattice_model::{Headers, Method, Request, RequestTarget, Response, StatusCode, Version};

#[test]
fn server_decodes_the_client_get_and_post_without_losing_authority_or_target() {
    let mut codec = ServerMessageCodec::new(Config::default());
    for (method, target, body) in [
        ("GET", "/dns-query?dns=AA", b"".as_slice()),
        ("POST", "/dns-query", b"abc".as_slice()),
    ] {
        let mut request = Request::new(
            Method::new(method).unwrap(),
            RequestTarget::new(target).unwrap(),
            body.to_vec(),
        );
        request
            .headers
            .insert("host", b"localhost".as_slice())
            .unwrap();
        request
            .headers
            .insert("accept", b"application/dns-message".as_slice())
            .unwrap();
        let block =
            message::encode_request(&request, Scheme::Https, b"localhost", 4096, 4096).unwrap();
        let received = codec.decode_request_head(&block, Scheme::Https, 3).unwrap();
        assert_eq!(received.request().method.as_str(), method);
        assert_eq!(received.request().target.as_str(), target);
        assert_eq!(
            received.request().headers.get("host"),
            Some(b"localhost".as_slice())
        );
        assert_eq!(
            received.request().headers.get("accept"),
            Some(b"application/dns-message".as_slice())
        );
        assert_eq!(received.content_length(), Some(body.len()));
    }
}

#[test]
fn server_writes_response_metadata_understood_by_the_existing_client() {
    let codec = ServerMessageCodec::new(Config::default());
    let mut headers = Headers::default();
    headers
        .insert("content-type", b"application/dns-message".as_slice())
        .unwrap();
    let mut response = Response {
        version: Version::Http2,
        status: StatusCode::new(200).unwrap(),
        headers,
        trailers: Headers::default(),
        body: b"abc".to_vec(),
    };
    let get = Method::new("GET").unwrap();
    let head = codec.encode_response_head(&get, &response).unwrap();
    let mut decoder = hpack::Decoder::new(4096, 4096, 4096);
    let (status, headers) = message::decode_fields(decoder.decode(&head).unwrap(), false).unwrap();
    assert_eq!(status.unwrap().as_u16(), 200);
    assert_eq!(
        headers.get("content-type"),
        Some(b"application/dns-message".as_slice())
    );
    assert_eq!(headers.get("content-length"), Some(b"3".as_slice()));

    response.status = StatusCode::new(204).unwrap();
    assert_eq!(
        codec.encode_response_head(&get, &response),
        Err(SessionError::Message)
    );
    response.body.clear();
    let head = codec.encode_response_head(&get, &response).unwrap();
    let (_, headers) = message::decode_fields(decoder.decode(&head).unwrap(), false).unwrap();
    assert!(headers.get("content-length").is_none());
}

#[test]
fn server_enforces_transport_scheme_and_exact_bounded_body() {
    let mut codec = ServerMessageCodec::new(Config::default());
    let mut request = Request::new(
        Method::new("POST").unwrap(),
        RequestTarget::new("/dns-query").unwrap(),
        b"abc".to_vec(),
    );
    request
        .headers
        .insert("host", b"localhost".as_slice())
        .unwrap();
    let block = message::encode_request(&request, Scheme::Https, b"localhost", 4096, 4096).unwrap();
    assert!(matches!(
        codec.decode_request_head(&block, Scheme::Http, 3),
        Err(SessionError::Message)
    ));
    assert!(matches!(
        codec.decode_request_head(&block, Scheme::Https, 2),
        Err(SessionError::Limit)
    ));
    let head = codec.decode_request_head(&block, Scheme::Https, 8).unwrap();
    assert!(matches!(
        head.finish(b"ab".to_vec()),
        Err(SessionError::Message)
    ));
    let head = codec.decode_request_head(&block, Scheme::Https, 3).unwrap();
    assert!(matches!(
        head.finish(b"abcd".to_vec()),
        Err(SessionError::Limit)
    ));
    let head = codec.decode_request_head(&block, Scheme::Https, 3).unwrap();
    assert_eq!(head.finish(b"abc".to_vec()).unwrap().body, b"abc");
}
