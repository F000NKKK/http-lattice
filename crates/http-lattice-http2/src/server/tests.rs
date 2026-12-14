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

#[test]
fn server_connection_carries_two_sequential_requests_through_client_state() {
    use crate::{CLIENT_PREFACE, ClientConnection, Control, DEFAULT_MAX_FRAME_SIZE, Event, Frame};

    let (mut client, preface) =
        ClientConnection::new("localhost".into(), Scheme::Https, Config::default()).unwrap();
    let (mut server, initial) = ServerConnection::new(
        &preface[..CLIENT_PREFACE.len()],
        Scheme::Https,
        Config::default(),
        16,
    )
    .unwrap();
    let first = Frame::parse(&initial, DEFAULT_MAX_FRAME_SIZE)
        .unwrap()
        .unwrap()
        .0;
    let client_controls = client.observe(first).unwrap().controls;
    let first = Frame::parse(&preface[CLIENT_PREFACE.len()..], DEFAULT_MAX_FRAME_SIZE)
        .unwrap()
        .unwrap()
        .0;
    let server_controls = server.observe(first).unwrap().controls;
    assert_eq!(server_controls, [Control::SettingsAck]);
    for control in client_controls {
        let mut wire = Vec::new();
        control.encode(&mut wire);
        server
            .observe(
                Frame::parse(&wire, DEFAULT_MAX_FRAME_SIZE)
                    .unwrap()
                    .unwrap()
                    .0,
            )
            .unwrap();
    }
    for control in server_controls {
        let mut wire = Vec::new();
        control.encode(&mut wire);
        client
            .observe(
                Frame::parse(&wire, DEFAULT_MAX_FRAME_SIZE)
                    .unwrap()
                    .unwrap()
                    .0,
            )
            .unwrap();
    }
    for (method, body) in [("GET", b"".as_slice()), ("POST", b"dns".as_slice())] {
        let mut request = Request::new(
            Method::new(method).unwrap(),
            RequestTarget::new("/dns-query").unwrap(),
            body.to_vec(),
        );
        request
            .headers
            .insert("host", b"localhost".as_slice())
            .unwrap();
        let opened = client.open(request, 3).unwrap();
        let input = Frame::parse(&opened.headers, DEFAULT_MAX_FRAME_SIZE)
            .unwrap()
            .unwrap()
            .0;
        let mut effects = server.observe(input).unwrap();
        if !body.is_empty() {
            assert!(effects.request.is_none());
            let mut wire = client
                .data_header(opened.stream, body.len() as u32)
                .unwrap()
                .encode()
                .to_vec();
            wire.extend_from_slice(body);
            effects = server
                .observe(
                    Frame::parse(&wire, DEFAULT_MAX_FRAME_SIZE)
                        .unwrap()
                        .unwrap()
                        .0,
                )
                .unwrap();
            assert_eq!(effects.controls.len(), 2);
            for control in &effects.controls {
                let mut wire = Vec::new();
                control.encode(&mut wire);
                client
                    .observe(
                        Frame::parse(&wire, DEFAULT_MAX_FRAME_SIZE)
                            .unwrap()
                            .unwrap()
                            .0,
                    )
                    .unwrap();
            }
        }
        let (id, received) = effects.request.unwrap();
        assert_eq!(received.method.as_str(), method);
        assert_eq!(received.body, body);
        let response = Response {
            version: Version::Http2,
            status: StatusCode::new(200).unwrap(),
            headers: Headers::default(),
            trailers: Headers::default(),
            body: b"one".to_vec(),
        };
        let head = server.start_response(id, &response).unwrap();
        let effect = client
            .observe(
                Frame::parse(&head, DEFAULT_MAX_FRAME_SIZE)
                    .unwrap()
                    .unwrap()
                    .0,
            )
            .unwrap();
        assert!(effect.events.is_empty());
        assert_eq!(server.available(id).unwrap(), 3);
        let mut data = server.data_header(id, 3).unwrap().encode().to_vec();
        data.extend_from_slice(&response.body);
        let effect = client
            .observe(
                Frame::parse(&data, DEFAULT_MAX_FRAME_SIZE)
                    .unwrap()
                    .unwrap()
                    .0,
            )
            .unwrap();
        assert!(
            matches!(&effect.events[..], [Event::Response { stream, response }] if *stream == id && response.body == b"one")
        );
    }
}

#[cfg(all(feature = "server", feature = "client", target_os = "linux"))]
#[test]
fn server_driver_answers_a_request_over_native_tcp() {
    for size in [4, 80_000] {
        native_exchange(size);
    }
}

#[cfg(all(feature = "server", feature = "client", target_os = "linux"))]
fn native_exchange(size: usize) {
    use crate::Http2Client;
    use async_lattice::{join, native::Runtime};
    use http_lattice_platform::{HttpClient, TcpProvider};
    use std::time::{Duration, Instant};
    use transport_lattice::{
        NativeProvider,
        platform::{TcpBind, TcpConnection, TcpListener},
    };

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle();
    let deadline = Instant::now() + Duration::from_secs(3);
    runtime
        .block_on_until(deadline, async {
            let provider = NativeProvider::new(clock.reactor().clone());
            let listener = provider.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let authority = listener.local_addr().unwrap().to_string();
            let client = Http2Client::new(
                TcpProvider::new(provider, listener.local_addr().unwrap()),
                clock.clone(),
                &authority,
                Scheme::Http,
            );
            let server = async {
                let (rx, tx) = listener.accept().await.unwrap().split();
                let opts = ServeOptions {
                    scheme: Scheme::Http,
                    config: Config::default(),
                    max_request_bytes: 3,
                    max_response_bytes: size,
                };
                serve_one_until(rx, tx, &clock, deadline, opts, |request| async move {
                    assert_eq!(request.target.as_str(), "/dns-query");
                    assert_eq!(request.body, b"dns");
                    Ok(Response {
                        version: Version::Http2,
                        status: StatusCode::new(200).unwrap(),
                        headers: Headers::default(),
                        trailers: Headers::default(),
                        body: vec![42; size],
                    })
                })
                .await
                .unwrap();
            };
            let requester = async {
                let mut request = Request::new(
                    Method::new("POST").unwrap(),
                    RequestTarget::new("/dns-query").unwrap(),
                    b"dns".to_vec(),
                );
                request
                    .headers
                    .insert("host", authority.as_bytes())
                    .unwrap();
                let response = client.execute(request, deadline, size).await.unwrap();
                assert_eq!(response.body, vec![42; size]);
            };
            join!(server, requester);
        })
        .unwrap();
}
