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

#[cfg(all(
    feature = "server",
    feature = "client",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
#[test]
fn server_driver_answers_a_request_over_native_tcp() {
    for size in [4, 80_000] {
        native_exchange(size);
    }
}

#[cfg(all(
    feature = "server",
    feature = "client",
    any(target_os = "linux", target_os = "windows", target_os = "macos")
))]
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

#[cfg(feature = "server")]
mod sequential_driver {
    use std::{
        future::Future,
        io,
        task::{Context, Poll, Waker},
        time::{Duration, Instant},
    };

    use async_lattice::{
        io::{AsyncRead, AsyncWrite},
        runtime::timer::Clock,
    };

    use super::*;
    use crate::{CLIENT_PREFACE, DEFAULT_MAX_FRAME_SIZE, Frame, Header, Kind, StreamId};

    struct FixedClock(Instant);
    impl Clock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }
        async fn sleep_until(&self, _: Instant) {
            std::future::pending().await
        }
    }

    struct Read<'a>(&'a [u8]);
    impl AsyncRead for Read<'_> {
        async fn read_append(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
            let count = self.0.len().min(out.capacity() - out.len());
            let (appended, remaining) = self.0.split_at(count);
            out.extend_from_slice(appended);
            self.0 = remaining;
            Ok(count)
        }
    }

    struct Write<'a>(&'a mut Vec<u8>);
    impl AsyncWrite for Write<'_> {
        async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(input);
            Ok(input.len())
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn input() -> Vec<u8> {
        let mut wire = CLIENT_PREFACE.to_vec();
        wire.extend_from_slice(
            &Header::new(0, Kind::SETTINGS, 0, StreamId::new(0).unwrap())
                .unwrap()
                .encode(),
        );
        for (stream, path) in [(1, "/one"), (3, "/two")] {
            let mut request = Request::new(
                Method::new("GET").unwrap(),
                RequestTarget::new(path).unwrap(),
                Vec::new(),
            );
            request
                .headers
                .insert("host", b"localhost".as_slice())
                .unwrap();
            let block =
                message::encode_request(&request, Scheme::Https, b"localhost", 4096, 4096).unwrap();
            let head = Header::new(
                block.len() as u32,
                Kind::HEADERS,
                5,
                StreamId::new(stream).unwrap(),
            )
            .unwrap();
            wire.extend_from_slice(&head.encode());
            wire.extend_from_slice(&block);
        }
        wire
    }

    fn ready<T>(f: impl Future<Output = T>) -> T {
        match std::pin::pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("all fixture I/O is immediately ready"),
        }
    }

    fn options() -> ServeOptions {
        ServeOptions {
            scheme: Scheme::Https,
            config: Config::default(),
            max_request_bytes: 8,
            max_response_bytes: 8,
        }
    }

    async fn echo_target(request: Request) -> io::Result<Response> {
        Ok(Response {
            version: Version::Http2,
            status: StatusCode::new(200).unwrap(),
            headers: Headers::default(),
            trailers: Headers::default(),
            body: request.target.as_str().as_bytes().to_vec(),
        })
    }

    #[test]
    fn reuses_preface_and_answers_two_ordered_requests() {
        let source = input();
        let clock = FixedClock(Instant::now());
        let end = clock.now() + Duration::from_secs(3);
        let mut output = Vec::new();

        ready(serve_sequential_until(
            Read(&source),
            Write(&mut output),
            &clock,
            end,
            options(),
            std::num::NonZeroUsize::new(3).unwrap(),
            echo_target,
        ))
        .unwrap();
        let mut output = output.as_slice();
        let mut data = Vec::new();
        let mut initial_settings = 0;
        while let Some((frame, suffix)) = Frame::parse(output, DEFAULT_MAX_FRAME_SIZE).unwrap() {
            if frame.header().kind() == Kind::DATA {
                data.push((frame.header().stream().get(), frame.data().unwrap()));
            }
            if frame.header().kind() == Kind::SETTINGS && !frame.header().has(1) {
                initial_settings += 1;
            }
            output = suffix;
        }
        assert!(output.is_empty());
        assert_eq!(initial_settings, 1);
        assert_eq!(data, [(1, b"/one".as_slice()), (3, b"/two".as_slice())]);
    }

    #[test]
    fn rejects_partial_next_frame_instead_of_reporting_clean_eof() {
        let clock = FixedClock(Instant::now());
        let end = clock.now() + Duration::from_secs(3);
        let mut source = input();
        source.push(0); // First byte of another nine-byte frame header.
        let mut output = Vec::new();
        let err = ready(serve_sequential_until(
            Read(&source),
            Write(&mut output),
            &clock,
            end,
            options(),
            std::num::NonZeroUsize::new(3).unwrap(),
            echo_target,
        ))
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn rejects_eof_on_a_frame_boundary_if_the_next_stream_is_incomplete() {
        let clock = FixedClock(Instant::now());
        let end = clock.now() + Duration::from_secs(3);
        let mut source = input();
        let (_, after_settings) =
            Frame::parse(&source[CLIENT_PREFACE.len()..], DEFAULT_MAX_FRAME_SIZE)
                .unwrap()
                .unwrap();
        let (_, second) = Frame::parse(after_settings, DEFAULT_MAX_FRAME_SIZE)
            .unwrap()
            .unwrap();
        let (frame, remaining) = Frame::parse(second, DEFAULT_MAX_FRAME_SIZE)
            .unwrap()
            .unwrap();
        assert!(remaining.is_empty());
        let start = source.len() - second.len();
        let head = Header::new(
            frame.header().length(),
            Kind::HEADERS,
            4,
            frame.header().stream(),
        )
        .unwrap()
        .encode(); // END_HEADERS, but not END_STREAM.
        source[start..start + head.len()].copy_from_slice(&head);
        let mut output = Vec::new();
        let mut answered = 0;
        let err = ready(serve_sequential_until(
            Read(&source),
            Write(&mut output),
            &clock,
            end,
            options(),
            std::num::NonZeroUsize::new(3).unwrap(),
            |request| {
                answered += 1;
                echo_target(request)
            },
        ))
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(answered, 1);
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    #[test]
    fn sequential_driver_reuses_one_native_tcp_connection() {
        use async_lattice::{io::write_all, join, native::Runtime};
        use transport_lattice::{
            NativeProvider,
            platform::{TcpBind, TcpConnection, TcpConnector, TcpListener},
        };

        let mut runtime = Runtime::new().unwrap();
        let clock = runtime.handle();
        let end = clock.now() + Duration::from_secs(3);
        runtime
            .block_on_until(end, async {
                let provider = NativeProvider::new(clock.reactor().clone());
                let listener = provider.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
                let server = async {
                    let (rx, tx) = listener.accept().await.unwrap().split();
                    serve_sequential_until(
                        rx,
                        tx,
                        &clock,
                        end,
                        options(),
                        std::num::NonZeroUsize::new(2).unwrap(),
                        echo_target,
                    )
                    .await
                    .unwrap();
                };
                let requester = async {
                    let peer = provider
                        .connect(listener.local_addr().unwrap())
                        .await
                        .unwrap();
                    let (rx, mut tx) = peer.split();
                    let wire = input();
                    let (_, after_settings) =
                        Frame::parse(&wire[CLIENT_PREFACE.len()..], DEFAULT_MAX_FRAME_SIZE)
                            .unwrap()
                            .unwrap();
                    let (_, second) = Frame::parse(after_settings, DEFAULT_MAX_FRAME_SIZE)
                        .unwrap()
                        .unwrap();
                    let first_end = wire.len() - second.len();
                    let mut incoming = crate::wire::Input::new(rx);
                    for (id, request, expected) in
                        [(1, &wire[..first_end], b"/one"), (3, second, b"/two")]
                    {
                        write_all(&mut tx, request).await.unwrap();
                        tx.flush().await.unwrap();
                        loop {
                            let found = incoming
                                .next(&clock, end, |frame| {
                                    if frame.header().kind() != Kind::DATA {
                                        return Ok(false);
                                    }
                                    assert_eq!(frame.header().stream().get(), id);
                                    assert_eq!(frame.data()?, expected);
                                    Ok(true)
                                })
                                .await
                                .unwrap();
                            if found {
                                break;
                            }
                        }
                    }
                };
                join!(server, requester);
            })
            .unwrap();
    }
}
