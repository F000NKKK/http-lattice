use std::{io, net::SocketAddr};

use crate::{DirectDriver, OpenedStream, StreamProvider};
use transport_lattice::platform::{TcpConnection, TcpConnector};

/// Plain TCP transport for a fixed HTTP endpoint.
pub struct TcpProvider<P> {
    connector: P,
    address: SocketAddr,
}

impl<P: TcpConnector> TcpProvider<P> {
    /// Configures the remote address and connector.
    pub fn new(connector: P, address: SocketAddr) -> Self {
        Self { connector, address }
    }
}

impl<P: TcpConnector> StreamProvider for TcpProvider<P> {
    type Reader = <P::Connection as TcpConnection>::Reader;
    type Writer = <P::Connection as TcpConnection>::Writer;
    type Driver = DirectDriver;

    async fn open(&self) -> io::Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
        let (reader, writer) = self.connector.connect(self.address).await?.split();
        Ok(OpenedStream::direct(reader, writer))
    }
}

#[cfg(feature = "tls")]
mod tls {
    use super::*;
    use tls_lattice::platform::{ClientHandshake, DuplexTlsSession, TlsSession};

    type Reader<P> = <<P as TcpConnector>::Connection as TcpConnection>::Reader;
    type Writer<P> = <<P as TcpConnector>::Connection as TcpConnection>::Writer;

    /// Required application protocol after a verified TLS handshake.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HttpAlpn {
        /// HTTP/1.1 permits a peer without ALPN.
        Http1,
        /// HTTP/2 requires explicit negotiation of h2.
        Http2,
    }

    impl HttpAlpn {
        /// Validates negotiation before any HTTP bytes are sent.
        /// On a mismatch, attempts an orderly TLS close and returns the
        /// negotiation error. Include this operation in the caller's deadline.
        pub async fn validate_session<S: TlsSession>(self, session: S) -> io::Result<S> {
            if let Err(error) = self.validate(session.alpn()) {
                let _ = session.close().await;
                return Err(error);
            }
            Ok(session)
        }

        fn validate(self, negotiated: Option<&[u8]>) -> io::Result<()> {
            let valid = match self {
                Self::Http1 => negotiated.is_none_or(|value| value == b"http/1.1"),
                Self::Http2 => negotiated == Some(b"h2".as_slice()),
            };
            if valid {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected HTTP ALPN",
                ))
            }
        }
    }

    /// HTTPS transport with explicit TLS verification and ALPN policy.
    pub struct TlsProvider<P, H> {
        tcp: TcpProvider<P>,
        handshake: H,
        alpn: HttpAlpn,
    }

    impl<P: TcpConnector, H: ClientHandshake<Reader<P>, Writer<P>>> TlsProvider<P, H> {
        /// Configures an authenticated HTTP/1.1 endpoint.
        pub fn new(connector: P, address: SocketAddr, handshake: H) -> Self {
            Self {
                tcp: TcpProvider::new(connector, address),
                handshake,
                alpn: HttpAlpn::Http1,
            }
        }

        /// Selects the required negotiated protocol. The caller must also
        /// configure the TLS handshake to offer the corresponding ALPN.
        #[must_use]
        pub fn with_alpn(mut self, alpn: HttpAlpn) -> Self {
            self.alpn = alpn;
            self
        }
    }

    impl<P, H> StreamProvider for TlsProvider<P, H>
    where
        P: TcpConnector,
        H: ClientHandshake<Reader<P>, Writer<P>>,
        H::Session: DuplexTlsSession,
    {
        type Reader = <H::Session as DuplexTlsSession>::Reader;
        type Writer = <H::Session as DuplexTlsSession>::Writer;
        type Driver = <H::Session as DuplexTlsSession>::Driver;

        async fn open(&self) -> io::Result<OpenedStream<Self::Reader, Self::Writer, Self::Driver>> {
            let opened = self.tcp.open().await?;
            let session = self.handshake.connect(opened.reader, opened.writer).await?;
            let session = self.alpn.validate_session(session).await?;
            let (reader, writer, driver) = session.into_duplex()?;
            Ok(OpenedStream {
                reader,
                writer,
                driver: Some(driver),
            })
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn http1_allows_no_alpn_but_rejects_other_protocols() {
            assert!(HttpAlpn::Http1.validate(None).is_ok());
            assert!(HttpAlpn::Http1.validate(Some(b"http/1.1")).is_ok());
            assert!(HttpAlpn::Http1.validate(Some(b"h2")).is_err());
            assert!(HttpAlpn::Http1.validate(Some(b"h3")).is_err());
        }

        #[test]
        fn alpn_mismatch_closes_tls_without_sending_application_data() {
            use async_lattice::io::{AsyncRead, AsyncWrite};
            use std::{
                future::Future,
                sync::atomic::{AtomicUsize, Ordering},
                task::{Context, Poll, Waker},
            };

            struct Session<'a>(&'a AtomicUsize);
            impl AsyncRead for Session<'_> {
                async fn read_append(&mut self, _: &mut Vec<u8>) -> io::Result<usize> {
                    panic!("must not read application bytes")
                }
            }
            impl AsyncWrite for Session<'_> {
                async fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                    panic!("must not write application bytes")
                }
                async fn flush(&mut self) -> io::Result<()> {
                    panic!("must not flush application bytes")
                }
            }
            impl TlsSession for Session<'_> {
                fn version(&self) -> tls_lattice::model::TlsVersion {
                    tls_lattice::model::TlsVersion::Tls13
                }
                fn alpn(&self) -> Option<&[u8]> {
                    None
                }
                async fn close(self) -> io::Result<()> {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            }
            let closes = AtomicUsize::new(0);
            let mut reject = std::pin::pin!(HttpAlpn::Http2.validate_session(Session(&closes)));
            let Poll::Ready(Err(error)) = reject
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            else {
                panic!("unexpected ALPN must fail");
            };
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "unexpected HTTP ALPN");
            assert_eq!(closes.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn http2_requires_h2_without_fallback() {
            assert!(HttpAlpn::Http2.validate(Some(b"h2")).is_ok());
            assert!(HttpAlpn::Http2.validate(None).is_err());
            assert!(HttpAlpn::Http2.validate(Some(b"http/1.1")).is_err());
            assert!(HttpAlpn::Http2.validate(Some(b"h3")).is_err());
        }
    }
}

#[cfg(feature = "tls")]
pub use tls::{HttpAlpn, TlsProvider};
