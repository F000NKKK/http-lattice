use std::{io, net::SocketAddr};

use http_lattice_platform::{DirectDriver, OpenedStream, StreamProvider};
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

    /// HTTPS transport with explicit TLS verification and ALPN policy.
    pub struct TlsProvider<P, H> {
        tcp: TcpProvider<P>,
        handshake: H,
    }

    impl<P: TcpConnector, H: ClientHandshake<Reader<P>, Writer<P>>> TlsProvider<P, H> {
        /// Configures an authenticated fixed endpoint.
        pub fn new(connector: P, address: SocketAddr, handshake: H) -> Self {
            Self {
                tcp: TcpProvider::new(connector, address),
                handshake,
            }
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
            if session.alpn().is_some_and(|alpn| alpn != b"http/1.1") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected HTTP ALPN",
                ));
            }
            let (reader, writer, driver) = session.into_duplex()?;
            Ok(OpenedStream {
                reader,
                writer,
                driver: Some(driver),
            })
        }
    }
}

#[cfg(feature = "tls")]
pub use tls::TlsProvider;
