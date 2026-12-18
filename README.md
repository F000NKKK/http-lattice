<div align="center">

<a id="top"></a>

# 📡 HTTP Lattice

### Bounded HTTP/1.1 and HTTP/2 engines over caller-owned I/O

[![CI](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 **English** | 🇷🇺 [Русский](README.ru.md)

[Architecture](ARCHITECTURE.md) • [Source](crates/) • [Development](#-development)

</div>

---

## 📖 Overview

<div align="center">

# HTTP Lattice

### Bounded HTTP/1.1 and HTTP/2 over caller-owned transport

[![CI](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/http-lattice/actions/workflows/ci.yml)
[![MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-lightgrey.svg)](Cargo.toml)

**English** · [Русский](README.ru.md)

[Features](#features) · [Platforms](#platforms) · [Quick start](#quick-start) · [Architecture](#architecture) · [Limits](#limits)

</div>

---

## Overview

The runtime-facing clients use Async and Materia 0.5.0 with the canonical
Cap Potentia 0.1.0 capability engine in their foundation graph.

HTTP Lattice separates HTTP semantics, protocol engines and I/O. The
application chooses the transport provider, clock, TLS trust policy,
connection admission and routing. The native profile does not require
Hyper, the `http` or `bytes` crates, Tokio or async-io.

## Features

| Profile | Scope |
| --- | --- |
| `http1` | Origin-form client, bounded framing, fixed/chunked/close-delimited responses, optional exclusive pooling for one authority. The server-side reader preserves ordered pipelined input and reads fixed or chunked requests. |
| `http2` | One request per connection, binary frames, bounded HPACK including Huffman. HTTP/2 prior knowledge or a TLS provider that enforces ALPN. |
| `http2-server` | One exchange or an explicitly bounded sequential series on an accepted connection, with one absolute deadline. |
| `http3-wire` | Portable HTTP/3 frame headers, borrowed payload views, initial SETTINGS, static QPACK and request-stream message decoding. No HTTP/3 transport driver or QUIC connection. |
| `http3` | One-shot asynchronous HTTP/3 client over an explicit QUIC provider. Requires peer control stream first; static QPACK only. No native endpoint or retry. |
| `hpack` | HPACK codec without a transport or HTTP client. |
| `tls` | TLS provider integration via TLS Lattice. Applications supply the provider and trust policy. |

On output, the HTTP/1.1 message head and body, and the HTTP/2 DATA header
and body slice, reach Async Lattice as separate borrowed ranges.
The provider may gather them or issue scalar writes. This is not a
zero-copy guarantee for socket reads, decoding or encryption.

## Platforms

Linux, Windows and macOS select the corresponding Transport and Async
providers. The codecs and the HTTP model are platform-independent.
Platform features select a backend; they do not enable HTTP versions.

## Quick start

Enable the version profile you need. Pin the Git revision in application
manifests. The default profile exposes the model and ports without enabling
an HTTP engine.

```sh
cargo add http-lattice --git https://github.com/F000NKKK/http-lattice \
  --rev 020f6e058b61bca820c7be0c20b33f5ac2e7a361 --features http1
```

```rust
use http_lattice::model::{Method, Request, RequestTarget};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut request = Request::new(
        Method::new("GET")?,
        RequestTarget::new("/health")?,
        Vec::new(),
    );
    request.headers.insert("host", b"localhost".as_slice())?;
    Ok(())
}
```

Run `cargo test --workspace --all-features` from this repository for the
codec suites and local TCP exchange.

## Architecture

`http-lattice-model` defines HTTP data and semantics.
`http-lattice-platform` defines the I/O ports.
`http-lattice-http1`, `http-lattice-http2` and `http-lattice-hpack`
implement protocol behavior. The facade composes these pieces; it does not
own application state or reimplement TLS or socket I/O.

[Architecture](ARCHITECTURE.md) · [Engineering rules](RULES.md) · [Contributor entry point](AGENTS.md)

## Limits

No HTTP/3, pooled or multiplexed HTTP/2 driver, public streaming-body API,
upgrades, general URL handling or HTTP/1.1 chunk extensions. HTTP/1.1 pool
reuse is exclusive and conservative. The HTTP/2 server driver does not
provide a TLS listener.

## 🛠️ Development

```sh
cargo check --workspace
cargo test --workspace
```

See the architecture and repository CI for the supported feature matrix.
