# HTTP Lattice

A standalone networking SDK component with its own HTTP model, transport
contracts and version-specific protocol engines. The initial HTTP/1.1
client owns its wire codec, uses Async Lattice I/O and optionally runs
over TLS Lattice. No Hyper, http, bytes, Tokio or async-io dependency is
required for this path. HTTP model and codec have no third-party parser.

Scope: one-shot origin-form requests; fixed, chunked and close-delimited
responses; bounded headers and bodies; strict framing and one deadline.
Optional exclusive connection pooling uses a fixed authority, bounded
admission and idle/lifetime expiry. Chunk extensions, upgrades, general URI/URL handling, streaming
public bodies and HTTP/3 are not implemented yet.

The HTTP/1.1 server codec reads bounded origin-form requests and writes final
fixed-length responses over an accepted stream. It keeps pipelined input in
order, supports fixed and chunked request bodies, and exposes caller-clock
deadlines. Applications still own listener admission, TLS, routing and response
policy; this is not a standalone server.
The optional HTTP/2 feature includes a one-request-per-connection client,
binary framing and bounded HPACK with Huffman support. It accepts a caller
transport and clock; persistent multiplexed sessions are not available yet.
The server-side HTTP/2 message codec validates complete request header blocks
and produces response header blocks with bounded HPACK. With the `http2-server` feature, the
server driver can serve one exchange over an accepted stream with an absolute
deadline; a TLS listener and multiplexed server requests are not provided.
No application framework services belong in this networking SDK.

[Architecture](ARCHITECTURE.md) · [Русский](README.ru.md)

The HTTP/2 drivers send each DATA frame as a borrowed body slice and a
separate wire header, using the shared vectored-write helper. A transport
without scatter/gather support can still send those ranges in order.
