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
public bodies, HTTP/3 and inbound HTTP are not implemented yet.
The optional HTTP/2 feature currently exposes binary frame primitives and
an initial bounded HPACK codec (no Huffman yet), not a working HTTP/2 client.
No application framework services belong in this networking SDK.

[Architecture](ARCHITECTURE.md) · [Русский](README.ru.md)
