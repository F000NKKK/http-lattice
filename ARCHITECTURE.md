# HTTP Lattice architecture

The model owns canonical HTTP types (re-exported from the http crate) and
the platform defines caller-clock request execution and explicit stream
ownership. The HTTP/1 engine uses Hyper core for wire parsing and framing,
not a second HTTP parser. TCP and TLS providers use the canonical lower
layers. All protocol and transport futures run in the calling application;
no hidden worker is spawned.

The initial safe adapter transfers owned buffers into pollable futures,
because Async Lattice exposes borrowed RPIT futures and Hyper uses poll
methods. At most one in-flight operation per direction is allocated.
Writes are acknowledged when buffered; flush drives delivery. Cancellation
drops the entire one-shot connection. TLS ALPN must be HTTP/1.1 or absent.

This initial engine does not reuse connections, follow redirects, resolve
names, support upgrades or claim zero-copy operation. HTTP/2 and HTTP/3
will have separate protocol crates, with explicit executor and transport
contracts. A later optimization can move reusable polling adaptation into
Async Lattice rather than duplicate it per protocol.
