# HTTP Lattice

A shared HTTP model, platform contracts and protocol-specific engines.

The initial HTTP/1.1 client uses Hyper's protocol engine over Async Lattice
I/O, with Transport Lattice TCP and optional TLS Lattice duplex sessions.
No Tokio, hyper-util, implicit executor or thread is used. The application
supplies a fixed endpoint, a trust policy for HTTPS, and a monotonic clock.
The one-shot client accepts origin-form requests with Host, enforces an
absolute deadline and bounds response bodies during reception.

This is not yet a full general HTTP client: pooling, redirects, upgrades,
streaming public bodies, HTTP/2, HTTP/3 and inbound HTTP are not implemented.
The bridge uses bounded reusable byte buffers and boxed in-flight operations.

[Architecture](ARCHITECTURE.md) · [Русский](README.ru.md)
