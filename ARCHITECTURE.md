# HTTP Lattice architecture

[Русский](ARCHITECTURE.ru.md) · [Overview](README.md) · [Shared rules](RULES.md)

Lattice is networking only. HTTP belongs to the network SDK, not to an
application framework. The model crate owns validated HTTP values; platform
defines typed providers and execution contracts; HTTP/1 implements its own
wire encoding and incremental parsing. Version-specific engines remain
independent crates. No external HTTP engine or model crate is required.

The initial one-shot client uses origin-form requests and explicit Host.
TCP/TLS connection establishment and the complete exchange share a caller
clock deadline. The caller owns TLS verification. The HTTP engine rejects
ambiguous lengths, unsupported transfer encodings, malformed fields,
oversize headers and bodies, and premature EOF. No redirects, retries,
pooling or upgrades are implicit. Chunk extensions are currently rejected,
not interpreted. This is a strict subset, not complete RFC conformance.

The lower layers supply typed I/O and optional explicitly driven TLS
sessions. The engine does not create background tasks or duplicate the
runtime. A connection is dropped on cancellation or protocol failure.
Keep protocol parsing separate from endpoint policy. General URI/URL
types, a native QUIC provider and streaming bodies are future work.

## Sequential connection reuse

Opt-in HTTP/1.1 reuse binds a pool to one explicit authority. A fair Async
Lattice semaphore bounds active leases, and idle entries expire by the
injected clock. Each connection owns its input buffer and optional pinned
protocol driver; the latter is polled only during exchanges. No detached
maintenance task runs. Only explicitly framed HTTP/1.1 responses without
Connection: close or buffered suffixes are retained. Cancellation and errors
drop the leased connection. Stale idle connections can fail the next exchange;
no automatic retry is performed, particularly for POST.

## Inbound HTTP/1.1 codec

The request reader reuses field and transfer framing with the client. It
keeps unread bytes for the next request, but cannot resume after a partial
read is cancelled, times out or fails. A clean EOF is distinct from
truncated input. Caller deadlines and per-request body limits are explicit.
The response writer emits only final fixed-boundary HTTP/1.1 responses
and requires the caller to discard the connection after any failed or
cancelled write. The codec does not own listeners, TLS or routing and
does not spawn tasks. Streaming application bodies, upgrades and interim
server responses are outside this subset.

For close-delimited HTTP/1 bodies, the reader appends directly to existing
spare capacity in the final body when that capacity fits the remaining body
limit. Otherwise it retains bounded read-ahead; at the exact limit it still
checks for EOF and rejects surplus bytes. Buffered prefix bytes are copied
into the existing contiguous public body representation. This is a conditional
copy avoidance, not a fully zero-copy receive path.

## HTTP/2 foundation

The HTTP/2 crate owns borrowed binary frame views, frame header encoding,
base payload validation and CONTINUATION sequencing (RFC 9113). The separate
HPACK crate owns bounded integer/string coding, the static table, dynamic
entry eviction and never-indexed fields (RFC 7541). Decoding failures poison
the compression context. Huffman strings use a fixed compile-time decode tree with bounded output,
strict EOS and padding checks. Encoding selects Huffman only when shorter.
No external HTTP or compression implementation is used. The existing
connection drivers combine these primitives for one request per connection
on the client and a bounded sequential session on the server.

The client-side SETTINGS state validates the initial server frame, tracks
outstanding acknowledgements and applies outbound peer limits. SendWindows
tracks connection and registered stream credit, preserves negative stream
windows after reductions, and rejects overflow before changing a window.
Receive-side credit, stream lifecycle and frame scheduling remain
separate responsibilities.

ReceiveWindows tracks held inbound DATA credit, releases it only after
consumption or discard, and restores connection credit when a stream is
retired. The client stream registry allocates monotonically increasing odd
IDs, bounds live entries, tracks half-closure and reset, and stops admission
on GOAWAY without replaying requests. Server push is not supported. These
are independent sans-I/O primitives: the driver must coordinate credit,
header validation, stream transitions and emission of control frames.

The server message codec accepts complete HPACK header blocks in wire order.
It verifies the transport scheme, origin target, authority/Host consistency
and body length, and encodes bounded final response headers. HTTP/2
connection state still owns stream admission, continuation sequencing and
flow control. The sequential server connection reuses endpoint SETTINGS,
continuation tracking and flow windows. The server driver preserves input
and protocol state across a caller-bounded number of sequential requests.
It distinguishes clean EOF after a reply from an incomplete frame or
request. The one-request driver remains available. The application owns
TCP/TLS; one absolute deadline bounds the entire accepted connection.
No listener or multiplexed handler scheduler is provided.

## HTTP/3 wire boundary

`http-lattice-http3-wire` owns the HTTP/3 frame layout and initial peer
SETTINGS, plus zero-capacity QPACK field sections. It depends on the QUIC
model for frame integers and the HTTP model for the shared prefixed integer
and fixed Huffman primitives. It requires no QUIC connection, platform or
runtime. The main facade exposes this independent codec via `http3-wire`.
Either endpoint can prepare its own control-stream opening before receiving
anything from the peer. The opening leaves dynamic QPACK disabled; stream
classification retains the unread payload for its eventual owner.
The frame payload borrows the caller's storage, and receive limits are
explicit. QPACK borrows the static table and raw literal bytes, preserves field
order and never-index flags, and enforces separate encoded and decoded size
budgets. An incremental receiver on each request-stream direction validates
field blocks, informational/final responses, DATA, trailers and FIN, reusing
HTTP Model for method, status, target, authority and content-length checks.
DATA borrows the frame payload. The driver owns unfinished bytes, deadlines
and reset/close actions; dynamic QPACK, QUIC connection progress and DNS
integration remain separate work.

## One-shot HTTP/3 client

The optional `http3` layer uses the existing QUIC endpoint and stream ports
and implements the common `HttpClient` contract. The endpoint must
authenticate the DNS name and select `h3` ALPN. The driver sends SETTINGS
on a dedicated control stream and waits for peer SETTINGS before opening a
bidirectional request. It currently requires the peer control stream first,
does not negotiate dynamic QPACK or push, and does not provide a native
QUIC endpoint. A caller supplies the endpoint and matching clock.

One deadline covers connection, SETTINGS, short writes and response reads.
Upload and response progress independently. The driver checks peer GOAWAY,
keeps both critical control handles alive through connection close and
never retries or reuses the connection. The request body is written as
borrowed ranges; response bytes are collected into the shared Response
buffer within the caller's limit. No implicit executor or task is started.
The test transport exercises short writes, fragmented reads, cancellation
and control interruption; the separate QUIC loopback fixture verifies the
underlying wire path, not a native provider for this client.

## Shared HTTP semantics

All wire engines use http-lattice-model for authority validation, field
validation, optional whitespace, strict Content-Length parsing, response
body rules, status codes and trailer policy. Version-specific framing and
compression stay in their own crates. Do not copy these rules into HTTP/2
or HTTP/3; extend the shared model when common semantics change.

HPACK accepts borrowed fields as encoder input, and validated lowercase
header names and values can move directly from HPACK output into the common
HTTP model. HTTP/2 adds only pseudo-field and version-specific restrictions.

## Client connection engine

ClientConnection composes the existing frame, compression, stream and
flow-control primitives. It emits a client preface, request header blocks,
DATA headers with explicit credit, control frames and owned response events.
Request bodies stay with the caller; response bodies have per-stream limits.
A complete inbound frame is processed synchronously, without network I/O,
tasks or a queue. The caller must serialize output and retire the transport
on any inbound error. This initial client engine is conservative: malformed
stream messages terminate the connection, and full transport integration,
interoperability, timeout and scheduling tests remain necessary.

## Shared connected-stream providers

TCP and TLS providers live in the platform crate, behind independent
transport features. HTTP/1.1 reuses the same implementations. The TLS
provider checks the selected ALPN before exposing the duplex stream:
HTTP/1.1 permits absent ALPN, whereas HTTP/2 requires exactly h2.
The caller still owns handshake configuration, trust and endpoint policy.
## Initial asynchronous HTTP/2 client

The optional HTTP/2 client uses the existing StreamProvider and Clock.
One connection is opened per execute call, with an absolute deadline
covering connection establishment, preface, request and response. The
optional TLS driver is polled concurrently with the exchange, without
detached tasks. A bounded input buffer feeds the sans-I/O connection
engine and sends its control frames before processing more input.
Request DATA respects peer and connection credit. The initial sequential
write/read scheduler reads when credit is exhausted; it is not a full
duplex multiplexing scheduler and may time out against a peer that stops
reading while writing. No automatic replay, pooling or h2c upgrade is
provided. HTTPS requires a provider that verifies the peer and negotiates h2.

## Executable workspace boundaries

The eight-crate graph is checked by [scripts/check_architecture.py](scripts/check_architecture.py).
Model has no dependencies. HPACK uses its compression primitives. Platform
uses Model and Async, with
optional TCP/TLS adapters. HTTP/1 uses explicit TCP contracts; HTTP/2 retains
its independent frame/model/HPACK foundation with optional Async and Platform
for drivers. Client and server features in the HTTP/2 crate remain separate;
the facade's http2-server profile deliberately extends its http2 profile.
Native Async and Transport test edges remain Linux-specific. Facade defaults
are empty; platform selectors weakly forward to optional engines. The checker
validates declared edges, kinds, targets, optionality, internal package identity
and requested/default feature contracts.

The independent architecture workflow uses the Rust 1.100 workspace MSRV.
Run from the root with Python 3 and Cargo:

```sh
python3 scripts/check_architecture.py --self-test
python3 scripts/check_architecture.py
```

This complements, rather than replaces, existing resolved-runtime and
protocol tests. It does not prove HTTP conformance, cancellation safety,
transitive type identity or memory bounds at runtime.

## Canonical foundation identities

HTTP/1.1, HTTP/2 and HTTP/3 deadline races use Async 0.5.0's ordinary
`Result` and map only `TimeoutError::Elapsed` to `io::ErrorKind::TimedOut`;
the operation's own `io::Result` remains unchanged. Transport, TLS and QUIC
use the same registry Async/Materia 0.5.0 and Cap Potentia 0.1.0 graph.
CI rejects multiple, outdated or non-registry foundation identities.
Pure HTTP codecs do not introduce a runtime or a capability engine.
