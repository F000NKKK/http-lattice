//! Public HTTP Lattice facade.
#![forbid(unsafe_code)]

pub use http_lattice_model as model;
pub use http_lattice_platform as platform;

#[cfg(feature = "http1")]
pub use http_lattice_http1 as http1;

#[cfg(feature = "http2")]
pub use http_lattice_http2 as http2;

#[cfg(feature = "http3")]
pub use http_lattice_http3 as http3;

#[cfg(feature = "http3-wire")]
pub use http_lattice_http3_wire as http3_wire;

#[cfg(feature = "hpack")]
pub use http_lattice_hpack as hpack;
