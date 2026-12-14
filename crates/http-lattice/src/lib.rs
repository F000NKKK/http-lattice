//! Public HTTP Lattice facade.
#![forbid(unsafe_code)]

pub use http_lattice_model as model;
pub use http_lattice_platform as platform;

#[cfg(feature = "http1")]
pub use http_lattice_http1 as http1;
