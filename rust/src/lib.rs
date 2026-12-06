//! Reference client and server for bound UDP with the extensions
//! (draft-shkret-masque-bound-udp-ext), over HTTP/1.1, with built-in benchmarks.
//!
//! - [`wire`]: varints, capsules, registrations, header fields.
//! - [`server`]: a proxy implementing the base protocol and every extension of the draft.
//! - [`client`]: a client library.
//! - [`socks`]: SOCKS5 UDP pieces for a gateway (reassembly of fragmented datagrams) and the
//!   gateway itself, for the draft's mapping section and the chained-proxy comparison.
//! - [`bench`]: the benchmarks of `bound-udp-ext bench`.

pub mod bench;
pub mod client;
pub mod http;
pub mod server;
pub mod socks;
pub mod wire;
