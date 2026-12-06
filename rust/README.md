# bound-udp-ext

Reference client and server for the **extensions to bound UDP proxying in HTTP**
([draft-shkret-masque-bound-udp-ext](../draft-shkret-masque-bound-udp-ext.md)), built on bound UDP
proxying ([draft-ietf-masque-connect-udp-listen](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/)).
Motivation and measurements: [draft-shkret-masque-bound-udp-motivation](../draft-shkret-masque-bound-udp-motivation.md).

The code is small on purpose. It is meant to be read next to the draft, not deployed: HTTP/1.1
over cleartext TCP only, no TLS, HTTP/2 or HTTP/3.

## What it implements

| Draft section | Code |
|---|---|
| Base protocol: `Connect-UDP-Bind`, `Proxy-Public-Address`, COMPRESSION_ASSIGN/ACK/CLOSE, uncompressed and compressed contexts, filtering of unknown senders | `src/wire.rs`, `src/server.rs` |
| Host name registrations, with IP Version 255/254/253 | `wire::Assign`, `server::State::on_assign` |
| Datagrams sent before registration completes (held while the name resolves) | `server::Ctx::Resolving` |
| CONTEXT_ERROR (`0x1a3b0e01`) and its codes | `wire::context_error`, `server::State::refuse` |
| CONTEXT_ADDRESS (`0x1a3b0e02`) | `wire::context_address` |
| `Proxy-UDP-Idle-Timeout` | `server::switching` |
| Resumption (`Connect-UDP-Bind-Resume`): takeover of a tunnel whose old connection still looks open, the used token valid until the first capsule, grace period, held datagrams, repeated registrations by the high-water mark of client IDs | `server::handle`, `server::serve`, `server::park` |
| INVALID_NAME for bad names (the tunnel stays up), CONTEXT_ADDRESS before DUPLICATE_TARGET | `wire::Target::InvalidName`, `server::State::on_resolved` |
| Coalesced writes (first 4 writes per 1 ms at once, the rest together) | `server::serve` |
| Mapping SOCKS5 UDP, including reassembly of fragmented SOCKS5 datagrams (RFC 1928, Section 7) | `src/socks.rs` |
| Chained proxies: a gateway from SOCKS5 or bound UDP with the extensions to an upstream SOCKS5 proxy, names resolved by the last proxy | `socks::run_gateway` |

The client library (`src/client.rs`) queues capsules and writes them with one `flush()`, so a
registration and its first datagram, or a burst of registrations, go out in one write.

## Build and test

```sh
cargo build --release
cargo test          # the draft's byte examples as test vectors, and client against server
```

## Run

```sh
# A proxy (loopback targets need --allow-internal):
bound-udp-ext server --listen 127.0.0.1:8080 --allow-internal
# UDP echo targets:
bound-udp-ext echo --listen 127.0.0.1 --ports 7000-7009
# One datagram to a named target through the proxy:
bound-udp-ext client --proxy 127.0.0.1:8080 --to localhost:7000 --message hello
```

## Benchmarks

```sh
# Everything in one process on loopback: setup, first reply from a new named target, a burst of
# 20 new targets, throughput, resumption.
bound-udp-ext bench

# The same against a proxy elsewhere, e.g. in another network namespace under netem:
bound-udp-ext bench --proxy 198.51.100.2:8080 --echo-host echo.example --echo-ports 7800-7899

# Two proxies in a chain (client -> gateway -> upstream SOCKS5 -> target): SOCKS5 UDP from the
# client versus bound UDP with the extensions, both forwarded over SOCKS5 UDP.
bound-udp-ext gateway --listen 198.51.100.2:19000 --upstream 203.0.113.9:1080 --upstream-auth user:pass
bound-udp-ext chain --gateway 198.51.100.2:19000 --echo-host echo.example --echo-ports 7800-7899 --pps 200
```

Example output of `bound-udp-ext bench` on one host (AMD EPYC 4585PX, loopback):

```text
open tunnel                    p50    0.020 ms  p90    0.025 ms  (n=200)
new named target, first reply  p50    0.148 ms
burst of  20 targets from cold p50    0.157 ms
throughput (1200 B, echo)      620873 datagrams/s, 5960 Mbit/s each way
resume and first reply         p50    0.050 ms  p90    0.067 ms  (n=20)  same address and context: true
```

The draft's appendix "Measurements" gives results under emulated delay and loss.

## License

MIT OR Apache-2.0, at your option.
