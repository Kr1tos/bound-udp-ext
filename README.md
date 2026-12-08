# bound-udp-ext

Extensions to bound UDP proxying in HTTP for proxies and tunnels: the Internet-Drafts, a reference
implementation in Rust, and a Chromium patch with a client of the protocol.

- The protocol: [draft-shkret-masque-bound-udp-ext](https://datatracker.ietf.org/doc/draft-shkret-masque-bound-udp-ext/)
- Why, and how it compares: [draft-shkret-masque-bound-udp-motivation](https://datatracker.ietf.org/doc/draft-shkret-masque-bound-udp-motivation/)

## Comparison

From [the motivation draft](https://datatracker.ietf.org/doc/html/draft-shkret-masque-bound-udp-motivation#comparison),
where the rows are explained and measured.

| Feature | SOCKS5 UDP ASSOCIATE | CONNECT-UDP (RFC 9298) | Bound UDP (listen-16) | With the extensions |
|---------|----------------------|------------------------|-----------------------|---------------|
| Targets per tunnel | many | one | many | many |
| Round trips to the first datagram (cleartext, new connection) | 4 | 2 for each target | 2 | 2 |
| Where datagrams travel | separate UDP port, unencrypted | in the HTTP connection | in the HTTP connection | in the HTTP connection |
| Datagram authentication | client IP only | HTTP stream | HTTP stream | HTTP stream |
| Shares a connection with TCP tunnels | no | HTTP/2, HTTP/3 | HTTP/2, HTTP/3 | HTTP/2, HTTP/3 |
| One public address for all targets | varies | no | yes | yes, stated (EIM) |
| Receive from unknown senders | varies | no | yes | yes, filtering stated |
| Host name targets | yes, in each datagram | in the URI, one per request | no | yes, proxy resolves |
| Datagrams before registration completes | n/a | may be lost | may be dropped | held, then delivered |
| Reason for a rejected target | none | HTTP status | none | error codes |
| Resolved address reported | no | no | n/a | yes |
| Idle timeout advertised | no | no | no | yes |
| Survives loss of the connection to the proxy | no | no | no | yes (resumption) |
| Address family choice for names | no | no | n/a | yes |
| Per-datagram header | 10, 22 or 7 + name bytes | context ID | context ID | context ID |

## Latency

Client-to-proxy round trips before the first datagram to a new target
([setup cost](https://datatracker.ietf.org/doc/html/draft-shkret-masque-bound-udp-motivation#setup-cost)):

| Situation | SOCKS5 UDP ASSOCIATE | CONNECT-UDP (RFC 9298) | extended bound UDP |
|-----------|----------------------|------------------------|------------------|
| No connection to the proxy yet, cleartext | 4 | 2 | 2 |
| No connection to the proxy yet, TLS 1.3 | 5 | 3 | 3 |
| Connection to the proxy open, new target | 4 (new association) or 0 | 2 to 3 (HTTP/1.1, new connection), 1 (HTTP/2, HTTP/3) | 0 |
| New target known only by name | 0 (name in datagram) | as above | 0 (host name registration) |

Measured time to the first reply, ms, median ([measurements](https://datatracker.ietf.org/doc/html/draft-shkret-masque-bound-udp-motivation#measurements)):

- A: nothing is open; one named target.
- B: the association or tunnel is already open (RFC 9298 cannot reuse it); one new named target.
- C: nothing is open; 20 new named targets at once, until all 20 have replied.

| Measurement | SOCKS5 UDP | RFC 9298 | listen-16 | Extended |
|-------------|------------|----------|-----------|---------------|
| A, RTT 50 ms | 270 | 170 | 220 | 170 |
| A, RTT 230 ms | 1170 | 710 | 940 | 710 |
| B, RTT 50 ms | 70 | 170 | 120 | 70 |
| B, RTT 230 ms | 250 | 710 | 480 | 250 |
| C, RTT 50 ms | 271 | 177 | 225 | 173 |
| C, RTT 230 ms | 1171 | 714 | 945 | 713 |
| Connections to the proxy in C | 1 TCP, 1 UDP | 20 TCP | 1 TCP | 1 TCP |
| Public ports seen by 20 targets | 1 | 20 | 1 | 1 |

## Contents

| Path | What |
|---|---|
| `draft-shkret-masque-bound-udp-ext.md` | The protocol: host name targets resolved by the proxy, datagrams held while a name resolves, CONTEXT_ERROR and CONTEXT_ADDRESS, NAT behaviour, idle timeout, resumption, SOCKS5 mapping, chained proxies. Standards Track, targeting the IETF MASQUE working group. |
| `draft-shkret-masque-bound-udp-motivation.md` | Why: how the extensions came about, why CONNECT-UDP (RFC 9298) and SOCKS5 UDP do not serve proxies, comparison, measurements. Informational. |
| `rust/` | Reference client, server, SOCKS5 gateway and benchmarks (`bound-udp-ext`). The drafts' byte examples are its test vectors. |
| `chromium/` | A patch for Chromium 158 with a client of the protocol (`MasqueUdpTunnel`); which sockets use it is up to the embedder. |
| `build.sh` | Builds the drafts. |

Both drafts build on [draft-ietf-masque-connect-udp-listen](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/)
("Proxying Bound UDP in HTTP"), whose wire format they keep unchanged.

## Building the drafts

```sh
gem install kramdown-rfc
pip install xml2rfc
./build.sh                                          # out/<docname>.xml, .txt, .html
```

## Rust

```sh
cd rust
cargo test
cargo run --release -- bench
```

See [rust/README.md](rust/README.md).

## License

- `rust/`: MIT OR Apache-2.0, at your option (the usual dual license of Rust projects).
- `chromium/`: Chromium's BSD-style license, as the files it adds to Chromium.
- The drafts: the IETF Trust's provisions (BCP 78, BCP 79) once submitted.
