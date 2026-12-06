# bound-udp-ext

Extensions to bound UDP proxying in HTTP for proxies and tunnels: the Internet-Drafts, a reference
implementation in Rust, and a Chromium patch with a client of the protocol.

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

`out/<docname>.xml` is what [datatracker.ietf.org/submit](https://datatracker.ietf.org/submit/) takes. Each
draft is submitted on its own.

## Publishing a new revision

```sh
./build.sh bump draft-shkret-masque-bound-udp-ext.md   # -00 -> -01, today's date, Change Log entry
# edit the draft and the new Change Log entry, then
./build.sh                                             # and submit out/draft-...-01.xml
```

A draft expires 185 days after it is posted; a new revision restarts the period. Other drafts here
cite each other by full name, so `bump` updates those references too.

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
