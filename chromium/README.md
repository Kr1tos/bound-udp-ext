# Chromium patch

`bound-udp-tunnel-158.patch` adds a client of bound UDP proxying
([draft-ietf-masque-connect-udp-listen](https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/))
with host name registrations ([../draft-shkret-masque-bound-udp-ext.md](../draft-shkret-masque-bound-udp-ext.md))
to the Chromium network stack, over plain HTTP/1.1.

- Base: Chromium **158.0.8127.88**.
- Adds `net/socket/masque_udp_tunnel.{h,cc}` and lists them in `net/BUILD.gn`.
- `MasqueUdpProxy::Configure(host, port, user, pass)` once on the network sequence; `IsReady()` once the
  proxy answered the probe. Then one `MasqueUdpTunnel` per UDP socket: `SendTo()` to an address or a
  name (resolved by the proxy), datagrams arrive through `on_datagram`.
- Capsule writes are coalesced: the first four writes of every 1 ms go out at once, later ones together.
- CONTEXT_ERROR and CONTEXT_ADDRESS are skipped as unknown capsules (RFC 9297).

## Scope

This patch is the protocol only. Routing Chromium's QUIC sessions and WebRTC (P2P) UDP sockets through
the tunnel, taking the proxy from the browser's proxy settings, and HTTPS proxies are left to the
embedder; a patch with that integration is planned.

## Applying

```sh
cd chromium/src            # at 158.0.8127.88
git apply /path/to/bound-udp-tunnel-158.patch
autoninja -C out/Default net
```

## License

The new files are under Chromium's BSD-style license (see Chromium's `LICENSE`), so that they can be
contributed upstream.
