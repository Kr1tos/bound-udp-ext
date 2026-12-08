---
title: "Multi-Target UDP Proxying for Proxies and Tunnels: Motivation and Measurements"
abbrev: "Bound UDP Motivation"
docname: draft-shkret-masque-bound-udp-motivation-01
category: info
submissiontype: IETF
ipr: trust200902
area: "Web and Internet Transport"
workgroup: "Multiplexed Application Substrate over QUIC Encryption"
keyword:
  - MASQUE
  - CONNECT-UDP
  - proxy
  - UDP
  - tunnel
stand_alone: yes
pi: [toc, sortrefs, symrefs]
date: 2026-12-09
venue:
  group: "Multiplexed Application Substrate over QUIC Encryption"
  type: "Working Group"
  mail: "masque@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/masque/"
  github: "Kr1tos/bound-udp-ext"

author:
  -
    fullname: Igor Shkret
    organization: ShardX
    email: igor.shkret@shardx.com

normative:
  EXT:
    title: "Extensions to Bound UDP Proxying in HTTP for Proxies and Tunnels"
    target: https://datatracker.ietf.org/doc/draft-shkret-masque-bound-udp-ext/
    seriesinfo:
      Internet-Draft: draft-shkret-masque-bound-udp-ext-01
    author:
      - name: Igor Shkret
    date: 2026-12
  LISTEN:
    title: "Proxying Bound UDP in HTTP"
    target: https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/
    seriesinfo:
      Internet-Draft: draft-ietf-masque-connect-udp-listen-16
    author:
      - name: David Schinazi
      - name: Abhi Singh
    date: 2026-08-24
  RFC9298:

informative:
  RFC9221:
  RFC1928:
  RFC1929:
  RFC6888:
  RFC8446:
  RFC5128:
  RFC8445:
  RFC8489:
  RFC8656:
  RFC9000:
  RFC9484:
  RFC4787:
  RFC9114:

--- abstract

This document explains why proxies and tunnels need multi-target UDP
proxying in HTTP, and why neither CONNECT-UDP (RFC 9298), which serves one
target per request, nor SOCKS5 UDP ASSOCIATE serves them well. It describes
how the extensions to bound UDP proxying in a companion document came
about, compares the approaches, and reports measurements of all of them
under emulated delay and loss, for a single proxy and for a chain of two
proxies.

--- middle

# Introduction

Bound UDP proxying {{LISTEN}} and the extensions of {{EXT}} let an HTTP
proxy carry UDP between a client and any number of targets through one
tunnel. This document gives the background for those extensions. It is
informational: it specifies nothing.

## How the Extensions Came About {#origin}

This work comes from operating HTTP proxies that serve browsers and
other proxy clients. HTTP proxies are the most widely supported proxy
interface: browsers, operating systems, HTTP libraries and automation tools
can all use them. The traditional way to proxy UDP, SOCKS5 UDP ASSOCIATE
{{RFC1928}}, has the problems described in {{socks-problems}}: a
multi-step setup, datagrams outside the authenticated and encrypted
connection, and no support in widely deployed browsers. Modern browsers,
however, need UDP as well: QUIC and HTTP/3 {{RFC9000}} {{RFC9114}},
WebRTC with ICE {{RFC8445}} and STUN {{RFC8489}}, and DNS. A proxy that
offers only TCP CONNECT forces such traffic either to fall back to TCP or
to leave the proxy altogether. The second outcome reveals the client's
real address, which is precisely what the proxy is there to prevent.

The first implementation followed CONNECT-UDP {{RFC9298}}: one request per
target, served on the same port and with the same authentication as the
proxy's HTTP CONNECT. It worked for one target and did not fit the actual
traffic. One page load or WebRTC session contacts many targets: DNS
resolvers, several QUIC origins, STUN and TURN servers, and remote peers.
Every target became its own request, its own authorization check, its own
proxy socket and its own public port. Packets from peers the client had not
contacted, such as ICE connectivity checks from a remote browser, had
nowhere to arrive.

The implementation was then moved to bound UDP proxying {{LISTEN}}: one
tunnel for any number of targets, with one public address for all of them.
This removed the single-target problem. Deployment then exposed a second
set of gaps, which {{LISTEN}} deliberately leaves out of scope:

* Proxy clients know targets by name. SOCKS5 carries domain names in UDP
  requests, and browsers send names to the proxy for TCP. {{LISTEN}} accepts
  only IP addresses. The client therefore has to resolve the name itself,
  either through the tunnel (one extra round trip before the first
  datagram) or locally (which leaks the query and may return answers for
  the wrong location). An address resolved from the client's location can
  also be a poor or unreachable choice from the proxy's location.

* A rejected target is indistinguishable from any other rejection.
  COMPRESSION_CLOSE carries no reason, so a client cannot tell "forbidden by
  policy" from "name does not resolve" from "too many contexts". It cannot
  report the error to the application or choose a sensible fallback.

* NAT behaviour is implied, not stated. ICE and other NAT traversal
  techniques {{RFC5128}} depend on how a translator maps and filters
  ({{RFC4787}}). A proxy is a translator, and clients need to know its
  behaviour.

* The client does not know how long an idle tunnel or context lives. It
  therefore cannot pace keep-alives.

* A lost connection to the proxy loses the tunnel. Mobile clients change
  networks, and NATs drop idle TCP mappings. A new tunnel gets a new public
  address, so every QUIC connection, WebRTC session and peer-to-peer flow
  running through the old one breaks, even though the targets are still
  there.

The extensions of {{EXT}} keep the base wire format of {{LISTEN}} unchanged and
add these mechanisms. All of them are negotiated or safely ignorable, so
an endpoint that implements only {{LISTEN}} interoperates with a
Extended bound UDP endpoint.

## Why One Target per Request Does Not Suit Proxies {#single-target}

This section explains why proxies and tunnels need multi-target UDP
proxying. It applies to unextended CONNECT-UDP {{RFC9298}}, and to any
design that opens a separate tunnel per target.

Overhead per target:
: Each target costs one HTTP request. That is a full set of request and
  response header fields, with proxy authorization repeated each time, plus
  an authorization check and a tunnel record on the proxy. Over HTTP/1.1,
  which cannot multiplex, each target also needs its own TCP connection, and
  its own TLS handshake when the proxy uses TLS.

Latency for each new target:
: Over HTTP/2 and HTTP/3, a new target need not cost a round trip.
  {{RFC9298}} allows the client to send datagrams optimistically, so the
  request, the target and the first datagram, such as a QUIC Initial, can
  leave in one flight. That datagram is lost if the request is rejected,
  and a proxy may drop datagrams that arrive before it has processed the
  request; a client that cannot accept either waits one round trip for the
  response. Over HTTP/1.1, which cannot multiplex, each target needs a new
  connection, so a new target costs at least the TCP handshake, and the
  TLS handshake when the proxy uses TLS. On the paths these proxies serve,
  client-to-proxy round trips are often 150 to 300 ms.

A different public port for every target:
: Each request is served from its own proxy socket. Every target therefore
  sees a different public source port. The proxy behaves as an
  address-dependent or address-and-port-dependent mapping NAT ({{RFC4787}}).
  The address a client learns from a STUN server is then useless for
  reaching any other peer. ICE falls back to relaying through TURN
  {{RFC8656}}, and in the worst case to TCP.

Unknown senders cannot reach the client:
: A tunnel accepts packets only from its single target. ICE connectivity
  checks, peer-to-peer protocols and servers that reply from a different
  address or port have nowhere to arrive.

SOCKS and generic tunnels cannot be translated:
: A SOCKS5 UDP association, a VPN-style UDP tunnel or a TUN-based client
  carries traffic to any destination, named or addressed, over one
  association. This cannot be mapped onto per-target requests without
  inventing an unbounded number of them, which makes it hard to build a
  gateway between such clients and an HTTP proxy.

Bound UDP proxying {{LISTEN}} solves these five problems. The mechanisms in
{{EXT}} address the gaps described in {{origin}}.

## Why SOCKS5 UDP ASSOCIATE Does Not Solve It {#socks-problems}

SOCKS5 {{RFC1928}} has carried UDP for decades and supports any number of
targets and host names in every datagram. It is the protocol most proxy
clients would use if it worked well. Deployment shows that it does not,
for the following reasons.

Multi-step setup:
: Before the first datagram, a SOCKS5 client with username and password
  authentication {{RFC1929}} completes four sequential exchanges, each of
  which waits for the previous one:

  1. the TCP handshake with the proxy;
  2. method negotiation (the client's greeting and the proxy's method
     selection);
  3. username and password subnegotiation;
  4. the UDP ASSOCIATE request and its reply, which carries the relay
     address (BND.ADDR and BND.PORT).

  That is four round trips, and five when the control connection uses TLS
  1.3 {{RFC8446}}. RFC 1928 defines the steps as strictly sequential, and
  many servers reject clients that pipeline them. At a client-to-proxy round trip of 230 ms, common on
  intercontinental paths, the first datagram
  leaves the client about 0.9 s after it decides to send it (1.15 s with
  TLS). Every new association pays this again. See {{setup-cost}}.

A second, unprotected path:
: The datagrams do not travel on the authenticated TCP connection. The
  client sends them to a separate UDP port on the proxy (BND.PORT), and the
  proxy sends replies from it. As a result:

  * The client's network must allow UDP to an arbitrary port of the proxy.
    Many enterprise, hotel and mobile networks block or throttle such
    traffic, while they allow HTTP and HTTPS to a proxy.

  * The datagrams are not encrypted, even when the control connection uses
    TLS. Their content and destination are visible on the path, and so is
    the fact that a proxy is in use.

  * The datagrams are not authenticated. RFC 1928 lets the proxy bind the
    association to the address and port the client names in its request,
    but a client behind NAT does not know its public port and sends zeros.
    The proxy is then left to accept datagrams from any port of the client's
    IP address, or to lock onto the source of the first datagram it
    receives. Behind carrier-grade NAT {{RFC6888}}, many unrelated users
    share that address, and any of them can inject datagrams into the
    association or take it over.

  * When the NAT in front of the client rebinds the UDP mapping (after
    an idle timeout, or on a mobile network), the source port changes.
    The proxy then rejects the client's datagrams, or a stranger's
    datagrams are accepted in their place. The client has to keep both the
    TCP and the UDP mapping alive.

  * BND.ADDR is often unusable. Behind a load balancer, in a container or
    on a host with several addresses, the proxy reports a private or
    unspecified address, and clients have to substitute the address of the
    control connection.

Header overhead and no feedback:
: Every datagram carries a SOCKS header with the full target address: 10
  bytes for IPv4, 22 for IPv6, and 7 plus the name length for a host name.
  Nothing can be compressed. There is no way to report per-target errors.
  The reply codes exist only for the ASSOCIATE request itself, so a
  forbidden or unresolvable target simply produces no answer.

No multiplexing:
: Each association needs its own TCP control connection, and the
  association dies with it. UDP cannot share a connection with the
  client's TCP tunnels, as it can with an HTTP/2 or HTTP/3 proxy.

Client support:
: Widely deployed browsers implement only the CONNECT command of SOCKS5.
  With a SOCKS5 proxy configured, their QUIC and WebRTC traffic either
  bypasses the proxy, which reveals the client's address, or is not sent
  at all. Fragmentation (FRAG) is rarely implemented by servers.

An HTTP proxy that offers bound UDP removes the second path entirely. The
datagrams travel inside the same authenticated HTTP connection as the
request, protected by TLS or QUIC when these are used, and no UDP port
needs to be reachable on the proxy. Extended bound UDP keeps what SOCKS5 got
right: one association for any number of targets, and host names resolved
by the proxy ({{EXT}}).

### Setup Cost Compared {#setup-cost}

The following table counts client-to-proxy round trips before the client
can send its first datagram to a new target, assuming that resolution on
the proxy and the target itself respond immediately.

| Situation | SOCKS5 UDP ASSOCIATE | CONNECT-UDP (RFC 9298) | extended bound UDP |
|-----------|----------------------|------------------------|------------------|
| No connection to the proxy yet, cleartext | 4 | 2 | 2 |
| No connection to the proxy yet, TLS 1.3 | 5 | 3 | 3 |
| Connection to the proxy open, new target | 4 (new association) or 0 | 2 to 3 (HTTP/1.1, new connection), 1 (HTTP/2, HTTP/3; 0 with optimistic datagrams) | 0 |
| New target known only by name | 0 (name in datagram) | as above | 0 (host name registration) |
{: #setup-table title="Round trips before the first datagram to a new target"}

The CONNECT-UDP column counts a client that waits for the response before
sending, as the clients in {{measurements}} do. {{RFC9298}} also allows
optimistic datagrams, sent with the request. Such a client saves one round
trip in every row of that column, and reaches a new target over an open
HTTP/2 or HTTP/3 connection without waiting, at the risk of losing the
first datagram if the request is rejected ({{single-target}}). For
latency alone, CONNECT-UDP over HTTP/2 or HTTP/3 then matches extended
bound UDP. What remains is the per-target overhead and the different
public address for every target.

For SOCKS5, the second-to-last row reads 0 when the client reuses an
existing association, and 4 when it needs a new one. For extended bound UDP,
an open tunnel reaches a new target without any wait, because the
registration and the first datagram are sent together ({{EXT}}).
Without host name registrations, a client of {{LISTEN}} adds one round
trip for resolution through the tunnel before it can register the address.

Measured values for all four protocols, at client-to-proxy round trips of
50 ms and 230 ms, are given in {{measurements}}. They match this table.

# Comparison of the Approaches {#comparison}

| Feature | SOCKS5 UDP ASSOCIATE | CONNECT-UDP (RFC 9298) | Bound UDP (listen-16) | With the extensions |
|---------|----------------------|------------------------|-----------------------|---------------|
| Targets per tunnel | many | one | many | many |
| Round trips to the first datagram (cleartext, new connection, client waits for the response) | 4 | 2 for each target ({{setup-cost}}) | 2 | 2 |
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
{: title="Comparison"}

CONNECT-IP {{RFC9484}} tunnels whole IP packets, so it can carry any number
of UDP flows. It requires the client to build IP and UDP headers, to hold
an address assigned by the proxy, and to run an IP stack or a TUN device.
It also gives the proxy no per-target view for policy and accounting
without inspecting packets. Extended bound UDP stays at the UDP payload
level, which is what proxy clients produce and what proxy operators
account for.

# Measurements {#measurements}

This appendix reports measurements of the four ways to proxy UDP compared
in this document. All four were run against the same proxy software, from
the same test client and in the same emulated network.

## Method

Test bed:
: Two Linux network namespaces on one host (AMD EPYC 4585PX). The client
  and the proxy run in one namespace, and the targets and a DNS resolver in
  the other.

Emulated delay:
: netem adds a client-to-proxy round trip of 50 ms or 230 ms, and a
  proxy-to-target round trip of 10 ms. 230 ms is typical of an
  intercontinental path.

Name resolution:
: The proxy's resolver and the resolver that a client of {{LISTEN}} queries
  through the tunnel are the same server, 10 ms from the proxy. Every
  measurement uses a name that has not been resolved before, so no cache
  helps any protocol.

Proxy software:
: One implementation, the ShardX Proxy Client, serves all four
  protocols. Unextended CONNECT-UDP is served by an earlier build of the
  same software, because current builds refuse it ({{EXT}}). All traffic
  is cleartext: SOCKS5 without TLS, and HTTP/1.1.

Clients:
: Every client follows its protocol strictly:
  * SOCKS5 performs its steps in sequence, with username and password
    authentication, and puts the name in each datagram.
  * HTTP clients send capsules only after the 101 response.
  * The {{LISTEN}} client resolves names with DNS queries through the
    uncompressed context, then sends to the address. It is given its best
    case: it does not wait for COMPRESSION_ACK.
  * The extended bound UDP client sends the host name registration and the
    first datagram in one write.
  * Both HTTP clients and the proxy coalesce capsules that are ready
    together into one write, as {{EXT}} recommends.

Each value is the median of 20 runs (5 runs of 20 targets for C).
Because the emulated delay is fixed, the 90th percentile was within 6 ms
of the median throughout.

## Reaching new targets

The measurements are:

A:
: Nothing is open. The client decides to send to a named target, and the
  value is the time until the target's reply arrives.

B:
: The association or tunnel is already open (for RFC 9298 nothing can
  be reused), and the client sends to a new named target.

C:
: Nothing is open, and the client sends to 20 new named targets at once.
  The value is the time until all 20 have replied.

The last two rows count connections and public UDP ports during C. The
ports are as seen by the 20 targets.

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
{: #meas-table title="Time to the first reply (ms, median)"}

The lower bound for any protocol is one client-to-proxy round trip, plus
10 ms of resolution and 10 ms for the target: 70 ms and 250 ms. The rows
read as follows:

* **SOCKS5** spends four round trips on setup (A: 1170 ms at 230 ms
  RTT). Once the association is open, it reaches new targets at the lower
  bound (B). In C, the 20 names resolve in parallel. An earlier build of the
  proxy software resolved the names of an association one after another,
  which took 461 ms and 1361 ms.

* **CONNECT-UDP (RFC 9298)** needs a new request, which over HTTP/1.1 means
  a new connection, for every target. B therefore never improves on A: 2.4
  times the lower bound at 50 ms RTT, and 2.8 times at 230 ms. Over HTTP/2
  or HTTP/3 with optimistic datagrams, which this setup does not measure, B
  would reach the lower bound. C is fast only because the client opens 20
  connections in parallel. The cost is 20
  TCP connections, 20 proxy sockets and 20 different public ports, which
  makes the proxy an address-dependent NAT ({{single-target}}).

* **Bound UDP ({{LISTEN}})** pays one extra round trip for every new name,
  for the DNS query through the tunnel (A and B).

* **Extended bound UDP** reaches the lower bound with an open tunnel (B), and
  matches RFC 9298 from nothing (A). It does so with one connection and one
  public port.

In C, 20 registrations complete as fast as one (C is close to A), but
only once writes are coalesced. In an earlier build, the proxy wrote the
20 COMPRESSION_ACK and 20 DATAGRAM capsules as 40 separate small segments.
Only 10 fit in TCP's initial congestion window, and C took one round trip
longer: 211 ms and 931 ms. Coalescing whatever was ready at the time of a
write was not enough, because the targets' replies arrive microseconds
apart. The 1 ms interval described in {{EXT}} brought C to 173 ms and
713 ms. A test client for {{LISTEN}} that wrote each DNS query and each
datagram separately showed the same extra round trip from the client
side. With coalescing on both sides, the one-round-trip advantage of host
name registrations remains for bursts too: 225 ms against 173 ms, and
945 ms against 713 ms.

## Loss on the client-to-proxy path

Here the client sends 200 datagrams per second of 200 bytes to one
target for 10 seconds. netem drops 1% of packets in each direction on the
client-to-proxy path (RTT 50 ms). The table gives the share of datagrams
delivered and their round-trip times in milliseconds.

| Carriage | Delivered | p50 | p99 | Max |
|----------|-----------|-----|-----|-----|
| SOCKS5 UDP (datagrams over UDP) | 97.8% | 60 | 60 | 70 |
| Bound UDP over HTTP/1.1 (capsules over TCP) | 100% | 65 | 134 | 191 |
| QUIC DATAGRAM frames (the HTTP/3 carriage) | 97.6% | 61 | 82 | 99 |
{: #loss-table title="Datagrams under 1% loss"}

Over a TCP connection no datagram is lost, but every datagram behind a
lost segment waits for its retransmission. The 99th percentile more than
doubles. SOCKS5 shows what UDP end to end looks like: the datagrams are
lost and nothing waits.

The third row measures the carriage that HTTP/3 uses for extended bound UDP
datagrams: QUIC DATAGRAM frames {{RFC9221}}. It was measured between a
QUIC client and an echo server (quinn) on the same emulated path, with the
same 10 ms added for the target. It is not a measurement of an HTTP/3
proxy. Over three runs, 96.5% to 98.5% of datagrams were delivered, with a
p99 of 81 to 90 ms. Like UDP, the datagrams are lost rather than delayed,
while they keep the authentication and encryption of the connection. The
slightly longer tail than SOCKS5 comes from QUIC congestion control, which
slows sending after losses.

## Chained Proxies {#chain-measurements}

Here two proxies are chained ({{EXT}}). The client reaches a gateway,
which forwards over SOCKS5 UDP to an upstream SOCKS5 proxy, which
reaches the targets and resolves the names. The client speaks either
SOCKS5 UDP or extended bound UDP to the gateway. The upstream is the ShardX
Proxy Client, and the gateway is the one of the reference implementation.
The gateway opens its upstream association while it answers the client,
and passes names upstream unresolved.

The emulated round trips are:

* client to gateway: 50 ms or 230 ms;
* gateway to upstream: 10 ms;
* upstream to target: 10 ms;
* upstream to its resolver: 10 ms.

The lower bound is therefore 80 ms and 260 ms. Measurements A, B and C are
as in {{meas-table}}, with medians in milliseconds.

| Measurement | SOCKS5 UDP to the gateway | extended bound UDP to the gateway |
|-------------|---------------------------|---------------------------------|
| A, RTT 50 ms | 280 | 180 |
| A, RTT 230 ms | 1180 | 720 |
| B, RTT 50 ms | 80 | 80 |
| B, RTT 230 ms | 260 | 260 |
| C, RTT 50 ms | 281 | 183 |
| C, RTT 230 ms | 1181 | 723 |
| 1% loss on the client-gateway path: delivered | 97.9% | 100% |
| 1% loss: p50 / p99 / max | 70 / 70 / 80 | 72 / 139 / 165 |
{: #chain-table title="Chained proxies: first hop SOCKS5 UDP versus extended bound UDP, both forwarding over SOCKS5 UDP"}

The first hop decides the setup cost. It costs four round trips with
SOCKS5 and two with extended bound UDP, and the upstream association is
hidden behind it. On an open path, both reach the lower bound (B). Under
loss, the first hop behaves as in {{loss-table}}: SOCKS5 loses datagrams,
while extended bound UDP over TCP delivers them and delays some. The three
loss runs gave 97.5% to 98.2% delivered for SOCKS5, and a p99 of 136 to
145 ms for extended bound UDP.


# Security Considerations

This document specifies no protocol. The security considerations of the
approaches it discusses are those of {{RFC9298}}, {{LISTEN}}, {{EXT}} and
{{RFC1928}}.

# IANA Considerations

This document has no IANA actions.

--- back

# Change Log
{:numbered="false"}

> **RFC Editor's Note:** Please remove this section prior to publication.

## Since draft-shkret-masque-bound-udp-motivation-00
{:numbered="false"}

* Corrected the latency of CONNECT-UDP {{RFC9298}} for a new target: with
  optimistic datagrams over HTTP/2 or HTTP/3 it does not cost a round
  trip. The setup-cost table now states that it counts clients that wait
  for the response, and the per-target cost is described as overhead and
  a different public address rather than latency. Thanks to Ben Schwartz.
* The reference to {{EXT}} now points to -01.

## draft-shkret-masque-bound-udp-motivation-00
{:numbered="false"}

* Initial version, split from the protocol document {{EXT}}.

# Acknowledgments
{:numbered="false"}

The base protocol is the work of the authors of {{LISTEN}} and of
RFC 9298 and RFC 9297. The extensions of {{EXT}} only add what operating
proxies on top of them has shown to be missing.
