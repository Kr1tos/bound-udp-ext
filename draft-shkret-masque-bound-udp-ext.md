---
title: "Extensions to Bound UDP Proxying in HTTP for Proxies and Tunnels"
abbrev: "Bound UDP Extensions"
docname: draft-shkret-masque-bound-udp-ext-01
category: std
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
date: 2026-12-08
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
  RFC1123:
  RFC4787:
  RFC5890:
  RFC8126:
  RFC9298:
  RFC9297:
  RFC9220:
  RFC8441:
  RFC9112:
  RFC9113:
  RFC9651:
  LISTEN:
    title: "Proxying Bound UDP in HTTP"
    target: https://datatracker.ietf.org/doc/draft-ietf-masque-connect-udp-listen/
    seriesinfo:
      Internet-Draft: draft-ietf-masque-connect-udp-listen-16
    author:
      - name: David Schinazi
      - name: Abhi Singh
    date: 2026-08-24

informative:
  MOTIVATION:
    title: "Multi-Target UDP Proxying for Proxies and Tunnels: Motivation and Measurements"
    target: https://datatracker.ietf.org/doc/draft-shkret-masque-bound-udp-motivation/
    seriesinfo:
      Internet-Draft: draft-shkret-masque-bound-udp-motivation-01
    author:
      - name: Igor Shkret
    date: 2026-12
  RFC2606:
  RFC5737:
  RFC1928:
  RFC7258:
  RFC8900:
  RFC9209:
  RFC6269:
  RFC7942:
  RFC8445:
  RFC8656:
  RFC8899:

--- abstract

Bound UDP proxying in HTTP (draft-ietf-masque-connect-udp-listen) lets one
proxying request exchange UDP with any number of targets through one public
address. This document specifies extensions that proxies and tunnels need
on top of it:

* host name targets resolved by the proxy, with address family hints;
* delivery of datagrams sent while a registration is pending;
* reasons for refused contexts, and the address a name resolved to;
* a stated NAT mapping and filtering behaviour;
* an advertised idle timeout;
* resumption of a tunnel, with its public address and contexts, after the
  connection to the proxy is lost.

The extensions are negotiated, or carried in capsules that endpoints ignore
if they do not know them, so they interoperate with endpoints that
implement only bound UDP proxying.

--- middle

# Introduction

Bound UDP proxying {{LISTEN}} removes the main limitation of CONNECT-UDP
{{RFC9298}} for proxies: one request now carries UDP to any number of
targets, from one public address. Operating such proxies for browsers,
SOCKS gateways and tunnelling applications shows that several mechanisms
are still missing:

* Proxy clients know targets by name, while {{LISTEN}} accepts only
  addresses. Resolving names through the tunnel costs a round trip, and
  resolving them locally leaks the query and may choose an address that is
  poor from the proxy's location.

* A refused context carries no reason, so a client can neither report the
  error nor choose a fallback.

* NAT traversal techniques depend on the proxy's mapping and filtering
  behaviour ({{RFC4787}}), which is implied but not stated.

* Clients cannot pace keep-alives without knowing the idle timeout.

* A lost connection to the proxy loses the tunnel, its public address, and
  every QUIC, WebRTC or peer-to-peer flow bound to that address.

This document specifies these mechanisms as extensions of {{LISTEN}}. A
companion document {{MOTIVATION}} describes how this work came about, why
unextended CONNECT-UDP and SOCKS5 UDP ASSOCIATE {{RFC1928}} do not serve
proxies and tunnels, and measurements of all approaches, including chains
of proxies.

## Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms "context", "Context ID", "compressed
context", "uncompressed context", "COMPRESSION_ASSIGN", "COMPRESSION_ACK"
and "COMPRESSION_CLOSE" as defined in {{LISTEN}}, and "capsule" and
"HTTP Datagram" as defined in {{RFC9297}}. "Tunnel" means one bound UDP
proxying request and its stream after a successful response. "Target"
means a UDP host and port that the client exchanges datagrams with.
"Public address" means the IP address and UDP port that targets see as
the source of the client's datagrams. "Extended tunnel" means a tunnel on
which at least one extension of this document is in effect.

# Overview

An extended tunnel is a bound UDP proxying tunnel as specified in
{{LISTEN}}, with these additions:

1. The client and proxy may negotiate host name registrations
   ({{hostnames}}). In a COMPRESSION_ASSIGN, the client then names a target
   by host name and port, and the proxy resolves it. Names appear only in
   registrations, never in datagrams.

2. Datagrams that the client sends on a host name context while the proxy
   is still resolving the name are held by the proxy, within limits, and
   delivered once resolution succeeds ({{pending}}).

3. When the proxy rejects or closes a context, it can say why, using a
   CONTEXT_ERROR capsule ({{context-error}}).

4. When the proxy accepts a host name context, it can tell the client
   which address the name resolved to, using a CONTEXT_ADDRESS capsule
   ({{context-address}}).

5. The proxy's mapping and filtering behaviour is specified
   ({{nat-behaviour}}).

6. The proxy can advertise its idle timeouts ({{idle}}).

7. A client can resume a tunnel after losing its connection to the proxy
   and keep its public address and contexts ({{resumption}}).

8. Guidance is given for every HTTP version, including coalescing of
   writes ({{transport}}), for target policy ({{policy}}), and for chains
   of proxies ({{chains}}).

~~~
 Client                         Proxy                      Targets
   |                              |                            |
   |-- GET /.well-known/masque/udp/%2A/%2A/  (HTTP/1.1)        |
   |   Upgrade: connect-udp                                    |
   |   Capsule-Protocol: ?1                                    |
   |   Connect-UDP-Bind: ?1                                    |
   |   Connect-UDP-Bind-Hostnames: ?1 -->|                     |
   |                              |  (one UDP socket bound)    |
   |<-- 101 Switching Protocols --|                            |
   |    Connect-UDP-Bind: ?1      |                            |
   |    Connect-UDP-Bind-Hostnames: ?1                         |
   |    Proxy-Public-Address: "192.0.2.10:40001"               |
   |    Proxy-UDP-Idle-Timeout: 1800                           |
   |                              |                            |
   |-- COMPRESSION_ASSIGN(2, name "stun.example", 3478) ------>|
   |-- DATAGRAM(2, STUN request) ->| (held while resolving)    |
   |                              |-- DNS (proxy resolver) --  |
   |<-- CONTEXT_ADDRESS(2, 203.0.113.5:3478) --|               |
   |<-- COMPRESSION_ACK(2) -------|                            |
   |                              |-- STUN request ----------->|
   |                              |<- STUN response -----------|
   |<-- DATAGRAM(2, STUN response)|                            |
   |                              |                            |
   |-- COMPRESSION_ASSIGN(4, IPv4 198.51.100.7:9) ------------>|
   |<-- CONTEXT_ERROR(4, POLICY_DENIED) --|                    |
   |<-- COMPRESSION_CLOSE(4) -----|                            |
~~~
{: title="An extended tunnel over HTTP/1.1"}

# Base Protocol {#base}

An extended tunnel is established, and carries contexts and
datagrams, exactly as specified in {{LISTEN}}. In particular:

* The request carries `Connect-UDP-Bind: ?1`. The response carries
  `Connect-UDP-Bind: ?1` and `Proxy-Public-Address`.

* The client allocates even Context IDs and the proxy allocates odd ones.
  Context ID 0 is never assigned.

* COMPRESSION_ASSIGN (0x11), COMPRESSION_ACK (0x12) and COMPRESSION_CLOSE
  (0x13) keep their formats and semantics. IP Version 0 registers the
  uncompressed context. IP Versions 4 and 6 register compressed contexts.

Everything in this document is either negotiated with a header field,
carried in new capsule types that a recipient ignores if it does not know
them ({{RFC9297}}), or a requirement that narrows a choice {{LISTEN}}
leaves open. Without negotiation, {{LISTEN}} applies unchanged.

## Changes to Bound UDP Proxying When Negotiated {#changes}

When the corresponding extension is in effect, this document changes
{{LISTEN}} in exactly these ways:

1. With host name registrations ({{hostnames}}), the IP Version field of a
   client COMPRESSION_ASSIGN may also take the values 253, 254 and 255
   ({{hostname-versions}}). {{LISTEN}} allows only 0, 4 and 6.

2. With host name registrations, a client COMPRESSION_ASSIGN whose address
   and port equal those of a host name context is refused with
   DUPLICATE_TARGET ({{context-error}}). {{LISTEN}} would treat it as
   malformed, but the client could not know that address unless the
   proxy told it.

3. On a resumed tunnel ({{resumption}}), a repeated COMPRESSION_ASSIGN for
   an open context with the same target, a duplicate COMPRESSION_ACK, and
   a duplicate COMPRESSION_CLOSE are not malformed.

{{iana-ipv}} creates a registry for the IP Version field, so that the
values above, and any defined later, have a home.

# Extensions {#extensions}

## Host Name Registrations {#hostnames}

### Negotiation

Host name registrations are negotiated with the
`Connect-UDP-Bind-Hostnames` request and response header field. It is an
Item Structured Header Field {{RFC9651}} whose value MUST be a Boolean.
Values of other types MUST be ignored, and the field is then treated as
absent. This document defines no parameters. Receivers MUST ignore
unknown parameters.

A client that wants to use host name registrations sends
`Connect-UDP-Bind-Hostnames: ?1` together with `Connect-UDP-Bind: ?1`. A
proxy that supports them and is willing to use them on this tunnel
includes `Connect-UDP-Bind-Hostnames: ?1` in its successful response. The
extension is in effect only when both endpoints have sent the field with
the value true. A client MUST NOT send a host name registration unless the
extension is in effect.

### Encoding

A host name registration is a COMPRESSION_ASSIGN capsule whose IP Version
field is one of the values in {{hostname-versions}}. The address and port
fields are replaced as follows:

~~~
COMPRESSION_ASSIGN Capsule {
  Type (i) = 0x11,
  Length (i),
  Context ID (i),
  IP Version (8) = 253..255,
  Name Length (8),
  Name (8 * Name Length),
  UDP Port (16),
}
~~~
{: title="Host name registration"}

Name Length:
: The length of the Name field in bytes. It MUST be between 1 and 253.

Name:
: The host name: dot-separated labels of ASCII letters, digits and
  hyphens ({{RFC1123}}, Section 2.1), each of 1 to 63 octets, without a
  trailing dot. Internationalized names MUST be sent as A-labels
  ({{RFC5890}}). A name that is an IPv4 or IPv6 literal MUST NOT be sent
  this way; the client uses IP Version 4 or 6 instead.

UDP Port:
: The target port, in network byte order. It MUST NOT be 0.

The IP Version value says which address families the name may resolve to:

| Value | Name | The proxy resolves the name to |
|-------|------|--------------------------------|
| 255 | HOSTNAME | an address of any family it has a public address in |
| 254 | HOSTNAME_IPV4 | an IPv4 address only |
| 253 | HOSTNAME_IPV6 | an IPv6 address only |
{: #hostname-versions title="IP Version values of host name registrations"}

A client uses 254 or 253 when the application needs one family. Examples
are a peer-to-peer protocol that exchanges addresses of one family, and a
client that has already opened a context of that family to the same peer.
A proxy without a public address in the requested family rejects the
registration with UNSUPPORTED_FAMILY ({{context-error}}).

A client MUST NOT send these values unless the extension is in effect.
When it is in effect, a proxy that receives an IP Version it does not
understand rejects the registration with UNSUPPORTED_ADDRESS_TYPE rather
than treating the capsule as malformed. A host name registration whose
Name Length is zero, or whose length does not match the capsule, is
malformed. A registration whose name is not a valid host name as defined
above, or whose port is 0, is not malformed: the proxy rejects it with
INVALID_NAME ({{context-error}}), so that one bad name from an application
does not end the tunnel.

Only the client opens host name contexts. A proxy MUST NOT send a host
name registration, and a client that receives one MUST treat it as
malformed.

### Proxy Processing

When a proxy receives a host name registration, it:

1. Applies its target policy to the name and port ({{policy}}). If the
   target is not allowed, it rejects the registration ({{context-error}}).

2. Resolves the name with its own resolver, in the families allowed by
   the IP Version value and available among its public addresses. If both
   families are allowed and available, the proxy chooses the address
   according to its usual address-selection policy. The proxy SHOULD fail
   a resolution that takes longer than 10 seconds with RESOLUTION_FAILED.
   It MUST NOT use a resolver that answers for names internal to its own
   network, or it MUST report such names as RESOLUTION_FAILED, so that
   the difference between refusal codes does not reveal internal names.

3. Applies its target policy to the resolved address and port. This check
   catches a name that resolves to an internal or forbidden address.

4. If another context of this tunnel already uses the resolved address
   and port, the proxy rejects the registration with DUPLICATE_TARGET, and
   it MUST send a CONTEXT_ADDRESS for the rejected registration first.
   From the address, the client finds the context that already reaches the
   target, which is common when several names share one address (for
   example, names served from one CDN address). A name is resolved only
   after it is registered, so the client cannot avoid this case in advance,
   and it is not a protocol error. If the existing context was opened by
   the proxy, the proxy closes its own context and accepts the
   registration instead, as {{LISTEN}} prescribes for simultaneous
   registrations.

   Two flows to the same target address and port therefore share one
   context: the client sends the datagrams of both on it, and the replies
   to both arrive on it. A QUIC client can tell its connections apart by
   connection ID. A client that cannot tell the flows apart, for example
   because each belongs to a socket of its own, opens a separate tunnel for
   each; one implementation does this for QUIC, with one tunnel per QUIC
   connection, so two sites behind one CDN address never share a context.

5. On success, it binds the context to the resolved address and port as if
   the client had registered that address. It optionally sends
   CONTEXT_ADDRESS ({{context-address}}), then sends COMPRESSION_ACK, and
   then delivers any held datagrams ({{pending}}).

From then on the context is an ordinary compressed context. Datagrams
received from the resolved address and port are delivered on it. The
proxy does not resolve the name again during the life of the context. A
client that wants a fresh resolution closes the context and registers the
name again.

If the client closes a host name context while the name is still being
resolved, the proxy abandons the resolution, discards the held
datagrams, and sends no COMPRESSION_ACK for it.

### Rationale

{{LISTEN}} carries only IP addresses. The client must then resolve names
before it can register them, in one of two ways:

Through the tunnel:
: The client sends a DNS query through the tunnel, waits for the answer,
  and then registers the address. The first datagram to a name waits for one
  client-to-proxy round trip plus the resolver's response time.

Locally:
: The query leaves the client outside the proxy. This reveals the
  client's interest in the name to its local network, and the answer may
  suit the client's location rather than the proxy's.

With host name registrations, the registration and the first datagram
travel together, and the proxy resolves the name in its own location. In
the measurements of {{MOTIVATION}}, the first reply from a new named
target on an open tunnel arrived after 120 ms when the name was resolved
through the tunnel ({{LISTEN}}), and after 70 ms with a host name
registration. This is at a client-to-proxy round trip of 50 ms; at 230 ms
the figures were 480 ms and 250 ms. 70 ms and 250 ms are the lower bounds
for that path: one round trip, plus resolution and the target's response.

## Datagrams Sent Before Registration Completes {#pending}

{{LISTEN}} allows an endpoint to send datagrams on a context before
receiving COMPRESSION_ACK, but those datagrams may be dropped. That makes
early sending useless where it matters most, on contexts that take time to
set up. This document makes early sending dependable for host name
contexts, within limits that bound the memory a proxy spends on it:

* A client MAY send datagrams on a host name context immediately after its
  COMPRESSION_ASSIGN.

* While the proxy resolves the name, it holds datagrams received on that
  context, in order.

* The proxy MUST limit the datagrams it holds per context, and the total
  payload it holds per tunnel, across all contexts whose registration has
  not completed. The per-context limit MUST allow at least 8 datagrams and
  16384 bytes of payload. The per-tunnel limit MUST allow at least 65536
  bytes of payload. The proxy chooses its limits and does not exceed
  them.

* A datagram that would exceed either limit is dropped when it arrives.
  Datagrams already held are never dropped to make room for later ones.

* When the registration succeeds, the proxy MUST send the held datagrams to
  the resolved target, in order, before any datagram received later on the
  same context.

* When the registration fails, or the context is closed before it
  completes, the proxy MUST discard the held datagrams and release the
  space they used.

A client therefore knows how much it can send early: datagrams are not
dropped for lack of space as long as each pending context has at most 8
datagrams and 16384 bytes outstanding, and the tunnel at most 65536 bytes
in all.

A proxy limits the number of names it resolves at the same time, per
tunnel and per client ({{security}}). It MAY delay the resolution of a
registration beyond that limit until an earlier one completes, or reject
the registration with RATE_LIMITED. Datagrams for a delayed registration
are held under the limits above.

Over HTTP/1.1 and HTTP/2, capsules arrive in order, so a datagram never
precedes the registration of its context. Over HTTP/3, a datagram sent in
a QUIC DATAGRAM frame can overtake the COMPRESSION_ASSIGN carried on the
request stream. The proxy then cannot know yet that the datagram belongs
to a host name context. A proxy that negotiated host names SHOULD hold
datagrams that carry an unknown even Context ID for a short time, such as
one round-trip time, and then discard those that no registration has
claimed. Such datagrams count against the per-tunnel limit; once a
registration claims them, they also count against its per-context limit.
A client that needs the guarantee of this section for its first datagram
can send it as a DATAGRAM capsule on the stream instead.

## Context Errors {#context-error}

### CONTEXT_ERROR Capsule

A proxy that rejects or closes a context can tell the client why. It sends
a CONTEXT_ERROR capsule immediately before the COMPRESSION_CLOSE for that
context:

~~~
CONTEXT_ERROR Capsule {
  Type (i) = TBD1 (0x1a3b0e01 until registered),
  Length (i),
  Context ID (i),
  Error Code (i),
  Reason Phrase (..),
}
~~~
{: title="CONTEXT_ERROR capsule"}

Context ID:
: The context being rejected or closed. It MUST NOT be 0.

Error Code:
: One of the values in {{error-codes}}.

Reason Phrase:
: Optional diagnostic text in UTF-8, intended for logs. It MAY be empty
  and SHOULD NOT exceed 128 bytes. Clients MUST NOT make decisions based
  on its content, and SHOULD sanitize it before logging it.

A client that does not implement this document ignores CONTEXT_ERROR, as
{{RFC9297}} requires for unknown capsule types, and still sees the
COMPRESSION_CLOSE. A proxy MUST send COMPRESSION_CLOSE after CONTEXT_ERROR,
as the next capsule for that Context ID. CONTEXT_ERROR alone neither closes
nor rejects a context. A client that receives a CONTEXT_ERROR keeps it
until the next capsule: if that is not a COMPRESSION_CLOSE for the same
Context ID, the client discards the error. Clients do not send
CONTEXT_ERROR. A proxy that receives one MUST ignore it. A client that
receives an error code it does not know treats it as an unspecified
refusal.

### Error Codes {#error-codes}

| Code | Name | Meaning |
|------|------|---------|
| 0x00 | NO_ERROR | The context was closed without error, for example because it was idle ({{idle}}). |
| 0x01 | POLICY_DENIED | The target is not allowed for this client. |
| 0x02 | INTERNAL_ADDRESS | The target, or the address a name resolved to, belongs to the proxy or a network the proxy does not forward to. |
| 0x03 | RESOLUTION_FAILED | The host name did not resolve, or did not resolve in a usable address family. |
| 0x04 | UNSUPPORTED_FAMILY | The proxy has no public address in the target's family. |
| 0x05 | CONTEXT_LIMIT | The tunnel has reached the proxy's limit on open contexts. |
| 0x06 | DUPLICATE_TARGET | Another context of this tunnel already uses the resolved address and port. |
| 0x07 | UNSUPPORTED_ADDRESS_TYPE | The IP Version value is unknown, or host names are not negotiated. |
| 0x08 | TARGET_UNREACHABLE | Datagrams to the target are reported undeliverable, for example by ICMP destination unreachable. |
| 0x09 | RATE_LIMITED | The proxy temporarily refuses new contexts from this client. |
| 0x0a | INVALID_NAME | The host name is not a valid host name, or the port is 0. |
{: #error-table title="Context error codes"}

The following table relates each code to the closest Proxy-Status error
type {{RFC9209}}, for proxies that also report errors with that field.

| Name | Proxy-Status error type |
|------|-------------------------|
| NO_ERROR | (none) |
| POLICY_DENIED | destination_ip_prohibited |
| INTERNAL_ADDRESS | destination_ip_prohibited |
| RESOLUTION_FAILED | dns_error |
| UNSUPPORTED_FAMILY | destination_ip_unroutable |
| CONTEXT_LIMIT | connection_limit_reached |
| DUPLICATE_TARGET | (none) |
| UNSUPPORTED_ADDRESS_TYPE | http_request_error |
| TARGET_UNREACHABLE | destination_unavailable |
| RATE_LIMITED | connection_limit_reached |
| INVALID_NAME | http_request_error |
{: title="Context error codes and Proxy-Status error types"}

A client SHOULD expose the error to the application in a form that the
application already understands. For example, a SOCKS gateway maps the
codes to SOCKS5 replies, and a browser maps them to its network error
codes. A client SHOULD NOT retry a registration that failed with
POLICY_DENIED, INTERNAL_ADDRESS or UNSUPPORTED_FAMILY on the same tunnel.

A proxy that reports TARGET_UNREACHABLE MUST NOT close a context on the
strength of a single unauthenticated ICMP message. Such messages are easily
forged. The proxy SHOULD require repeated reports, or reports that match
datagrams it actually sent.

## Resolved Address of a Host Name Context {#context-address}

After resolving a host name registration, the proxy MAY tell the client
the address it chose. It sends a CONTEXT_ADDRESS capsule before the
COMPRESSION_ACK:

~~~
CONTEXT_ADDRESS Capsule {
  Type (i) = TBD2 (0x1a3b0e02 until registered),
  Length (i),
  Context ID (i),
  IP Version (8),
  IP Address (32..128),
  UDP Port (16),
}
~~~
{: title="CONTEXT_ADDRESS capsule"}

IP Version is 4 or 6. IP Address and UDP Port are as in COMPRESSION_ASSIGN.
A client uses this information in three ways:

* It can recognize datagrams from the same target that arrive on the
  uncompressed context, for example after it closes the named context.

* It can register the same address again without another resolution.

* Protocols that bind state to the peer address can use the real address,
  for example ICE candidate pairing, or QUIC address validation and path
  migration.

A proxy MAY omit CONTEXT_ADDRESS, for example by policy. A client MUST NOT
depend on receiving it. Clients do not send CONTEXT_ADDRESS. A proxy that
receives one MUST ignore it.

## Mapping and Filtering Behaviour {#nat-behaviour}

{{LISTEN}} requires the public address to stay the same for the lifetime of
a tunnel when only one address is advertised. This document states the
resulting behaviour in the terms of {{RFC4787}}, so that NAT traversal
logic in clients can rely on it.

Mapping:
: All datagrams that a tunnel sends in one address family MUST leave the
  proxy from the same public address and port, whatever the target. This is
  endpoint-independent mapping, so an address learned through a STUN server
  is valid for every other target.

Filtering:
: While the tunnel has no uncompressed context, the proxy MUST deliver only
  datagrams whose source address and port match an open context, and drop
  all others. This is address-and-port-dependent filtering.
: While the tunnel has an uncompressed context, the proxy MUST deliver
  datagrams from any source that passes its target policy, on the matching
  compressed context if there is one and on the uncompressed context
  otherwise. This is endpoint-independent filtering.

Port preservation and hairpinning:
: Port preservation is not provided: a client MUST NOT assume that the
  public port relates to any port it uses. A proxy MAY deliver datagrams
  that one tunnel sends to another tunnel's public address on the same
  proxy (hairpinning, {{RFC4787}}, REQ-9), subject to its target policy.
  Clients MUST NOT rely on it.

When a proxy advertises several public addresses in one family, {{LISTEN}}
only RECOMMENDS keeping them stable. The mapping requirement above narrows
this: every datagram of the family leaves from the same address and port.

A client that runs ICE {{RFC8445}} through an extended tunnel can
use the public address as a server-reflexive candidate without a STUN
exchange. It SHOULD open an uncompressed context if it expects
connectivity checks from peers it has not yet contacted.

## Idle Timeouts {#idle}

A proxy SHOULD include the `Proxy-UDP-Idle-Timeout` response header field.
It is an Item Structured Header Field {{RFC9651}} whose value is an
Integer: the number of seconds for which the proxy keeps the tunnel open
when it receives no capsule from the client and relays no datagram in
either direction. A value that is not a positive Integer makes the field
absent. Receivers MUST ignore unknown parameters. One optional parameter
is defined:

`ctx`:
: An Integer giving the number of seconds after which the proxy may close
  a context that has carried no datagram. The proxy closes such a context
  with COMPRESSION_CLOSE, preceded by CONTEXT_ERROR with NO_ERROR if that
  capsule is supported.

For example, `Proxy-UDP-Idle-Timeout: 1800;ctx=300` means the tunnel
closes after 30 minutes of silence and a context may close after 5 minutes.

Any capsule from the client counts as activity for the tunnel, so a
client that only listens, such as an ICE agent waiting for connectivity
checks, can keep the tunnel open by sending a capsule the proxy ignores
(an unknown capsule type) at intervals shorter than the timeout.
Keep-alives below the HTTP layer, such as HTTP/2 PING frames, do not
count. A context counts as active when it carries a datagram in either
direction. A proxy MUST NOT close a tunnel or a context before the timeout
it advertised, except by closing the whole tunnel, or by closing one
context with a CONTEXT_ERROR that gives the reason. If the field is
absent, the client cannot know the timeout.

## Tunnel Resumption {#resumption}

### Motivation

The public address of a tunnel is what targets know the client by. QUIC
connections, WebRTC sessions and peer-to-peer flows are bound to it. If the
client's connection to the proxy is lost, for example when a mobile client
changes networks or a NAT drops an idle TCP mapping, {{LISTEN}} offers no
way back: a new request creates a new tunnel with a new public address, and
every flow through the old one breaks. Resumption keeps the tunnel on the
proxy for a short grace period and lets the client reattach to it.

QUIC connection migration does not make this unnecessary. It only applies
to HTTP/3, and only while the client's QUIC connection survives. Many
proxy clients use HTTP/1.1 or HTTP/2 over TCP, which cannot migrate. A
client may also lose its QUIC connection entirely after a long outage or a
restart of its network stack. Resumption covers all of these cases, for
every HTTP version.

### The Connect-UDP-Bind-Resume Field

`Connect-UDP-Bind-Resume` is an Item Structured Header Field {{RFC9651}},
used in requests and responses. A field with more than one line, or with a
value of a type or form not listed below, MUST be treated as absent: for
example `?0` in a request, or a response token without a positive
`grace`. Receivers MUST ignore unknown parameters, and parameters on a
request token.

In a request, its value is either:

* the Boolean true (`?1`): the client asks for a resumable tunnel; or
* a Byte Sequence: a resumption token from an earlier response, which asks
  to resume that tunnel.

In a response, its value is a Byte Sequence: a resumption token for the
tunnel. Two parameters are defined:

`grace`:
: An Integer. The number of seconds for which the proxy keeps the tunnel
  after losing the client's connection. It MUST be present.

`resumed`:
: A Boolean. When true, this response resumed an existing tunnel. When
  absent or false, the tunnel is new.

For example, a first response carries
`Connect-UDP-Bind-Resume: :Y0XtS1/ERXO6UF5EBghltA==:;grace=30`, and the
response to a successful resumption carries
`Connect-UDP-Bind-Resume: :1biu0XCJPz0ADHZZ2muNNw==:;grace=30;resumed`.

A proxy that does not support resumption, or does not want to offer it,
omits the field. The client then knows that the tunnel cannot be resumed.
Resumption applies only to tunnels whose request target is `*`/`*`. A
proxy MUST NOT offer it for a request with a specific target.

### Tokens

A client that opens a resumable tunnel MUST allocate its Context IDs in
increasing order for the life of the tunnel, so that the proxy can tell a
repeated registration from a new one ({{resumption-client}}).

A resumption token MUST contain at least 128 bits from a cryptographically
secure random source, or be otherwise unpredictable and unforgeable. For
example, it can be authenticated by the proxy. Every successful resumption
returns a new token. The token that was used stays valid until the proxy
receives the first capsule from the client on the resumed connection,
because the client may never have received the response with the new
token. After that, only the new token is valid. A token MUST NOT be
accepted after the grace period has expired.

A proxy MUST accept a token only in a request that is authenticated as the
same principal as the request that created the tunnel. A token presented
by anybody else MUST be treated as unknown. In a deployment with several
proxy instances behind one address, the resumption request has to reach
the instance that holds the tunnel. The proxy MAY encode routing
information in the token for that purpose.

### Proxy Behaviour

When the connection carrying a resumable tunnel ends, the proxy cannot tell
whether the client closed it on purpose or lost it. In both cases the proxy
keeps the tunnel for the grace period. A client that changes networks
often reconnects before the proxy notices that the old connection is gone.
A request with a valid token therefore resumes the tunnel even while it is
still attached to an old request stream: the proxy detaches the tunnel,
aborts the old stream, and continues on the new one. The grace period
starts when the proxy detects the loss of the connection. While the tunnel
waits, the proxy keeps:

* the public addresses;
* the open contexts and their Context IDs;
* the state of its target policy and accounting.

Meanwhile, the proxy MAY hold datagrams that arrive from targets, up to a
limit. It cannot send anything to targets, because the client has no
connection.

When a request with a valid token arrives, the proxy MUST respond as for a
new tunnel, with these differences:

* `Proxy-Public-Address` lists the same addresses as before.

* `Connect-UDP-Bind-Resume` carries a new token and `resumed`.

* The extensions negotiated when the tunnel was created stay in effect,
  whatever the new request says about them, and the response carries
  their fields. One such extension is host name registrations. A request
  without `Connect-UDP-Bind: ?1` is not a resumption.

The proxy then:

1. sends COMPRESSION_CLOSE for every host name registration that was still
   resolving when the connection was lost;
2. delivers the held datagrams on their contexts;
3. carries on with the tunnel as before.

A request with an unknown, used or expired token MUST be treated as a
request for a new resumable tunnel. Its response does not carry `resumed`,
and the client sees a different public address.

When the grace period expires without a resumption, the proxy closes the
tunnel and releases its public addresses. A proxy MUST NOT extend a
tunnel's life beyond its idle timeout ({{idle}}) because the tunnel is
waiting to be resumed.

### Client Behaviour {#resumption-client}

A client that wants to survive the loss of its connection sends
`Connect-UDP-Bind-Resume: ?1` when it opens the tunnel, and remembers the
token from each response. When its connection is lost, it sends a new
bound UDP request with the token before the grace period ends. It may send
it on any new connection, and over any HTTP version.

Datagrams in flight when the connection was lost are lost, as UDP
datagrams can be. Registrations in flight are uncertain: the client cannot
know whether the proxy received them. After a resumption, the client MAY
repeat the COMPRESSION_ASSIGN of every context for which it had received
neither COMPRESSION_ACK nor COMPRESSION_CLOSE. It uses the same Context ID
and the same target. The proxy answers as follows:

* If the context is open with that target, the proxy sends COMPRESSION_ACK
  again. For a host name context it sends CONTEXT_ADDRESS first. This is
  an exception to the rule of {{LISTEN}} that a registration of an open
  Context ID is malformed. The exception applies only on a resumed tunnel,
  and only when the target is the same.

* If the Context ID is higher than any the proxy has received from the
  client, the proxy never received the registration and processes it as
  new.

* Otherwise the context was refused or closed, and the proxy sends
  COMPRESSION_CLOSE again. This includes the host name registrations that
  the proxy closed after the resumption because they were still resolving;
  the client may then register them again with new Context IDs.

A repeated registration with the Context ID of an open context but a
different target remains malformed. Duplicate COMPRESSION_ACK and
COMPRESSION_CLOSE capsules caused by these repetitions are not malformed
on a resumed tunnel, in either direction. A client MAY repeat the
COMPRESSION_CLOSE of contexts it closed shortly before the loss, since the
close may not have arrived. A proxy repeats every COMPRESSION_ASSIGN it
sent that has received neither COMPRESSION_ACK nor COMPRESSION_CLOSE.

# Transport and Deployment Requirements {#transport}

## HTTP Versions

The extensions work over every HTTP version that RFC 9298 supports:

HTTP/1.1:
: Upgrade to `connect-udp` with response 101 ({{RFC9298}}, {{RFC9112}}).
  The tunnel uses the whole connection, and datagrams travel as DATAGRAM
  capsules. Endpoints SHOULD disable Nagle's algorithm on the connection.
  Capsules are small and latency-sensitive, so a datagram should not wait
  for the acknowledgement of a previous one.

Over HTTP/1.1 and HTTP/2, an endpoint SHOULD also coalesce capsules that
are ready at the same time into as few writes as possible. An example is
the COMPRESSION_ACK and the first datagram of each of several contexts. TCP
counts its initial congestion window in segments, typically ten. A burst of
small capsules written one by one exceeds that window, and the rest of the
burst waits one round trip for acknowledgements. Capsules that do not
become ready at exactly the same moment, such as replies from several
targets arriving microseconds apart, also need coalescing. An endpoint MAY
use a short coalescing interval: the first few writes in an interval go out
at once, and later writes in the same interval wait for its end and go out
together. Isolated datagrams are then not delayed, and neither is the
COMPRESSION_ACK of a registration followed shortly by its first reply.
Only the rest of a burst waits, and for less than the interval. The
number of writes allowed at once should leave room for the rest of a
burst in the initial congestion window. {{MOTIVATION}} shows the effect
for a burst of 20 registrations: one round trip saved.

HTTP/2:
: Extended CONNECT with `:protocol` = `connect-udp` ({{RFC8441}},
  {{RFC9113}}), answered with 200. Datagrams travel as DATAGRAM capsules on
  the stream.

HTTP/3:
: Extended CONNECT ({{RFC9220}}), with datagrams in QUIC DATAGRAM frames
  ({{RFC9297}}) when both endpoints support them, and as DATAGRAM capsules
  otherwise.

Over HTTP/1.1 and HTTP/2, the tunnel's datagrams travel on a reliable,
ordered byte stream. Loss on the client-to-proxy path then delays every
datagram behind it. Over HTTP/2 this delay also extends to every other
stream on the same connection, and other streams can delay the tunnel too.
A client SHOULD use HTTP/3 with QUIC DATAGRAM frames where it is available.
Otherwise it SHOULD carry an extended tunnel on a connection of its
own rather than multiplex it with bulk TCP tunnels.

## Connection Security

This document does not change the security requirements of {{RFC9298}}.
Proxies SHOULD be reached over TLS or QUIC. Some deployments reach HTTP
proxies without TLS, for example over an already protected path such as a
VPN. In those deployments, as with any cleartext protocol ({{RFC7258}}):

* proxy credentials in `Proxy-Authorization` are visible on the path;

* datagram payloads, target addresses and host names are visible;

* an on-path attacker can inject, modify or drop capsules, and can take
  over resumable tunnels ({{security}}).

# Target Policy {#policy}

A proxy applies its access policy to every target before forwarding
anything to it. This covers:

* the address of every compressed context;
* the name and the resolved address of every host name context;
* the source of every datagram from a previously unseen target on the
  uncompressed context, in both directions;
* the target in the request URI, if any.

The policy includes at least:

* refusing addresses of the proxy itself, loopback, link-local and other
  networks it does not forward to (INTERNAL_ADDRESS);
* the operator's per-client access rules (POLICY_DENIED).

The proxy SHOULD cache decisions per target so that the check costs
nothing per datagram.

Name-based rules (for example, a list of forbidden domains) are best
applied to host name registrations, where the proxy sees the name before
it resolves it. See also {{dns-observation}}.

Policy decisions MUST NOT tear down the tunnel. A rejected target is
rejected with COMPRESSION_CLOSE (and CONTEXT_ERROR), and a datagram for a
forbidden target on the uncompressed context is dropped.

# Mapping SOCKS5 UDP to Bound UDP {#socks}

The SOCKS5 mapping in this section is informative, except where it refers
to Section 7 of {{RFC1928}}; {{chains}} is normative. A gateway that accepts SOCKS5 UDP ASSOCIATE
{{RFC1928}} and forwards over an extended tunnel (or the reverse) maps the
two protocols as follows:

* One UDP association corresponds to one tunnel. The gateway opens the
  tunnel to `*`/`*` when it accepts the association.

* A datagram to a new destination opens a context:
  * ATYP IPv4 (0x01) opens a context with IP Version 4;
  * ATYP IPv6 (0x04) opens a context with IP Version 6;
  * ATYP DOMAINNAME (0x03) opens a host name context when the extension
    is in effect.

  Following datagrams to the same destination use the context. Because of
  {{pending}}, the gateway does not wait for COMPRESSION_ACK.

* Datagrams from targets map back to SOCKS5 datagrams carrying the
  target's address. If the client has to receive from unknown senders, the
  gateway opens the uncompressed context.

* CONTEXT_ERROR codes have no per-datagram equivalent in SOCKS5. The
  gateway logs them and drops further datagrams for that destination until
  the client stops sending or a retry interval passes.

* Fragmented SOCKS5 datagrams (FRAG other than 0) are reassembled by the
  gateway and forwarded whole, as one DATAGRAM. Over HTTP/1.1 and HTTP/2,
  DATAGRAM capsules carry up to 65527 bytes of payload. Over HTTP/3, QUIC
  DATAGRAM frames are limited by the path MTU, and a larger datagram is
  sent as a DATAGRAM capsule on the stream or dropped ({{RFC9297}}). The gateway follows Section 7 of {{RFC1928}}:
  * it keeps one reassembly queue and one timer per association, with a
    timer of at least 5 seconds;
  * it abandons the queue when the timer expires, or when a datagram
    arrives whose FRAG value is lower than the highest already processed
    in the sequence, which includes a standalone datagram (FRAG 0);
  * it forwards the datagram when the fragment with the high-order bit of
    FRAG arrives and every position up to it is present.

  A gateway SHOULD also abandon the queue on a duplicate position or a
  different destination. It MUST bound the memory of each queue (one
  maximal UDP payload is enough) and the number of associations that are
  reassembling at the same time. A reassembled datagram may exceed the
  path MTU towards the target. The client asked for it to be delivered
  whole, so the gateway MAY send it with IP fragmentation allowed, keeping
  the Don't Fragment behaviour for all other datagrams, on which path MTU
  discovery {{RFC8899}} relies. IP fragmentation is fragile ({{RFC8900}});
  a gateway that does not allow it drops such datagrams.

With this mapping, a deployment can expose one UDP-capable proxy through
SOCKS5, HTTP/1.1, HTTP/2 and HTTP/3 with identical semantics and
accounting.

## Chained Proxies {#chains}

A proxy often forwards to another proxy rather than to the target, for
example a front-end proxy that forwards to exit proxies. Each hop is a tunnel of its own, bound UDP or
SOCKS5. Names have to be resolved where the traffic leaves the chain, so
that the target sees addresses chosen for the exit's location and DNS
queries never leave from an intermediate hop:

* An intermediate proxy SHOULD NOT resolve the names of host name
  registrations. It forwards them as names: as host name registrations
  when the next hop speaks bound UDP with host names, and as DOMAINNAME addresses
  (ATYP 0x03) when it speaks SOCKS5.

* When the next hop speaks bound UDP with these extensions, the
  intermediate proxy
  relays the next hop's CONTEXT_ADDRESS and CONTEXT_ERROR capsules to its
  client for the corresponding contexts. The mapping between the
  client's names and the target's address is then exact.

* When the next hop speaks SOCKS5, replies arrive with the target's
  address, not with the name that the client registered ({{RFC1928}},
  Section 7). The intermediate proxy binds a host name context to the
  source of the first reply that matches it, for example the first reply
  from the context's port. It does not send CONTEXT_ADDRESS before
  COMPRESSION_ACK, because it does not know the address at that time.
  Another sender that reaches the upstream association from the same port
  first would be bound instead, so such a gateway SHOULD bind only within
  a short time after it forwarded the first datagram of the context. This
  is a limitation of SOCKS5 as the next hop. Bound UDP with these extensions as
  the next hop avoids it.

* Each hop has its own public address, idle timeout and resumption. A
  resumption at one hop does not require one at the next: the
  intermediate proxy keeps its upstream tunnel or association open while
  it waits for its client.

{{MOTIVATION}} compares a chain whose first hop is SOCKS5 UDP with one
whose first hop is an extended tunnel, both forwarding over SOCKS5 UDP.

# Operational Considerations

Effective MTU:
: Datagrams on the uncompressed context carry the target address, so they
  have less room than datagrams on compressed contexts ({{LISTEN}}). This
  hinders DPLPMTUD ({{RFC8899}}). Clients that know their targets SHOULD
  register them early, which host name registrations make cheap.

Address sharing:
: Many clients may share one public address ({{RFC6269}}). Operators that
  need to attribute traffic to clients log the tunnel's public port
  together with time and target.

Accounting:
: A proxy can account traffic per target, since every target has either a
  context or an address in an uncompressed datagram. Accounting and rate
  limiting drop datagrams. They do not close contexts.

## DNS Observation {#dns-observation}

Some proxies must enforce name-based rules for clients that resolve names
themselves, through the tunnel. Such a proxy can read the DNS responses
that pass through the tunnel in cleartext, record which name each address
belongs to, and apply its rules to later contexts for those addresses. It
can also decline to forward queries for forbidden names. It MUST NOT alter
DNS messages. This inspects client traffic, with the privacy consequences
described in {{privacy}}, and it does not work when the client uses
encrypted DNS. Host name registrations make it unnecessary for clients
that use them.

# Security Considerations {#security}

The security considerations of {{RFC9298}}, {{RFC9297}} and {{LISTEN}}
apply. The uncompressed context and the endpoint-independent filtering
behaviour make the proxy behave much like a TURN server, so the
considerations of {{RFC8656}} also apply.

Resolution on the proxy:
: Host name registrations let clients cause DNS lookups from the proxy.
  A proxy MUST bound the number of concurrent resolutions per tunnel and per
  client. It MUST apply policy both before resolution (to the name) and
  after it (to the address), so that a name cannot be used to reach an
  internal address. Names that cannot be resolved are rejected with
  RESOLUTION_FAILED and are not retried by the proxy.

Held datagrams:
: The memory held for pending registrations, including datagrams with an
  unknown Context ID over HTTP/3, is bounded per tunnel by the limit of
  {{pending}}, however many contexts are pending. A client cannot make the
  proxy hold more by opening more contexts. A proxy MUST cap the number of
  contexts that can be resolving at the same time.

Context limits:
: A proxy MUST limit the number of open contexts per tunnel, as {{LISTEN}}
  requires, and SHOULD limit the number of distinct targets it keeps state
  for. CONTEXT_LIMIT lets clients notice the limit instead of seeing
  unexplained rejections.

Amplification:
: A proxy MUST NOT send more data to a target than it received for that
  target from the client. Held datagrams are sent once.

Information in errors:
: Error codes tell a client why a target was refused, which may reveal
  parts of the operator's policy. A proxy MAY report POLICY_DENIED for all
  refusals, including INTERNAL_ADDRESS, if it does not want to reveal its
  network.

Forged ICMP:
: See {{context-error}}.

Resumption tokens:
: A resumption token lets its holder take over a tunnel, with its public
  address and its contexts, for the grace period. Tokens are therefore
  unpredictable, replaced at every resumption and short-lived
  ({{resumption}}). They are accepted only from the principal that created
  the tunnel. Over a cleartext connection, an on-path attacker sees both
  the token and any Basic credentials, and can resume the victim's tunnel.
  At a proxy that does not authenticate clients, the token alone is
  enough. A proxy SHOULD NOT offer resumption on connections not protected
  by TLS or QUIC, and MUST NOT offer it there to unauthenticated clients.
  Clients SHOULD NOT ask for it on such connections.

Resources of waiting tunnels:
: A tunnel waiting to be resumed keeps its UDP sockets and held datagrams
  for the grace period. A proxy MUST bound the held datagrams per tunnel,
  and SHOULD count waiting tunnels against the client's limits, so that a
  client cannot pin resources by opening and abandoning resumable tunnels.

# Privacy Considerations {#privacy}

Host name registrations reveal to the proxy the names the client
contacts. A client that would otherwise resolve them in cleartext through
the tunnel reveals the same names on the proxy's path. A client that uses
encrypted DNS through the tunnel, or resolves names locally, hides them
from the proxy, and registering names changes that: it trades exposure to
its own network or resolver for exposure to the proxy. Host name
registrations remain optional.

DNS observation ({{dns-observation}}) gives the proxy the names of targets
that the client resolves through the tunnel. Proxies that perform it
SHOULD keep only what policy and accounting need, and SHOULD document it.

A resumption links the client's old and new connections, for example
across a change of network. With long-lived credentials the proxy learns
this link in any case. Clients that use unlinkable per-request
credentials (for example, Privacy Pass tokens) should be aware that
resumption creates the link that those credentials avoid. Targets see no
change.

# IANA Considerations

## HTTP Fields

This document registers the following fields in the "Hypertext Transfer
Protocol (HTTP) Field Name Registry" maintained at
<https://www.iana.org/assignments/http-fields>:

| Field Name | Status | Structured Type | Reference |
|------------|--------|-----------------|-----------|
| Connect-UDP-Bind-Hostnames | permanent | Item | This document, {{hostnames}} |
| Connect-UDP-Bind-Resume | permanent | Item | This document, {{resumption}} |
| Proxy-UDP-Idle-Timeout | permanent | Item | This document, {{idle}} |
{: title="New HTTP fields"}

## Capsule Types

This document registers the following entries in the "HTTP Capsule
Types" registry maintained at
<https://www.iana.org/assignments/masque>:

| Value | Capsule Type | Status | Reference | Controller | Contact |
|-------|--------------|--------|-----------|------------|---------|
| TBD1 | CONTEXT_ERROR | permanent | {{context-error}} | IETF | MASQUE WG |
| TBD2 | CONTEXT_ADDRESS | permanent | {{context-address}} | IETF | MASQUE WG |
{: title="New capsule types"}

The author requests provisional registrations of 0x1a3b0e01 for
CONTEXT_ERROR and 0x1a3b0e02 for CONTEXT_ADDRESS now, which current
implementations use. Neither value is a reserved value of the form
0x29 * N + 0x17, and both lie outside the range that requires Standards
Action.

## Bound UDP Context Error Codes

This document creates the "Bound UDP Context Error Codes" registry
in the "Masque" registry group. Values are variable-length integers.
Values 0x00 to 0x3f are assigned by Standards Action, and larger values by
Specification Required ({{RFC8126}}). Each registration contains:

* Value;
* Name;
* Description;
* Reference;
* Status (permanent or provisional);
* Change Controller.

The designated experts check that a new code describes a reason for
refusing or closing a context that existing codes do not cover, and that
clients can act on it differently. Registrations do not require a
Proxy-Status mapping, but should give one when it exists. The initial
contents are listed in {{error-codes}}, with this document as the
reference, status permanent and change controller IETF.

## Bound UDP IP Version Values {#iana-ipv}

This document creates the "Bound UDP IP Version Values" registry in the
"Masque" registry group, for the IP Version field of COMPRESSION_ASSIGN.
Values are 8-bit integers assigned by Specification Required
({{RFC8126}}). Each registration contains the Value, a Name, a Description,
the condition under which it may be used, and a Reference. The initial
contents are:

| Value | Name | Use | Reference |
|-------|------|-----|-----------|
| 0 | UNCOMPRESSED | always | {{LISTEN}} |
| 4 | IPV4 | always | {{LISTEN}} |
| 6 | IPV6 | always | {{LISTEN}} |
| 253 | HOSTNAME_IPV6 | Connect-UDP-Bind-Hostnames negotiated | This document |
| 254 | HOSTNAME_IPV4 | Connect-UDP-Bind-Hostnames negotiated | This document |
| 255 | HOSTNAME | Connect-UDP-Bind-Hostnames negotiated | This document |
{: title="Initial Bound UDP IP Version values"}

# Implementation Status

Note to the RFC Editor: please remove this section before publication.

This section follows {{RFC7942}}. It records the implementations known to
the author at the time of writing.

ShardX Proxy Client:
: The HTTP and SOCKS5 proxy software of ShardX. It implements the
  base protocol over HTTP/1.1 and cleartext HTTP/2, and over TLS (HTTP/1.1
  and HTTP/2) on the same port. Implemented extensions:
  * host name registrations, with all three IP Version values;
  * held datagrams (limits 8 datagrams and 64 KiB per context, 64 KiB per
    tunnel), with at most 64 names resolving per tunnel and RATE_LIMITED
    beyond;
  * CONTEXT_ERROR, with all codes except TARGET_UNREACHABLE;
  * CONTEXT_ADDRESS;
  * Proxy-UDP-Idle-Timeout, without the `ctx` parameter, because contexts
    are not closed for idleness on their own;
  * resumption, with a grace period of 30 seconds and up to 32 held
    datagrams (64 KiB) per waiting tunnel;
  * the mapping and filtering behaviour of {{nat-behaviour}};
  * target policy, including passive DNS observation;
  * coalescing of capsule writes: the first four writes of every 1 ms at
    once, the rest together at the end of the interval ({{transport}});
  * Nagle's algorithm disabled on tunnel connections;
  * reassembly of fragmented SOCKS5 datagrams on its SOCKS5 port
    ({{socks}});
  * refusal of unextended single-target requests (400), as a deployment
    choice for the reasons in {{MOTIVATION}}.

  The implementation allows 1024 open contexts and 4096 remembered targets
  per tunnel. In a test bed it relayed 20 000 datagrams per second of
  1200 bytes (189 Mbit/s) in each direction without loss over HTTP/1.1 and
  over HTTP/2. The examples in {{examples}} were recorded from it.

Reference implementation:
: A minimal client and server in Rust, written for this document, with
  built-in benchmarks (<https://github.com/Kr1tos/bound-udp-ext>,
  directory `rust`). It implements the base protocol over HTTP/1.1 and every mechanism
  of this document, the SOCKS5 mapping of {{socks}} with reassembly of
  fragments, and a gateway for the chained-proxy measurements of
  {{MOTIVATION}}. The byte examples of {{examples}} are among its test
  vectors.

Chromium patch:
: A patch for Chromium 158 (<https://github.com/Kr1tos/bound-udp-ext>,
  directory `chromium`) that adds a client of the base protocol and of
  host name registrations over HTTP/1.1 to the network stack:
  `MasqueUdpProxy` configures the proxy and probes it, and
  `MasqueUdpTunnel` opens a tunnel, registers targets by address or by
  name, sends and receives datagrams, and coalesces its writes as
  described in {{transport}}. It skips CONTEXT_ERROR and CONTEXT_ADDRESS
  as unknown capsules. Routing QUIC and WebRTC sockets through it is left
  to the embedder; the ShardX browser does so with one tunnel per QUIC
  connection, and one tunnel with an uncompressed context per WebRTC
  socket.

ShardX relay:
: A relay that implements the base protocol over HTTP/1.1, and over HTTP/3
  with QUIC DATAGRAM frames, and translates between SOCKS5 UDP and bound
  UDP as in {{socks}}.

ShardX browser:
: A Chromium-based browser that sends its UDP traffic (QUIC and WebRTC)
  through an HTTP or HTTPS proxy. It uses the base protocol and host name
  registrations, so names are resolved by the proxy and no DNS query leaves
  the client. It carries the tunnel on a separate HTTP/1.1 connection and
  coalesces its writes as described in {{transport}}. It ignores CONTEXT_ERROR and
  CONTEXT_ADDRESS, as RFC 9297 requires for unknown capsules. It does not
  yet use them, nor resumption.

--- back

# Examples {#examples}

The exchanges in this appendix were recorded from the ShardX Proxy Client
on a test bed. They use documentation addresses
{{RFC5737}} and names under `.example` {{RFC2606}}. Header field names are
shown in their canonical case; the `Proxy-Authorization` field and the
`Date` field are omitted. Capsules are shown in
hexadecimal and then field by field. The Proxy-UDP-Idle-Timeout value is
that of the test bed.

## Opening a Resumable Tunnel with Host Names

~~~ http-message
GET /.well-known/masque/udp/%2A/%2A/ HTTP/1.1
Host: 198.51.100.2:18080
Connection: Upgrade
Upgrade: connect-udp
Capsule-Protocol: ?1
Connect-UDP-Bind: ?1
Connect-UDP-Bind-Hostnames: ?1
Connect-UDP-Bind-Resume: ?1

HTTP/1.1 101 Switching Protocols
Connection: Upgrade
Upgrade: connect-udp
Capsule-Protocol: ?1
Connect-UDP-Bind: ?1
Proxy-Public-Address: "198.51.100.2:51025"
Proxy-UDP-Idle-Timeout: 30
Connect-UDP-Bind-Hostnames: ?1
Connect-UDP-Bind-Resume: :Y0XtS1/ERXO6UF5EBghltA==:;grace=30
~~~

Over HTTP/3 the same request is an extended CONNECT {{RFC9220}}:

~~~
HEADERS
:method = CONNECT
:protocol = connect-udp
:scheme = https
:authority = proxy.example
:path = /.well-known/masque/udp/%2A/%2A/
capsule-protocol = ?1
connect-udp-bind = ?1
connect-udp-bind-hostnames = ?1
connect-udp-bind-resume = ?1
~~~

## A Host Name Registration with an Early Datagram

The client registers context 2 for `echo.example`, port 7777, and sends
the first datagram in the same write, without waiting:

~~~
11 11 02 ff 0c 65 63 68 6f 2e 65 78 61 6d 70 6c 65 1e 61
00 06 02 68 65 6c 6c 6f

11                       COMPRESSION_ASSIGN
11                       Length 17
02                       Context ID 2
ff                       IP Version 255 (HOSTNAME)
0c                       Name Length 12
65 63 ... 6c 65          "echo.example"
1e 61                    UDP Port 7777
00 06 02 68 65 6c 6c 6f  DATAGRAM, Length 6, Context ID 2, "hello"
~~~

The proxy resolves the name, reports the address, acknowledges the
context, sends the held datagram to the target, and relays the reply:

~~~
9a 3b 0e 02 08 02 04 cb 00 71 09 1e 61
12 01 02
00 06 02 68 65 6c 6c 6f

9a 3b 0e 02              CONTEXT_ADDRESS (0x1a3b0e02)
08                       Length 8
02                       Context ID 2
04                       IP Version 4
cb 00 71 09              203.0.113.9
1e 61                    UDP Port 7777
12 01 02                 COMPRESSION_ACK, Length 1, Context ID 2
00 06 02 68 65 6c 6c 6f  DATAGRAM, Length 6, Context ID 2, "hello"
~~~

## A Refused Registration

~~~
11 0f 04 ff 0a 6e 78 2e 65 78 61 6d 70 6c 65 00 35
    COMPRESSION_ASSIGN(4, HOSTNAME "nx.example", 53)

9a 3b 0e 01 02 04 03
    CONTEXT_ERROR (0x1a3b0e01), Length 2, Context ID 4,
    Error Code 0x03 (RESOLUTION_FAILED), empty Reason Phrase
13 01 04
    COMPRESSION_CLOSE, Length 1, Context ID 4
~~~

## Resuming a Tunnel

The client lost its connection with a reply from `echo.example` still on
its way. It opens a new connection within the grace period:

~~~ http-message
GET /.well-known/masque/udp/%2A/%2A/ HTTP/1.1
Host: 198.51.100.2:18080
Connection: Upgrade
Upgrade: connect-udp
Capsule-Protocol: ?1
Connect-UDP-Bind: ?1
Connect-UDP-Bind-Hostnames: ?1
Connect-UDP-Bind-Resume: :Y0XtS1/ERXO6UF5EBghltA==:

HTTP/1.1 101 Switching Protocols
Connection: Upgrade
Upgrade: connect-udp
Capsule-Protocol: ?1
Connect-UDP-Bind: ?1
Proxy-Public-Address: "198.51.100.2:51025"
Proxy-UDP-Idle-Timeout: 30
Connect-UDP-Bind-Hostnames: ?1
Connect-UDP-Bind-Resume: :1biu0XCJPz0ADHZZ2muNNw==:;grace=30;resumed
~~~

The public address is the same. The first capsule after the response is
the reply held while the client was away, on context 2, which needs no new
registration:

~~~
00 05 02 6c 61 74 65     DATAGRAM, Length 5, Context ID 2, "late"
~~~

The client did not know whether a registration had reached the proxy
before the loss, so it repeats it with the same Context ID and target. The
proxy acknowledges it again ({{resumption}}):

~~~
11 11 02 ff 0c 65 63 68 6f 2e 65 78 61 6d 70 6c 65 1e 61
    COMPRESSION_ASSIGN(2, HOSTNAME "echo.example", 7777)

9a 3b 0e 02 08 02 04 cb 00 71 09 1e 61
    CONTEXT_ADDRESS(2, 203.0.113.9:7777)
12 01 02
    COMPRESSION_ACK(2)
~~~

# Change Log
{:numbered="false"}

> **RFC Editor's Note:** Please remove this section prior to publication.

## Since draft-shkret-masque-bound-udp-ext-00
{:numbered="false"}

* Datagrams held before a registration completes: a mandatory per-tunnel
  limit on held payload (at least 65536 bytes), covering pending contexts
  and, over HTTP/3, datagrams with an unknown Context ID; a datagram beyond
  a limit is dropped on arrival, and held ones are never evicted.
  Registrations beyond the limit on concurrent resolutions are delayed or
  rejected with RATE_LIMITED.

## draft-shkret-masque-bound-udp-ext-00
{:numbered="false"}

* Initial version.

# Acknowledgments
{:numbered="false"}

The base protocol is the work of the authors of {{LISTEN}} and of
RFC 9298 and RFC 9297. This document only adds what operating proxies on
top of them has shown to be missing.

Thanks to Yunpeng Li, whose review led to the per-tunnel limit on held
datagrams.
