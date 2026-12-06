//! SOCKS5 UDP (RFC 1928, RFC 1929) for a gateway between SOCKS5 and bound UDP with the extensions:
//! the UDP request header, reassembly of fragmented datagrams (RFC 1928, Section 7), an upstream
//! association, and a gateway that accepts both SOCKS5 UDP ASSOCIATE and bound UDP with the extensions from
//! clients and forwards over SOCKS5 UDP to an upstream proxy (a chain of two proxies).

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};

use crate::{
    http::read_head,
    wire::{self, Assign, Target},
};

/// A SOCKS5 destination: an address or a name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Dest {
    Addr(SocketAddr),
    Name(String, u16),
}

/// UDP request header: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT(2), then DATA.
pub fn put_header(out: &mut Vec<u8>, frag: u8, dest: &Dest) {
    out.extend_from_slice(&[0, 0, frag]);
    put_dest(out, dest);
}

fn put_dest(out: &mut Vec<u8>, dest: &Dest) {
    match dest {
        Dest::Addr(SocketAddr::V4(a)) => {
            out.push(0x01);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Dest::Addr(SocketAddr::V6(a)) => {
            out.push(0x04);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        Dest::Name(n, p) => {
            out.push(0x03);
            out.push(n.len() as u8);
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
}

/// Parses a UDP request header: (FRAG, destination, data).
pub fn parse(buf: &[u8]) -> Option<(u8, Dest, &[u8])> {
    if buf.len() < 4 || buf[0] != 0 || buf[1] != 0 {
        return None;
    }
    let (dest, used) = parse_dest(&buf[3..])?;
    Some((buf[2], dest, &buf[3 + used..]))
}

fn parse_dest(b: &[u8]) -> Option<(Dest, usize)> {
    match *b.first()? {
        0x01 if b.len() >= 7 => {
            let ip = Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            Some((
                Dest::Addr(SocketAddr::new(ip.into(), u16::from_be_bytes([b[5], b[6]]))),
                7,
            ))
        }
        0x04 if b.len() >= 19 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[1..17]).ok()?);
            Some((
                Dest::Addr(SocketAddr::new(ip.into(), u16::from_be_bytes([b[17], b[18]]))),
                19,
            ))
        }
        0x03 => {
            let n = usize::from(*b.get(1)?);
            if n == 0 || b.len() < 2 + n + 2 {
                return None;
            }
            let name = std::str::from_utf8(&b[2..2 + n]).ok()?.to_ascii_lowercase();
            Some((Dest::Name(name, u16::from_be_bytes([b[2 + n], b[3 + n]])), 4 + n))
        }
        _ => None,
    }
}

/// Splits `data` into fragments of at most `max` bytes of data each (FRAG 1, 2, ...; the last one
/// has the high-order bit set). At most 127 fragments.
pub fn fragment(dest: &Dest, data: &[u8], max: usize) -> Vec<Vec<u8>> {
    let chunks: Vec<&[u8]> = data.chunks(max.max(1)).collect();
    assert!(chunks.len() <= 127, "too many fragments");
    chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut frag = (i + 1) as u8;
            if i + 1 == chunks.len() {
                frag |= 0x80;
            }
            let mut out = Vec::new();
            put_header(&mut out, frag, dest);
            out.extend_from_slice(c);
            out
        })
        .collect()
}

/// RFC 1928, Section 7: one reassembly queue and timer per association. The queue is abandoned
/// when the timer expires, or when a fragment arrives whose position is lower than the highest
/// processed in the sequence; standalone datagrams (FRAG 0) are passed on at once.
pub struct Reassembly {
    timeout: Duration,
    max_bytes: usize,
    dest: Option<Dest>,
    parts: Vec<(u8, Vec<u8>)>,
    highest: u8,
    bytes: usize,
    started: Option<Instant>,
}

impl Reassembly {
    /// `timeout` is at least 5 seconds per RFC 1928.
    pub fn new(timeout: Duration, max_bytes: usize) -> Self {
        Reassembly {
            timeout,
            max_bytes,
            dest: None,
            parts: Vec::new(),
            highest: 0,
            bytes: 0,
            started: None,
        }
    }

    fn reset(&mut self) {
        self.dest = None;
        self.parts.clear();
        self.highest = 0;
        self.bytes = 0;
        self.started = None;
    }

    /// Feeds one datagram; returns a complete datagram when there is one.
    pub fn push(&mut self, frag: u8, dest: Dest, data: &[u8]) -> Option<(Dest, Vec<u8>)> {
        if frag == 0 {
            // A standalone datagram: lower than any position, so a sequence in progress is abandoned.
            self.reset();
            return Some((dest, data.to_vec()));
        }
        let pos = frag & 0x7f;
        let last = frag & 0x80 != 0;
        if pos == 0 {
            return None;
        }
        if self.started.is_some_and(|t| t.elapsed() > self.timeout)
            || pos < self.highest
            || self.dest.as_ref().is_some_and(|d| *d != dest)
        {
            self.reset();
        }
        if self.bytes + data.len() > self.max_bytes || self.parts.iter().any(|(p, _)| *p == pos) {
            self.reset();
            return None;
        }
        self.started.get_or_insert_with(Instant::now);
        self.dest = Some(dest);
        self.highest = self.highest.max(pos);
        self.bytes += data.len();
        self.parts.push((pos, data.to_vec()));
        if !last {
            return None;
        }
        // The end of the sequence: complete only if positions 1..=pos are all here.
        let complete = self.parts.len() == usize::from(pos);
        let out = complete.then(|| {
            self.parts.sort_by_key(|(p, _)| *p);
            (
                self.dest.clone().unwrap(),
                self.parts.iter().flat_map(|(_, d)| d.iter().copied()).collect(),
            )
        });
        self.reset();
        out
    }
}

// ---- upstream association ----

/// A UDP association with an upstream SOCKS5 proxy.
pub struct Upstream {
    _control: TcpStream,
    pub socket: UdpSocket,
    relay: SocketAddr,
}

impl Upstream {
    /// Greeting, username/password (if any), UDP ASSOCIATE: four round trips including TCP.
    pub async fn open(proxy: SocketAddr, auth: Option<(String, String)>) -> io::Result<Upstream> {
        let mut c = TcpStream::connect(proxy).await?;
        c.set_nodelay(true)?;
        let method = if auth.is_some() { 0x02 } else { 0x00 };
        c.write_all(&[5, 1, method]).await?;
        let mut r = [0u8; 2];
        c.read_exact(&mut r).await?;
        if r != [5, method] {
            return Err(io::Error::other("upstream refused the method"));
        }
        if let Some((u, p)) = auth {
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u.as_bytes());
            m.push(p.len() as u8);
            m.extend_from_slice(p.as_bytes());
            c.write_all(&m).await?;
            c.read_exact(&mut r).await?;
            if r[1] != 0 {
                return Err(io::Error::other("upstream refused the credentials"));
            }
        }
        c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut h = [0u8; 4];
        c.read_exact(&mut h).await?;
        if h[1] != 0 {
            return Err(io::Error::other(format!("upstream refused UDP ASSOCIATE: {}", h[1])));
        }
        let len = match h[3] {
            0x01 => 6,
            0x04 => 18,
            _ => return Err(io::Error::other("unexpected BND.ADDR type")),
        };
        let mut a = vec![0u8; len];
        c.read_exact(&mut a).await?;
        let mut b = vec![h[3]];
        b.extend_from_slice(&a);
        let (Dest::Addr(mut relay), _) = parse_dest(&b).ok_or_else(|| io::Error::other("bad BND.ADDR"))? else {
            return Err(io::Error::other("bad BND.ADDR"));
        };
        if relay.ip().is_unspecified() {
            relay.set_ip(proxy.ip());
        }
        let socket = UdpSocket::bind(SocketAddr::new(
            if proxy.is_ipv6() {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            },
            0,
        ))
        .await?;
        Ok(Upstream {
            _control: c,
            socket,
            relay,
        })
    }

    pub async fn send(&self, dest: &Dest, data: &[u8]) -> io::Result<()> {
        let mut out = Vec::with_capacity(data.len() + 32);
        put_header(&mut out, 0, dest);
        out.extend_from_slice(data);
        self.socket.send_to(&out, self.relay).await.map(|_| ())
    }

    /// A reply: (source, data).
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let (n, _) = self.socket.recv_from(buf).await?;
            if let Some((0, Dest::Addr(src), data)) = parse(&buf[..n]) {
                return Ok((src, data.to_vec()));
            }
        }
    }
}

// ---- gateway ----

const COALESCE: Duration = Duration::from_millis(1);

#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub upstream: SocketAddr,
    pub upstream_auth: Option<(String, String)>,
    /// Reassembly timer for fragmented SOCKS5 datagrams from clients (at least 5 s).
    pub reassembly_timeout: Duration,
}

/// Accepts SOCKS5 (first byte 0x05) and bound UDP with the extensions over HTTP/1.1 on one port; every client
/// association or tunnel gets one upstream SOCKS5 association, opened while the client is answered.
pub async fn run_gateway(listener: TcpListener, cfg: GatewayConfig) -> io::Result<()> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, _) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            let mut first = [0u8; 1];
            if stream.peek(&mut first).await.is_err() {
                return;
            }
            let _ = if first[0] == 5 {
                socks_client(stream, cfg).await
            } else {
                bind_client(stream, cfg).await
            };
        });
    }
}

/// Opens the upstream association in the background; datagrams wait for it (bounded).
/// To the upstream: (destination, data). From it: (source, data).
type UpstreamPipe = (mpsc::Sender<(Dest, Vec<u8>)>, mpsc::Receiver<(SocketAddr, Vec<u8>)>);

fn upstream_task(cfg: Arc<GatewayConfig>) -> UpstreamPipe {
    let (to_up, mut from_client) = mpsc::channel::<(Dest, Vec<u8>)>(1024);
    let (to_client, from_up) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1024);
    tokio::spawn(async move {
        let Ok(up) = Upstream::open(cfg.upstream, cfg.upstream_auth.clone()).await else {
            return;
        };
        let mut buf = vec![0u8; 65_535];
        loop {
            tokio::select! {
                m = from_client.recv() => match m {
                    Some((dest, data)) => { let _ = up.send(&dest, &data).await; }
                    None => return,
                },
                r = up.recv(&mut buf) => match r {
                    Ok(reply) => if to_client.send(reply).await.is_err() { return },
                    Err(_) => return,
                },
            }
        }
    });
    (to_up, from_up)
}

/// SOCKS5 UDP ASSOCIATE from a client, forwarded upstream; fragmented datagrams are reassembled.
async fn socks_client(mut c: TcpStream, cfg: Arc<GatewayConfig>) -> io::Result<()> {
    let mut h = [0u8; 2];
    c.read_exact(&mut h).await?;
    let mut methods = vec![0u8; usize::from(h[1])];
    c.read_exact(&mut methods).await?;
    let method = if methods.contains(&0x02) { 0x02 } else { 0x00 };
    c.write_all(&[5, method]).await?;
    if method == 0x02 {
        // Username/password are accepted as given (a gateway would check them).
        let mut v = [0u8; 2];
        c.read_exact(&mut v).await?;
        let mut skip = vec![0u8; usize::from(v[1])];
        c.read_exact(&mut skip).await?;
        let mut pl = [0u8; 1];
        c.read_exact(&mut pl).await?;
        let mut skip = vec![0u8; usize::from(pl[0])];
        c.read_exact(&mut skip).await?;
        c.write_all(&[1, 0]).await?;
    }
    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    let skip = match req[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut n = [0u8; 1];
            c.read_exact(&mut n).await?;
            usize::from(n[0]) + 2
        }
        _ => return Ok(()),
    };
    let mut rest = vec![0u8; skip];
    c.read_exact(&mut rest).await?;
    if req[1] != 3 {
        c.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let (to_up, mut from_up) = upstream_task(cfg.clone());
    let local = c.local_addr()?;
    let udp = UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?;
    let mut reply = vec![5, 0, 0];
    put_dest(&mut reply, &Dest::Addr(udp.local_addr()?));
    c.write_all(&reply).await?;
    let mut client_addr: Option<SocketAddr> = None;
    let mut reasm = Reassembly::new(cfg.reassembly_timeout, 65_535);
    let mut buf = vec![0u8; 65_535];
    let mut ctl = [0u8; 1];
    loop {
        tokio::select! {
            r = c.read(&mut ctl) => if !matches!(r, Ok(n) if n > 0) { return Ok(()) },
            r = udp.recv_from(&mut buf) => {
                let (n, src) = r?;
                // The association belongs to the source of the first datagram.
                if *client_addr.get_or_insert(src) != src {
                    continue;
                }
                if let Some((frag, dest, data)) = parse(&buf[..n])
                    && let Some((dest, whole)) = reasm.push(frag, dest, data)
                {
                    let _ = to_up.try_send((dest, whole));
                }
            }
            Some((src, data)) = from_up.recv() => {
                if let Some(to) = client_addr {
                    let mut out = Vec::with_capacity(data.len() + 22);
                    put_header(&mut out, 0, &Dest::Addr(src));
                    out.extend_from_slice(&data);
                    let _ = udp.send_to(&out, to).await;
                }
            }
        }
    }
}

/// bound UDP with the extensions from a client, forwarded upstream. Host names pass to the upstream proxy as
/// SOCKS5 domain names, so the upstream (the exit) resolves them. Its replies carry addresses, so
/// the gateway binds a name context to the source of its first reply on the same port. It
/// acknowledges registrations at once and sends no CONTEXT_ADDRESS.
async fn bind_client(mut c: TcpStream, cfg: Arc<GatewayConfig>) -> io::Result<()> {
    let (head, mut rbuf) = read_head(&mut c, true).await?;
    if !head.one(wire::BIND).is_some_and(wire::sf_true) {
        return c
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
    }
    let hostnames = head.one(wire::HOSTNAMES).is_some_and(wire::sf_true);
    let (to_up, mut from_up) = upstream_task(cfg.clone());
    let mut h = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\nConnect-UDP-Bind: ?1\r\nProxy-Public-Address: \"{}\"\r\n",
        c.local_addr()?
    );
    if hostnames {
        h += "Connect-UDP-Bind-Hostnames: ?1\r\n";
    }
    h += "\r\n";
    c.write_all(h.as_bytes()).await?;
    let (mut rd, mut wr) = c.into_split();
    let mut ctx: HashMap<u64, Dest> = HashMap::new();
    let mut by_addr: HashMap<SocketAddr, u64> = HashMap::new();
    let mut waiting: HashMap<u16, VecDeque<u64>> = HashMap::new(); // name contexts by port, no reply yet
    let mut uncompressed: Option<u64> = None;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut last_write = Instant::now() - COALESCE;
    loop {
        let mut out = Vec::new();
        let mut used = 0;
        while let Some((kind, body, n)) = wire::take_capsule(&rbuf[used..]) {
            used += n;
            match kind {
                wire::COMPRESSION_ASSIGN => {
                    let Ok(a) = Assign::decode(body, hostnames) else {
                        return Ok(());
                    };
                    match a.target {
                        Target::Uncompressed => uncompressed = Some(a.id),
                        Target::Addr(addr) => {
                            by_addr.insert(addr, a.id);
                            ctx.insert(a.id, Dest::Addr(addr));
                        }
                        Target::Name { name, port, .. } => {
                            waiting.entry(port).or_default().push_back(a.id);
                            ctx.insert(a.id, Dest::Name(name, port));
                        }
                        Target::Unknown(_) | Target::InvalidName => {
                            out.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, a.id));
                            continue;
                        }
                    }
                    out.extend(wire::id_capsule(wire::COMPRESSION_ACK, a.id));
                }
                wire::DATAGRAM => {
                    let Some((id, c)) = wire::get_varint(body) else {
                        continue;
                    };
                    let rest = &body[c..];
                    if Some(id) == uncompressed {
                        if let Some((addr, u)) = wire::get_addr(rest) {
                            let _ = to_up.try_send((Dest::Addr(addr), rest[u..].to_vec()));
                        }
                    } else if let Some(d) = ctx.get(&id) {
                        let _ = to_up.try_send((d.clone(), rest.to_vec()));
                    }
                }
                _ => {}
            }
        }
        rbuf.drain(..used);
        if !out.is_empty() {
            wr.write_all(&out).await?;
        }
        tokio::select! {
            r = rd.read(&mut chunk) => match r {
                Ok(0) | Err(_) => return Ok(()),
                Ok(n) => rbuf.extend_from_slice(&chunk[..n]),
            },
            Some((src, data)) = from_up.recv() => {
                let mut out = Vec::new();
                let mut push = |src: SocketAddr, data: &[u8], out: &mut Vec<u8>| {
                    let id = match by_addr.get(&src) {
                        Some(id) => Some(*id),
                        None => waiting.get_mut(&src.port()).and_then(|q| q.pop_front()).inspect(|id| {
                            by_addr.insert(src, *id);
                        }),
                    };
                    match (id, uncompressed) {
                        (Some(id), _) => out.extend(wire::datagram(id, None, data)),
                        (None, Some(u)) => out.extend(wire::datagram(u, Some(src), data)),
                        _ => {}
                    }
                };
                push(src, &data, &mut out);
                // Coalesce: what has arrived, and within COALESCE of the previous write what arrives
                // until then (replies to a burst come microseconds apart).
                let due = last_write + COALESCE;
                loop {
                    while let Ok((src, data)) = from_up.try_recv() {
                        push(src, &data, &mut out);
                    }
                    if Instant::now() >= due {
                        break;
                    }
                    match tokio::time::timeout_at(due, from_up.recv()).await {
                        Ok(Some((src, data))) => push(src, &data, &mut out),
                        _ => break,
                    }
                }
                if !out.is_empty() {
                    wr.write_all(&out).await?;
                    last_write = Instant::now();
                }
            }
        }
    }
}

/// Is `ip` in the address family of `other`.
pub fn same_family(ip: IpAddr, other: IpAddr) -> bool {
    ip.is_ipv4() == other.is_ipv4()
}
