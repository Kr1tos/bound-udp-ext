//! A minimal bound UDP with the extensions proxy over HTTP/1.1 (cleartext).
//!
//! Implements the base protocol of bound UDP proxying (uncompressed and compressed contexts, the
//! filtering of unknown senders) and every bound UDP with the extensions extension: host name registrations
//! with family hints, datagrams held while a name resolves, CONTEXT_ERROR, CONTEXT_ADDRESS,
//! Proxy-UDP-Idle-Timeout, resumption, and coalesced writes. Only `*`/`*` requests are served.

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};

use crate::{
    http::{Head, read_head},
    wire::{self, Assign, ErrorCode, Family, Resume, Target},
};

#[derive(Clone, Debug)]
pub struct Config {
    /// Address tunnel sockets bind to; `None`: the local address of the client connection.
    pub public_ip: Option<IpAddr>,
    /// Basic credentials required in `Proxy-Authorization`; `None`: no authentication.
    pub auth: Option<(String, String)>,
    pub idle: Duration,
    /// Resumption grace period; zero disables resumption.
    pub grace: Duration,
    /// Allow loopback and private targets (local tests and benchmarks).
    pub allow_internal: bool,
    /// Names and addresses refused with POLICY_DENIED.
    pub deny: Vec<String>,
    pub max_contexts: usize,
    /// Writes within this time of the previous one wait and gather (zero: write at once).
    pub coalesce: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            public_ip: None,
            auth: None,
            idle: Duration::from_secs(60),
            grace: Duration::from_secs(30),
            allow_internal: false,
            deny: Vec::new(),
            max_contexts: 1024,
            coalesce: Duration::from_millis(1),
        }
    }
}

/// Datagrams held per context while its name resolves, and per tunnel while it waits to resume.
const HELD_DATAGRAMS: usize = 8;
const HELD_BYTES: usize = 64 * 1024;
/// Payload held per tunnel across all contexts whose name is resolving; a datagram beyond it is
/// dropped on arrival, and held ones are never evicted.
const TUNNEL_HELD_BYTES: usize = 64 * 1024;
/// Names resolved at the same time per tunnel; registrations beyond it get RATE_LIMITED.
const MAX_RESOLVING: usize = 64;
const PARKED_DATAGRAMS: usize = 32;
const MAX_CAPSULE: usize = 65_535 + 64;
const WRITE_BATCH: usize = 16 * 1024;
/// Writes per coalescing window that go out at once. Four segments leave room in TCP's initial
/// congestion window (ten segments) for the rest of a burst, which is written together.
const BURST_WRITES: u32 = 4;

/// Accepts connections on `listener` and serves each until it ends.
pub async fn run(listener: TcpListener, cfg: Config) -> io::Result<()> {
    let shared = Arc::new(Shared {
        cfg,
        tokens: Mutex::new(HashMap::new()),
    });
    loop {
        let (stream, _) = listener.accept().await?;
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = handle(stream, shared).await;
        });
    }
}

struct Shared {
    cfg: Config,
    /// Valid resumption tokens of live tunnels, attached or waiting.
    tokens: Mutex<HashMap<Vec<u8>, Entry>>,
}

#[derive(Clone)]
struct Entry {
    principal: String,
    public: SocketAddr,
    hostnames: bool,
    tx: mpsc::Sender<Attach>,
}

/// A new connection for a tunnel: the stream, bytes read past its head, the new token and the
/// token it used (still valid until the first capsule arrives on the new stream).
struct Attach {
    stream: TcpStream,
    rest: Vec<u8>,
    token: Vec<u8>,
    used: Vec<u8>,
}

async fn handle(mut stream: TcpStream, shared: Arc<Shared>) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let (head, rest) = read_head(&mut stream, true).await?;
    let cfg = &shared.cfg;
    if head.method != "GET"
        || (head.path != wire::PATH && head.path != "/.well-known/masque/udp/*/*/")
        || !head.has_token("upgrade", "connect-udp")
        || !head.one("capsule-protocol").is_some_and(wire::sf_true)
        || !head.one(wire::BIND).is_some_and(wire::sf_true)
    {
        return reply(&mut stream, "400 Bad Request", "").await;
    }
    let Some(principal) = authenticate(&head, cfg) else {
        return reply(
            &mut stream,
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic\r\n",
        )
        .await;
    };
    let want_names = head.one(wire::HOSTNAMES).is_some_and(wire::sf_true);
    let resume = if cfg.grace.is_zero() {
        None
    } else {
        head.one(wire::RESUME).and_then(Resume::parse)
    };

    // Resumption of a live tunnel, waiting or still attached to an old connection (taken over).
    if let Some(Resume::Token { token, .. }) = &resume {
        let next: Vec<u8> = rand::random::<[u8; 16]>().to_vec();
        let entry = {
            let mut map = shared.tokens.lock().unwrap();
            match map.get(token) {
                Some(e) if e.principal == principal => {
                    let e = e.clone();
                    map.insert(next.clone(), e.clone());
                    Some(e)
                }
                _ => None,
            }
        };
        if let Some(e) = entry {
            let resume = Resume::Token {
                token: next.clone(),
                grace: Some(cfg.grace.as_secs()),
                resumed: true,
            };
            switching(&mut stream, e.public, e.hostnames, cfg.idle, Some(&resume)).await?;
            let attach = Attach {
                stream,
                rest,
                token: next.clone(),
                used: token.clone(),
            };
            if e.tx.send(attach).await.is_err() {
                shared.tokens.lock().unwrap().remove(&next); // the tunnel ended meanwhile
            }
            return Ok(());
        }
    }

    let local = stream.local_addr()?;
    let socket = UdpSocket::bind(SocketAddr::new(cfg.public_ip.unwrap_or(local.ip()), 0)).await?;
    let public = socket.local_addr()?;
    let resumable = resume.is_some();
    let mut token: Vec<u8> = rand::random::<[u8; 16]>().to_vec();
    let offer = resumable.then(|| Resume::Token {
        token: token.clone(),
        grace: Some(cfg.grace.as_secs()),
        resumed: false,
    });
    let (tx, mut rx) = mpsc::channel::<Attach>(4);
    if resumable {
        let e = Entry {
            principal: principal.clone(),
            public,
            hostnames: want_names,
            tx: tx.clone(),
        };
        shared.tokens.lock().unwrap().insert(token.clone(), e);
    }
    switching(&mut stream, public, want_names, cfg.idle, offer.as_ref()).await?;

    let mut st = State::default();
    let mut conn = (stream, rest);
    let mut retire: Option<Vec<u8>> = None;
    loop {
        let link = resumable.then_some(&mut rx);
        let end = serve(
            conn.0,
            conn.1,
            &socket,
            &mut st,
            cfg,
            want_names,
            link,
            retire.take(),
            &shared,
        )
        .await;
        let attach = match end {
            End::TakenOver(a) => Some(a),
            End::ClientGone if resumable => park(&socket, &mut rx, cfg.grace, &mut st.held).await,
            _ => None,
        };
        let Some(a) = attach else { break };
        conn = (a.stream, a.rest);
        token = a.token;
        retire = Some(a.used);
        st.resumed = true;
    }
    // The tunnel is over: none of its tokens is valid any more.
    let _ = token;
    shared.tokens.lock().unwrap().retain(|_, e| !e.tx.same_channel(&tx));
    Ok(())
}

fn authenticate(head: &Head, cfg: &Config) -> Option<String> {
    let Some((user, pass)) = &cfg.auth else {
        return Some(String::new());
    };
    let v = head.one("proxy-authorization")?;
    let (scheme, b64) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(BASE64.decode(b64.trim()).ok()?).ok()?;
    (decoded == format!("{user}:{pass}")).then(|| user.clone())
}

async fn reply(stream: &mut TcpStream, status: &str, extra: &str) -> io::Result<()> {
    stream
        .write_all(format!("HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
        .await
}

async fn switching(
    stream: &mut TcpStream,
    public: SocketAddr,
    hostnames: bool,
    idle: Duration,
    resume: Option<&Resume>,
) -> io::Result<()> {
    let mut h = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\
         Connect-UDP-Bind: ?1\r\nProxy-Public-Address: \"{public}\"\r\nProxy-UDP-Idle-Timeout: {}\r\n",
        idle.as_secs()
    );
    if hostnames {
        h += "Connect-UDP-Bind-Hostnames: ?1\r\n";
    }
    if let Some(r) = resume {
        h += &format!("Connect-UDP-Bind-Resume: {}\r\n", r.format());
    }
    h += "\r\n";
    stream.write_all(h.as_bytes()).await
}

/// Waits for a resumption, holding datagrams from targets meanwhile.
async fn park(
    socket: &UdpSocket,
    rx: &mut mpsc::Receiver<Attach>,
    grace: Duration,
    held: &mut Vec<(SocketAddr, Vec<u8>)>,
) -> Option<Attach> {
    let mut deadline = pin!(tokio::time::sleep(grace));
    let mut buf = vec![0u8; 65_535];
    let mut bytes: usize = held.iter().map(|(_, b)| b.len()).sum();
    loop {
        tokio::select! {
            r = rx.recv() => return r,
            () = &mut deadline => return None,
            r = socket.recv_from(&mut buf) => {
                if let Ok((n, src)) = r
                    && held.len() < PARKED_DATAGRAMS
                    && bytes + n <= HELD_BYTES
                {
                    bytes += n;
                    held.push((src, buf[..n].to_vec()));
                }
            }
        }
    }
}

enum Ctx {
    Uncompressed,
    Addr(SocketAddr),
    /// A host name being resolved, with the datagrams sent to it meanwhile.
    Resolving(Vec<Vec<u8>>, usize),
}

/// Tunnel state; it outlives a connection when the tunnel is resumed.
#[derive(Default)]
struct State {
    ctxs: HashMap<u64, Ctx>,
    by_addr: HashMap<SocketAddr, u64>,
    uncompressed: Option<u64>,
    verdicts: HashMap<SocketAddr, bool>,
    held: Vec<(SocketAddr, Vec<u8>)>,
    abandoned: Vec<u64>,
    resumed: bool,
    /// Host name contexts (their address was resolved by the proxy, not given by the client).
    named: HashSet<u64>,
    /// Payload held across all contexts whose name is resolving (at most [`TUNNEL_HELD_BYTES`]).
    held_pending: usize,
    /// Contexts whose name is resolving (at most [`MAX_RESOLVING`]).
    resolving: usize,
    /// Highest client Context ID registered: on a resumed tunnel, a registration of a lower ID that
    /// is not open repeats one already closed (client IDs increase on resumable tunnels).
    max_client_id: u64,
}

enum End {
    ClientGone,
    /// A resumption request took the tunnel over while its old connection was still open.
    TakenOver(Attach),
    Over,
}

type Resolved = (u64, io::Result<SocketAddr>);

/// One connection of a tunnel.
#[allow(clippy::too_many_arguments)]
async fn serve(
    stream: TcpStream,
    initial: Vec<u8>,
    socket: &UdpSocket,
    st: &mut State,
    cfg: &Config,
    hostnames: bool,
    mut link: Option<&mut mpsc::Receiver<Attach>>,
    mut retire: Option<Vec<u8>>,
    shared: &Shared,
) -> End {
    let (mut rd, mut wr) = stream.into_split();
    let v6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
    let (res_tx, mut res_rx) = mpsc::unbounded_channel::<Resolved>();
    let mut out: Vec<u8> = Vec::new();
    for id in st.abandoned.drain(..) {
        out.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, id));
    }
    for (src, payload) in std::mem::take(&mut st.held) {
        if let Some(c) = st.frame_for_client(src, &payload, cfg) {
            out.extend(c);
        }
    }
    let mut rbuf = initial;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut dbuf = vec![0u8; 65_535];
    let mut last_io = Instant::now();
    // Writes of the current coalescing window: the first BURST_WRITES go out at once, later ones
    // wait for the end of the window and go out together.
    let mut window = Instant::now() - cfg.coalesce;
    let mut writes_in_window = 0u32;
    let mut flush_at: Option<Instant> = None;
    let mut processed_initial = false;

    let end = loop {
        if !processed_initial {
            processed_initial = true;
        } else {
            let flush_sleep =
                tokio::time::sleep_until(flush_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600)));
            let idle_sleep = tokio::time::sleep_until(last_io + cfg.idle);
            tokio::select! {
                r = rd.read(&mut chunk) => match r {
                    Ok(0) | Err(_) => break End::ClientGone,
                    Ok(n) => { rbuf.extend_from_slice(&chunk[..n]); last_io = Instant::now(); }
                },
                r = socket.recv_from(&mut dbuf) => {
                    if let Ok((n, src)) = r && let Some(c) = st.frame_for_client(src, &dbuf[..n], cfg) {
                        out.extend(c);
                        last_io = Instant::now();
                    }
                }
                Some((id, res)) = res_rx.recv() => st.on_resolved(id, res, socket, &mut out, cfg).await,
                () = flush_sleep, if flush_at.is_some() => flush_at = None,
                () = idle_sleep => break End::Over,
                Some(a) = async { link.as_mut().unwrap().recv().await }, if link.is_some() => break End::TakenOver(a),
            }
        }
        // The first capsule on a resumed connection retires the token used to resume it: until then
        // the client may not have the new one (the response could have been lost).
        if retire.is_some() && wire::take_capsule(&rbuf).is_some() {
            shared.tokens.lock().unwrap().remove(&retire.take().unwrap());
        }
        // Complete capsules from the client.
        let mut used = 0;
        let mut malformed = false;
        while let Some((kind, body, n)) = wire::take_capsule(&rbuf[used..]) {
            if let Err(why) = st
                .on_capsule(kind, body, socket, &mut out, &res_tx, cfg, hostnames, v6)
                .await
            {
                eprintln!("malformed: {why}");
                malformed = true;
                break;
            }
            used += n;
        }
        if malformed || (rbuf.len() - used > MAX_CAPSULE) {
            break End::Over;
        }
        rbuf.drain(..used);
        // What else is ready now goes into the same write.
        while out.len() < WRITE_BATCH {
            if let Ok((id, res)) = res_rx.try_recv() {
                st.on_resolved(id, res, socket, &mut out, cfg).await;
                continue;
            }
            match socket.try_recv_from(&mut dbuf) {
                Ok((n, src)) => {
                    if let Some(c) = st.frame_for_client(src, &dbuf[..n], cfg) {
                        out.extend(c);
                    }
                }
                Err(_) => break,
            }
        }
        if out.is_empty() {
            continue;
        }
        let now = Instant::now();
        if now >= window + cfg.coalesce {
            window = now;
            writes_in_window = 0;
        }
        if out.len() < WRITE_BATCH && writes_in_window >= BURST_WRITES && flush_at.is_none_or(|t| now < t) {
            flush_at.get_or_insert(window + cfg.coalesce);
            continue;
        }
        flush_at = None;
        writes_in_window += 1;
        if wr.write_all(&out).await.is_err() {
            break End::ClientGone;
        }
        out.clear();
    };
    // Registrations still resolving are lost with this connection: closed if the tunnel resumes.
    let resolving: Vec<u64> = st
        .ctxs
        .iter()
        .filter(|(_, c)| matches!(c, Ctx::Resolving(..)))
        .map(|(id, _)| *id)
        .collect();
    for id in resolving {
        if let Some(Ctx::Resolving(_, bytes)) = st.ctxs.remove(&id) {
            st.release(bytes);
        }
        st.abandoned.push(id);
    }
    end
}

/// Loopback, private, link-local, unspecified, multicast and similar: not forwarded to.
pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || a.octets()[0] == 0
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_internal(IpAddr::V4(v4));
            }
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

impl State {
    fn denied(&self, what: &str, cfg: &Config) -> bool {
        cfg.deny.iter().any(|d| d.eq_ignore_ascii_case(what))
    }

    /// The verdict for a target address, cached.
    fn allowed(&mut self, addr: SocketAddr, cfg: &Config) -> Result<(), ErrorCode> {
        if !cfg.allow_internal && is_internal(addr.ip()) {
            return Err(ErrorCode::InternalAddress);
        }
        let denied = *self.verdicts.entry(addr).or_insert_with(|| {
            cfg.deny
                .iter()
                .any(|d| d.parse::<IpAddr>().is_ok_and(|ip| ip == addr.ip()))
        });
        if denied { Err(ErrorCode::PolicyDenied) } else { Ok(()) }
    }

    /// A datagram from a target, framed for the client, or `None` when it is not delivered.
    fn frame_for_client(&mut self, src: SocketAddr, payload: &[u8], cfg: &Config) -> Option<Vec<u8>> {
        if let Some(id) = self.by_addr.get(&src) {
            return Some(wire::datagram(*id, None, payload));
        }
        let id = self.uncompressed?;
        self.allowed(src, cfg).ok()?;
        Some(wire::datagram(id, Some(src), payload))
    }

    /// A resolving context ended (resolved, failed, closed or lost): its held payload is freed.
    fn release(&mut self, bytes: usize) {
        self.held_pending -= bytes;
        self.resolving -= 1;
    }

    fn refuse(out: &mut Vec<u8>, id: u64, code: ErrorCode) {
        out.extend(wire::context_error(id, code));
        out.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, id));
    }

    #[allow(clippy::too_many_arguments)]
    async fn on_capsule(
        &mut self,
        kind: u64,
        body: &[u8],
        socket: &UdpSocket,
        out: &mut Vec<u8>,
        res_tx: &mpsc::UnboundedSender<Resolved>,
        cfg: &Config,
        hostnames: bool,
        v6: bool,
    ) -> Result<(), &'static str> {
        match kind {
            wire::DATAGRAM => {
                let (id, c) = wire::get_varint(body).ok_or("datagram without context ID")?;
                let rest = &body[c..];
                match self.ctxs.get_mut(&id) {
                    Some(Ctx::Addr(a)) => {
                        let _ = socket.send_to(rest, *a).await;
                    }
                    Some(Ctx::Resolving(q, bytes)) => {
                        if q.len() < HELD_DATAGRAMS
                            && *bytes + rest.len() <= HELD_BYTES
                            && self.held_pending + rest.len() <= TUNNEL_HELD_BYTES
                        {
                            *bytes += rest.len();
                            self.held_pending += rest.len();
                            q.push(rest.to_vec());
                        }
                    }
                    Some(Ctx::Uncompressed) => {
                        if let Some((a, used)) = wire::get_addr(rest)
                            && self.allowed(a, cfg).is_ok()
                        {
                            let _ = socket.send_to(&rest[used..], a).await;
                        }
                    }
                    None => {} // unknown or closed: dropped
                }
            }
            wire::COMPRESSION_ASSIGN => self.on_assign(Assign::decode(body, hostnames)?, out, res_tx, cfg, v6)?,
            wire::COMPRESSION_CLOSE => {
                let (id, _) = wire::get_varint(body).ok_or("close without context ID")?;
                if id == 0 {
                    return Err("close of context 0");
                }
                self.named.remove(&id);
                match self.ctxs.remove(&id) {
                    Some(Ctx::Addr(a)) => {
                        self.by_addr.remove(&a);
                    }
                    Some(Ctx::Uncompressed) => self.uncompressed = None,
                    Some(Ctx::Resolving(_, bytes)) => self.release(bytes),
                    None => {}
                }
            }
            _ => {} // COMPRESSION_ACK (the proxy opens no contexts) and unknown types: ignored
        }
        Ok(())
    }

    fn on_assign(
        &mut self,
        a: Assign,
        out: &mut Vec<u8>,
        res_tx: &mpsc::UnboundedSender<Resolved>,
        cfg: &Config,
        v6: bool,
    ) -> Result<(), &'static str> {
        let id = a.id;
        if id == 0 || id % 2 == 1 {
            return Err("assign of a context ID the client may not allocate");
        }
        if self.resumed && id <= self.max_client_id && !self.ctxs.contains_key(&id) {
            // A repeat of a registration that was closed before (its CLOSE may have been lost).
            out.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, id));
            return Ok(());
        }
        self.max_client_id = self.max_client_id.max(id);
        if let Some(ctx) = self.ctxs.get(&id) {
            // After resumption, a repeated registration (its ACK may have been lost) is acknowledged again.
            if !self.resumed {
                return Err("assign of an open context ID");
            }
            match (ctx, &a.target) {
                (Ctx::Uncompressed, Target::Uncompressed) => {}
                (Ctx::Addr(have), Target::Addr(want)) if have == want => {}
                (Ctx::Addr(have), Target::Name { .. }) => out.extend(wire::context_address(id, *have)),
                (Ctx::Resolving(..), Target::Name { .. }) => return Ok(()),
                _ => return Err("repeated assign of another target"),
            }
            out.extend(wire::id_capsule(wire::COMPRESSION_ACK, id));
            return Ok(());
        }
        match a.target {
            Target::Uncompressed => {
                if self.uncompressed.is_some() {
                    return Err("second uncompressed context");
                }
                self.uncompressed = Some(id);
                self.ctxs.insert(id, Ctx::Uncompressed);
                out.extend(wire::id_capsule(wire::COMPRESSION_ACK, id));
            }
            Target::Addr(addr) => {
                if let Some(other) = self.by_addr.get(&addr) {
                    // The client could not know an address a name resolved to: refused, not malformed.
                    if self.named.contains(other) {
                        Self::refuse(out, id, ErrorCode::DuplicateTarget);
                        return Ok(());
                    }
                    return Err("assign of a target that has a context");
                }
                if addr.is_ipv6() != v6 {
                    Self::refuse(out, id, ErrorCode::UnsupportedFamily);
                } else if self.ctxs.len() >= cfg.max_contexts {
                    Self::refuse(out, id, ErrorCode::ContextLimit);
                } else if let Err(code) = self.allowed(addr, cfg) {
                    Self::refuse(out, id, code);
                } else {
                    self.ctxs.insert(id, Ctx::Addr(addr));
                    self.by_addr.insert(addr, id);
                    out.extend(wire::id_capsule(wire::COMPRESSION_ACK, id));
                }
            }
            Target::Name { name, port, family } => {
                if (family == Family::V4 && v6) || (family == Family::V6 && !v6) {
                    Self::refuse(out, id, ErrorCode::UnsupportedFamily);
                } else if self.ctxs.len() >= cfg.max_contexts {
                    Self::refuse(out, id, ErrorCode::ContextLimit);
                } else if self.denied(&name, cfg) {
                    Self::refuse(out, id, ErrorCode::PolicyDenied);
                } else if self.resolving >= MAX_RESOLVING {
                    Self::refuse(out, id, ErrorCode::RateLimited);
                } else {
                    self.ctxs.insert(id, Ctx::Resolving(Vec::new(), 0));
                    self.resolving += 1;
                    let tx = res_tx.clone();
                    tokio::spawn(async move {
                        let res = tokio::net::lookup_host((name.as_str(), port)).await.and_then(|mut it| {
                            it.find(|a| a.is_ipv6() == v6)
                                .ok_or_else(|| io::Error::other("no address in the tunnel's family"))
                        });
                        let _ = tx.send((id, res));
                    });
                }
            }
            Target::Unknown(_) => Self::refuse(out, id, ErrorCode::UnsupportedAddressType),
            Target::InvalidName => Self::refuse(out, id, ErrorCode::InvalidName),
        }
        Ok(())
    }

    async fn on_resolved(
        &mut self,
        id: u64,
        res: io::Result<SocketAddr>,
        socket: &UdpSocket,
        out: &mut Vec<u8>,
        cfg: &Config,
    ) {
        let Some(Ctx::Resolving(..)) = self.ctxs.get(&id) else {
            return;
        }; // closed meanwhile
        let Some(Ctx::Resolving(queue, bytes)) = self.ctxs.remove(&id) else {
            return;
        };
        self.release(bytes);
        let addr = match res {
            Ok(a) => a,
            Err(_) => return Self::refuse(out, id, ErrorCode::ResolutionFailed),
        };
        if self.by_addr.contains_key(&addr) {
            // The address tells the client which of its contexts already reaches this target.
            out.extend(wire::context_address(id, addr));
            return Self::refuse(out, id, ErrorCode::DuplicateTarget);
        }
        if let Err(code) = self.allowed(addr, cfg) {
            return Self::refuse(out, id, code);
        }
        self.ctxs.insert(id, Ctx::Addr(addr));
        self.by_addr.insert(addr, id);
        self.named.insert(id);
        out.extend(wire::context_address(id, addr));
        out.extend(wire::id_capsule(wire::COMPRESSION_ACK, id));
        for payload in queue {
            let _ = socket.send_to(&payload, addr).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(id: u64) -> Assign {
        Assign {
            id,
            target: Target::Name {
                name: "held.invalid".into(),
                port: 7,
                family: Family::Any,
            },
        }
    }

    /// The body of a DATAGRAM capsule (Context ID and payload).
    fn body(id: u64, payload: &[u8]) -> Vec<u8> {
        let c = wire::datagram(id, None, payload);
        let (_, a) = wire::get_varint(&c).unwrap();
        let (_, b) = wire::get_varint(&c[a..]).unwrap();
        c[a + b..].to_vec()
    }

    fn held(st: &State, id: u64) -> usize {
        match st.ctxs.get(&id) {
            Some(Ctx::Resolving(q, _)) => q.len(),
            _ => panic!("context {id} is not resolving"),
        }
    }

    #[tokio::test]
    async fn held_datagrams_are_capped_per_tunnel() {
        let cfg = Config::default();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Resolutions are never delivered: every context stays pending.
        let (res_tx, _res_rx) = mpsc::unbounded_channel();
        let mut st = State::default();
        let mut out = Vec::new();
        let ids: Vec<u64> = (1..=8).map(|i| i * 2).collect();
        for &id in &ids {
            st.on_assign(name(id), &mut out, &res_tx, &cfg, false).unwrap();
        }
        let payload = [0u8; 4000];
        for &id in &ids {
            for _ in 0..4 {
                st.on_capsule(
                    wire::DATAGRAM,
                    &body(id, &payload),
                    &socket,
                    &mut out,
                    &res_tx,
                    &cfg,
                    true,
                    false,
                )
                .await
                .unwrap();
            }
        }
        // 16 datagrams (64 000 bytes) fit the tunnel; the 17th would exceed 65 536 and every later
        // one is dropped on arrival, although each context is far below its own limit.
        let counts: Vec<usize> = ids.iter().map(|&id| held(&st, id)).collect();
        assert_eq!(counts, [4, 4, 4, 4, 0, 0, 0, 0]);
        assert_eq!(st.held_pending, 16 * 4000);
        assert!(out.is_empty(), "nothing refused or acknowledged yet");

        // Closing a pending context frees its space for others; held datagrams are not evicted.
        st.on_capsule(
            wire::COMPRESSION_CLOSE,
            &[2],
            &socket,
            &mut out,
            &res_tx,
            &cfg,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(st.held_pending, 12 * 4000);
        assert_eq!(st.resolving, 7);
        st.on_capsule(
            wire::DATAGRAM,
            &body(10, &payload),
            &socket,
            &mut out,
            &res_tx,
            &cfg,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(held(&st, 10), 1);
        assert_eq!(held(&st, 4), 4);

        // A failed resolution releases its datagrams too.
        st.on_resolved(4, Err(io::Error::other("no such name")), &socket, &mut out, &cfg)
            .await;
        assert_eq!(st.held_pending, 9 * 4000);
        assert_eq!(st.resolving, 6);
    }

    #[tokio::test]
    async fn resolutions_beyond_the_limit_are_rate_limited() {
        let cfg = Config::default();
        let (res_tx, _res_rx) = mpsc::unbounded_channel();
        let mut st = State::default();
        let mut out = Vec::new();
        for i in 1..=MAX_RESOLVING as u64 {
            st.on_assign(name(i * 2), &mut out, &res_tx, &cfg, false).unwrap();
        }
        assert!(out.is_empty());
        let id = (MAX_RESOLVING as u64 + 1) * 2;
        st.on_assign(name(id), &mut out, &res_tx, &cfg, false).unwrap();
        let mut want = wire::context_error(id, ErrorCode::RateLimited);
        want.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, id));
        assert_eq!(out, want);
        assert_eq!(st.resolving, MAX_RESOLVING);
    }
}
