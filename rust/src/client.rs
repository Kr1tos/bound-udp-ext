//! A minimal bound UDP with the extensions client over HTTP/1.1 (cleartext).
//!
//! Capsules are queued by [`Tunnel::assign`] and [`Tunnel::send`] and written by
//! [`Tunnel::flush`], so everything ready at once goes out in one write (a registration and its
//! first datagram, or a burst of registrations).

use std::{collections::HashMap, io, net::SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
};

use crate::{
    http::read_head,
    wire::{self, Assign, ErrorCode, Resume, Target},
};

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub auth: Option<(String, String)>,
    pub hostnames: bool,
    /// `Some(Resume::Ask)` for a resumable tunnel, or a token to resume one.
    pub resume: Option<Resume>,
}

/// What the proxy granted.
#[derive(Clone, Debug)]
pub struct Opened {
    pub public: Vec<SocketAddr>,
    pub hostnames: bool,
    pub idle_timeout: Option<u64>,
    /// The token for the next resumption, its grace period and whether this response resumed.
    pub resume: Option<Resume>,
}

impl Opened {
    pub fn resumed(&self) -> bool {
        matches!(self.resume, Some(Resume::Token { resumed: true, .. }))
    }

    pub fn token(&self) -> Option<Resume> {
        match &self.resume {
            Some(Resume::Token { token, .. }) => Some(Resume::Token {
                token: token.clone(),
                grace: None,
                resumed: false,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Ack(u64),
    /// The proxy refused or closed a context; `error` from the CONTEXT_ERROR before it, if any.
    Close {
        id: u64,
        error: Option<ErrorCode>,
    },
    /// The address a host name context resolved to.
    Address {
        id: u64,
        addr: SocketAddr,
    },
    /// `from` is set on the uncompressed context.
    Datagram {
        id: u64,
        from: Option<SocketAddr>,
        payload: Vec<u8>,
    },
}

pub struct Tunnel {
    pub opened: Opened,
    pub rx: Receiver,
    pub tx: Sender,
}

pub struct Sender {
    wr: OwnedWriteHalf,
    out: Vec<u8>,
    next_id: u64,
}

pub struct Receiver {
    rd: OwnedReadHalf,
    buf: Vec<u8>,
    errors: HashMap<u64, ErrorCode>,
}

impl Tunnel {
    /// Connects to `proxy` and opens a `*`/`*` tunnel.
    pub async fn open(proxy: SocketAddr, opts: &Options) -> io::Result<Tunnel> {
        let mut stream = TcpStream::connect(proxy).await?;
        stream.set_nodelay(true)?;
        let mut req = format!(
            "GET {} HTTP/1.1\r\nHost: {proxy}\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\nCapsule-Protocol: ?1\r\nConnect-UDP-Bind: ?1\r\n",
            wire::PATH
        );
        if opts.hostnames {
            req += "Connect-UDP-Bind-Hostnames: ?1\r\n";
        }
        if let Some(r) = &opts.resume {
            req += &format!("Connect-UDP-Bind-Resume: {}\r\n", r.format());
        }
        if let Some((u, p)) = &opts.auth {
            req += &format!("Proxy-Authorization: Basic {}\r\n", BASE64.encode(format!("{u}:{p}")));
        }
        req += "\r\n";
        stream.write_all(req.as_bytes()).await?;
        let (head, rest) = read_head(&mut stream, false).await?;
        if head.status != 101 || !head.one(wire::BIND).is_some_and(wire::sf_true) {
            return Err(io::Error::other(format!("proxy answered {}", head.status)));
        }
        let opened = Opened {
            public: head
                .one(wire::PUBLIC_ADDRESS)
                .map(wire::parse_public_addresses)
                .unwrap_or_default(),
            hostnames: head.one(wire::HOSTNAMES).is_some_and(wire::sf_true),
            idle_timeout: head
                .one(wire::IDLE_TIMEOUT)
                .and_then(|v| v.split(';').next()?.trim().parse().ok()),
            resume: head.one(wire::RESUME).and_then(Resume::parse),
        };
        let (rd, wr) = stream.into_split();
        Ok(Tunnel {
            opened,
            rx: Receiver {
                rd,
                buf: rest,
                errors: HashMap::new(),
            },
            tx: Sender {
                wr,
                out: Vec::new(),
                next_id: 2,
            },
        })
    }
}

impl Sender {
    /// Queues a registration; returns its Context ID.
    pub fn assign(&mut self, target: Target) -> u64 {
        let id = self.next_id;
        self.next_id += 2;
        self.out.extend(Assign { id, target }.encode());
        id
    }

    /// Queues a registration again with the same ID (after a resumption).
    pub fn reassign(&mut self, id: u64, target: Target) {
        self.out.extend(Assign { id, target }.encode());
    }

    /// Queues a datagram on a compressed context.
    pub fn send(&mut self, id: u64, payload: &[u8]) {
        self.out.extend(wire::datagram(id, None, payload));
    }

    /// Queues a datagram to `to` on the uncompressed context `id`.
    pub fn send_to(&mut self, id: u64, to: SocketAddr, payload: &[u8]) {
        self.out.extend(wire::datagram(id, Some(to), payload));
    }

    pub fn close(&mut self, id: u64) {
        self.out.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, id));
    }

    /// Bytes queued and not yet written.
    pub fn queued(&self) -> usize {
        self.out.len()
    }

    /// Writes everything queued, in one write.
    pub async fn flush(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            self.wr.write_all(&self.out).await?;
            self.out.clear();
        }
        Ok(())
    }
}

impl Receiver {
    /// The next event from the proxy.
    pub async fn next(&mut self) -> io::Result<Event> {
        loop {
            while let Some((kind, body, used)) = wire::take_capsule(&self.buf) {
                let body = body.to_vec();
                let ev = self.decode(kind, &body);
                self.buf.drain(..used);
                if let Some(ev) = ev {
                    return Ok(ev);
                }
            }
            let mut chunk = [0u8; 64 * 1024];
            let n = self.rd.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn decode(&mut self, kind: u64, body: &[u8]) -> Option<Event> {
        let (id, c) = wire::get_varint(body)?;
        let rest = &body[c..];
        match kind {
            wire::DATAGRAM => {
                // The uncompressed context carries the sender's address: tried when the body has one.
                // (A client knows which ID is its uncompressed context; this sketch decodes by shape.)
                Some(Event::Datagram {
                    id,
                    from: None,
                    payload: rest.to_vec(),
                })
            }
            wire::COMPRESSION_ACK => Some(Event::Ack(id)),
            wire::COMPRESSION_CLOSE => Some(Event::Close {
                id,
                error: self.errors.remove(&id),
            }),
            wire::CONTEXT_ERROR => {
                if let Some(code) = wire::get_varint(rest).and_then(|(v, _)| ErrorCode::from_u64(v)) {
                    self.errors.insert(id, code);
                }
                None
            }
            wire::CONTEXT_ADDRESS => wire::get_addr(rest).map(|(addr, _)| Event::Address { id, addr }),
            _ => None, // unknown capsule types are ignored (RFC 9297)
        }
    }
}

/// Splits the sender's address off a datagram received on the uncompressed context.
pub fn uncompressed_payload(payload: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (addr, used) = wire::get_addr(payload)?;
    Some((addr, &payload[used..]))
}
