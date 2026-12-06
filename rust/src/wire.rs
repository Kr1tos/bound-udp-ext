//! Wire format: QUIC variable-length integers, capsules (RFC 9297), the capsules of bound UDP
//! proxying (draft-ietf-masque-connect-udp-listen) and of bound UDP with the extensions, and the structured
//! header fields both use.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

// Capsule types.
pub const DATAGRAM: u64 = 0x00;
pub const COMPRESSION_ASSIGN: u64 = 0x11;
pub const COMPRESSION_ACK: u64 = 0x12;
pub const COMPRESSION_CLOSE: u64 = 0x13;
/// Provisional values used until IANA assigns TBD1 and TBD2.
pub const CONTEXT_ERROR: u64 = 0x1a3b_0e01;
pub const CONTEXT_ADDRESS: u64 = 0x1a3b_0e02;

// IP Version values of COMPRESSION_ASSIGN.
pub const IPV_UNCOMPRESSED: u8 = 0;
pub const IPV_4: u8 = 4;
pub const IPV_6: u8 = 6;
pub const IPV_HOSTNAME: u8 = 255;
pub const IPV_HOSTNAME_V4: u8 = 254;
pub const IPV_HOSTNAME_V6: u8 = 253;

// Header fields.
pub const BIND: &str = "connect-udp-bind";
pub const HOSTNAMES: &str = "connect-udp-bind-hostnames";
pub const RESUME: &str = "connect-udp-bind-resume";
pub const PUBLIC_ADDRESS: &str = "proxy-public-address";
pub const IDLE_TIMEOUT: &str = "proxy-udp-idle-timeout";
pub const PATH: &str = "/.well-known/masque/udp/%2A/%2A/";

/// Context error codes ("bound UDP with the extensions Context Error Codes").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ErrorCode {
    NoError = 0x00,
    PolicyDenied = 0x01,
    InternalAddress = 0x02,
    ResolutionFailed = 0x03,
    UnsupportedFamily = 0x04,
    ContextLimit = 0x05,
    DuplicateTarget = 0x06,
    UnsupportedAddressType = 0x07,
    TargetUnreachable = 0x08,
    RateLimited = 0x09,
    InvalidName = 0x0a,
}

impl ErrorCode {
    pub fn from_u64(v: u64) -> Option<Self> {
        use ErrorCode::*;
        Some(match v {
            0x00 => NoError,
            0x01 => PolicyDenied,
            0x02 => InternalAddress,
            0x03 => ResolutionFailed,
            0x04 => UnsupportedFamily,
            0x05 => ContextLimit,
            0x06 => DuplicateTarget,
            0x07 => UnsupportedAddressType,
            0x08 => TargetUnreachable,
            0x09 => RateLimited,
            0x0a => InvalidName,
            _ => return None,
        })
    }
}

// ---- variable-length integers (RFC 9000, Section 16) ----

pub fn varint_len(v: u64) -> usize {
    match v {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    match varint_len(v) {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&(0x4000 | v as u16).to_be_bytes()),
        4 => out.extend_from_slice(&(0x8000_0000 | v as u32).to_be_bytes()),
        _ => out.extend_from_slice(&(0xc000_0000_0000_0000 | v).to_be_bytes()),
    }
}

/// The varint at the start of `buf`: (value, length), or `None` if `buf` is too short.
pub fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for b in &buf[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    Some((v, len))
}

// ---- capsules ----

/// Appends a capsule.
pub fn put_capsule(out: &mut Vec<u8>, kind: u64, body: &[u8]) {
    put_varint(out, kind);
    put_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

/// Splits the first complete capsule off `buf`: (type, body, bytes used), or `None` if incomplete.
pub fn take_capsule(buf: &[u8]) -> Option<(u64, &[u8], usize)> {
    let (kind, a) = get_varint(buf)?;
    let (len, b) = get_varint(&buf[a..])?;
    let start = a + b;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    (buf.len() >= end).then(|| (kind, &buf[start..end], end))
}

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => {
            out.push(IPV_4);
            out.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            out.push(IPV_6);
            out.extend_from_slice(&a.octets());
        }
    }
}

/// IP Version, address and port: the form shared by COMPRESSION_ASSIGN, uncompressed datagrams and
/// CONTEXT_ADDRESS.
pub fn put_addr(out: &mut Vec<u8>, addr: SocketAddr) {
    put_ip(out, addr.ip());
    out.extend_from_slice(&addr.port().to_be_bytes());
}

/// Parses IP Version, address and port: (address, bytes used).
pub fn get_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    match *buf.first()? {
        IPV_4 if buf.len() >= 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            Some((SocketAddr::new(ip.into(), u16::from_be_bytes([buf[5], buf[6]])), 7))
        }
        IPV_6 if buf.len() >= 19 => {
            let octets: [u8; 16] = buf[1..17].try_into().ok()?;
            let ip = Ipv6Addr::from(octets);
            Some((SocketAddr::new(ip.into(), u16::from_be_bytes([buf[17], buf[18]])), 19))
        }
        _ => None,
    }
}

/// Address families a host name registration may resolve to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Any,
    V4,
    V6,
}

/// What a COMPRESSION_ASSIGN registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Uncompressed,
    Addr(SocketAddr),
    Name {
        name: String,
        port: u16,
        family: Family,
    },
    /// An IP Version this implementation does not know: refused, not malformed.
    Unknown(u8),
    /// A host name registration whose name or port is not acceptable: refused with INVALID_NAME,
    /// not malformed (one bad name must not tear down the tunnel).
    InvalidName,
}

/// A parsed COMPRESSION_ASSIGN body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assign {
    pub id: u64,
    pub target: Target,
}

/// A host name as the draft allows it: letters, digits, hyphens and dots, 1..=253 bytes, not an
/// IP literal.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && name.parse::<IpAddr>().is_err()
}

impl Assign {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_varint(&mut b, self.id);
        match &self.target {
            Target::Uncompressed => b.push(IPV_UNCOMPRESSED),
            Target::Addr(a) => put_addr(&mut b, *a),
            Target::Name { name, port, family } => {
                b.push(match family {
                    Family::Any => IPV_HOSTNAME,
                    Family::V4 => IPV_HOSTNAME_V4,
                    Family::V6 => IPV_HOSTNAME_V6,
                });
                b.push(name.len() as u8);
                b.extend_from_slice(name.as_bytes());
                b.extend_from_slice(&port.to_be_bytes());
            }
            Target::Unknown(v) => b.push(*v),
            Target::InvalidName => b.extend_from_slice(&[IPV_HOSTNAME, 1, b'-', 0, 0]),
        }
        let mut out = Vec::new();
        put_capsule(&mut out, COMPRESSION_ASSIGN, &b);
        out
    }

    /// Parses a COMPRESSION_ASSIGN body; `Err` means malformed (the stream is aborted).
    /// `hostnames`: the host name extension is in effect, so 253..=255 are host names.
    pub fn decode(body: &[u8], hostnames: bool) -> Result<Self, &'static str> {
        let (id, c) = get_varint(body).ok_or("assign without context ID")?;
        let rest = &body[c..];
        let ver = *rest.first().ok_or("assign without IP version")?;
        let target = match ver {
            IPV_UNCOMPRESSED if rest.len() == 1 => Target::Uncompressed,
            IPV_UNCOMPRESSED => return Err("uncompressed assign with trailing bytes"),
            IPV_4 | IPV_6 => {
                let (a, used) = get_addr(rest).ok_or("assign with a bad address")?;
                if used != rest.len() {
                    return Err("assign with trailing bytes");
                }
                Target::Addr(a)
            }
            IPV_HOSTNAME | IPV_HOSTNAME_V4 | IPV_HOSTNAME_V6 if hostnames => {
                let len = usize::from(*rest.get(1).ok_or("host name without length")?);
                if len == 0 || rest.len() != 2 + len + 2 {
                    return Err("host name with a bad length");
                }
                let port = u16::from_be_bytes([rest[2 + len], rest[3 + len]]);
                let name = match std::str::from_utf8(&rest[2..2 + len]) {
                    Ok(n) if valid_name(n) && port != 0 => n.to_ascii_lowercase(),
                    _ => {
                        return Ok(Assign {
                            id,
                            target: Target::InvalidName,
                        });
                    }
                };
                let family = match ver {
                    IPV_HOSTNAME_V4 => Family::V4,
                    IPV_HOSTNAME_V6 => Family::V6,
                    _ => Family::Any,
                };
                Target::Name { name, port, family }
            }
            v => Target::Unknown(v),
        };
        Ok(Assign { id, target })
    }
}

/// A capsule with only a Context ID: COMPRESSION_ACK or COMPRESSION_CLOSE.
pub fn id_capsule(kind: u64, id: u64) -> Vec<u8> {
    let mut b = Vec::new();
    put_varint(&mut b, id);
    let mut out = Vec::new();
    put_capsule(&mut out, kind, &b);
    out
}

/// CONTEXT_ERROR with an empty Reason Phrase.
pub fn context_error(id: u64, code: ErrorCode) -> Vec<u8> {
    let mut b = Vec::new();
    put_varint(&mut b, id);
    put_varint(&mut b, code as u64);
    let mut out = Vec::new();
    put_capsule(&mut out, CONTEXT_ERROR, &b);
    out
}

pub fn context_address(id: u64, addr: SocketAddr) -> Vec<u8> {
    let mut b = Vec::new();
    put_varint(&mut b, id);
    put_addr(&mut b, addr);
    let mut out = Vec::new();
    put_capsule(&mut out, CONTEXT_ADDRESS, &b);
    out
}

/// DATAGRAM capsule: Context ID, the sender's address on the uncompressed context, payload.
pub fn datagram(id: u64, addr: Option<SocketAddr>, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(payload.len() + 24);
    put_varint(&mut b, id);
    if let Some(a) = addr {
        put_addr(&mut b, a);
    }
    b.extend_from_slice(payload);
    let mut out = Vec::with_capacity(b.len() + 8);
    put_capsule(&mut out, DATAGRAM, &b);
    out
}

// ---- structured fields (RFC 9651), the few shapes used here ----

/// The member of an Item field without its parameters, and the parameters as (key, value) text.
fn item_parts(value: &str) -> (&str, Vec<(&str, &str)>) {
    let mut parts = value.trim().split(';');
    let item = parts.next().unwrap_or("").trim();
    let params = parts
        .map(|p| {
            let p = p.trim();
            p.split_once('=').map_or((p, "?1"), |(k, v)| (k.trim(), v.trim()))
        })
        .collect();
    (item, params)
}

/// A Boolean Item that is true (`?1`), parameters ignored.
pub fn sf_true(value: &str) -> bool {
    item_parts(value).0 == "?1"
}

/// The value of `Connect-UDP-Bind-Resume`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resume {
    /// `?1` in a request: a resumable tunnel is wanted.
    Ask,
    /// A token, with `grace` and `resumed` when it comes from a response.
    Token {
        token: Vec<u8>,
        grace: Option<u64>,
        resumed: bool,
    },
}

impl Resume {
    pub fn parse(value: &str) -> Option<Self> {
        let (item, params) = item_parts(value);
        if item == "?1" {
            return Some(Resume::Ask);
        }
        let token = BASE64.decode(item.strip_prefix(':')?.strip_suffix(':')?).ok()?;
        let grace = params
            .iter()
            .find(|(k, _)| *k == "grace")
            .and_then(|(_, v)| v.parse().ok());
        let resumed = params.iter().any(|(k, v)| *k == "resumed" && *v == "?1");
        Some(Resume::Token { token, grace, resumed })
    }

    pub fn format(&self) -> String {
        match self {
            Resume::Ask => "?1".into(),
            Resume::Token { token, grace, resumed } => {
                let mut v = format!(":{}:", BASE64.encode(token));
                if let Some(g) = grace {
                    v += &format!(";grace={g}");
                }
                if *resumed {
                    v += ";resumed";
                }
                v
            }
        }
    }
}

/// `Proxy-Public-Address`: a List of Strings "ip:port" (IPv6 in brackets).
pub fn parse_public_addresses(value: &str) -> Vec<SocketAddr> {
    value
        .split(',')
        .filter_map(|m| m.trim().trim_matches('"').parse().ok())
        .collect()
}
