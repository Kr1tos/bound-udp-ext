//! Just enough HTTP/1.1 for the Upgrade handshake: read one message head, keep what follows it.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_HEAD: usize = 16 * 1024;

pub struct Head {
    /// Request: method and path. Response: empty method, status code as text in `path`.
    pub method: String,
    pub path: String,
    pub status: u16,
    /// Header fields, names in lower case, in order.
    pub fields: Vec<(String, String)>,
}

impl Head {
    /// The value of a field that occurs exactly once (a structured Item may not span lines).
    pub fn one(&self, name: &str) -> Option<&str> {
        let mut it = self.fields.iter().filter(|(n, _)| n == name);
        match (it.next(), it.next()) {
            (Some((_, v)), None) => Some(v.as_str()),
            _ => None,
        }
    }

    /// The field contains `token` in a comma-separated list (e.g. `Upgrade: connect-udp`).
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.fields
            .iter()
            .filter(|(n, _)| n == name)
            .any(|(_, v)| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
    }
}

/// Reads one request (`request = true`) or response head; returns it and the bytes read past it.
pub async fn read_head<R: AsyncRead + Unpin>(rd: &mut R, request: bool) -> io::Result<(Head, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = rd.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed in the message head",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let parsed = if request {
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(&buf) {
                Ok(httparse::Status::Complete(len)) => Some((
                    len,
                    req.method.unwrap_or("").to_string(),
                    req.path.unwrap_or("").to_string(),
                    0,
                    fields(req.headers),
                )),
                Ok(httparse::Status::Partial) => None,
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        } else {
            let mut resp = httparse::Response::new(&mut headers);
            match resp.parse(&buf) {
                Ok(httparse::Status::Complete(len)) => Some((
                    len,
                    String::new(),
                    String::new(),
                    resp.code.unwrap_or(0),
                    fields(resp.headers),
                )),
                Ok(httparse::Status::Partial) => None,
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        };
        if let Some((len, method, path, status, fields)) = parsed {
            let rest = buf.split_off(len);
            return Ok((
                Head {
                    method,
                    path,
                    status,
                    fields,
                },
                rest,
            ));
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "message head too large"));
        }
    }
}

fn fields(headers: &[httparse::Header<'_>]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|h| {
            (
                h.name.to_ascii_lowercase(),
                String::from_utf8_lossy(h.value).trim().to_string(),
            )
        })
        .collect()
}
