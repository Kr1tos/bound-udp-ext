//! Benchmarks.
//!
//! `local`: everything in one process on loopback (UDP echo targets, the proxy of [`crate::server`],
//! the client of [`crate::client`]): tunnel setup, first reply from a new named target, a burst of
//! new targets, throughput, resumption. Run it under emulated delay by pointing it at a proxy on
//! another host or namespace instead (`--proxy`).
//!
//! `chain`: the same new-target measurements through a gateway to an upstream SOCKS5 proxy
//! ([`crate::socks::run_gateway`]), once with SOCKS5 UDP from the client and once with
//! bound UDP with the extensions, plus datagrams at a fixed rate (for loss on the client-gateway path).

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Mutex,
    time::Instant,
};

use crate::{
    client::{Event, Options, Tunnel},
    server::{self, Config},
    socks::{Dest, Upstream},
    wire::{Family, Resume, Target},
};

/// UDP echo on `ip` for every port in `ports`; port 0 picks free ports. Returns the bound ports.
pub async fn spawn_echo(ip: IpAddr, ports: impl IntoIterator<Item = u16>) -> std::io::Result<Vec<u16>> {
    let mut bound = Vec::new();
    for p in ports {
        let s = UdpSocket::bind(SocketAddr::new(ip, p)).await?;
        bound.push(s.local_addr()?.port());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let _ = s.send_to(&buf[..n], from).await;
            }
        });
    }
    Ok(bound)
}

pub struct Stats(Vec<f64>);

impl Stats {
    fn of(mut v: Vec<f64>) -> Self {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        Stats(v)
    }
    fn pct(&self, q: f64) -> f64 {
        self.0[((self.0.len() as f64 * q) as usize).min(self.0.len() - 1)]
    }
}

impl std::fmt::Display for Stats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "p50 {:8.3} ms  p90 {:8.3} ms  (n={})",
            self.pct(0.5),
            self.pct(0.9),
            self.0.len()
        )
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

/// Waits for the first datagram, skipping ACKs and addresses.
async fn datagram(t: &mut Tunnel) -> std::io::Result<Vec<u8>> {
    loop {
        match t.rx.next().await? {
            Event::Datagram { payload, .. } => return Ok(payload),
            Event::Close { id, error } => {
                return Err(std::io::Error::other(format!("context {id} refused: {error:?}")));
            }
            _ => {}
        }
    }
}

pub struct LocalArgs {
    pub proxy: Option<SocketAddr>,
    pub auth: Option<(String, String)>,
    /// Name the echo targets are reached by, and their ports.
    pub echo_host: String,
    pub echo_ports: Vec<u16>,
    pub n: usize,
    pub burst: usize,
    pub seconds: u64,
}

/// Runs the local benchmarks; starts its own proxy and echo targets unless `proxy` is given.
pub async fn local(mut a: LocalArgs) -> std::io::Result<()> {
    let proxy = match a.proxy {
        Some(p) => p,
        None => {
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let addr = l.local_addr()?;
            let cfg = Config {
                allow_internal: true,
                ..Config::default()
            };
            tokio::spawn(server::run(l, cfg));
            a.echo_host = "localhost".into();
            a.echo_ports = spawn_echo(
                "127.0.0.1".parse().unwrap(),
                std::iter::repeat_n(0, a.n.max(a.burst) + 2),
            )
            .await?;
            addr
        }
    };
    let opts = Options {
        auth: a.auth.clone(),
        hostnames: true,
        resume: None,
    };
    let name = |i: usize| Target::Name {
        name: a.echo_host.clone(),
        port: a.echo_ports[i % a.echo_ports.len()],
        family: Family::Any,
    };
    println!(
        "proxy {proxy}, targets {}:{:?}..",
        a.echo_host,
        &a.echo_ports[..a.echo_ports.len().min(3)]
    );

    // 1. Tunnel setup: TCP connect to the 101 response.
    let mut v = Vec::new();
    for _ in 0..a.n {
        let t0 = Instant::now();
        let t = Tunnel::open(proxy, &opts).await?;
        v.push(ms(t0));
        drop(t);
    }
    println!("open tunnel                    {}", Stats::of(v));

    // 2. First reply from a new named target, on an open tunnel (registration + datagram at once).
    let mut t = Tunnel::open(proxy, &opts).await?;
    let mut v = Vec::new();
    for i in 0..a.n {
        let t0 = Instant::now();
        let id = t.tx.assign(name(i));
        t.tx.send(id, b"ping");
        t.tx.flush().await?;
        datagram(&mut t).await?;
        v.push(ms(t0));
        t.tx.close(id);
        // Apart, so that each is a lone new target (not a burst coalesced by the proxy).
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    t.tx.flush().await?;
    println!("new named target, first reply  {}", Stats::of(v));

    // 3. A burst of new targets from nothing.
    let mut v = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let mut t = Tunnel::open(proxy, &opts).await?;
        for i in 0..a.burst {
            let id = t.tx.assign(name(i));
            t.tx.send(id, b"ping");
        }
        t.tx.flush().await?;
        for _ in 0..a.burst {
            datagram(&mut t).await?;
        }
        v.push(ms(t0));
    }
    println!("burst of {:3} targets from cold {}", a.burst, Stats::of(v));

    // 4. Throughput: 1200-byte datagrams, a window of 256 in flight, for `seconds`.
    let t = Tunnel::open(proxy, &opts).await?;
    let Tunnel { mut rx, mut tx, .. } = t;
    let id = tx.assign(name(0));
    tx.flush().await?;
    let payload = vec![0x5a; 1200];
    for _ in 0..256 {
        tx.send(id, &payload);
    }
    tx.flush().await?;
    let start = Instant::now();
    let mut got = 0u64;
    while start.elapsed() < Duration::from_secs(a.seconds) {
        if let Event::Datagram { .. } = rx.next().await? {
            got += 1;
            tx.send(id, &payload);
            if tx.queued() > 32 * 1024 {
                tx.flush().await?;
            }
        }
        if tx.queued() > 0 && got % 16 == 0 {
            tx.flush().await?;
        }
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "throughput (1200 B, echo)      {:.0} datagrams/s, {:.0} Mbit/s each way",
        got as f64 / secs,
        got as f64 * 1200.0 * 8.0 / secs / 1e6
    );

    // 5. Resumption: lose the connection, come back with the token.
    let ropts = Options {
        resume: Some(Resume::Ask),
        ..opts.clone()
    };
    let mut v = Vec::new();
    let mut same = true;
    for i in 0..a.n.min(20) {
        let mut t = Tunnel::open(proxy, &ropts).await?;
        let id = t.tx.assign(name(i));
        t.tx.send(id, b"ping");
        t.tx.flush().await?;
        datagram(&mut t).await?;
        let (public, token) = (t.opened.public.clone(), t.opened.token());
        drop(t);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let t0 = Instant::now();
        let mut t = Tunnel::open(
            proxy,
            &Options {
                resume: token,
                ..opts.clone()
            },
        )
        .await?;
        t.tx.send(id, b"again");
        t.tx.flush().await?;
        datagram(&mut t).await?;
        v.push(ms(t0));
        same &= t.opened.resumed() && t.opened.public == public;
    }
    println!(
        "resume and first reply         {}  same address and context: {same}",
        Stats::of(v)
    );
    Ok(())
}

pub struct ChainArgs {
    pub gateway: SocketAddr,
    pub echo_host: String,
    pub echo_ports: Vec<u16>,
    pub n: usize,
    pub burst: usize,
    /// Datagrams per second for the rate test (0: skip).
    pub pps: u64,
    pub seconds: u64,
}

/// New-target measurements through a gateway: SOCKS5 UDP from the client versus bound UDP with the extensions.
pub async fn chain(a: ChainArgs) -> std::io::Result<()> {
    let gw = a.gateway;
    let opts = Options {
        hostnames: true,
        ..Options::default()
    };
    let mut port = 0usize;
    // A name never resolved before (no cache helps either protocol), on the next echo port.
    let run: u32 = rand::random();
    let mut next = || {
        port += 1;
        (
            format!("c{run:x}-{port}.{}", a.echo_host),
            a.echo_ports[port % a.echo_ports.len()],
        )
    };
    if a.pps > 0 {
        // The rate test alone: under loss, a lost reply would stall the latency measurements.
        let (h, p) = next();
        let r1 = rate_socks(gw, Dest::Name(h, p), a.pps, a.seconds).await?;
        let (h, p) = next();
        let r2 = rate_bind(
            gw,
            Target::Name {
                name: h,
                port: p,
                family: Family::Any,
            },
            a.pps,
            a.seconds,
        )
        .await?;
        println!(
            "{:38} | {:42} | {:42}",
            "via gateway to upstream SOCKS5", "client SOCKS5 UDP", "client bound UDP with the extensions"
        );
        println!(
            "{:38} | {:42} | {}",
            format!("{} datagrams/s for {} s", a.pps, a.seconds),
            r1,
            r2
        );
        return Ok(());
    }
    let mut buf = vec![0u8; 65_535];
    let (mut s_cold, mut b_cold, mut s_new, mut b_new, mut s_burst, mut b_burst) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    for _ in 0..a.n {
        let (h, p) = next();
        let t0 = Instant::now();
        let up = Upstream::open(gw, Some(("u".into(), "p".into()))).await?;
        up.send(&Dest::Name(h, p), b"ping").await?;
        up.recv(&mut buf).await?;
        s_cold.push(ms(t0));
        let (h, p) = next();
        let t0 = Instant::now();
        let mut t = Tunnel::open(gw, &opts).await?;
        let id = t.tx.assign(Target::Name {
            name: h,
            port: p,
            family: Family::Any,
        });
        t.tx.send(id, b"ping");
        t.tx.flush().await?;
        datagram(&mut t).await?;
        b_cold.push(ms(t0));
    }
    let up = Upstream::open(gw, Some(("u".into(), "p".into()))).await?;
    let mut t = Tunnel::open(gw, &opts).await?;
    let (h, p) = next();
    up.send(&Dest::Name(h.clone(), p), b"warm").await?;
    up.recv(&mut buf).await?;
    let id = t.tx.assign(Target::Name {
        name: h,
        port: p,
        family: Family::Any,
    });
    t.tx.send(id, b"warm");
    t.tx.flush().await?;
    datagram(&mut t).await?;
    for _ in 0..a.n {
        let (h, p) = next();
        let t0 = Instant::now();
        up.send(&Dest::Name(h, p), b"ping").await?;
        up.recv(&mut buf).await?;
        s_new.push(ms(t0));
        let (h, p) = next();
        let t0 = Instant::now();
        let id = t.tx.assign(Target::Name {
            name: h,
            port: p,
            family: Family::Any,
        });
        t.tx.send(id, b"ping");
        t.tx.flush().await?;
        datagram(&mut t).await?;
        b_new.push(ms(t0));
    }
    for _ in 0..5 {
        let tg: Vec<_> = (0..a.burst).map(|_| next()).collect();
        let t0 = Instant::now();
        let up = Upstream::open(gw, Some(("u".into(), "p".into()))).await?;
        for (h, p) in &tg {
            up.send(&Dest::Name(h.clone(), *p), b"ping").await?;
        }
        for _ in &tg {
            up.recv(&mut buf).await?;
        }
        s_burst.push(ms(t0));
        let tg: Vec<_> = (0..a.burst).map(|_| next()).collect();
        let t0 = Instant::now();
        let mut t = Tunnel::open(gw, &opts).await?;
        for (h, p) in tg {
            let id = t.tx.assign(Target::Name {
                name: h,
                port: p,
                family: Family::Any,
            });
            t.tx.send(id, b"ping");
        }
        t.tx.flush().await?;
        for _ in 0..a.burst {
            datagram(&mut t).await?;
        }
        b_burst.push(ms(t0));
    }
    println!(
        "{:38} | {:42} | {:42}",
        "via gateway to upstream SOCKS5", "client SOCKS5 UDP", "client bound UDP with the extensions"
    );
    println!(
        "{:38} | {:42} | {}",
        "A first reply, nothing open",
        Stats::of(s_cold).to_string(),
        Stats::of(b_cold)
    );
    println!(
        "{:38} | {:42} | {}",
        "B new target, open",
        Stats::of(s_new).to_string(),
        Stats::of(b_new)
    );
    println!(
        "{:38} | {:42} | {}",
        format!("C {} targets, nothing open", a.burst),
        Stats::of(s_burst).to_string(),
        Stats::of(b_burst)
    );

    if a.pps > 0 {
        let (h, p) = next();
        let r1 = rate_socks(gw, Dest::Name(h, p), a.pps, a.seconds).await?;
        let (h, p) = next();
        let r2 = rate_bind(
            gw,
            Target::Name {
                name: h,
                port: p,
                family: Family::Any,
            },
            a.pps,
            a.seconds,
        )
        .await?;
        println!(
            "{:38} | {:42} | {}",
            format!("{} datagrams/s for {} s", a.pps, a.seconds),
            r1,
            r2
        );
    }
    Ok(())
}

fn rate_report(n: u64, rtts: Vec<f64>) -> String {
    let got = rtts.len();
    let s = Stats::of(rtts);
    format!(
        "{:5.1}% p50 {:4.0} p99 {:4.0} max {:4.0} ms",
        100.0 * got as f64 / n as f64,
        s.pct(0.5),
        s.pct(0.99),
        s.pct(1.0)
    )
}

async fn rate_socks(gw: SocketAddr, dest: Dest, pps: u64, secs: u64) -> std::io::Result<String> {
    let up = Arc::new(Upstream::open(gw, Some(("u".into(), "p".into()))).await?);
    let sent = Arc::new(Mutex::new(std::collections::HashMap::<u32, Instant>::new()));
    let rtts = Arc::new(Mutex::new(Vec::new()));
    let reader = {
        let (up, sent, rtts) = (up.clone(), sent.clone(), rtts.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((_, d)) = up.recv(&mut buf).await {
                let k = u32::from_be_bytes(d[..4].try_into().unwrap());
                if let Some(t) = sent.lock().await.remove(&k) {
                    rtts.lock().await.push(ms(t));
                }
            }
        })
    };
    let n = pps * secs;
    let start = Instant::now();
    for k in 0..n as u32 {
        tokio::time::sleep_until(start + Duration::from_secs_f64(f64::from(k) / pps as f64)).await;
        let mut p = k.to_be_bytes().to_vec();
        p.resize(204, b'x');
        sent.lock().await.insert(k, Instant::now());
        up.send(&dest, &p).await?;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    reader.abort();
    let r = rtts.lock().await.clone();
    Ok(rate_report(n, r))
}

async fn rate_bind(gw: SocketAddr, target: Target, pps: u64, secs: u64) -> std::io::Result<String> {
    let mut t = Tunnel::open(
        gw,
        &Options {
            hostnames: true,
            ..Options::default()
        },
    )
    .await?;
    let id = t.tx.assign(target);
    t.tx.send(id, b"\xff\xff\xff\xffwarm");
    t.tx.flush().await?;
    datagram(&mut t).await?;
    let Tunnel { mut rx, mut tx, .. } = t;
    let sent = Arc::new(Mutex::new(std::collections::HashMap::<u32, Instant>::new()));
    let rtts = Arc::new(Mutex::new(Vec::new()));
    let reader = {
        let (sent, rtts) = (sent.clone(), rtts.clone());
        tokio::spawn(async move {
            while let Ok(ev) = rx.next().await {
                if let Event::Datagram { payload, .. } = ev {
                    let k = u32::from_be_bytes(payload[..4].try_into().unwrap());
                    if let Some(t) = sent.lock().await.remove(&k) {
                        rtts.lock().await.push(ms(t));
                    }
                }
            }
        })
    };
    let n = pps * secs;
    let start = Instant::now();
    for k in 0..n as u32 {
        tokio::time::sleep_until(start + Duration::from_secs_f64(f64::from(k) / pps as f64)).await;
        let mut p = k.to_be_bytes().to_vec();
        p.resize(204, b'x');
        sent.lock().await.insert(k, Instant::now());
        tx.send(id, &p);
        tx.flush().await?;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    reader.abort();
    let r = rtts.lock().await.clone();
    Ok(rate_report(n, r))
}
