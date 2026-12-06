//! `bound-udp-ext`: reference server, client, echo target, gateway and benchmarks.
//!
//! ```text
//! bound-udp-ext server  --listen ADDR [--public IP] [--auth USER:PASS] [--idle S] [--grace S]
//!                          [--allow-internal] [--deny NAME|IP]... [--coalesce-us N]
//! bound-udp-ext echo    --listen IP --ports A-B
//! bound-udp-ext client  --proxy ADDR [--auth USER:PASS] --to NAME:PORT [--message TEXT]
//! bound-udp-ext gateway --listen ADDR --upstream ADDR [--upstream-auth USER:PASS]
//! bound-udp-ext bench   [--proxy ADDR --echo-host NAME --echo-ports A-B] [--auth USER:PASS]
//!                          [--n N] [--burst N] [--seconds S]
//! bound-udp-ext chain   --gateway ADDR --echo-host NAME --echo-ports A-B [--n N] [--burst N]
//!                          [--pps N] [--seconds S]
//! ```

use std::{collections::HashMap, net::SocketAddr, process::exit, time::Duration};

use bound_udp_ext::{
    bench,
    client::{Event, Options, Tunnel},
    server::{self, Config},
    socks::{self, GatewayConfig},
    wire::{Family, Target},
};
use tokio::net::TcpListener;

struct Args {
    flags: HashMap<String, Vec<String>>,
}

impl Args {
    fn parse(v: &[String]) -> Args {
        let mut flags: HashMap<String, Vec<String>> = HashMap::new();
        let mut i = 0;
        while i < v.len() {
            let k = v[i].trim_start_matches("--").to_string();
            if i + 1 < v.len() && !v[i + 1].starts_with("--") {
                flags.entry(k).or_default().push(v[i + 1].clone());
                i += 2;
            } else {
                flags.entry(k).or_default().push(String::new());
                i += 1;
            }
        }
        Args { flags }
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).and_then(|v| v.last()).map(String::as_str)
    }
    fn need(&self, k: &str) -> &str {
        self.get(k).unwrap_or_else(|| {
            eprintln!("--{k} is required");
            exit(2)
        })
    }
    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
    fn num(&self, k: &str, default: u64) -> u64 {
        self.get(k)
            .map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("--{k}: a number")))
    }
    fn addr(&self, k: &str) -> SocketAddr {
        self.need(k).parse().unwrap_or_else(|_| panic!("--{k}: host:port"))
    }
    fn creds(&self, k: &str) -> Option<(String, String)> {
        self.get(k).map(|v| {
            let (u, p) = v.split_once(':').expect("USER:PASS");
            (u.to_string(), p.to_string())
        })
    }
    fn ports(&self, k: &str) -> Vec<u16> {
        let v = self.need(k);
        let (a, b) = v.split_once('-').unwrap_or((v, v));
        (a.parse::<u16>().expect("port")..=b.parse::<u16>().expect("port")).collect()
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = argv.first() else {
        eprintln!("usage: bound-udp-ext server|echo|client|gateway|bench|chain [options]");
        exit(2)
    };
    let a = Args::parse(&argv[1..]);
    match cmd.as_str() {
        "server" => {
            let cfg = Config {
                public_ip: a.get("public").map(|v| v.parse().expect("--public: an IP")),
                auth: a.creds("auth"),
                idle: Duration::from_secs(a.num("idle", 60)),
                grace: Duration::from_secs(a.num("grace", 30)),
                allow_internal: a.has("allow-internal"),
                deny: a.flags.get("deny").cloned().unwrap_or_default(),
                coalesce: Duration::from_micros(a.num("coalesce-us", 1000)),
                ..Config::default()
            };
            let l = TcpListener::bind(a.addr("listen")).await?;
            eprintln!("bound UDP with the extensions proxy on {}", l.local_addr()?);
            server::run(l, cfg).await
        }
        "echo" => {
            let ports = bench::spawn_echo(a.need("listen").parse().expect("--listen: an IP"), a.ports("ports")).await?;
            eprintln!(
                "UDP echo on {} ports {}..={}",
                a.need("listen"),
                ports[0],
                ports[ports.len() - 1]
            );
            std::future::pending().await
        }
        "client" => {
            let (name, port) = a.need("to").rsplit_once(':').expect("--to NAME:PORT");
            let opts = Options {
                auth: a.creds("auth"),
                hostnames: true,
                resume: None,
            };
            let mut t = Tunnel::open(a.addr("proxy"), &opts).await?;
            println!(
                "tunnel open, public address {:?}, idle timeout {:?} s",
                t.opened.public, t.opened.idle_timeout
            );
            let id = t.tx.assign(Target::Name {
                name: name.into(),
                port: port.parse().expect("port"),
                family: Family::Any,
            });
            t.tx.send(id, a.get("message").unwrap_or("hello").as_bytes());
            t.tx.flush().await?;
            loop {
                match t.rx.next().await? {
                    Event::Datagram { payload, .. } => {
                        println!("reply: {}", String::from_utf8_lossy(&payload));
                        return Ok(());
                    }
                    Event::Close { error, .. } => {
                        println!("refused: {error:?}");
                        exit(1)
                    }
                    ev => println!("{ev:?}"),
                }
            }
        }
        "gateway" => {
            let cfg = GatewayConfig {
                upstream: a.addr("upstream"),
                upstream_auth: a.creds("upstream-auth"),
                reassembly_timeout: Duration::from_secs(5),
            };
            let l = TcpListener::bind(a.addr("listen")).await?;
            eprintln!(
                "gateway (SOCKS5 and bound UDP with the extensions) on {} to SOCKS5 {}",
                l.local_addr()?,
                cfg.upstream
            );
            socks::run_gateway(l, cfg).await
        }
        "bench" => {
            bench::local(bench::LocalArgs {
                proxy: a.get("proxy").map(|v| v.parse().expect("--proxy host:port")),
                auth: a.creds("auth"),
                echo_host: a.get("echo-host").unwrap_or("localhost").into(),
                echo_ports: if a.has("echo-ports") {
                    a.ports("echo-ports")
                } else {
                    vec![]
                },
                n: a.num("n", 200) as usize,
                burst: a.num("burst", 20) as usize,
                seconds: a.num("seconds", 3),
            })
            .await
        }
        "chain" => {
            bench::chain(bench::ChainArgs {
                gateway: a.addr("gateway"),
                echo_host: a.need("echo-host").into(),
                echo_ports: a.ports("echo-ports"),
                n: a.num("n", 20) as usize,
                burst: a.num("burst", 20) as usize,
                pps: a.num("pps", 0),
                seconds: a.num("seconds", 10),
            })
            .await
        }
        other => {
            eprintln!("unknown command {other}");
            exit(2)
        }
    }
}
