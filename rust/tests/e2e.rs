//! The reference client against the reference server, on loopback.

use std::{net::SocketAddr, time::Duration};

use bound_udp_ext::{
    bench::spawn_echo,
    client::{Event, Options, Tunnel},
    server::{self, Config},
    wire::{ErrorCode, Family, Resume, Target},
};
use tokio::net::{TcpListener, UdpSocket};

async fn proxy(cfg: Config) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(server::run(l, cfg));
    a
}

fn name(port: u16) -> Target {
    Target::Name {
        name: "localhost".into(),
        port,
        family: Family::V4,
    }
}

async fn events(t: &mut Tunnel, n: usize) -> Vec<Event> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(
            tokio::time::timeout(Duration::from_secs(5), t.rx.next())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    v
}

#[tokio::test]
async fn names_errors_and_families() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0, 0]).await.unwrap();
    let p = proxy(Config {
        allow_internal: true,
        deny: vec!["blocked.example".into()],
        ..Config::default()
    })
    .await;
    let mut t = Tunnel::open(
        p,
        &Options {
            hostnames: true,
            ..Options::default()
        },
    )
    .await
    .unwrap();
    assert!(t.opened.hostnames);
    assert_eq!(t.opened.idle_timeout, Some(60));
    assert_eq!(t.opened.public.len(), 1);

    // Registration and the early datagram in one write.
    let id = t.tx.assign(name(echo[0]));
    t.tx.send(id, b"early");
    t.tx.flush().await.unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", echo[0]).parse().unwrap();
    assert_eq!(
        events(&mut t, 3).await,
        vec![
            Event::Address { id, addr: target },
            Event::Ack(id),
            Event::Datagram {
                id,
                from: None,
                payload: b"early".to_vec()
            },
        ]
    );

    // Refusals, each with its reason.
    let cases = [
        (
            Target::Name {
                name: "blocked.example".into(),
                port: 53,
                family: Family::Any,
            },
            ErrorCode::PolicyDenied,
        ),
        (
            Target::Name {
                name: "nx.invalid".into(),
                port: 53,
                family: Family::Any,
            },
            ErrorCode::ResolutionFailed,
        ),
        (
            Target::Addr("[2001:db8::1]:53".parse().unwrap()),
            ErrorCode::UnsupportedFamily,
        ),
        (
            Target::Name {
                name: "localhost".into(),
                port: 53,
                family: Family::V6,
            },
            ErrorCode::UnsupportedFamily,
        ),
        (name(echo[0]), ErrorCode::DuplicateTarget),
        (Target::Unknown(7), ErrorCode::UnsupportedAddressType),
    ];
    for (target, code) in cases {
        let id = t.tx.assign(target.clone());
        t.tx.flush().await.unwrap();
        let mut ev = events(&mut t, 1).await;
        if code == ErrorCode::DuplicateTarget {
            // The address of the existing context comes first.
            assert_eq!(
                ev[0],
                Event::Address {
                    id,
                    addr: target_addr(echo[0])
                }
            );
            ev = events(&mut t, 1).await;
        }
        assert_eq!(ev, vec![Event::Close { id, error: Some(code) }], "{target:?}");
    }
}

fn target_addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

#[tokio::test]
async fn internal_targets_are_refused() {
    let p = proxy(Config::default()).await;
    let mut t = Tunnel::open(
        p,
        &Options {
            hostnames: true,
            ..Options::default()
        },
    )
    .await
    .unwrap();
    let id = t.tx.assign(Target::Addr("127.0.0.1:53".parse().unwrap()));
    let id2 = t.tx.assign(name(53));
    t.tx.flush().await.unwrap();
    let ev = events(&mut t, 2).await;
    assert!(ev.contains(&Event::Close {
        id,
        error: Some(ErrorCode::InternalAddress)
    }));
    assert!(ev.contains(&Event::Close {
        id: id2,
        error: Some(ErrorCode::InternalAddress)
    }));
}

#[tokio::test]
async fn unknown_senders_need_the_uncompressed_context() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0]).await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p = proxy(Config {
        allow_internal: true,
        ..Config::default()
    })
    .await;
    let mut t = Tunnel::open(p, &Options::default()).await.unwrap();
    let public = t.opened.public[0];
    let id =
        t.tx.assign(Target::Addr(format!("127.0.0.1:{}", echo[0]).parse().unwrap()));
    t.tx.flush().await.unwrap();
    assert_eq!(events(&mut t, 1).await, vec![Event::Ack(id)]);
    stranger.send_to(b"dropped", public).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await; // received and filtered before the context opens
    let u = t.tx.assign(Target::Uncompressed);
    t.tx.flush().await.unwrap();
    assert_eq!(
        events(&mut t, 1).await,
        vec![Event::Ack(u)],
        "the stranger's datagram was filtered"
    );
    stranger.send_to(b"heard", public).await.unwrap();
    let Event::Datagram { id: got, payload, .. } = events(&mut t, 1).await.remove(0) else {
        panic!()
    };
    let (from, data) = bound_udp_ext::client::uncompressed_payload(&payload).unwrap();
    assert_eq!((got, from, data), (u, stranger.local_addr().unwrap(), &b"heard"[..]));
}

#[tokio::test]
async fn resumption_keeps_address_and_contexts() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0]).await.unwrap();
    // A target that answers late: its reply arrives while the client is away.
    let late = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let late_addr = late.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        while let Ok((n, from)) = late.recv_from(&mut buf).await {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = late.send_to(&buf[..n], from).await;
        }
    });
    let p = proxy(Config {
        allow_internal: true,
        ..Config::default()
    })
    .await;
    let mut t = Tunnel::open(
        p,
        &Options {
            hostnames: true,
            resume: Some(Resume::Ask),
            ..Options::default()
        },
    )
    .await
    .unwrap();
    let token = t.opened.token().expect("a token");
    let public = t.opened.public.clone();
    let id = t.tx.assign(name(echo[0]));
    let slow = t.tx.assign(Target::Addr(late_addr));
    t.tx.send(slow, b"later");
    t.tx.flush().await.unwrap();
    events(&mut t, 3).await; // CONTEXT_ADDRESS, ACK, ACK
    drop(t);
    tokio::time::sleep(Duration::from_millis(400)).await; // the late reply arrives meanwhile

    let mut t = Tunnel::open(
        p,
        &Options {
            hostnames: true,
            resume: Some(token.clone()),
            ..Options::default()
        },
    )
    .await
    .unwrap();
    assert!(t.opened.resumed());
    assert_eq!(t.opened.public, public);
    assert_eq!(
        events(&mut t, 1).await,
        vec![Event::Datagram {
            id: slow,
            from: None,
            payload: b"later".to_vec()
        }],
        "held while away"
    );
    // The ACK may have been lost: a repeated registration is acknowledged again.
    t.tx.reassign(id, name(echo[0]));
    t.tx.send(id, b"back");
    t.tx.flush().await.unwrap();
    let ev = events(&mut t, 3).await;
    assert_eq!(ev[1], Event::Ack(id));
    assert_eq!(
        ev[2],
        Event::Datagram {
            id,
            from: None,
            payload: b"back".to_vec()
        }
    );
    drop(t);

    // A used token opens a new tunnel.
    let t = Tunnel::open(
        p,
        &Options {
            hostnames: true,
            resume: Some(token),
            ..Options::default()
        },
    )
    .await
    .unwrap();
    assert!(!t.opened.resumed());
    assert_ne!(t.opened.public, public);
}

#[tokio::test]
async fn authentication() {
    let p = proxy(Config {
        auth: Some(("u".into(), "p".into())),
        ..Config::default()
    })
    .await;
    assert!(Tunnel::open(p, &Options::default()).await.is_err());
    assert!(
        Tunnel::open(
            p,
            &Options {
                auth: Some(("u".into(), "x".into())),
                ..Options::default()
            }
        )
        .await
        .is_err()
    );
    assert!(
        Tunnel::open(
            p,
            &Options {
                auth: Some(("u".into(), "p".into())),
                ..Options::default()
            }
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn resumption_takes_over_a_live_connection() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0]).await.unwrap();
    let p = proxy(Config {
        allow_internal: true,
        ..Config::default()
    })
    .await;
    let opts = |resume| Options {
        hostnames: true,
        resume: Some(resume),
        ..Options::default()
    };
    let mut old = Tunnel::open(p, &opts(Resume::Ask)).await.unwrap();
    let id = old.tx.assign(name(echo[0]));
    old.tx.flush().await.unwrap();
    events(&mut old, 2).await;
    // The client changed networks: the proxy still sees the old connection as open.
    let mut new = Tunnel::open(p, &opts(old.opened.token().unwrap())).await.unwrap();
    assert!(new.opened.resumed());
    assert_eq!(new.opened.public, old.opened.public);
    new.tx.send(id, b"moved");
    new.tx.flush().await.unwrap();
    assert_eq!(
        events(&mut new, 1).await,
        vec![Event::Datagram {
            id,
            from: None,
            payload: b"moved".to_vec()
        }]
    );
    let gone = tokio::time::timeout(Duration::from_secs(5), old.rx.next())
        .await
        .unwrap();
    assert!(gone.is_err(), "the old connection is closed");
}

#[tokio::test]
async fn the_used_token_stays_valid_until_the_first_capsule() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0]).await.unwrap();
    let p = proxy(Config {
        allow_internal: true,
        ..Config::default()
    })
    .await;
    let opts = |resume| Options {
        hostnames: true,
        resume: Some(resume),
        ..Options::default()
    };
    let first = Tunnel::open(p, &opts(Resume::Ask)).await.unwrap();
    let (public, token) = (first.opened.public.clone(), first.opened.token().unwrap());
    drop(first);
    // The response carrying the next token is lost: the client never sees it.
    let lost = Tunnel::open(p, &opts(token.clone())).await.unwrap();
    assert!(lost.opened.resumed());
    drop(lost);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut again = Tunnel::open(p, &opts(token.clone())).await.unwrap();
    assert!(again.opened.resumed(), "the old token still works");
    assert_eq!(again.opened.public, public);
    // A capsule on this connection retires the old token.
    let id = again.tx.assign(name(echo[0]));
    again.tx.flush().await.unwrap();
    events(&mut again, 2).await;
    let other = Tunnel::open(p, &opts(token)).await.unwrap();
    assert!(!other.opened.resumed(), "retired after the first capsule");
    let _ = id;
}

#[tokio::test]
async fn repeats_after_resumption_follow_the_high_water_mark() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0, 0]).await.unwrap();
    let p = proxy(Config {
        allow_internal: true,
        ..Config::default()
    })
    .await;
    let opts = |resume| Options {
        hostnames: true,
        resume: Some(resume),
        ..Options::default()
    };
    let mut t = Tunnel::open(p, &opts(Resume::Ask)).await.unwrap();
    let a =
        t.tx.assign(Target::Addr(format!("127.0.0.1:{}", echo[0]).parse().unwrap()));
    let b =
        t.tx.assign(Target::Addr(format!("127.0.0.1:{}", echo[1]).parse().unwrap()));
    t.tx.close(a);
    t.tx.flush().await.unwrap();
    events(&mut t, 2).await;
    let token = t.opened.token().unwrap();
    drop(t);
    let mut t = Tunnel::open(p, &opts(token)).await.unwrap();
    t.tx.reassign(a, Target::Addr(format!("127.0.0.1:{}", echo[0]).parse().unwrap()));
    t.tx.reassign(b, Target::Addr(format!("127.0.0.1:{}", echo[1]).parse().unwrap()));
    t.tx.flush().await.unwrap();
    assert_eq!(
        events(&mut t, 2).await,
        vec![Event::Close { id: a, error: None }, Event::Ack(b)],
        "closed stays closed; open is acknowledged"
    );
}

#[tokio::test]
async fn bad_names_and_shared_addresses_do_not_break_the_tunnel() {
    let echo = spawn_echo("127.0.0.1".parse().unwrap(), [0]).await.unwrap();
    let p = proxy(Config {
        allow_internal: true,
        ..Config::default()
    })
    .await;
    let mut t = Tunnel::open(
        p,
        &Options {
            hostnames: true,
            ..Options::default()
        },
    )
    .await
    .unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", echo[0]).parse().unwrap();
    let bad = t.tx.assign(Target::Name {
        name: "_srv.example".into(),
        port: 53,
        family: Family::Any,
    });
    t.tx.flush().await.unwrap();
    assert_eq!(
        events(&mut t, 1).await,
        vec![Event::Close {
            id: bad,
            error: Some(ErrorCode::InvalidName)
        }]
    );
    let first = t.tx.assign(name(echo[0]));
    t.tx.flush().await.unwrap();
    events(&mut t, 2).await;
    // A second name for the same address (as with names on one CDN address): the address says which
    // context already reaches it.
    let second = t.tx.assign(Target::Name {
        name: "127.0.0.1.nip.invalid".into(),
        port: echo[0],
        family: Family::V4,
    });
    let _ = second;
    let again = t.tx.assign(name(echo[0]));
    t.tx.flush().await.unwrap();
    let ev = events(&mut t, 3).await; // the .invalid name fails to resolve; `again` is a duplicate
    assert!(ev.contains(&Event::Address {
        id: again,
        addr: target
    }));
    assert!(ev.contains(&Event::Close {
        id: again,
        error: Some(ErrorCode::DuplicateTarget)
    }));
    // The client may also not register the resolved address itself: refused, not malformed.
    let ip = t.tx.assign(Target::Addr(target));
    t.tx.send(first, b"still here");
    t.tx.flush().await.unwrap();
    let ev = events(&mut t, 2).await;
    assert!(ev.contains(&Event::Close {
        id: ip,
        error: Some(ErrorCode::DuplicateTarget)
    }));
    assert!(ev.contains(&Event::Datagram {
        id: first,
        from: None,
        payload: b"still here".to_vec()
    }));
}
