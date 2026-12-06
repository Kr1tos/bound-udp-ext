//! The byte examples of the draft (Appendix "Examples") as test vectors of the encoder and decoder.

use bound_udp_ext::{
    socks::{self, Dest, Reassembly},
    wire::{self, Assign, ErrorCode, Family, Resume, Target},
};
use std::time::Duration;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn host_name_registration_with_an_early_datagram() {
    let assign = Assign {
        id: 2,
        target: Target::Name {
            name: "echo.example".into(),
            port: 7777,
            family: Family::Any,
        },
    };
    let mut client = assign.encode();
    client.extend(wire::datagram(2, None, b"hello"));
    assert_eq!(
        client,
        hex("11 11 02 ff 0c 65 63 68 6f 2e 65 78 61 6d 70 6c 65 1e 61  00 06 02 68 65 6c 6c 6f")
    );

    let mut proxy = wire::context_address(2, "203.0.113.9:7777".parse().unwrap());
    proxy.extend(wire::id_capsule(wire::COMPRESSION_ACK, 2));
    proxy.extend(wire::datagram(2, None, b"hello"));
    assert_eq!(
        proxy,
        hex("9a 3b 0e 02 08 02 04 cb 00 71 09 1e 61  12 01 02  00 06 02 68 65 6c 6c 6f")
    );

    // And back.
    let (kind, body, used) = wire::take_capsule(&client).unwrap();
    assert_eq!((kind, used), (wire::COMPRESSION_ASSIGN, 19));
    assert_eq!(Assign::decode(body, true).unwrap(), assign);
    assert_eq!(
        Assign::decode(body, false).unwrap().target,
        Target::Unknown(255),
        "names not negotiated"
    );
}

#[test]
fn a_refused_registration() {
    let assign = Assign {
        id: 4,
        target: Target::Name {
            name: "nx.example".into(),
            port: 53,
            family: Family::Any,
        },
    };
    assert_eq!(
        assign.encode(),
        hex("11 0f 04 ff 0a 6e 78 2e 65 78 61 6d 70 6c 65 00 35")
    );
    let mut proxy = wire::context_error(4, ErrorCode::ResolutionFailed);
    proxy.extend(wire::id_capsule(wire::COMPRESSION_CLOSE, 4));
    assert_eq!(proxy, hex("9a 3b 0e 01 02 04 03  13 01 04"));
}

#[test]
fn resumption_fields() {
    let r = Resume::parse(":Y0XtS1/ERXO6UF5EBghltA==:;grace=30").unwrap();
    let Resume::Token { token, grace, resumed } = &r else {
        panic!()
    };
    assert_eq!((token.len(), *grace, *resumed), (16, Some(30), false));
    assert_eq!(r.format(), ":Y0XtS1/ERXO6UF5EBghltA==:;grace=30");
    let r = Resume::parse(":1biu0XCJPz0ADHZZ2muNNw==:;grace=30;resumed").unwrap();
    assert!(matches!(r, Resume::Token { resumed: true, .. }));
    assert_eq!(Resume::parse("?1"), Some(Resume::Ask));
    assert_eq!(Resume::parse("?0"), None);
}

#[test]
fn varints() {
    for (v, len) in [
        (0u64, 1),
        (63, 1),
        (64, 2),
        (16383, 2),
        (16384, 4),
        (0x1a3b_0e01, 4),
        (1 << 30, 8),
    ] {
        let mut b = Vec::new();
        wire::put_varint(&mut b, v);
        assert_eq!(b.len(), len);
        assert_eq!(wire::get_varint(&b), Some((v, len)));
    }
}

#[test]
fn malformed_and_invalid_registrations() {
    // Framing errors are malformed (the stream is aborted)...
    let bad = |b: &[u8]| Assign::decode(b, true).is_err();
    assert!(bad(&[]));
    assert!(bad(&[2, 0, 1]), "uncompressed with trailing bytes");
    assert!(bad(&[2, 4, 1, 2, 3]), "short address");
    assert!(bad(&[2, 0xff, 0, 0, 53]), "empty name");
    assert!(bad(&[2, 0xff, 5, b'a', 0, 53]), "name longer than the capsule");
    // ...an unacceptable name or port is only refused (INVALID_NAME).
    let invalid = |b: &[u8]| Assign::decode(b, true).unwrap().target == Target::InvalidName;
    assert!(invalid(&[2, 0xff, 3, b'a', b'.', b'.', 0, 53]), "empty label");
    assert!(
        invalid(&[2, 0xff, 7, b'1', b'.', b'2', b'.', b'3', b'.', b'4', 0, 53]),
        "an IP literal"
    );
    assert!(invalid(&[2, 0xff, 4, b'_', b's', b'r', b'v', 0, 53]), "underscore");
    assert!(invalid(&[2, 0xff, 1, b'a', 0, 0]), "port 0");
}

#[test]
fn socks5_reassembly() {
    let dest = Dest::Name("echo.example".into(), 7777);
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    let frags = socks::fragment(&dest, &data, 1000);
    assert_eq!(frags.len(), 3);
    let mut r = Reassembly::new(Duration::from_secs(5), 65_535);
    let mut out = None;
    for f in &frags {
        let (frag, d, payload) = socks::parse(f).unwrap();
        out = r.push(frag, d, payload);
    }
    assert_eq!(out, Some((dest.clone(), data.clone())));

    // A lower position than seen starts over (RFC 1928, Section 7); a gap never completes.
    let (f1, f2, f3) = (
        socks::parse(&frags[0]).unwrap(),
        socks::parse(&frags[1]).unwrap(),
        socks::parse(&frags[2]).unwrap(),
    );
    assert_eq!(r.push(f2.0, f2.1.clone(), f2.2), None);
    assert_eq!(r.push(f1.0, f1.1.clone(), f1.2), None, "1 after 2: queue abandoned");
    assert_eq!(r.push(f3.0, f3.1.clone(), f3.2), None, "2 is missing");
    // A standalone datagram passes at once and abandons a sequence in progress (FRAG 0 is lower).
    assert_eq!(r.push(f1.0, f1.1.clone(), f1.2), None);
    assert_eq!(r.push(0, dest.clone(), b"x"), Some((dest.clone(), b"x".to_vec())));
    assert_eq!(r.push(f2.0, f2.1.clone(), f2.2), None);
    assert_eq!(r.push(f3.0, f3.1.clone(), f3.2), None, "1 was abandoned");
}
