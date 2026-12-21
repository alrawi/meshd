//! UDP packet headers and DATA plaintext messages.
//!
//! Decoders are total: any byte string yields `Ok` or `Err`, never a panic.

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::cert::validate_name;
use crate::codec::Reader;
use crate::error::{Error, Result};
use crate::pad::PadData;

pub const PKT_HS1: u8 = 0x01;
pub const PKT_HS2: u8 = 0x02;
pub const PKT_HS3: u8 = 0x03;
pub const PKT_DATA: u8 = 0x04;
pub const PKT_ENROLL_REQUEST: u8 = 0x10;
pub const PKT_ENROLL_PENDING: u8 = 0x11;
pub const PKT_ENROLL_ISSUED: u8 = 0x12;
pub const PKT_ENROLL_TAKEN: u8 = 0x13;

pub const MSG_PING: u8 = 0;
pub const MSG_IP: u8 = 1;
pub const MSG_PONG: u8 = 2;
pub const MSG_REGISTER: u8 = 10;
pub const MSG_PEER: u8 = 11;
pub const MSG_RELAY: u8 = 12;
pub const MSG_CRL: u8 = 13;
pub const MSG_PAD_DATA: u8 = 14;

/// Bytes before the ciphertext in a DATA packet: type, receiver index,
/// counter.
pub const DATA_HEADER_LEN: usize = 13;
/// Bytes of a RELAY message before the inner packet: type, mesh IP, padding
/// length.
pub const RELAY_HEADER_LEN: usize = 1 + 4 + 2;

/// Poly1305 tag length; a DATA ciphertext can never be shorter.
pub const AEAD_TAG_LEN: usize = 16;
/// Most endpoints carried in one REGISTER or PEER message. Longer lists are
/// rejected both when encoding and when decoding.
pub const MAX_ENDPOINTS: usize = 32;

/// A UDP packet as it appears on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Hs1 {
        init_idx: u32,
        msg: Vec<u8>,
    },
    Hs2 {
        resp_idx: u32,
        init_idx: u32,
        msg: Vec<u8>,
    },
    Hs3 {
        resp_idx: u32,
        msg: Vec<u8>,
    },
    Data {
        receiver_idx: u32,
        counter: u64,
        ciphertext: Vec<u8>,
    },
    EnrollRequest {
        pubkey: [u8; 32],
        name: String,
    },
    EnrollPending,
    EnrollIssued {
        cert: Vec<u8>,
    },
    EnrollTaken,
}

fn nonempty(b: &[u8]) -> Result<Vec<u8>> {
    if b.is_empty() {
        Err(Error::invalid("empty payload"))
    } else {
        Ok(b.to_vec())
    }
}

impl Packet {
    /// Encode for the wire. Fails (instead of truncating) if the enrollment
    /// name does not fit its one-byte length.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        match self {
            Packet::Hs1 { init_idx, msg } => {
                b.push(PKT_HS1);
                b.extend_from_slice(&init_idx.to_be_bytes());
                b.extend_from_slice(msg);
            }
            Packet::Hs2 {
                resp_idx,
                init_idx,
                msg,
            } => {
                b.push(PKT_HS2);
                b.extend_from_slice(&resp_idx.to_be_bytes());
                b.extend_from_slice(&init_idx.to_be_bytes());
                b.extend_from_slice(msg);
            }
            Packet::Hs3 { resp_idx, msg } => {
                b.push(PKT_HS3);
                b.extend_from_slice(&resp_idx.to_be_bytes());
                b.extend_from_slice(msg);
            }
            Packet::Data {
                receiver_idx,
                counter,
                ciphertext,
            } => {
                b.push(PKT_DATA);
                b.extend_from_slice(&receiver_idx.to_be_bytes());
                b.extend_from_slice(&counter.to_be_bytes());
                b.extend_from_slice(ciphertext);
            }
            Packet::EnrollRequest { pubkey, name } => {
                b.push(PKT_ENROLL_REQUEST);
                b.extend_from_slice(pubkey);
                let len = u8::try_from(name.len())
                    .map_err(|_| Error::invalid("enrollment name too long to encode"))?;
                b.push(len);
                b.extend_from_slice(name.as_bytes());
            }
            Packet::EnrollPending => b.push(PKT_ENROLL_PENDING),
            Packet::EnrollIssued { cert } => {
                b.push(PKT_ENROLL_ISSUED);
                b.extend_from_slice(cert);
            }
            Packet::EnrollTaken => b.push(PKT_ENROLL_TAKEN),
        }
        Ok(b)
    }

    pub fn decode(buf: &[u8]) -> Result<Packet> {
        let mut r = Reader::new(buf);
        match r.u8()? {
            PKT_HS1 => {
                let init_idx = r.u32()?;
                Ok(Packet::Hs1 {
                    init_idx,
                    msg: nonempty(r.rest())?,
                })
            }
            PKT_HS2 => {
                let resp_idx = r.u32()?;
                let init_idx = r.u32()?;
                Ok(Packet::Hs2 {
                    resp_idx,
                    init_idx,
                    msg: nonempty(r.rest())?,
                })
            }
            PKT_HS3 => {
                let resp_idx = r.u32()?;
                Ok(Packet::Hs3 {
                    resp_idx,
                    msg: nonempty(r.rest())?,
                })
            }
            PKT_DATA => {
                let receiver_idx = r.u32()?;
                let counter = r.u64()?;
                let ct = r.rest();
                if ct.len() < AEAD_TAG_LEN {
                    return Err(Error::invalid("ciphertext shorter than tag"));
                }
                Ok(Packet::Data {
                    receiver_idx,
                    counter,
                    ciphertext: ct.to_vec(),
                })
            }
            PKT_ENROLL_REQUEST => {
                let pubkey = r.array::<32>()?;
                let n = usize::from(r.u8()?);
                let name = std::str::from_utf8(r.take(n)?)
                    .map_err(|_| Error::invalid("name is not utf-8"))?
                    .to_owned();
                validate_name(&name)?;
                r.finish()?;
                Ok(Packet::EnrollRequest { pubkey, name })
            }
            PKT_ENROLL_PENDING => {
                r.finish()?;
                Ok(Packet::EnrollPending)
            }
            PKT_ENROLL_ISSUED => Ok(Packet::EnrollIssued {
                cert: nonempty(r.rest())?,
            }),
            PKT_ENROLL_TAKEN => {
                r.finish()?;
                Ok(Packet::EnrollTaken)
            }
            t => Err(Error::invalid(format!("unknown packet type {t:#04x}"))),
        }
    }
}

/// Plaintext carried inside DATA packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Carries a random nonce that the PONG must echo.
    Ping(u64),
    /// A raw IPv4 packet for/from the TUN device.
    Ip(Vec<u8>),
    /// Echoes the nonce of the PING it answers (0 when it answers nothing,
    /// such as the lighthouse's closing PONG of a REGISTER reply).
    Pong(u64),
    /// Node to lighthouse: my local endpoints.
    Register { endpoints: Vec<SocketAddrV4> },
    /// Lighthouse to node: another node's endpoints and certificate.
    Peer {
        endpoints: Vec<SocketAddrV4>,
        cert: Vec<u8>,
    },
    /// To the lighthouse: destination mesh IP; from it: source mesh IP.
    /// `pad` zero bytes follow `inner` inside the message (authenticated
    /// with the rest of the session's DATA packet, and ignored by the
    /// receiver): the sender uses them to size the datagram by the class of
    /// the packet it carries, which the lighthouse cannot see, and the
    /// lighthouse repeats the amount on its leg. See DESIGN.md, "Padding and
    /// overhead".
    Relay {
        ip: Ipv4Addr,
        inner: Vec<u8>,
        pad: u16,
    },
    /// An encoded revocation list.
    Crl(Vec<u8>),
    /// Lighthouse to node: the mesh-wide `pad_data` default.
    PadData(PadData),
}

fn put_endpoints(b: &mut Vec<u8>, eps: &[SocketAddrV4]) -> Result<()> {
    if eps.len() > MAX_ENDPOINTS {
        return Err(Error::invalid("too many endpoints to encode"));
    }
    let n = u8::try_from(eps.len()).map_err(|_| Error::invalid("too many endpoints"))?;
    b.push(n);
    for ep in eps {
        b.extend_from_slice(&ep.ip().octets());
        b.extend_from_slice(&ep.port().to_be_bytes());
    }
    Ok(())
}

fn get_endpoints(r: &mut Reader<'_>) -> Result<Vec<SocketAddrV4>> {
    let n = usize::from(r.u8()?);
    if n > MAX_ENDPOINTS {
        return Err(Error::invalid("too many endpoints"));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let ip = Ipv4Addr::from(r.array::<4>()?);
        let port = r.u16()?;
        v.push(SocketAddrV4::new(ip, port));
    }
    Ok(v)
}

impl Message {
    /// Encode for the wire. Fails (instead of truncating) if an endpoint list
    /// is longer than [`MAX_ENDPOINTS`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        match self {
            Message::Ping(nonce) => {
                b.push(MSG_PING);
                b.extend_from_slice(&nonce.to_be_bytes());
            }
            Message::Pong(nonce) => {
                b.push(MSG_PONG);
                b.extend_from_slice(&nonce.to_be_bytes());
            }
            Message::Ip(p) => {
                b.push(MSG_IP);
                b.extend_from_slice(p);
            }
            Message::Register { endpoints } => {
                b.push(MSG_REGISTER);
                put_endpoints(&mut b, endpoints)?;
            }
            Message::Peer { endpoints, cert } => {
                b.push(MSG_PEER);
                put_endpoints(&mut b, endpoints)?;
                b.extend_from_slice(cert);
            }
            Message::Relay { ip, inner, pad } => {
                b.push(MSG_RELAY);
                b.extend_from_slice(&ip.octets());
                b.extend_from_slice(&pad.to_be_bytes());
                b.extend_from_slice(inner);
                b.resize(b.len() + usize::from(*pad), 0);
            }
            Message::Crl(c) => {
                b.push(MSG_CRL);
                b.extend_from_slice(c);
            }
            Message::PadData(p) => {
                b.push(MSG_PAD_DATA);
                b.extend_from_slice(&p.to_wire().to_be_bytes());
            }
        }
        Ok(b)
    }

    pub fn decode(buf: &[u8]) -> Result<Message> {
        let mut r = Reader::new(buf);
        match r.u8()? {
            MSG_PING => {
                let nonce = r.u64()?;
                r.finish()?;
                Ok(Message::Ping(nonce))
            }
            MSG_PONG => {
                let nonce = r.u64()?;
                r.finish()?;
                Ok(Message::Pong(nonce))
            }
            MSG_IP => Ok(Message::Ip(nonempty(r.rest())?)),
            MSG_REGISTER => {
                let endpoints = get_endpoints(&mut r)?;
                r.finish()?;
                Ok(Message::Register { endpoints })
            }
            MSG_PEER => {
                let endpoints = get_endpoints(&mut r)?;
                Ok(Message::Peer {
                    endpoints,
                    cert: nonempty(r.rest())?,
                })
            }
            MSG_RELAY => {
                let ip = Ipv4Addr::from(r.array::<4>()?);
                let pad = r.u16()?;
                let rest = r.rest();
                // the padding is the last `pad` bytes, all zero, and the
                // packet before it is not empty
                let inner_len = rest
                    .len()
                    .checked_sub(usize::from(pad))
                    .filter(|n| *n > 0)
                    .ok_or_else(|| Error::invalid("relay padding longer than the message"))?;
                let (inner, padding) = rest.split_at(inner_len);
                if padding.iter().any(|b| *b != 0) {
                    return Err(Error::invalid("relay padding is not zero"));
                }
                Ok(Message::Relay {
                    ip,
                    inner: inner.to_vec(),
                    pad,
                })
            }
            MSG_CRL => Ok(Message::Crl(nonempty(r.rest())?)),
            MSG_PAD_DATA => {
                let v = r.u16()?;
                r.finish()?;
                let p = PadData::from_wire(v)
                    .ok_or_else(|| Error::invalid("pad_data value out of range"))?;
                Ok(Message::PadData(p))
            }
            t => Err(Error::invalid(format!("unknown message type {t}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    fn eps(n: usize) -> Vec<SocketAddrV4> {
        (0..n)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(192, 168, 0, i as u8), 4000 + i as u16))
            .collect()
    }

    /// Every strict prefix shorter than `min_len` must fail; the full
    /// encoding must round-trip.
    fn check_packet(p: Packet, min_len: usize) {
        let enc = p.encode().unwrap();
        assert_eq!(Packet::decode(&enc).unwrap(), p);
        for n in 0..enc.len().min(min_len) {
            assert!(Packet::decode(&enc[..n]).is_err(), "{p:?} prefix {n}");
        }
        let mut longer = enc.clone();
        longer.push(0xAA);
        if min_len == enc.len() {
            // fixed-size packets reject trailing bytes
            let fixed = matches!(
                p,
                Packet::EnrollPending | Packet::EnrollTaken | Packet::EnrollRequest { .. }
            );
            if fixed {
                assert!(Packet::decode(&longer).is_err());
            }
        }
    }

    fn check_msg(m: Message, min_len: usize) {
        let enc = m.encode().unwrap();
        assert_eq!(Message::decode(&enc).unwrap(), m);
        for n in 0..enc.len().min(min_len) {
            assert!(Message::decode(&enc[..n]).is_err(), "{m:?} prefix {n}");
        }
    }

    #[test]
    fn packets_roundtrip() {
        check_packet(
            Packet::Hs1 {
                init_idx: 1,
                msg: vec![7; 32],
            },
            6,
        );
        check_packet(
            Packet::Hs2 {
                resp_idx: 2,
                init_idx: 3,
                msg: vec![8; 100],
            },
            10,
        );
        check_packet(
            Packet::Hs3 {
                resp_idx: 4,
                msg: vec![9; 80],
            },
            6,
        );
        check_packet(
            Packet::Data {
                receiver_idx: 5,
                counter: u64::MAX,
                ciphertext: vec![1; 40],
            },
            13 + AEAD_TAG_LEN,
        );
        let req = Packet::EnrollRequest {
            pubkey: [3; 32],
            name: "studio".into(),
        };
        let full = req.encode().unwrap().len();
        check_packet(req, full);
        check_packet(Packet::EnrollPending, 1);
        check_packet(Packet::EnrollIssued { cert: vec![1; 200] }, 2);
        check_packet(Packet::EnrollTaken, 1);
    }

    #[test]
    fn packet_layouts_are_exact() {
        let p = Packet::Hs2 {
            resp_idx: 0x0102_0304,
            init_idx: 0x0A0B_0C0D,
            msg: vec![0xEE],
        };
        assert_eq!(
            p.encode().unwrap(),
            vec![2, 1, 2, 3, 4, 0xA, 0xB, 0xC, 0xD, 0xEE]
        );
        let p = Packet::Data {
            receiver_idx: 1,
            counter: 2,
            ciphertext: vec![0; 16],
        };
        let e = p.encode().unwrap();
        assert_eq!(&e[..13], &[4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
        let p = Packet::EnrollRequest {
            pubkey: [1; 32],
            name: "ab".into(),
        };
        let e = p.encode().unwrap();
        assert_eq!(e[0], 0x10);
        assert_eq!(&e[33..], &[2, b'a', b'b']);
    }

    #[test]
    fn encoder_refuses_oversized_name() {
        let big = Packet::EnrollRequest {
            pubkey: [1; 32],
            name: "a".repeat(256),
        };
        assert!(big.encode().is_err());
        let ok = Packet::EnrollRequest {
            pubkey: [1; 32],
            name: "a".repeat(32),
        };
        assert!(Packet::decode(&ok.encode().unwrap()).is_ok());
    }

    #[test]
    fn enroll_rejects_bad_names_and_trailing() {
        let mut e = vec![PKT_ENROLL_REQUEST];
        e.extend_from_slice(&[0; 32]);
        e.push(3);
        e.extend_from_slice(b"ABC");
        assert!(Packet::decode(&e).is_err());
        let mut e = vec![PKT_ENROLL_REQUEST];
        e.extend_from_slice(&[0; 32]);
        e.push(0);
        assert!(Packet::decode(&e).is_err());
        assert!(Packet::decode(&[PKT_ENROLL_PENDING, 0]).is_err());
        assert!(Packet::decode(&[PKT_ENROLL_TAKEN, 0]).is_err());
        assert!(Packet::decode(&[0x7F]).is_err());
        assert!(Packet::decode(&[]).is_err());
    }

    #[test]
    fn messages_roundtrip() {
        check_msg(Message::Ping(0x0102_0304_0506_0708), 9);
        check_msg(Message::Pong(u64::MAX), 9);
        check_msg(Message::Pong(0), 9);
        check_msg(Message::Ip(vec![0x45; 60]), 2);
        check_msg(Message::Register { endpoints: eps(3) }, 1 + 1 + 18);
        check_msg(Message::Register { endpoints: vec![] }, 2);
        check_msg(
            Message::Peer {
                endpoints: eps(2),
                cert: vec![5; 150],
            },
            1 + 1 + 12 + 1,
        );
        check_msg(
            Message::Relay {
                ip: Ipv4Addr::new(10, 77, 0, 9),
                inner: vec![1, 2, 3],
                pad: 0,
            },
            8,
        );
        check_msg(
            Message::Relay {
                ip: Ipv4Addr::new(10, 77, 0, 9),
                inner: vec![1, 2, 3],
                pad: 40,
            },
            8,
        );
        check_msg(Message::PadData(PadData::Off), 3);
        check_msg(Message::PadData(PadData::Bucket(256)), 3);
        check_msg(Message::PadData(PadData::Mtu), 3);
        check_msg(Message::Crl(vec![1; 90]), 2);
    }

    #[test]
    fn endpoint_limits() {
        let max = Message::Register {
            endpoints: eps(MAX_ENDPOINTS),
        };
        match Message::decode(&max.encode().unwrap()).unwrap() {
            Message::Register { endpoints } => assert_eq!(endpoints.len(), MAX_ENDPOINTS),
            m => panic!("unexpected {m:?}"),
        }
        // too many endpoints is an error, never a silent truncation
        let long = Message::Register { endpoints: eps(40) };
        assert!(long.encode().is_err());
        let long = Message::Peer {
            endpoints: eps(MAX_ENDPOINTS + 1),
            cert: vec![1],
        };
        assert!(long.encode().is_err());
        let mut raw = vec![MSG_REGISTER, 200];
        raw.resize(2 + 200 * 6, 0);
        assert!(Message::decode(&raw).is_err());
        // Register with trailing bytes
        let mut e = Message::Register { endpoints: eps(1) }.encode().unwrap();
        e.push(0);
        assert!(Message::decode(&e).is_err());
        assert!(Message::decode(&[99]).is_err());
        // PING and PONG carry exactly an 8-byte nonce: none, a short one and
        // trailing bytes are all refused
        for t in [MSG_PING, MSG_PONG] {
            assert!(Message::decode(&[t]).is_err());
            assert!(Message::decode(&[t, 0]).is_err());
            assert!(Message::decode(&[t, 0, 0, 0, 0, 0, 0, 0]).is_err());
            assert!(Message::decode(&[t, 0, 0, 0, 0, 0, 0, 0, 0]).is_ok());
            assert!(Message::decode(&[t, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        }
        assert_eq!(
            Message::Ping(0x0102_0304_0506_0708).encode().unwrap(),
            vec![MSG_PING, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(Message::decode(&[]).is_err());
    }

    #[test]
    fn decoders_never_panic_on_garbage() {
        let mut rng = StdRng::seed_from_u64(0x6d65_7368);
        let types: Vec<u8> = vec![
            1, 2, 3, 4, 0x10, 0x11, 0x12, 0x13, 0, 10, 11, 12, 13, 14, 99,
        ];
        for _ in 0..30_000 {
            let len = rng.gen_range(0..300);
            let mut buf: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
            if let Some(first) = buf.first_mut() {
                *first = types[rng.gen_range(0..types.len())];
            }
            let _ = Packet::decode(&buf);
            let _ = Message::decode(&buf);
        }
    }

    #[test]
    fn relay_padding_is_removed_byte_exactly() {
        let mut rng = StdRng::seed_from_u64(7);
        let ip = Ipv4Addr::new(10, 77, 0, 9);
        for inner_len in [1usize, 2, 29, 100, 1398] {
            for pad in [0u16, 1, 2, 63, 64, 255, 1000, u16::MAX] {
                let inner: Vec<u8> = (0..inner_len).map(|_| rng.gen()).collect();
                let m = Message::Relay {
                    ip,
                    inner: inner.clone(),
                    pad,
                };
                let enc = m.encode().unwrap();
                assert_eq!(
                    enc.len(),
                    RELAY_HEADER_LEN + inner_len + usize::from(pad),
                    "inner {inner_len} pad {pad}"
                );
                // everything after the packet is zero, and only the packet
                // comes back
                assert!(enc[RELAY_HEADER_LEN + inner_len..].iter().all(|b| *b == 0));
                match Message::decode(&enc).unwrap() {
                    Message::Relay {
                        ip: i,
                        inner: got,
                        pad: p,
                    } => {
                        assert_eq!((i, p), (ip, pad));
                        assert_eq!(got, inner, "inner {inner_len} pad {pad}");
                    }
                    m => panic!("{m:?}"),
                }
            }
        }
    }

    #[test]
    fn malformed_relay_padding_is_rejected() {
        let relay = |pad: u16, rest: &[u8]| {
            let mut b = vec![MSG_RELAY, 10, 77, 0, 2];
            b.extend_from_slice(&pad.to_be_bytes());
            b.extend_from_slice(rest);
            b
        };
        // the baseline decodes
        assert!(Message::decode(&relay(2, &[9, 0, 0])).is_ok());
        // no packet (the padding is all there is), or the field claims more
        // padding than the message has
        assert!(Message::decode(&relay(0, &[])).is_err());
        assert!(Message::decode(&relay(2, &[0, 0])).is_err());
        assert!(Message::decode(&relay(3, &[9, 0, 0])).is_err());
        assert!(Message::decode(&relay(u16::MAX, &[9, 0, 0])).is_err());
        // padding that is not zero
        assert!(Message::decode(&relay(2, &[9, 0, 1])).is_err());
        assert!(Message::decode(&relay(1, &[9, 9, 7])).is_err());
        // a header cut short, at every length
        for n in 0..RELAY_HEADER_LEN {
            assert!(Message::decode(&relay(0, &[1])[..n]).is_err(), "{n}");
        }
        // a pad_data advertisement: exact length, and a value that is a setting
        assert!(Message::decode(&[MSG_PAD_DATA]).is_err());
        assert!(Message::decode(&[MSG_PAD_DATA, 1]).is_err());
        assert!(Message::decode(&[MSG_PAD_DATA, 0, 0, 0]).is_err());
        assert!(Message::decode(&[MSG_PAD_DATA, 0, 1]).is_err());
        assert!(Message::decode(&[MSG_PAD_DATA, 0xFF, 0xFE]).is_err());
        assert!(Message::decode(&[MSG_PAD_DATA, 0xFF, 0xFF]).is_ok());
        assert!(Message::decode(&[MSG_PAD_DATA, 0, 0]).is_ok());
        // random bytes after the RELAY type never panic
        let mut rng = StdRng::seed_from_u64(0x7061_6421);
        for _ in 0..30_000 {
            let len = rng.gen_range(0..60);
            let mut buf: Vec<u8> = (0..len).map(|_| rng.gen_range(0..4)).collect();
            buf.insert(0, MSG_RELAY);
            let _ = Message::decode(&buf);
        }
    }
}
