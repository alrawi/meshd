//! A lighthouse session of its own on a TCP (or HTTPS) connection of its own,
//! beside the engine's: what a `stealth` profile probes with (see
//! [`crate::stealth`]), dialled exactly like the doorbell it measures for.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::{now_unix, Crl, Kind};
use crate::error::Error;
use crate::node::Bound;
use crate::obfs::{kind_of_message, now_ts, Addressee, Obfs, PacketKind};
use crate::pad::{Link, PadData};
use crate::session::{Initiator, Session, TrustAnchor};
use crate::stealth::{keepalive_period, ProbeResult};
use crate::tcp_client::{ClientEvent, ClientTiming, TcpClient, WebRoute};
use crate::wire::{Message, Packet};

/// How often a wait looks at its stop flag.
const POLL: Duration = Duration::from_millis(100);

/// Where and as whom to connect.
#[derive(Clone)]
pub struct Dialer {
    pub obfs: Arc<Obfs>,
    pub private_key: [u8; 32],
    pub cert: Vec<u8>,
    pub ca_pub: [u8; 32],
    pub crl: Option<Crl>,
    pub pad: PadData,
    pub target: SocketAddr,
    /// See [`TcpClient::set_other`].
    pub other: Option<(Ipv4Addr, Ipv6Addr)>,
    pub web: Option<WebRoute>,
    pub fwmark: Option<u32>,
    pub bound: Bound,
    pub timing: ClientTiming,
}

/// The connection ended.
#[derive(Debug, PartialEq, Eq)]
pub struct Closed;

/// An established session.
pub struct LhStream {
    obfs: Arc<Obfs>,
    pad: PadData,
    client: TcpClient,
    events: Receiver<ClientEvent>,
    session: Session,
    local_idx: u32,
    remote_idx: u32,
}

impl LhStream {
    /// Connect and handshake, within `wait`. `silent`: see
    /// [`TcpClient::set_silent`]. The error says what failed.
    pub fn open(
        d: &Dialer,
        silent: bool,
        wait: Duration,
        stop: &AtomicBool,
    ) -> Result<LhStream, String> {
        let (tx, events) = channel();
        let obfs = d.obfs.clone();
        let client = TcpClient::start(
            d.timing.clone(),
            move || Some(obfs.newest_stream_key()),
            move |ev| {
                let _ = tx.send(ev);
            },
        )
        .map_err(|e| e.to_string())?;
        let cover = d.obfs.clone();
        client.set_cover(move || cover.cover_datagram());
        client.set_silent(silent);
        client.set_socket_opts(d.fwmark, d.bound);
        client.set_other(d.other);
        client.set_route(Some(d.target), d.web.clone());
        client.set_wanted(true);

        let mut initiator =
            Some(Initiator::new(&d.private_key, d.cert.clone()).map_err(|e| e.to_string())?);
        let local_idx = rand::random::<u32>() | 1;
        let deadline = Instant::now() + wait;
        let why = |client: &TcpClient| {
            client
                .last_error()
                .or_else(|| client.web_error())
                .unwrap_or_else(|| "no answer from the lighthouse".into())
        };
        let mut up = false;
        loop {
            if stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return Err(why(&client));
            }
            match events.recv_timeout(POLL) {
                Ok(ClientEvent::Up(_)) if !up => {
                    up = true;
                    let Some(i) = initiator.as_mut() else {
                        return Err(why(&client));
                    };
                    let hs1 = Packet::Hs1 {
                        init_idx: local_idx,
                        msg: i.write_msg1().map_err(|e| e.to_string())?,
                    };
                    let sealed = seal(&d.obfs, d.pad, PacketKind::Handshake, &hs1)?;
                    client.send_checked(sealed, false, true);
                }
                Ok(ClientEvent::Datagram(datagram)) => {
                    let Some(o) = d.obfs.open_at(&datagram, now_unix()).ok() else {
                        continue;
                    };
                    let Ok(Packet::Hs2 {
                        resp_idx,
                        init_idx,
                        msg,
                    }) = Packet::decode(&o.packet)
                    else {
                        continue;
                    };
                    let Some(i) = initiator.take().filter(|_| init_idx == local_idx) else {
                        continue;
                    };
                    let anchor = TrustAnchor {
                        ca_pub: &d.ca_pub,
                        crl: d.crl.as_ref(),
                        now: now_unix(),
                    };
                    let accepted = i
                        .read_msg2(&msg, &anchor, |p| match p.cert.kind {
                            Kind::Lighthouse => Ok(()),
                            _ => Err(Error::invalid("not the lighthouse")),
                        })
                        .map_err(|e| e.into_error().to_string())?;
                    let (msg3, session, _) = accepted.write_msg3().map_err(|e| e.to_string())?;
                    let hs3 = Packet::Hs3 {
                        resp_idx,
                        msg: msg3,
                    };
                    let sealed = seal(&d.obfs, d.pad, PacketKind::Handshake, &hs3)?;
                    client.send(sealed, false);
                    return Ok(LhStream {
                        obfs: d.obfs.clone(),
                        pad: d.pad,
                        client,
                        events,
                        session,
                        local_idx,
                        remote_idx: resp_idx,
                    });
                }
                Ok(ClientEvent::Up(_) | ClientEvent::Down) => return Err(why(&client)),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(why(&client)),
            }
        }
    }

    pub fn send(&mut self, msg: &Message) -> Result<(), String> {
        let plain = msg.encode().map_err(|e| e.to_string())?;
        let (counter, ciphertext) = self.session.seal(&plain).map_err(|e| e.to_string())?;
        let pkt = Packet::Data {
            receiver_idx: self.remote_idx,
            counter,
            ciphertext,
        };
        let sealed = seal(&self.obfs, self.pad, kind_of_message(msg), &pkt)?;
        match self.client.send(sealed, false) {
            true => Ok(()),
            false => Err("not connected".into()),
        }
    }

    /// See [`TcpClient::segments_in`].
    fn segments_in(&self) -> Option<u32> {
        self.client.segments_in()
    }

    /// The next message of the session within `wait`.
    pub fn recv(&mut self, wait: Duration) -> Result<Option<Message>, Closed> {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let datagram = match self.events.recv_timeout(left) {
                Ok(ClientEvent::Datagram(d)) => d,
                Ok(ClientEvent::Up(_) | ClientEvent::Down) => return Err(Closed),
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => return Err(Closed),
            };
            let Ok(o) = self.obfs.open_at(&datagram, now_unix()) else {
                continue;
            };
            let Ok(Packet::Data {
                receiver_idx,
                counter,
                ciphertext,
            }) = Packet::decode(&o.packet)
            else {
                continue;
            };
            if receiver_idx != self.local_idx {
                continue;
            }
            let msg = self.session.open(counter, &ciphertext).ok();
            if let Some(m) = msg.and_then(|p| Message::decode(&p).ok()) {
                return Ok(Some(m));
            }
        }
    }
}

fn seal(obfs: &Obfs, pad: PadData, kind: PacketKind, pkt: &Packet) -> Result<Vec<u8>, String> {
    let bytes = pkt.encode().map_err(|e| e.to_string())?;
    let pad = pad.policy(kind, Link::Lighthouse);
    let to = Some(Addressee::Lighthouse);
    obfs.seal_out(None, kind, &bytes, pad, now_ts(), to)
        .ok_or_else(|| "packet too large".to_owned())
}

/// One probe: ask to be rung after `ring_in` of silence and see whether the
/// ring arrives (waiting `margin` longer for it). `asked` is called once the
/// request has gone.
pub fn run(
    d: &Dialer,
    ring_in: Duration,
    margin: Duration,
    stop: &AtomicBool,
    asked_now: impl FnOnce(),
) -> ProbeResult {
    let open_wait = d.timing.connect_timeout * 4;
    let mut stream = match LhStream::open(d, true, open_wait, stop) {
        Ok(s) => s,
        Err(why) => return ProbeResult::NoWay(why),
    };
    let nonce = rand::random();
    let probe = Message::RestProbe {
        nonce,
        ring_in: ring_in.as_secs() as u32,
    };
    let asked = Instant::now();
    if stream.send(&probe).is_err() {
        return ProbeResult::Lost;
    }
    asked_now();
    let deadline = asked + ring_in + margin;
    // (nothing but the ring is to come from here on)
    let before = stream.segments_in();
    while !stop.load(Ordering::Relaxed) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return ProbeResult::Silent;
        }
        match stream.recv(left.min(POLL)) {
            Ok(Some(Message::ProbeRing(n))) if n == nonce => {
                let came = before.zip(stream.segments_in());
                return came
                    .and_then(|(a, b)| keepalive_period(b.saturating_sub(a), ring_in))
                    .map_or(ProbeResult::Rang, ProbeResult::KeptAlive);
            }
            Ok(Some(Message::ProbeWait {
                nonce: n,
                ask_in,
                about,
            })) if n == nonce => {
                return ProbeResult::Wait {
                    ask_in: Duration::from_secs(ask_in.into()),
                    about: Duration::from_secs(about.into()),
                }
            }
            Ok(_) => {}
            // an end when the ring was due: that is how a reset looks
            Err(Closed) if asked.elapsed() >= ring_in => return ProbeResult::Silent,
            Err(Closed) => return ProbeResult::Lost,
        }
    }
    ProbeResult::Lost
}
