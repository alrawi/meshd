#![no_main]
//! What a peer can send into the repair code: FLOW_IP, REPAIR, REPORT and
//! plain packets in any order. Input: records of [time step, counter step,
//! length (2), message].
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use meshd::repair::{Rx, Tx};
use meshd::wire::Message;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let (mut rx, mut tx) = (Rx::new(), Tx::new());
    let mut now = Instant::now();
    let mut counter = 1000u64;
    let mut rest = data;
    let mut out = Vec::new();
    while rest.len() >= 4 {
        let (head, tail) = rest.split_at(4);
        let len = usize::from(u16::from_be_bytes([head[2], head[3]])).min(tail.len());
        let (body, tail) = tail.split_at(len);
        rest = tail;
        now += Duration::from_millis(u64::from(head[0]) * 2);
        counter = counter.wrapping_add_signed(i64::from(head[1] as i8));
        let Ok(msg) = Message::decode(body) else {
            continue;
        };
        // (the buffers are bounded by the design, not by the input)
        bounded(1 << 20, || {
            if let Message::Report(r) = &msg {
                tx.on_report(now, 1, r);
                if let Message::FlowIp { .. } = tx.wrap(now, 1, counter, vec![0x45; 64]) {
                    tx.sent(now, 1, counter);
                }
                tx.poll(now);
                let _ = tx.take_repair(now, 1, counter.wrapping_add(1));
            }
            rx.receive(now, 1, counter, msg, &mut out);
            let _ = rx.poll(now, Duration::from_millis(50), &mut out);
            out.clear();
        });
    }
    assert!(rx.memory() + tx.memory() < 8 << 20);
});
