#![no_main]
//! The three handshake messages, as each side reads them: any bytes, and, so
//! that the certificate inside is reached, a well-formed message around any
//! payload.
use libfuzzer_sys::fuzz_target;
use meshd::session::{Initiator, Responder, TrustAnchor};
use meshd_fuzz::{bounded, ca_pub, ALPHA_KEY, LH_KEY, NOW};

fn noise(private: &[u8; 32]) -> snow::Builder<'_> {
    snow::Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().unwrap())
        .local_private_key(private)
        .prologue(b"meshd-v4")
}

fuzz_target!(|data: &[u8]| {
    let Some((which, rest)) = data.split_first() else {
        return;
    };
    let ca = ca_pub();
    let anchor = TrustAnchor {
        ca_pub: &ca,
        crl: None,
        now: NOW,
    };
    let mut init = Initiator::new(&ALPHA_KEY, Vec::new()).unwrap();
    let mut resp = Responder::new(&LH_KEY, Vec::new()).unwrap();
    let mut buf = vec![0u8; 65535];
    let limit = 1 << 17;
    match which % 5 {
        0 => {
            let _ = bounded(limit, || resp.read_msg1(rest));
        }
        1 => {
            init.write_msg1().unwrap();
            let _ = bounded(limit, || init.read_msg2(rest, &anchor, |_| Ok(())));
        }
        2 => {
            let m1 = init.write_msg1().unwrap();
            resp.read_msg1(&m1).unwrap();
            resp.write_msg2().unwrap();
            let _ = bounded(limit, || resp.read_msg3(rest, &anchor, |_| Ok(())));
        }
        3 => {
            // msg2 with `rest` as its payload
            let m1 = init.write_msg1().unwrap();
            let mut r = noise(&LH_KEY).build_responder().unwrap();
            r.read_message(&m1, &mut buf).unwrap();
            let mut out = vec![0u8; 65535];
            if let Ok(n) = r.write_message(rest, &mut out) {
                let _ = bounded(limit, || init.read_msg2(&out[..n], &anchor, |_| Ok(())));
            }
        }
        _ => {
            // msg3 with `rest` as its payload
            let mut i = noise(&ALPHA_KEY).build_initiator().unwrap();
            let mut out = vec![0u8; 65535];
            let n = i.write_message(&[], &mut out).unwrap();
            resp.read_msg1(&out[..n]).unwrap();
            let m2 = resp.write_msg2().unwrap();
            i.read_message(&m2, &mut buf).unwrap();
            if let Ok(n) = i.write_message(rest, &mut out) {
                let _ = bounded(limit, || resp.read_msg3(&out[..n], &anchor, |_| Ok(())));
            }
        }
    }
});
