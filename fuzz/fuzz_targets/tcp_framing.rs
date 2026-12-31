#![no_main]
//! The TCP stream: 24 bytes of nonce, then frames, arriving in pieces. The
//! first byte sets the size of the pieces.
use libfuzzer_sys::fuzz_target;
use meshd::obfs::Obfs;
use meshd::stream::{first_frame_candidates, Dir, FrameReader, LenMask};
use meshd_fuzz::{bounded, SECRET};

fuzz_target!(|data: &[u8]| {
    let Some((piece, rest)) = data.split_first() else {
        return;
    };
    if rest.len() < 24 {
        return;
    }
    let (nonce, stream) = rest.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().unwrap();
    let key = Obfs::new(&SECRET).newest_stream_key();
    if let Some(raw) = stream.get(..2) {
        for c in first_frame_candidates(std::slice::from_ref(&key), &nonce, [raw[0], raw[1]]) {
            drop(c);
        }
    }
    let piece = usize::from(*piece) * 16 + 1;
    let mut reader = FrameReader::new(LenMask::new(&key, Dir::ClientToServer, &nonce));
    let mut taken = 0;
    // (one frame and one piece, with what a vector grows by)
    bounded(4 * (piece + 2048), || {
        for chunk in stream.chunks(piece) {
            reader.push(chunk);
            loop {
                match reader.next_frame() {
                    Ok(Some(frame)) => taken += 2 + frame.len(),
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            assert!(reader.buffered() <= 2 + 1472);
        }
        // every byte is in a frame, held, or the length of the frame that is
        // awaited
        let length_read = !reader.at_boundary() && taken + reader.buffered() != stream.len();
        assert_eq!(
            taken + reader.buffered() + 2 * usize::from(length_read),
            stream.len()
        );
        let _ = reader.finish();
    });
});
