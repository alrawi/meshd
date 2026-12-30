#![no_main]
//! The message inside a DATA packet, types 0 to 30.
use libfuzzer_sys::fuzz_target;
use meshd::wire::Message;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    // (a list of endpoints takes more room in memory than on the wire)
    if let Ok(m) = bounded(8 * data.len() + 1024, || Message::decode(data)) {
        let again = m.encode().expect("what was read can be written");
        // from 29 on more bytes may follow the known fields, and are dropped
        if data[0] < 29 {
            assert_eq!(again, data);
        } else {
            assert!(Message::decode(&again).expect("read again") == m);
        }
    }
});
