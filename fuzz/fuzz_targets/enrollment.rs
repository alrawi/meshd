#![no_main]
//! What a stranger who holds the join string can make the lighthouse write:
//! an enrollment request with any name, taken into `pending/`.
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use meshd::wire::Packet;

fn state() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("meshd-fuzz-enroll-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        meshd::ca::init(&d.join("lh"), "10.77.0.0/24", "vps.example.com:4242").unwrap();
        d
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(Packet::EnrollRequest { pubkey, name }) = Packet::decode(data) else {
        return;
    };
    let base = state();
    let lh = base.join("lh");
    let source = "203.0.113.9:5555".parse().unwrap();
    let taken = meshd::ca::write_pending(&lh, &name, &pubkey, source).is_ok();
    // nothing appears beside the state directory, and what was taken is under
    // the name that was asked for
    assert_eq!(std::fs::read_dir(base).unwrap().count(), 1);
    if taken {
        meshd::cert::validate_name(&name).expect("a name that was taken is a valid one");
    }
    // (the queue has a limit: start over now and then)
    let pending = lh.join("pending");
    if std::fs::read_dir(&pending).is_ok_and(|d| d.count() > 40) {
        let _ = std::fs::remove_dir_all(&pending);
        std::fs::create_dir(&pending).unwrap();
    }
});
