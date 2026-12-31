#![no_main]
//! The inside of a backup file, as it is once the password has opened it.
use libfuzzer_sys::fuzz_target;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let read = bounded(8 * data.len() + 1024, || meshd::backup::fuzz_decode(data));
    if let Some((created, entries)) = read {
        let mut again = created.to_be_bytes().to_vec();
        for (name, mode, bytes) in entries {
            // no name leads out of the directory
            assert!(!name.starts_with('/') && name.split('/').all(|p| p != ".." && p != "."));
            again.push(name.len() as u8);
            again.extend(name.as_bytes());
            again.extend((mode as u16).to_be_bytes());
            again.extend((bytes.len() as u32).to_be_bytes());
            again.extend(bytes);
        }
        assert_eq!(again, data);
    }
});
