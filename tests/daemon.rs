//! A daemon never goes on running with a dead worker: when a thread panics
//! or ends, `lighthouse run` and `meshd up` shut down and fail, so that a
//! service manager starts a fresh one.

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use meshd::lighthouse::LighthouseOpts;
use meshd::node::{Hooks, NoHooks};

/// `lighthouse run` with a panicking socket thread returns an error (so the
/// process exits non-zero) after a normal shutdown, and does not sit there.
#[test]
fn a_lighthouse_with_a_panicking_worker_exits_with_an_error() {
    let tmp = TempDir::new();
    let dir = tmp.join("lh");
    init_ca(&dir);
    let mut opts = LighthouseOpts::new(dir, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    opts.panic_worker_for_test = true;
    let t0 = Instant::now();
    let err = meshd::platform::run_lighthouse(opts).expect_err("must fail");
    let text = err.to_string();
    assert!(
        text.contains("fatal error") && text.contains("meshd-lighthouse"),
        "{text}"
    );
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

/// A healthy lighthouse reports no failure, and a stopped one is not one.
#[test]
fn a_healthy_lighthouse_has_no_worker_failure() {
    let tmp = TempDir::new();
    let dir = tmp.join("lh");
    init_ca(&dir);
    let lh = start_lighthouse(&dir, 0, fast_lh_timing());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(lh.worker_failure(), None);
    lh.shutdown();
}

struct PanickingHooks;
impl Hooks for PanickingHooks {
    fn on_endpoints_changed(&self, _: &[Ipv4Addr]) {
        panic!("a hook that panics");
    }
}

/// A node whose worker thread panics (here the thread that delivers hook
/// events: a routes hook that fails) says so in `fatal_error`, which
/// `meshd up` polls and answers by shutting down with an error. A node with
/// no such trouble does not.
#[test]
fn a_node_with_a_panicking_worker_reports_a_fatal_error() {
    let mesh = Mesh::new();
    let ok = mesh.node(
        "ok",
        NodeCfg {
            hooks: Some(Arc::new(NoHooks)),
            ..NodeCfg::default()
        },
    );
    let bad = mesh.node(
        "bad",
        NodeCfg {
            hooks: Some(Arc::new(PanickingHooks)),
            ..NodeCfg::default()
        },
    );
    wait_until("the hook thread to die", WAIT, || {
        bad.handle.fatal_error().is_some()
    });
    let e = bad.handle.fatal_error().unwrap();
    assert!(e.contains("meshd-hooks"), "{e}");
    assert_eq!(ok.handle.fatal_error(), None);
}
