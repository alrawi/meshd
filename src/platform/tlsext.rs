//! The one BoringSSL call that the HTTPS fallback (`src/webtls.rs`) needs and the
//! `boring` crate does not wrap.
#![allow(unsafe_code)]

use boring::ssl::SslRef;
use foreign_types::ForeignTypeRef;

/// Sends Chrome's server-padding request extension on this connection, asking for
/// `bytes` of padding.
pub fn request_server_padding(ssl: &mut SslRef, bytes: u16) {
    // SAFETY: `ssl` is a live `SSL` for as long as the reference lasts and is borrowed
    // mutably, so nothing else uses it during the call. The function only stores the
    // number in it: no pointer is kept, and it cannot fail.
    unsafe { boring_sys::SSL_set_server_padding_request(ssl.as_ptr(), bytes) }
}
