//! The program on real keys and envelopes, as a normal user in a private
//! directory on a RAM disk.
#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "integration test that runs a program on files"
)]
#![cfg_attr(
    target_os = "linux",
    expect(clippy::print_stderr, reason = "says which tests were skipped")
)]

mod apply;
mod keygen;
#[cfg(target_os = "linux")]
mod namespace;
mod refuse;
mod site;
