//! The package's binaries, as the integration tests start them.
//!
//! Cargo tells a test where it built the binaries through `CARGO_BIN_EXE_<name>`, but not the same
//! way in every version: some define it when the test is compiled, newer ones (CI's stable) only
//! when the test runs, and `cargo check` builds no binaries at all. So a path is taken from the
//! compile-time value, else the run-time value, else the built binary next to the test executable
//! (Cargo puts binaries in an ancestor directory of the test, such as `target/debug`).

use std::{env, path::PathBuf};

/// The relay binary.
pub const SERVER: &str = "sap-adt-mcp-server-relay";
/// The desktop client binary.
pub const DESKTOP: &str = "sap-adt-mcp-client";

/// The path of the binary `name` ([`SERVER`] or [`DESKTOP`]).
///
/// # Panics
/// Cargo gave no path and no built binary is next to the test: the tests were not started with
/// `cargo test`.
pub fn path(name: &str) -> PathBuf {
    // `option_env!` needs a literal name.
    let compiled = match name {
        SERVER => option_env!("CARGO_BIN_EXE_sap-adt-mcp-server-relay"),
        DESKTOP => option_env!("CARGO_BIN_EXE_sap-adt-mcp-client"),
        _ => None,
    };
    if let Some(path) = compiled {
        return PathBuf::from(path);
    }
    if let Some(path) = env::var_os(format!("CARGO_BIN_EXE_{name}")) {
        return PathBuf::from(path);
    }
    let file = format!("{name}{}", env::consts::EXE_SUFFIX);
    env::current_exe()
        .ok()
        .and_then(|test| {
            test.ancestors()
                .skip(1)
                .map(|directory| directory.join(&file))
                .find(|candidate| candidate.is_file())
        })
        .unwrap_or_else(|| {
            panic!("Cargo did not provide the path of {name}; run the tests with cargo test.")
        })
}
