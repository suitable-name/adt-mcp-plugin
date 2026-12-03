//! The programs the integration tests start.
//!
//! Cargo tells a test where it built the package's binaries through `CARGO_BIN_EXE_<name>`, when
//! the test is compiled and again when it runs. A path is taken from the compile-time value, else
//! the run-time value, else the built binary next to the test executable (Cargo puts binaries in
//! an ancestor directory of the test, such as `target/debug`).

use std::{
    env, fs,
    path::{Path, PathBuf},
};

/// The relay binary.
pub const SERVER: &str = "sap-adt-mcp-server-relay";
/// The desktop client binary.
pub const DESKTOP: &str = "sap-adt-mcp-client";

/// The path of the program `name`: for [`SERVER`] and [`DESKTOP`] the binary Cargo built, any
/// other program (such as a JDK tool's path) as given.
///
/// # Panics
/// Cargo built no binary `name`: the package has no such binary target (its source file is
/// missing, for example not committed), or the tests were not started with `cargo test`.
pub fn path(name: &str) -> PathBuf {
    // `option_env!` needs a literal name.
    let compiled = match name {
        SERVER => option_env!("CARGO_BIN_EXE_sap-adt-mcp-server-relay"),
        DESKTOP => option_env!("CARGO_BIN_EXE_sap-adt-mcp-client"),
        _ => return PathBuf::from(name),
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
            panic!(
                "Cargo built no binary {name}. Check that its source (src/main.rs or \
                 src/bin/{name}.rs) is committed, and run the tests with cargo test. {}",
                built()
            )
        })
}

/// What Cargo did provide: the binaries it named in the environment, and the files next to the
/// relay binary.
fn built() -> String {
    let named: Vec<String> = env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter(|key| key.starts_with("CARGO_BIN_EXE_"))
        .collect();
    let files: Vec<String> = env::var_os(format!("CARGO_BIN_EXE_{SERVER}"))
        .map(PathBuf::from)
        .and_then(|server| server.parent().map(Path::to_path_buf))
        .and_then(|directory| fs::read_dir(directory).ok())
        .map_or_else(Vec::new, |entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        });
    format!("Binaries Cargo named: {named:?}. Files next to the relay: {files:?}.")
}
