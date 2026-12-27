//! Build the test-only C oracle from the unmodified upstream sources.
//!
//! The oracle is used only by the differential integration tests and is not
//! linked into the Rust library. It honours `OUT_DIR` (and therefore
//! `CARGO_TARGET_DIR`) and is built only when the `c-oracle` feature is on.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn split_env(name: &str) -> Vec<String> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => {
            value.split_whitespace().map(str::to_owned).collect()
        }
        _ => Vec::new(),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tests/c_oracle.c");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=CPPFLAGS");
    println!("cargo:rerun-if-env-changed=CFLAGS");

    if env::var_os("CARGO_FEATURE_C_ORACLE").is_some() {
        let manifest_dir = PathBuf::from(
            env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo"),
        );
        let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"));
        let upstream = manifest_dir.join("upstream");

        let sources = [
            manifest_dir.join("tests/c_oracle.c"),
            upstream.join("src/ucl_parser.c"),
            upstream.join("src/ucl_emitter.c"),
            upstream.join("src/ucl_emitter_streamline.c"),
            upstream.join("src/ucl_emitter_utils.c"),
            upstream.join("src/ucl_hash.c"),
            upstream.join("src/ucl_msgpack.c"),
            upstream.join("src/ucl_util.c"),
            upstream.join("src/ucl_sexp.c"),
        ];
        for source in &sources {
            println!("cargo:rerun-if-changed={}", source.display());
        }
        for dir in ["include", "src", "uthash", "klib"] {
            println!("cargo:rerun-if-changed=upstream/{dir}");
        }

        let oracle = out_dir.join("c_oracle");
        let cc = env::var("CC").unwrap_or_else(|_| "gcc".to_string());
        let mut command = Command::new(&cc);
        command
            .arg("-O2")
            .arg("-std=gnu11")
            .arg("-Wall")
            .arg("-Wextra")
            .args(split_env("CPPFLAGS"));
        for dir in ["include", "src", "uthash", "klib"] {
            command.arg("-I").arg(upstream.join(dir));
        }
        command.args(split_env("CFLAGS"));
        for source in &sources {
            command.arg(source);
        }
        command.arg("-o").arg(&oracle).arg("-lm");

        let status = command.status().unwrap_or_else(|err| {
            panic!(
                "{cc} is required to build the C oracle (disable default features to omit it): {err}"
            )
        });
        assert!(
            status.success(),
            "failed to build the C oracle from upstream sources"
        );
        println!("cargo:rustc-env=UCL_C_ORACLE={}", oracle.display());
    }
}
