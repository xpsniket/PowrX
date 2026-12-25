//! Embeds the Windows icon and version resource when a MinGW/GNU resource
//! compiler is available. Builds without `windres` still compile; they simply
//! keep the default executable icon.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/powrx.rc");
    println!("cargo:rerun-if-changed=assets/powrx.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("out dir"));
    let out_obj = out_dir.join("powrx-resource.o");
    let assets = manifest.join("assets");

    // Run with the assets directory as the working directory and relative
    // paths so windres never has to pass a spaced path through its
    // preprocessor.
    let output = Command::new("windres")
        .current_dir(&assets)
        .arg("--input")
        .arg("powrx.rc")
        .arg("--output")
        .arg(&out_obj)
        .arg("--output-format=coff")
        .output();

    match output {
        Ok(o) if o.status.success() => {
            println!("cargo:rustc-link-arg={}", out_obj.display());
        }
        Ok(o) => {
            println!(
                "cargo:warning=windres failed ({}): {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Err(err) => {
            println!("cargo:warning=windres not found ({err}); executable icon resource was skipped");
        }
    }
}
