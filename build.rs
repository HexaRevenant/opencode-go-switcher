//! Embed the Windows icon and Common Controls 6 manifest in Windows binaries.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=opencode-go-switcher.rc");
    println!("cargo:rerun-if-changed=opencode-go-switcher.ico");
    println!("cargo:rerun-if-changed=opencode-go-switcher.manifest");

    let target = match env::var("TARGET") {
        Ok(target) => target,
        Err(_) => return,
    };
    if !target.ends_with("-windows-gnu") {
        return;
    }
    let out_dir = match env::var_os("OUT_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    let manifest_dir = match env::var_os("CARGO_MANIFEST_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => return,
    };
    let windres = env::var_os("WINDCRES")
        .or_else(|| env::var_os("WINDRES"))
        .unwrap_or_else(|| "x86_64-w64-mingw32-windres".into());
    let resource_obj = out_dir.join("opencode-go-switcher-resource.o");
    let output = Command::new(&windres)
        .arg("-I")
        .arg(&manifest_dir)
        .arg("-i")
        .arg(manifest_dir.join("opencode-go-switcher.rc"))
        .arg("-o")
        .arg(&resource_obj)
        .arg("-O")
        .arg("coff")
        .output();
    match output {
        Ok(result) if result.status.success() => {}
        Ok(result) => {
            panic!(
                "failed to compile Windows resources with {:?}: {}",
                windres,
                String::from_utf8_lossy(&result.stderr)
            );
        }
        Err(error) => {
            panic!(
                "failed to run Windows resource compiler {:?}: {error}",
                windres
            );
        }
    }
    println!("cargo:rustc-link-arg={}", resource_obj.display());
}
