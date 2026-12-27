//! Notes the commit this parda is built from, for `parda update` and
//! `parda --version`. Read from `.git` directly: git need not be installed.

use std::path::Path;

fn commit() -> Option<String> {
    let git = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.git");
    let read = |f: &str| {
        println!("cargo::rerun-if-changed={}", git.join(f).display());
        std::fs::read_to_string(git.join(f)).ok()
    };
    if !git.is_dir() {
        return None;
    }
    let head = read("HEAD")?;
    let id = match head.trim().strip_prefix("ref: ") {
        None => head.trim().to_string(),
        Some(branch) => read(branch).map(|s| s.trim().to_string()).or_else(|| {
            let packed = read("packed-refs")?;
            let line = packed
                .lines()
                .find(|l| l.ends_with(&format!(" {branch}")))?;
            Some(line.split(' ').next()?.to_string())
        })?,
    };
    (id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let version = env!("CARGO_PKG_VERSION");
    match commit() {
        Some(id) => {
            println!("cargo::rustc-env=PARDA_COMMIT={id}");
            println!("cargo::rustc-env=PARDA_VERSION={version} ({})", &id[..7]);
        }
        None => println!("cargo::rustc-env=PARDA_VERSION={version}"),
    }
}
