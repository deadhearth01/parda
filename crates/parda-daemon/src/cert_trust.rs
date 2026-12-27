//! Adding parda's root certificate to (and removing it from) the user's OS
//! trust store. The OS shows its own confirmation or password dialog; parda
//! never handles that password. Certificates are addressed by their SHA-1
//! fingerprint, never by name, so another certificate with the same name is
//! never touched.

use std::path::{Path, PathBuf};

use anyhow::Context;
use base64::Engine as _;
use sha1::{Digest, Sha1};

use crate::system::{Platform, Runner};

fn login_keychain() -> PathBuf {
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()));
    home.join("Library/Keychains/login.keychain-db")
}

/// Upper-case hex SHA-1 of the DER certificate in a PEM file (the
/// "thumbprint" both macOS and Windows tools accept).
pub fn fingerprint(pem: &Path) -> anyhow::Result<String> {
    let text =
        std::fs::read_to_string(pem).with_context(|| format!("reading {}", pem.display()))?;
    let b64: String = text
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END CERTIFICATE-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .context("the certificate file is not a PEM certificate")?;
    Ok(Sha1::digest(&der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect())
}

/// Whether the certificate at `pem` is trusted by the OS for this user.
pub fn is_trusted(r: &mut dyn Runner, platform: Platform, pem: &Path) -> bool {
    match platform {
        Platform::MacOs => r
            .run("security", &["verify-cert", "-c", &pem.to_string_lossy()])
            .is_ok(),
        Platform::Windows => fingerprint(pem).is_ok_and(|fp| {
            r.run("certutil", &["-user", "-verifystore", "Root", &fp])
                .is_ok()
        }),
        Platform::Linux => nss_trusted(r, &home_dir(), pem),
    }
}

/// In Chrome's database, and in every Firefox profile there is.
fn nss_trusted(r: &mut dyn Runner, home: &Path, pem: &Path) -> bool {
    nss_databases(home).iter().all(|db| nss_has(r, db, pem))
}

fn home_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()))
}

/// The certificate databases browsers read on Linux: one shared by Chrome,
/// Chromium, Edge and Brave (first, whether it exists or not), one per
/// Firefox profile, and those of their Snap and Flatpak versions.
pub fn nss_databases(home: &Path) -> Vec<PathBuf> {
    let mut v = vec![home.join(".pki/nssdb")];
    for d in [
        "snap/chromium/current/.pki/nssdb",
        "snap/brave/current/.pki/nssdb",
        ".var/app/com.google.Chrome/.pki/nssdb",
        ".var/app/org.chromium.Chromium/.pki/nssdb",
    ] {
        if home.join(d).is_dir() {
            v.push(home.join(d));
        }
    }
    for d in [
        ".mozilla/firefox",
        "snap/firefox/common/.mozilla/firefox",
        ".var/app/org.mozilla.firefox/.mozilla/firefox",
    ] {
        let Ok(profiles) = std::fs::read_dir(home.join(d)) else {
            continue;
        };
        for p in profiles.flatten().map(|e| e.path()) {
            if p.join("cert9.db").is_file() {
                v.push(p);
            }
        }
    }
    v
}

fn nss_arg(db: &Path) -> String {
    format!("sql:{}", db.display())
}

/// The name parda's certificate has in an NSS database: it holds the
/// fingerprint, so an older parda certificate is never taken for this one.
fn nss_name(pem: &Path) -> anyhow::Result<String> {
    Ok(format!("parda local CA {}", &fingerprint(pem)?[..12]))
}

fn nss_has(r: &mut dyn Runner, db: &Path, pem: &Path) -> bool {
    db.is_dir()
        && nss_name(pem).is_ok_and(|n| {
            r.run("certutil", &["-d", &nss_arg(db), "-L", "-n", &n])
                .is_ok()
        })
}

fn nss_install(r: &mut dyn Runner, home: &Path, pem: &Path) -> anyhow::Result<()> {
    let name = nss_name(pem)?;
    let pem_s = pem.to_string_lossy();
    for db in nss_databases(home) {
        let arg = nss_arg(&db);
        if !db.join("cert9.db").is_file() {
            std::fs::create_dir_all(&db)?;
            r.run("certutil", &["-d", &arg, "-N", "--empty-password"])
                .context(NSS_TOOLS)?;
        }
        r.run(
            "certutil",
            &["-d", &arg, "-A", "-t", "C,,", "-n", &name, "-i", &pem_s],
        )
        .context(NSS_TOOLS)?;
    }
    Ok(())
}

fn nss_uninstall(r: &mut dyn Runner, home: &Path, pem: &Path) -> anyhow::Result<()> {
    let name = nss_name(pem)?;
    for db in nss_databases(home) {
        if nss_has(r, &db, pem) {
            r.run("certutil", &["-d", &nss_arg(&db), "-D", "-n", &name])?;
        }
    }
    Ok(())
}

const NSS_TOOLS: &str = "browsers on Linux keep their own certificates; parda adds its one with \
`certutil` (Debian/Ubuntu: sudo apt install libnss3-tools, Fedora: sudo dnf install nss-tools, \
Arch: sudo pacman -S nss)";

/// Ask the OS to trust the certificate at `pem` for the current user.
pub fn install(r: &mut dyn Runner, platform: Platform, pem: &Path) -> anyhow::Result<()> {
    let pem_s = pem.to_string_lossy();
    match platform {
        Platform::MacOs => {
            let keychain = login_keychain();
            r.run(
                "security",
                &[
                    "add-trusted-cert",
                    "-r",
                    "trustRoot",
                    "-k",
                    &keychain.to_string_lossy(),
                    &pem_s,
                ],
            )?;
        }
        Platform::Windows => {
            r.run("certutil", &["-user", "-addstore", "Root", &pem_s])?;
        }
        // Per user and without root: the browsers' own databases. Programs
        // started with `parda run` get the certificate from there.
        Platform::Linux => nss_install(r, &home_dir(), pem)?,
    }
    Ok(())
}

/// Remove exactly this certificate (and its trust setting) from the OS store.
pub fn uninstall(r: &mut dyn Runner, platform: Platform, pem: &Path) -> anyhow::Result<()> {
    match platform {
        Platform::MacOs => {
            let fp = fingerprint(pem)?;
            let keychain = login_keychain();
            // -t also removes the user trust settings for this certificate.
            r.run(
                "security",
                &[
                    "delete-certificate",
                    "-Z",
                    &fp,
                    "-t",
                    &keychain.to_string_lossy(),
                ],
            )?;
        }
        Platform::Windows => {
            let fp = fingerprint(pem)?;
            r.run("certutil", &["-user", "-delstore", "Root", &fp])?;
        }
        Platform::Linux => nss_uninstall(r, &home_dir(), pem)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Rec(Vec<String>);
    impl Runner for Rec {
        fn run(&mut self, program: &str, args: &[&str]) -> anyhow::Result<String> {
            self.0.push(format!("{program} {}", args.join(" ")));
            Ok(String::new())
        }
    }

    fn pem() -> (tempfile::TempDir, PathBuf, String) {
        let ca = parda_intercept::Ca::generate().unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("parda-ca.pem");
        std::fs::write(&p, ca.cert_pem()).unwrap();
        let fp: String = Sha1::digest(ca.cert_der().as_ref())
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        (d, p, fp)
    }

    #[test]
    fn fingerprint_is_the_sha1_of_the_der() {
        let (_d, p, fp) = pem();
        assert_eq!(fingerprint(&p).unwrap(), fp);
        assert_eq!(fp.len(), 40);
    }

    #[test]
    fn macos_trusts_in_the_login_keychain_and_removes_by_fingerprint() {
        let (_d, p, fp) = pem();
        let mut r = Rec::default();
        install(&mut r, Platform::MacOs, &p).unwrap();
        assert!(r.0[0].starts_with("security add-trusted-cert -r trustRoot -k "));
        assert!(r.0[0].contains("login.keychain-db"));
        r.0.clear();
        uninstall(&mut r, Platform::MacOs, &p).unwrap();
        assert_eq!(r.0.len(), 1);
        assert!(r.0[0].starts_with(&format!("security delete-certificate -Z {fp} -t ")));
    }

    #[test]
    fn windows_uses_the_user_root_store_by_thumbprint() {
        let (_d, p, fp) = pem();
        let mut r = Rec::default();
        install(&mut r, Platform::Windows, &p).unwrap();
        assert!(r.0[0].starts_with("certutil -user -addstore Root "));
        uninstall(&mut r, Platform::Windows, &p).unwrap();
        assert_eq!(r.0[1], format!("certutil -user -delstore Root {fp}"));
        assert!(is_trusted(&mut r, Platform::Windows, &p));
        assert_eq!(r.0[2], format!("certutil -user -verifystore Root {fp}"));
    }

    #[test]
    fn linux_adds_it_to_every_browser_database() {
        let (_d, p, fp) = pem();
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let fox = h.join(".mozilla/firefox").join("abc.default");
        std::fs::create_dir_all(&fox).unwrap();
        std::fs::write(fox.join("cert9.db"), "").unwrap();
        std::fs::create_dir_all(h.join(".mozilla/firefox/no-profile")).unwrap();
        let name = format!("parda local CA {}", &fp[..12]);
        let mut r = Rec::default();
        nss_install(&mut r, h, &p).unwrap();
        let chrome = format!("sql:{}", h.join(".pki/nssdb").display());
        let firefox = format!("sql:{}", fox.display());
        assert_eq!(
            r.0,
            [
                format!("certutil -d {chrome} -N --empty-password"),
                format!(
                    "certutil -d {chrome} -A -t C,, -n {name} -i {}",
                    p.display()
                ),
                format!(
                    "certutil -d {firefox} -A -t C,, -n {name} -i {}",
                    p.display()
                ),
            ]
        );
        r.0.clear();
        nss_uninstall(&mut r, h, &p).unwrap();
        assert_eq!(r.0.iter().filter(|c| c.contains(" -D -n ")).count(), 2);
    }

    /// With the real tool, where it is installed.
    #[test]
    #[cfg(target_os = "linux")]
    fn linux_round_trip_with_the_real_certutil() {
        use crate::system::SystemRunner;
        let have = std::process::Command::new("certutil").arg("-H").output();
        if have.is_err() {
            eprintln!("certutil is not installed");
            return;
        }
        let (_d, p, _) = pem();
        let (_d2, other, _) = pem();
        let home = tempfile::tempdir().unwrap();
        let mut r = SystemRunner;
        assert!(!nss_trusted(&mut r, home.path(), &p));
        nss_install(&mut r, home.path(), &p).unwrap();
        nss_install(&mut r, home.path(), &p).unwrap();
        assert!(nss_trusted(&mut r, home.path(), &p));
        assert!(!nss_trusted(&mut r, home.path(), &other));
        nss_uninstall(&mut r, home.path(), &p).unwrap();
        assert!(!nss_trusted(&mut r, home.path(), &p));
    }

    #[test]
    fn linux_without_certutil_says_what_to_install() {
        struct Missing;
        impl Runner for Missing {
            fn run(&mut self, _: &str, _: &[&str]) -> anyhow::Result<String> {
                anyhow::bail!("not found")
            }
        }
        let (_d, p, _) = pem();
        let home = tempfile::tempdir().unwrap();
        let e = nss_install(&mut Missing, home.path(), &p).unwrap_err();
        assert!(e.to_string().contains("libnss3-tools"), "{e}");
    }
}
