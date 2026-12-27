//! `[network]`: reaching the AI services through the network's own proxy
//! and with extra certificate authorities.

use anyhow::{Context, bail};
use base64::Engine as _;
use parda_core::{Config, NetworkConfig};
use parda_intercept::TunnelProxy;

/// The proxy address, checked. `None` when none is set.
fn proxy_url(n: &NetworkConfig) -> anyhow::Result<Option<reqwest::Url>> {
    let p = n.proxy.trim();
    if p.is_empty() {
        return Ok(None);
    }
    let url: reqwest::Url = p
        .parse()
        .ok()
        .filter(|u: &reqwest::Url| u.scheme() == "http" && u.host_str().is_some())
        .with_context(|| {
            "network.proxy must look like http://proxy.example:8080 (an HTTP proxy)".to_string()
        })?;
    Ok(Some(url))
}

/// Refuse settings that cannot work before they are saved.
pub fn check(config: &Config) -> anyhow::Result<()> {
    if let Some(u) = proxy_url(&config.network)? {
        let at = format!(
            "{}:{}",
            u.host_str().unwrap_or_default(),
            u.port_or_known_default().unwrap_or(80)
        )
        .replace("localhost", "127.0.0.1");
        for own in [&config.proxy.listen, &config.intercept.listen] {
            if own.replace("localhost", "127.0.0.1") == at {
                bail!("network.proxy points at parda itself; it is for your network's proxy");
            }
        }
    }
    roots(&config.network).map(|_| ())
}

fn roots(n: &NetworkConfig) -> anyhow::Result<Vec<reqwest::Certificate>> {
    let f = n.extra_ca.trim();
    if f.is_empty() {
        return Ok(Vec::new());
    }
    let pem = std::fs::read(f).with_context(|| format!("network.extra_ca: reading {f}"))?;
    let v = reqwest::Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("network.extra_ca: {f} holds no certificates"))?;
    if v.is_empty() {
        bail!("network.extra_ca: {f} holds no certificates");
    }
    Ok(v)
}

/// An upstream client that follows `[network]`.
pub fn client(mut b: reqwest::ClientBuilder, n: &NetworkConfig) -> anyhow::Result<reqwest::Client> {
    if let Some(u) = proxy_url(n)? {
        // An upstream on this computer (a local gateway) is never behind it.
        b = b.proxy(
            reqwest::Proxy::all(u)?
                .no_proxy(reqwest::NoProxy::from_string("localhost,127.0.0.1,::1")),
        );
    }
    for c in roots(n)? {
        b = b.add_root_certificate(c);
    }
    Ok(b.build()?)
}

/// One question to a server, for commands that run outside the daemon.
/// Returns the answer's status code and text.
pub fn fetch(url: &str, n: &NetworkConfig) -> anyhow::Result<(u16, String)> {
    let c = client(
        reqwest::Client::builder()
            .user_agent("parda")
            .timeout(std::time::Duration::from_secs(30)),
        n,
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let r = c.get(url).send().await?;
            Ok((r.status().as_u16(), r.text().await?))
        })
}

/// The same proxy for blind tunnels.
pub fn tunnel(n: &NetworkConfig) -> anyhow::Result<Option<TunnelProxy>> {
    let Some(u) = proxy_url(n)? else {
        return Ok(None);
    };
    let auth = (!u.username().is_empty()).then(|| {
        let plain = |s: &str| percent_decode(s);
        let pair = format!(
            "{}:{}",
            plain(u.username()),
            plain(u.password().unwrap_or(""))
        );
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair)
        )
    });
    Ok(Some(TunnelProxy {
        host: u
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .to_string(),
        port: u.port_or_known_default().unwrap_or(80),
        auth,
    }))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(proxy: &str) -> Config {
        let mut c = Config::default();
        c.network.proxy = proxy.into();
        c
    }

    #[test]
    fn addresses_are_checked_before_use() {
        for ok in [
            "",
            " ",
            "http://proxy.corp.example:8080",
            "http://u:p@10.0.0.1:3128",
        ] {
            check(&with(ok)).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "proxy.corp.example",
            "socks5://x:1",
            "http://127.0.0.1:8787",
            "http://localhost:8788",
        ] {
            assert!(check(&with(bad)).is_err(), "{bad}");
        }
        let mut c = Config::default();
        c.network.extra_ca = "/nonexistent.pem".into();
        assert!(check(&c).unwrap_err().to_string().contains("extra_ca"));
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.pem");
        std::fs::write(&f, "hello").unwrap();
        c.network.extra_ca = f.display().to_string();
        assert!(check(&c).is_err());
        std::fs::write(&f, parda_intercept::Ca::generate().unwrap().cert_pem()).unwrap();
        check(&c).unwrap();
        client(reqwest::Client::builder(), &c.network).unwrap();
    }

    #[test]
    fn the_tunnel_carries_the_password() {
        let t = tunnel(&with("http://ann:p%40ss@proxy.example:3128").network)
            .unwrap()
            .unwrap();
        assert_eq!((t.host.as_str(), t.port), ("proxy.example", 3128));
        // ann:p@ss
        assert_eq!(t.auth.as_deref(), Some("Basic YW5uOnBAc3M="));
        assert!(tunnel(&NetworkConfig::default()).unwrap().is_none());
    }
}
