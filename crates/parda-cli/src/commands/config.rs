//! `parda config`: read and change any setting from the command line.

use anyhow::{Context, bail};
use parda_core::Config;
use parda_daemon::{load_config, write_private};
use parda_ipc::Request;

use super::{daemon_client, paths};

fn current() -> anyhow::Result<Config> {
    let p = paths()?;
    match daemon_client(&p)? {
        Some(mut c) => {
            let v = c.call(Request::ConfigGet)?;
            Ok(Config::from_toml_str(
                v["toml"].as_str().unwrap_or_default(),
            )?)
        }
        None => load_config(&p),
    }
}

/// Validate and store `config`, applying it to a running daemon at once.
/// Returns true if part of it needs a restart.
fn store(config: &Config) -> anyhow::Result<bool> {
    let p = paths()?;
    p.ensure()?;
    let toml = config.to_toml_string()?;
    match daemon_client(&p)? {
        Some(mut c) => {
            let v = c.call(Request::ConfigSet { toml })?;
            Ok(v["restart_required"].as_bool() == Some(true))
        }
        None => {
            parda_daemon::network::check(config)?;
            write_private(&p.config_file(), &toml)?;
            Ok(false)
        }
    }
}

/// `config` as a tree with every setting present, the defaults included.
fn tree(config: &Config) -> anyhow::Result<serde_json::Value> {
    let mut v = serde_json::to_value(config)?;
    // Left out of the file while it is the default.
    if v["intercept"]["hosts"].is_null() {
        v["intercept"]["hosts"] = serde_json::to_value(&config.intercept.hosts)?;
    }
    Ok(v)
}

fn walk(v: &serde_json::Value, path: &str, out: &mut Vec<(String, String)>) {
    match v {
        serde_json::Value::Object(m) if !m.is_empty() => {
            for (k, x) in m {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                walk(x, &p, out);
            }
        }
        serde_json::Value::Object(_) => {}
        x => out.push((path.to_string(), x.to_string())),
    }
}

fn lookup<'a>(v: &'a serde_json::Value, key: &str) -> anyhow::Result<&'a serde_json::Value> {
    let mut at = v;
    for part in key.split('.') {
        at = at.get(part).with_context(|| {
            format!("there is no setting `{key}`; `parda config list` shows them")
        })?;
    }
    Ok(at)
}

pub fn list(json: bool) -> anyhow::Result<()> {
    let v = tree(&current()?)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }
    let defaults = tree(&Config::default())?;
    let mut rows = Vec::new();
    walk(&v, "", &mut rows);
    for (k, x) in rows {
        // Both as they are printed: `x` is JSON text, not a string value.
        let default = lookup(&defaults, &k).map(ToString::to_string);
        let same = default.is_ok_and(|d| d == x);
        let mark = if same { " " } else { "*" };
        let short: String = x.chars().take(90).collect();
        let dots = if short.len() < x.len() { "…" } else { "" };
        println!("{mark} {k:<28} {short}{dots}");
    }
    println!("\n* changed from the default. Change one with `parda config set KEY VALUE`.");
    Ok(())
}

pub fn get(key: &str) -> anyhow::Result<()> {
    let v = tree(&current()?)?;
    match lookup(&v, key)? {
        serde_json::Value::String(s) => println!("{s}"),
        x => println!("{}", serde_json::to_string_pretty(x)?),
    }
    Ok(())
}

/// `value` read as JSON where the setting is not text: `true`, `5`,
/// `["a", "b"]`, or `a,b` for a list.
fn parse(old: Option<&serde_json::Value>, value: &str) -> serde_json::Value {
    use serde_json::Value as V;
    match old {
        Some(V::String(_)) => V::String(value.into()),
        Some(V::Array(_)) if !value.trim_start().starts_with('[') => value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| V::String(s.into()))
            .collect(),
        Some(V::Bool(_)) if matches!(value, "on" | "yes") => V::Bool(true),
        Some(V::Bool(_)) if matches!(value, "off" | "no") => V::Bool(false),
        _ => serde_json::from_str(value).unwrap_or_else(|_| V::String(value.into())),
    }
}

fn apply(config: &Config, key: &str, value: Option<&str>) -> anyhow::Result<Config> {
    let mut v = tree(config)?;
    let defaults = tree(&Config::default())?;
    let parts: Vec<&str> = key.split('.').collect();
    // `detect.actions.Email` and `proxy.upstreams.work` are open tables.
    let open = matches!(
        parts.as_slice(),
        ["detect", "actions", _] | ["proxy", "upstreams", _]
    );
    if !open {
        lookup(&defaults, key)?;
    }
    let (last, dirs) = parts.split_last().context("which setting?")?;
    let mut at = &mut v;
    for d in dirs {
        at = at
            .get_mut(*d)
            .with_context(|| format!("there is no setting `{key}`"))?;
    }
    let Some(table) = at.as_object_mut() else {
        bail!("there is no setting `{key}`");
    };
    match value {
        Some(value) => {
            let new = parse(table.get(*last), value);
            if table.get(*last).is_some_and(serde_json::Value::is_object) {
                bail!("`{key}` is a group of settings; name one of them");
            }
            table.insert((*last).to_string(), new);
        }
        None if open => {
            table.remove(*last);
        }
        None => {
            table.insert((*last).to_string(), lookup(&defaults, key)?.clone());
        }
    }
    // Back through the file format, which checks every value.
    let config: Config =
        serde_json::from_value(v).map_err(|e| anyhow::anyhow!("`{key}` cannot be that: {e}"))?;
    Ok(Config::from_toml_str(&config.to_toml_string()?)?)
}

pub fn set(key: &str, value: Option<&str>) -> anyhow::Result<()> {
    let new = apply(&current()?, key, value)?;
    let restart = store(&new)?;
    let v = tree(&new)?;
    let shown = lookup(&v, key).map_or_else(|_| "(removed)".into(), ToString::to_string);
    println!("{key} = {shown}");
    if restart {
        println!("restart parda for this to take effect: `parda restart`");
    }
    Ok(())
}

pub fn path() -> anyhow::Result<()> {
    println!("{}", paths()?.config_file().display());
    Ok(())
}

pub fn edit() -> anyhow::Result<()> {
    let p = paths()?;
    let f = p.config_file();
    if !f.exists() {
        p.ensure()?;
        write_private(&f, &Config::default().to_toml_string()?)?;
    }
    super::rules::open_editor(&f)?;
    load_config(&p).context("the file has an error; parda keeps its current settings")?;
    if let Some(mut c) = daemon_client(&p)? {
        c.call(Request::Reload)?;
        println!("applied");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read_as_the_setting_needs_them() {
        let d = Config::default();
        let c = apply(&d, "detect.ml_timeout_ms", Some("900")).unwrap();
        assert_eq!(c.detect.ml_timeout_ms, 900);
        let c = apply(&d, "detect.mode", Some("fast")).unwrap();
        assert_eq!(c.detect.mode, parda_core::Mode::Fast);
        let c = apply(&d, "detect.dates", Some("on")).unwrap();
        assert!(c.detect.dates);
        let c = apply(&d, "detect.packs", Some("global, india")).unwrap();
        assert_eq!(c.detect.packs, ["global", "india"]);
        let c = apply(&d, "intercept.hosts", Some("[\"a.example\"]")).unwrap();
        assert_eq!(c.intercept.hosts, ["a.example"]);
        let c = apply(&d, "detect.actions.email", Some("block")).unwrap();
        assert_eq!(
            c.action_for(&parda_core::EntityKind::Email),
            parda_core::Action::Block
        );
        let c = apply(&d, "proxy.upstreams.work", Some("https://llm.example")).unwrap();
        assert_eq!(c.proxy.upstreams["work"], "https://llm.example");
        // A listen address that looks like a number stays text.
        let c = apply(&d, "vault.ttl_days", Some("7")).unwrap();
        assert_eq!(c.vault.ttl_days, 7);
    }

    #[test]
    fn unset_goes_back_to_the_default() {
        let c = apply(&Config::default(), "detect.dates", Some("true")).unwrap();
        assert!(!apply(&c, "detect.dates", None).unwrap().detect.dates);
        let c = apply(&c, "proxy.upstreams.x", Some("https://x.example")).unwrap();
        let c = apply(&c, "proxy.upstreams.x", None).unwrap();
        assert!(c.proxy.upstreams.is_empty());
    }

    #[test]
    fn mistakes_are_refused_with_a_reason() {
        let d = Config::default();
        for (k, v) in [
            ("detect.nope", "1"),
            ("nope", "1"),
            ("detect", "1"),
            ("detect.mode", "loose"),
            ("detect.ml_timeout_ms", "soon"),
            ("detect.dates", "perhaps"),
            ("intercept.scope", "all"),
            ("detect.actions.Email", "delete"),
        ] {
            assert!(apply(&d, k, Some(v)).is_err(), "{k} = {v}");
        }
    }
}
