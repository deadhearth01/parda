//! Developer probe: what do the built-in tiers find, and how fast?
//!
//!   cargo run --release -p parda-detect --example detect_probe -- golden FILE.jsonl
//!   cargo run --release -p parda-detect --example detect_probe -- corpus FILE...
//!   echo "text" | cargo run --release -p parda-detect --example detect_probe

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Instant;

use parda_detect::{Detector, NameDetector, RuleDetector};

fn rules() -> RuleDetector {
    RuleDetector::new(
        &["global", "india", "us_uk", "secrets"].map(String::from),
        false,
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (names, rules) = (NameDetector, rules());
    match args.first().map(String::as_str) {
        Some("golden") => {
            let (mut gold, mut hit, mut extra) = (0, 0, 0);
            for line in std::fs::read_to_string(&args[1]).unwrap().lines() {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                let text = v["text"].as_str().unwrap();
                let found: Vec<&str> = names
                    .detect(text)
                    .iter()
                    .map(|d| &text[d.span.start..d.span.end])
                    .collect::<Vec<_>>();
                let mut want: Vec<&str> = Vec::new();
                for e in v["entities"].as_array().into_iter().flatten() {
                    if e["kind"] == "Person" {
                        want.push(
                            &text[e["start"].as_u64().unwrap() as usize
                                ..e["end"].as_u64().unwrap() as usize],
                        );
                    }
                }
                gold += want.len();
                let ok = |f: &&str| want.iter().any(|w| w == f);
                hit += found.iter().filter(|f| ok(f)).count();
                extra += found.iter().filter(|f| !ok(f)).count();
                if found != want {
                    println!("want {want:?}\n got {found:?}\n   {text}");
                }
            }
            println!("exact {hit}/{gold}, other findings {extra}");
        }
        Some("corpus") => {
            for f in &args[1..] {
                let text = String::from_utf8_lossy(&std::fs::read(f).unwrap()).into_owned();
                let words = text.split_whitespace().count();
                let mut seen: BTreeMap<(String, &str), usize> = BTreeMap::new();
                let t = Instant::now();
                let found = names.detect(&text);
                let name_ms = t.elapsed().as_secs_f64() * 1000.0;
                let t = Instant::now();
                let ruled = rules.detect(&text);
                let rule_ms = t.elapsed().as_secs_f64() * 1000.0;
                for d in found.iter().chain(&ruled) {
                    *seen
                        .entry((d.kind.to_string(), &text[d.span.start..d.span.end]))
                        .or_default() += 1;
                }
                let mut v: Vec<_> = seen.into_iter().collect();
                v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
                let mb = text.len() as f64 / 1e6;
                println!(
                    "== {f}: {words} words, names {} ({:.2}/1k words), names {:.1} ms/MB, rules {:.1} ms/MB",
                    found.len(),
                    found.len() as f64 * 1000.0 / words as f64,
                    name_ms / mb,
                    rule_ms / mb
                );
                let n: usize = std::env::var("TOP")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(40);
                for ((k, w), n) in v.iter().take(n) {
                    println!(
                        "{n:6} {k:10} {}",
                        w.replace('\n', "\\n").chars().take(80).collect::<String>()
                    );
                }
            }
        }
        // Findings equal to WORD, with the text around them.
        Some("why") => {
            let text = String::from_utf8_lossy(&std::fs::read(&args[1]).unwrap()).into_owned();
            for d in names.detect(&text).iter().chain(&rules.detect(&text)) {
                if args[2..].iter().any(|w| w == d.text(&text)) {
                    let mut a = d.span.start.saturating_sub(40);
                    while !text.is_char_boundary(a) {
                        a -= 1;
                    }
                    let mut b = (d.span.end + 40).min(text.len());
                    while !text.is_char_boundary(b) {
                        b += 1;
                    }
                    println!("{:.2} {} {:?}", d.score, d.kind, &text[a..b]);
                }
            }
        }
        _ => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).unwrap();
            for line in text.lines() {
                println!("{line}");
                for d in names.detect(line).iter().chain(&rules.detect(line)) {
                    println!(
                        "    {:<12} {:.2} {:?}",
                        d.kind.to_string(),
                        d.score,
                        d.text(line)
                    );
                }
            }
        }
    }
}
