//! How long do the engine's hot paths take, and how do they grow with the
//! vault?
//!
//!   cargo run --release -p parda-engine --example speed

use std::time::Instant;

use parda_core::Config;
use parda_detect::RulesFile;
use parda_engine::{Engine, EngineOptions};

fn engine() -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.detect.model = "none".into();
    let e = Engine::open(
        EngineOptions {
            config,
            rules: RulesFile::default(),
            data_dir: dir.path().join("data"),
            use_keyring: false,
        },
        None,
    )
    .unwrap();
    (dir, e)
}

/// Median time of `runs` calls, in microseconds.
fn median(runs: usize, mut f: impl FnMut(usize)) -> f64 {
    let mut v: Vec<f64> = (0..runs)
        .map(|i| {
            let t = Instant::now();
            f(i);
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn main() {
    let max: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    println!("{:<46} {:>12}", "", "median µs");
    for vault in [0usize, 1_000, 5_000, 20_000] {
        if vault > max {
            break;
        }
        let (_d, e) = engine();
        // Fill the vault with distinct e-mail addresses.
        for chunk in (0..vault).collect::<Vec<_>>().chunks(2_000) {
            let text: String = chunk
                .iter()
                .map(|i| format!("mail person{i}@example{}.com now\n", i % 97))
                .collect();
            e.redact(&text, "global").unwrap();
        }
        println!("vault with {vault} values");
        let line = |what: &str, us: f64| println!("  {what:<44} {us:>12.1}");
        line(
            "chat message, value seen before",
            median(50, |i| {
                e.redact(&format!("note {i}: ask ravi.k@corp.in today"), "global")
                    .unwrap();
            }),
        );
        line(
            "chat message with a new value",
            median(20, |i| {
                e.redact(
                    &format!(
                        "please call +91 98{:03} {:05} today",
                        vault % 997,
                        10_000 + i
                    ),
                    "global",
                )
                .unwrap();
            }),
        );
        let answer = "Sure, I have written to [EMAIL_1] and will call [PHONE_1] tomorrow.";
        line(
            "restore an answer",
            median(50, |_| {
                e.restore(answer, "global");
            }),
        );
        line(
            "stream 200 chunks of an answer",
            median(10, |_| {
                let mut s = e.stream_restorer("global");
                for i in 0..200 {
                    s.push(["Hello ", "there [EMA", "IL_1] an", "d so on "][i % 4]);
                }
                s.finish();
            }),
        );
    }
    let (_d, e) = engine();
    let turn = "User: please review the function below and ask Priya Sharma (priya.s@acme.in, +91 98765 43210) if the retry logic in `fetch_all` is right.\nfn fetch_all(urls: &[Url]) -> Result<Vec<Response>> { urls.iter().map(|u| client.get(u).send()).collect() }\n";
    let big = turn.repeat(1_000_000 / turn.len());
    let turns: Vec<String> = (0..500)
        .map(|i| format!("{i} {}", turn.repeat(9)))
        .collect();
    let refs: Vec<&str> = turns.iter().map(String::as_str).collect();
    println!(
        "a conversation of 500 messages, {} KB",
        turns.iter().map(String::len).sum::<usize>() / 1024
    );
    for what in ["first time", "again (every later turn)"] {
        println!(
            "  {what:<44} {:>12.1}",
            median(1, |_| {
                e.redact_many(&refs, "chat").unwrap();
            })
        );
    }
    println!("one request of {} KB", big.len() / 1024);
    println!(
        "  {:<44} {:>12.1}",
        "first time",
        median(5, |i| {
            e.redact(&format!("{i}{big}"), "global").unwrap();
        })
    );
    println!(
        "  {:<44} {:>12.1}",
        "again",
        median(5, |_| {
            e.redact(&big, "global").unwrap();
        })
    );
}
