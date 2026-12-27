//! Stress test: thousands of generated texts, every kind of personal data in
//! every format people write it, inside every kind of text an AI tool sends.
//!
//! For each text the redacted output must not hold the value, and restoring
//! it must give back exactly the input. The generator is seeded, so a failure
//! repeats.
//!
//!   STRESS_CASES=20 cargo test --release -p parda-engine --test stress -- --nocapture

mod people;
mod prompts;
mod values;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use parda_core::{Config, Style};
use parda_detect::RulesFile;
use parda_engine::{Engine, EngineOptions};

/// Is `v` in `text` as a word of its own (`294` is not in `4294967295`)?
pub fn holds(text: &str, v: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    text.match_indices(v).any(|(i, _)| {
        !word(text[..i].chars().next_back()) && !word(text[i + v.len()..].chars().next())
    })
}

/// A small deterministic generator (xorshift64*).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() >> 33) as usize % n
    }
    pub fn pick<'a, T: ?Sized>(&mut self, v: &[&'a T]) -> &'a T {
        v[self.below(v.len())]
    }
    pub fn digits(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(b'0' + self.below(10) as u8))
            .collect()
    }
    pub fn from(&mut self, set: &str, n: usize) -> String {
        let b = set.as_bytes();
        (0..n).map(|_| char::from(b[self.below(b.len())])).collect()
    }
}

pub fn engine(style: Style) -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.detect.model = "none".into();
    config.replace.style = style;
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

/// Text around a value that says nothing about it.
const PLAIN: &[&str] = &[
    "{v}",
    "Value: {v}.",
    "({v})",
    "\"{v}\"",
    "'{v}'",
    "| {v} |",
    "<td>{v}</td>",
    "a,{v},b",
    "Here it is: {v}, thanks",
    "**{v}**",
    "- {v}\n- done",
    "ये रहा {v} देख लो",
    "is {v} right?",
    "[{v}]",
    "\tfoo\t{v}\tbar",
    "first line\n{v}\nlast line",
    "{\"value\": \"{v}\"}",
    "{\\\"value\\\": \\\"{v}\\\"}",
    "SELECT * FROM t WHERE x = '{v}';",
    "2026-01-04 10:22:31 INFO user said {v}",
    "Please update it to {v} before Friday and let me know once it is done.",
    "print(\"{v}\")",
    "    value: {v}",
    "👉 {v} 👈",
    "“{v}”",
];

/// Text that names the value. `{k}` is the name, `{s}` the name in
/// snake_case, `{K}` with a capital.
const NAMED: &[&str] = &[
    "my {k} is {v}",
    "{K}: {v}",
    "{K} - {v}",
    "{k} number is {v}",
    "{K} No. {v}",
    "{K} no: {v}",
    "{\"{s}\": \"{v}\"}",
    "{s} = \"{v}\"",
    "{s}: {v}",
    "{s}={v}",
    "**{K}:** {v}",
    "| {K} | {v} |",
    "mera {k} {v} hai",
    "mera {k} number hai {v}",
    "{K}\n{v}",
    "{K}\t{v}",
    "<{s}>{v}</{s}>",
    "Here is my {k} {v} please check",
    "the {k} of Ravi Kumar is {v}",
    "my {k}, {v}, was rejected",
    "{K} ({v})",
    "UPDATE users SET {s} = '{v}' WHERE id = 7;",
    "hey can you verify {k} number {v} for me",
    "{K} :- {v}",
    "{K} => {v}",
];

fn fill(template: &str, v: &str, k: &str) -> String {
    let mut cap = k.to_string();
    if let Some(c) = k.chars().next() {
        cap = c.to_uppercase().collect::<String>() + &k[c.len_utf8()..];
    }
    template
        .replace("{k}", k)
        .replace("{K}", &cap)
        .replace("{s}", &k.replace([' ', '-', '\''], "_"))
        .replace("{v}", v)
}

fn cases_per_format() -> usize {
    std::env::var("STRESS_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(12)
}

struct Failure {
    kind: &'static str,
    text: String,
    redacted: String,
    value: String,
}

/// Run `texts` (kind, text, value) on every core; returns the failures.
fn run(texts: &[(&'static str, String, String)], style: Style) -> Vec<Failure> {
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(4));
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let (_dir, e) = engine(style);
                    let mut failed = Vec::new();
                    let mut n = 0;
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some((kind, text, value)) = texts.get(i) else {
                            return failed;
                        };
                        // Values are unrelated: keep the vault small.
                        n += 1;
                        let scope = format!("s{}", n / 200);
                        let r = e.redact(text, &scope).unwrap();
                        assert_eq!(e.restore(&r.text, &scope), *text, "round trip");
                        if holds(&r.text, value) {
                            failed.push(Failure {
                                kind,
                                text: text.clone(),
                                redacted: r.text,
                                value: value.clone(),
                            });
                        }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    })
}

/// Print failures per kind and return `(failed, total)` per kind.
fn report(
    title: &str,
    texts: &[(&'static str, String, String)],
    failures: &[Failure],
) -> BTreeMap<&'static str, (usize, usize)> {
    let mut by: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    for (k, _, _) in texts {
        by.entry(k).or_default().1 += 1;
    }
    for f in failures {
        by.entry(f.kind).or_default().0 += 1;
    }
    println!("{title}: {} texts, {} leaked", texts.len(), failures.len());
    let show: usize = std::env::var("STRESS_SHOW")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    for (k, (bad, all)) in &by {
        if *bad > 0 {
            println!("  {k:<18} {bad}/{all}");
            for f in failures.iter().filter(|f| f.kind == *k).take(show) {
                println!(
                    "      {:?}\n        value {:?}\n        sent  {:?}",
                    f.text, f.value, f.redacted
                );
            }
        }
    }
    by
}

/// Values recognisable on their own, wherever they stand.
#[test]
fn unnamed_values_never_leak() {
    let mut rng = Rng::new(11);
    let mut texts = Vec::new();
    for f in values::FORMATS.iter().filter(|f| f.alone) {
        for t in PLAIN {
            for _ in 0..cases_per_format() {
                let v = (f.make)(&mut rng);
                texts.push((f.kind, fill(t, &v, ""), v));
            }
        }
    }
    let failures = run(&texts, Style::Token);
    report("unnamed values", &texts, &failures);
    assert!(texts.len() > 3000, "{}", texts.len());
    assert!(failures.is_empty(), "{} leaked", failures.len());
}

/// Values introduced by their name, valid or not.
#[test]
fn named_values_never_leak() {
    let mut rng = Rng::new(12);
    let mut texts = Vec::new();
    for f in values::FORMATS {
        for t in NAMED {
            for name in f.names {
                for _ in 0..cases_per_format().div_ceil(3) {
                    let v = (f.make)(&mut rng);
                    texts.push((f.kind, fill(t, &v, name), v));
                }
            }
        }
    }
    let failures = run(&texts, Style::Token);
    report("named values", &texts, &failures);
    assert!(texts.len() > 5000, "{}", texts.len());
    assert!(failures.is_empty(), "{} leaked", failures.len());
}

/// Realistic stand-ins must hide and restore exactly as tags do.
#[test]
fn realistic_stand_ins_round_trip() {
    let mut rng = Rng::new(13);
    let mut texts = Vec::new();
    for f in values::FORMATS {
        for t in NAMED.iter().step_by(4) {
            if let Some(name) = f.names.first() {
                let v = (f.make)(&mut rng);
                texts.push((f.kind, fill(t, &v, name), v));
            }
        }
    }
    let failures = run(&texts, Style::Surrogate);
    report("stand-ins", &texts, &failures);
    assert!(failures.is_empty(), "{} leaked", failures.len());
}

/// People, in the sentences people write about them.
#[test]
fn people_are_found() {
    let mut rng = Rng::new(14);
    let mut texts = Vec::new();
    for t in people::SENTENCES {
        for _ in 0..cases_per_format() * 4 {
            let (group, name) = people::name(&mut rng);
            texts.push((group, t.replace("{n}", &name), name));
        }
    }
    let failures = run(&texts, Style::Token);
    let by = report("people", &texts, &failures);
    let recall = |k: &str| {
        by.get(k)
            .map_or(1.0, |(bad, all)| 1.0 - *bad as f64 / *all as f64)
    };
    for k in by.keys() {
        println!("  {k}: {:.4}", recall(k));
    }
    assert!(recall("known") >= 0.995, "known {}", recall("known"));
    assert!(recall("unseen") >= 0.90, "unseen {}", recall("unseen"));
}

/// Names typed in small letters.
#[test]
fn lower_case_people_are_found() {
    let mut rng = Rng::new(15);
    let mut texts = Vec::new();
    for t in people::LOWER_SENTENCES {
        for _ in 0..cases_per_format() * 6 {
            let name = people::common(&mut rng).to_lowercase();
            texts.push(("lower", t.replace("{n}", &name), name));
        }
    }
    let failures = run(&texts, Style::Token);
    let by = report("lower-case people", &texts, &failures);
    let (bad, all) = by["lower"];
    assert!((bad as f64) < 0.03 * all as f64, "{bad}/{all}");
}

/// Prompts written by hand, as people type them.
#[test]
fn real_prompts_never_leak() {
    let (_dir, e) = engine(Style::Token);
    let (mut all, mut leaked) = (0, 0);
    for (i, (text, values)) in prompts::PROMPTS.iter().enumerate() {
        let scope = format!("p{i}");
        let r = e.redact(text, &scope).unwrap();
        assert_eq!(e.restore(&r.text, &scope), *text);
        for v in *values {
            all += 1;
            if holds(&r.text, v) {
                leaked += 1;
                println!("leaked {v:?}\n   {text:?}\n   {:?}", r.text);
            }
        }
    }
    println!("prompts: {leaked} of {all} values leaked");
    assert_eq!(leaked, 0);
}

/// Ordinary text must pass unchanged: redacting it would make the AI worse.
#[test]
fn ordinary_text_is_left_alone() {
    let (_dir, e) = engine(Style::Token);
    let mut changed = Vec::new();
    for t in values::ORDINARY {
        let r = e.redact(t, "global").unwrap();
        if r.text != *t {
            changed.push((t, r.text));
        }
    }
    for (t, r) in &changed {
        println!("changed {t:?}\n     to {r:?}");
    }
    let limit = values::ORDINARY.len() / 50;
    println!(
        "ordinary text: {} of {} changed",
        changed.len(),
        values::ORDINARY.len()
    );
    assert!(changed.len() <= limit, "{} changed", changed.len());
}

/// Whole documents: several values at once, long filler, every value gone.
#[test]
fn mixed_documents_never_leak() {
    let mut rng = Rng::new(16);
    let (_dir, e) = engine(Style::Token);
    for i in 0..cases_per_format() * 40 {
        let mut text = String::new();
        let mut hidden = Vec::new();
        for _ in 0..12 {
            let f = &values::FORMATS[rng.below(values::FORMATS.len())];
            let v = (f.make)(&mut rng);
            let name = rng.pick(f.names);
            text.push_str(&fill(rng.pick(NAMED), &v, name));
            text.push_str(rng.pick(&["\n", "\n\n", ". ", " — ", "; "]));
            if rng.below(3) == 0 {
                text.push_str(rng.pick(values::ORDINARY));
                text.push('\n');
            }
            hidden.push((f.kind, v));
        }
        let scope = format!("d{i}");
        let r = e.redact(&text, &scope).unwrap();
        for (k, v) in &hidden {
            assert!(
                !holds(&r.text, v),
                "{k} {v:?} leaked:\n{text}\n--\n{}",
                r.text
            );
        }
        assert_eq!(e.restore(&r.text, &scope), text);
    }
}
