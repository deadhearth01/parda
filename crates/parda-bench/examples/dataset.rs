//! How much of a labelled data set gets past parda, label by label.
//!
//!   cargo run --release -p parda-bench --example dataset -- FILE.jsonl MODEL MODELS_DIR
//!
//! One case per line: `{"text": …, "spans": [[start, end, "label"], …]}`
//! (byte offsets). `MODEL` is `none` or a model id. A value counts as hidden
//! when at least 80 % of its letters and digits were replaced; a replacement
//! touching no labelled value counts as extra. `SHOW=label` prints what got
//! through for a label, `SHOW=extra` what was replaced without a label.

use std::collections::BTreeMap;
use std::sync::Arc;

use parda_core::{Config, MlDetector};
use parda_detect::RulesFile;
use parda_engine::{Engine, EngineOptions};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    text: String,
    spans: Vec<(usize, usize, String)>,
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, model, models] = &args[..] else {
        anyhow::bail!("usage: dataset FILE.jsonl MODEL MODELS_DIR");
    };
    let cases: Vec<Case> = std::fs::read_to_string(file)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let ml: Option<Arc<dyn MlDetector>> = if model == "none" {
        None
    } else {
        Some(parda_ml::load_detector(
            std::path::Path::new(models),
            model,
            parda_ml::ExecutionProvider::Auto,
            0.4,
        )?)
    };
    let show = std::env::var("SHOW").unwrap_or_default();
    let dir = tempfile::tempdir()?;
    let mut config = Config::default();
    config.detect.model = model.clone();
    config.detect.ml_timeout_ms = 30_000;
    let engine = Engine::open(
        EngineOptions {
            config,
            rules: RulesFile::default(),
            data_dir: dir.path().to_path_buf(),
            use_keyring: false,
        },
        ml,
    )?;
    let mut labels: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
    let (mut extra, mut replaced, mut refused, mut wrong) = (0u32, 0u32, 0u32, 0u32);
    let mut words = 0usize;
    let mut ms: Vec<f64> = Vec::with_capacity(cases.len());
    for (n, c) in cases.iter().enumerate() {
        words += c.text.split_whitespace().count();
        // A scope each: what one document taught must not help the next.
        let scope = format!("case-{n}");
        let t = std::time::Instant::now();
        let r = match engine.redact(&c.text, &scope) {
            Ok(r) => r,
            Err(e) => {
                refused += 1;
                if show == "refused" {
                    println!("{e}");
                }
                continue;
            }
        };
        ms.push(t.elapsed().as_secs_f64() * 1e3);
        if engine.restore(&r.text, &scope) != c.text {
            wrong += 1;
        }
        let mut hidden = vec![false; c.text.len()];
        for x in &r.replaced {
            replaced += 1;
            hidden[x.original_span.start..x.original_span.end].fill(true);
            let (s, e) = (x.original_span.start, x.original_span.end);
            if !c.spans.iter().any(|(a, b, _)| *a < e && s < *b) {
                extra += 1;
                if show == "extra" {
                    let a = c.text[..s]
                        .char_indices()
                        .rev()
                        .take(30)
                        .last()
                        .map_or(s, |x| x.0);
                    println!("{}: {:?} after {:?}", x.kind, &c.text[s..e], &c.text[a..s]);
                }
            }
        }
        for (s, e, l) in &c.spans {
            let b = c.text.as_bytes();
            let (mut all, mut ok) = (0, 0);
            for i in *s..*e {
                if b[i].is_ascii_alphanumeric() || !b[i].is_ascii() {
                    all += 1;
                    ok += usize::from(hidden[i]);
                }
            }
            let x = labels.entry(l).or_default();
            x.0 += 1;
            if ok * 5 >= all * 4 {
                x.1 += 1;
            } else if show == *l {
                let a = c.text[..*s]
                    .char_indices()
                    .rev()
                    .take(40)
                    .last()
                    .map_or(*s, |x| x.0);
                println!("{:?} after {:?}", &c.text[*s..*e], &c.text[a..*s]);
            }
        }
    }
    ms.sort_by(f64::total_cmp);
    let mut rows: Vec<_> = labels.into_iter().collect();
    rows.sort_by_key(|(_, (n, _))| std::cmp::Reverse(*n));
    for (l, (n, ok)) in &rows {
        println!(
            "{l:<32} {ok:>6}/{n:<6} {:>6.1}%",
            100.0 * f64::from(*ok) / f64::from(*n)
        );
    }
    println!(
        "{} texts, {words} words; replaced {replaced}, {extra} of them unlabelled ({:.2} per 1000 words); \
         {refused} refused, {wrong} not restored exactly; median {:.2} ms, p95 {:.2} ms",
        cases.len(),
        1000.0 * f64::from(extra) / words as f64,
        ms.get(ms.len() / 2).unwrap_or(&0.0),
        ms.get(ms.len() * 95 / 100).unwrap_or(&0.0),
    );
    Ok(())
}
