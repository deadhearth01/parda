//! The rule tier: structured identifiers, contacts and secrets.
//!
//! The text is scanned once per *trigger* rather than once per rule:
//!
//! * one Aho-Corasick pass finds every keyword ("aadhaar", "password") and
//!   every distinctive prefix (`ghp_`, `sk-ant-`, `AKIA`); each hit is
//!   checked where it stands ([`keyed`], [`secrets`]);
//! * one pass over runs of letters and digits classifies numbers and ids by
//!   shape, then by checksum ([`numbers`], [`ids`]);
//! * `@`, `://`, `:` and address words are found with fast byte searches
//!   ([`contact`], [`net`], [`address`]).
//!
//! A long text with nothing in it costs little more than reading it.
//! Findings may overlap; the engine applies core's merge policy.

mod address;
mod checks;
mod contact;
mod dates;
mod ids;
mod keyed;
mod net;
mod normalize;
mod numbers;
mod secrets;

use crate::Detector;
use parda_core::{Detection, EntityKind, Source, Span};

/// Rule packs, as a bit set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Packs(u8);

impl Packs {
    const GLOBAL: u8 = 1;
    const INDIA: u8 = 2;
    const US_UK: u8 = 4;
    const SECRETS: u8 = 8;
    const WORLD: u8 = 16;

    fn has(self, pack: u8) -> bool {
        self.0 & pack != 0
    }
}

pub struct RuleDetector {
    packs: Packs,
    dates: bool,
}

impl RuleDetector {
    pub fn new(packs: &[String], dates: bool) -> Self {
        let mut bits = 0;
        for pack in packs {
            bits |= match pack.as_str() {
                "global" => Packs::GLOBAL,
                "india" => Packs::INDIA,
                "us_uk" => Packs::US_UK,
                "secrets" => Packs::SECRETS,
                "world" => Packs::WORLD,
                _ => {
                    tracing::warn!(pack, "unknown rule pack; ignoring");
                    0
                }
            };
        }
        Self {
            packs: Packs(bits),
            dates,
        }
    }
}

/// The scan of one text.
struct Scan<'a> {
    text: &'a str,
    bytes: &'a [u8],
    packs: Packs,
    dates: bool,
    out: Vec<Detection>,
    /// End of the last address found: words inside it open no other.
    address_end: usize,
    spelled_end: usize,
    /// A word known to be a street word where it stands, though it is an
    /// everyday one ("72 Jones drive").
    street_at: usize,
}

impl<'a> Scan<'a> {
    fn push(&mut self, start: usize, end: usize, kind: EntityKind, score: f32, validated: bool) {
        if start >= end
            || !self.text.is_char_boundary(start)
            || !self.text.is_char_boundary(end)
            || !bounded(self.text, start, end)
        {
            return;
        }
        self.out.push(Detection {
            span: Span { start, end },
            kind,
            score,
            source: Source::Rule { validated },
        });
    }

    /// [`push`](Self::push) for a whole table cell, whatever is next to it.
    fn push_loose(&mut self, start: usize, end: usize, kind: EntityKind, score: f32) {
        self.out.push(Detection {
            span: Span { start, end },
            kind,
            score,
            source: Source::Rule { validated: false },
        });
    }

    fn str(&self, start: usize, end: usize) -> &'a str {
        &self.text[start..end]
    }

    fn byte(&self, i: usize) -> u8 {
        self.bytes.get(i).copied().unwrap_or(0)
    }

    /// 0.2 more when one of `words` stands shortly before.
    fn boost(&self, start: usize, base: f32, words: &[&str]) -> f32 {
        if has_context(self.text, start, 40, words) {
            (base + 0.2).min(1.0)
        } else {
            base
        }
    }

    /// Does nothing word-like touch `at` from the left?
    fn free_before(&self, at: usize) -> bool {
        !self.text[..at].chars().next_back().is_some_and(is_word)
    }

    fn free_after(&self, at: usize) -> bool {
        !self.text[at..].chars().next().is_some_and(is_word)
    }

    /// Identifiers built like one already found: a record that says
    /// "MRN MED20071555" once goes on about MED46187229 without a label.
    fn siblings(&mut self) {
        let mut shapes: Vec<(Vec<u8>, EntityKind)> = Vec::new();
        for d in &self.out {
            if matches!(
                d.kind,
                EntityKind::HealthId
                    | EntityKind::PersonalId
                    | EntityKind::BankAccount
                    | EntityKind::DrivingLicence
                    | EntityKind::DeviceId
                    | EntityKind::IndianVehicleReg
            ) && let Some(s) = shape(self.str(d.span.start, d.span.end))
                && !shapes.iter().any(|(x, _)| *x == s)
                && shapes.len() < 16
            {
                shapes.push((s, d.kind.clone()));
            }
        }
        if shapes.is_empty() {
            return;
        }
        let mut found = Vec::new();
        let b = self.bytes;
        let token = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
        let mut i = 0;
        while i < b.len() {
            if !token(b[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < b.len() && token(b[i]) {
                i += 1;
            }
            if (6..=32).contains(&(i - start))
                && let Some(s) = shape(self.str(start, i))
                && let Some((_, k)) = shapes.iter().find(|(x, _)| *x == s)
            {
                found.push((start, i, k.clone()));
            }
        }
        for (s, e, k) in found {
            self.push(s, e, k, 0.65, false);
        }
    }

    /// Visit the maximal runs of ASCII letters and digits.
    fn runs(&mut self) {
        let b = self.bytes;
        let mut i = 0;
        // Findings of one run may cover later runs; `skip` avoids finding
        // tails of a number that was already taken whole.
        let mut skip = 0;
        while i < b.len() {
            let c = CLASS[b[i] as usize];
            if c == 0 {
                i += 1;
                continue;
            }
            let start = i;
            let mut seen = 0u8;
            while i < b.len() {
                let c = CLASS[b[i] as usize];
                if c == 0 {
                    break;
                }
                seen |= c;
                i += 1;
            }
            let end = i;
            if end - start == 2 {
                self.dashed_mac(start);
            }
            if seen == UPPER && matches!(self.byte(end), b'-' | b'_') {
                self.told_by_prefix(start, end);
            }
            if seen == LOWER && matches!(self.byte(end), b'.' | b'_') {
                self.two_names(start, end);
            }
            if seen & DIGIT == 0 {
                self.address_word(start, end);
                if matches!(end - start, 3..=6) && self.packs.has(Packs::GLOBAL) {
                    self.spelled_number(start, end);
                }
            }
            if seen & DIGIT == 0 && !(seen == UPPER && end - start == 2) {
                // No digit: only two capitals ("MH 12 AB 1234") go on.
                if seen & UPPER != 0
                    && end - start > 2
                    && self.byte(end) == b' '
                    && self.byte(end + 1).is_ascii_digit()
                {
                    self.month_date(start, end);
                }
                continue;
            }
            if b[start].is_ascii_digit() {
                if start >= skip {
                    skip = self.number(start, end);
                }
                if seen == DIGIT && matches!(end - start, 3 | 5 | 6) {
                    self.coded_place(start, end);
                }
            }
            if seen & UPPER == 0 && self.packs.has(Packs::GLOBAL) {
                self.name_with_digits(start, end);
            }
            self.identifier(start, end, seen);
            if seen & (LOWER | UPPER) != 0 || end - start >= 20 {
                self.random_token(start, end);
            }
        }
    }
}

/// What an identifier looks like: digits as `9`, a word of capitals in front
/// as it is, other letters as `A`. `None` if too plain to recognise others by.
fn shape(v: &str) -> Option<Vec<u8>> {
    let b = v.as_bytes();
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let head = b.iter().take_while(|c| c.is_ascii_uppercase()).count();
    if digits < 5
        || head == 0
        || b.iter().any(|c| c.is_ascii_lowercase() || *c == b' ')
        || !b.last().is_some_and(u8::is_ascii_alphanumeric)
        || v.len() < 7
    {
        return None;
    }
    Some(
        b.iter()
            .enumerate()
            .map(|(i, c)| match c {
                b'0'..=b'9' => b'9',
                _ if head >= 2 && i < head => *c,
                b'A'..=b'Z' => b'A',
                c => *c,
            })
            .collect(),
    )
}

const DIGIT: u8 = 1;
const UPPER: u8 = 2;
const LOWER: u8 = 4;

/// Character classes of ASCII letters and digits; 0 for everything else.
static CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = match i as u8 {
            b'0'..=b'9' => DIGIT,
            b'A'..=b'Z' => UPPER,
            b'a'..=b'z' => LOWER,
            _ => 0,
        };
        i += 1;
    }
    t
};

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// An alphanumeric/underscore next to a rule match means it is part of a token.
fn bounded(text: &str, start: usize, end: usize) -> bool {
    !text[..start].chars().next_back().is_some_and(is_word)
        && !text[end..].chars().next().is_some_and(is_word)
}

/// Byte-limited context, rounded inward to preserve UTF-8 boundaries.
fn has_context(text: &str, start: usize, window: usize, words: &[&str]) -> bool {
    let mut from = start.saturating_sub(window);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let bytes = text.as_bytes();
    // `user_phone`, `phoneNumber` name the value too.
    let mut open = !text[..from]
        .chars()
        .next_back()
        .is_some_and(char::is_alphanumeric);
    let mut i = from;
    while i < start {
        let c = if bytes[i].is_ascii() {
            bytes[i] as char
        } else {
            text[i..].chars().next().unwrap_or(' ')
        };
        if open && !c.is_whitespace() {
            let first = bytes[i].to_ascii_lowercase();
            for w in words {
                let w = w.as_bytes();
                let end = i + w.len();
                if w[0] == first
                    && end <= start
                    && bytes[i..end].eq_ignore_ascii_case(w)
                    && !text[end..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_lowercase() || c.is_numeric())
                {
                    return true;
                }
            }
        }
        open = !c.is_alphanumeric();
        i += c.len_utf8();
    }
    false
}

impl Detector for RuleDetector {
    fn name(&self) -> &str {
        "rules"
    }

    fn detect(&self, text: &str) -> Vec<Detection> {
        if self.packs.0 == 0 || text.is_empty() {
            return Vec::new();
        }
        // Digits of other scripts, full-width text and invisible characters
        // are read as plain ASCII, then mapped back.
        let mut found = match normalize::normalized(text) {
            None => self.scan(text),
            Some(n) => self
                .scan(&n.text)
                .into_iter()
                .filter_map(|mut d| {
                    d.span = n.original(d.span)?;
                    bounded(text, d.span.start, d.span.end).then_some(d)
                })
                .collect(),
        };
        found.sort_by(|a, b| {
            (a.span, &a.kind)
                .cmp(&(b.span, &b.kind))
                .then(b.source.rank().cmp(&a.source.rank()))
                .then(b.score.total_cmp(&a.score))
        });
        found.dedup_by(|a, b| a.span == b.span && a.kind == b.kind);
        found
    }
}

impl RuleDetector {
    fn scan(&self, text: &str) -> Vec<Detection> {
        let mut s = Scan {
            text,
            bytes: text.as_bytes(),
            packs: self.packs,
            dates: self.dates,
            out: Vec::new(),
            address_end: 0,
            spelled_end: 0,
            street_at: usize::MAX,
        };
        s.keywords();
        s.runs();
        s.at_signs();
        s.urls();
        s.colons();
        s.tables();
        s.siblings();
        s.out
    }
}
