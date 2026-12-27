//! Finding surrogates in text and mapping them back to real values.
//!
//! One table per scope over the lower-cased surrogates (leftmost-longest,
//! ASCII case-insensitive). A match counts only at word boundaries; when the
//! longest match at a position fails that test, shorter surrogates starting
//! at the same position are tried. The replacement keeps the case the model
//! used (`ARJUN` → `RAVI`).

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;

use parda_core::EntityKind;
use parda_vault::surrogate::apply_case;

/// A vault mapping as held in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub surrogate: String,
    pub real: String,
    pub kind: EntityKind,
}

/// Kinds whose values are written in any case (names, e-mail addresses…):
/// a surrogate echoed in another case still restores, re-cased.
pub(crate) fn case_insensitive(kind: &EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::Person
            | EntityKind::Email
            | EntityKind::Upi
            | EntityKind::Organization
            | EntityKind::Address
            | EntityKind::Custom(_)
    )
}

/// Characters that make a run URL-like.
const URL_RUN_CHARS: &[char] = &['/', '?', '=', '&', '%', '\\', ':', '@'];
/// A run longer than this (in bytes) counts as URL-like.
const MAX_CLEAN_RUN: usize = 2048;

/// The URL rule used by url-safe restore: the run of non-ASCII-whitespace
/// characters before a position is URL-like when it holds any of
/// `/ ? = & % \ : @`, follows `www.`, or is longer than 2 KiB. A surrogate
/// after a URL-like run is never restored, so a value cannot be put back
/// into a link, image or query, whatever the syntax around it.
#[derive(Debug, Clone, Default)]
pub(crate) struct UrlRun {
    url_like: bool,
    len: usize,
    /// The last four characters, ASCII-lower-cased (0 for others).
    tail: u32,
}

impl UrlRun {
    pub(crate) fn feed(&mut self, c: char) {
        if c.is_ascii_whitespace() {
            *self = UrlRun::default();
            return;
        }
        self.len += c.len_utf8();
        let b = if c.is_ascii() {
            u32::from(c.to_ascii_lowercase() as u8)
        } else {
            0
        };
        self.tail = (self.tail << 8) | b;
        if self.len > MAX_CLEAN_RUN
            || URL_RUN_CHARS.contains(&c)
            || self.tail == u32::from_be_bytes(*b"www.")
        {
            self.url_like = true;
        }
    }

    pub(crate) fn advance(&mut self, text: &str) {
        text.chars().for_each(|c| self.feed(c));
    }

    pub(crate) fn url_like(&self) -> bool {
        self.url_like
    }
}

/// The matches of `found` (sorted, inside `text`) that do not follow a
/// URL-like run; `run` is the state at the start of `text` and is not
/// changed.
pub(crate) fn not_url_like(text: &str, found: &[Found], run: &UrlRun) -> Vec<Found> {
    let mut run = run.clone();
    let mut pos = 0;
    let mut out = Vec::with_capacity(found.len());
    for f in found {
        run.advance(&text[pos..f.start]);
        if !run.url_like() {
            out.push(*f);
        }
        run.advance(&text[f.start..f.end]);
        pos = f.end;
    }
    out
}

/// A surrogate occurrence: byte span and pattern id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found {
    pub start: usize,
    pub end: usize,
    pub pattern: usize,
}

/// One surrogate, lower-cased, and what it stands for.
struct Pattern {
    /// Every mapping whose surrogate lower-cases to this text.
    targets: Vec<Entry>,
    /// Does it start / end with a letter or digit?
    alnum_edges: (bool, bool),
}

/// Where a pattern can stand relative to its first word.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Shape {
    /// Bytes before the first word (`[` of `[NAME_1]`).
    lead: u32,
    len: u32,
}

/// The surrogates of a scope. Surrogates are added in place: nothing is
/// rebuilt when a vault of any size gets a new value.
///
/// A word-bounded occurrence of a surrogate starts its first word at a word
/// of the text, so the text's words are looked up in `words`; that gives the
/// few lengths a surrogate starting there can have, and each candidate is
/// looked up whole.
#[derive(Default)]
pub(crate) struct RestoreTable {
    patterns: Vec<Pattern>,
    /// Lower-cased surrogate → pattern. Ordered, for prefix queries.
    by_text: BTreeMap<Box<str>, usize>,
    exact: HashMap<Box<str>, usize, FastHash>,
    /// First word → shapes, leftmost start first, then longest first.
    words: HashMap<Box<str>, Vec<Shape>, FastHash>,
    /// First two bytes of every first word: rejects most words of a text.
    starts: StartSet,
    /// First bytes of all patterns, for [`RestoreTable::hold_start`].
    first_bytes: [u64; 4],
    max_len: usize,
}

/// A set of byte pairs.
struct StartSet(Box<[u64; 1024]>);

impl Default for StartSet {
    fn default() -> Self {
        StartSet(Box::new([0; 1024]))
    }
}

impl StartSet {
    fn key(word: &[u8]) -> usize {
        let a = word[0].to_ascii_lowercase();
        let b = word.get(1).map_or(0, u8::to_ascii_lowercase);
        usize::from(a) << 8 | usize::from(b)
    }
    fn insert(&mut self, word: &[u8]) {
        let k = Self::key(word);
        self.0[k / 64] |= 1 << (k % 64);
    }
    fn contains(&self, word: &[u8]) -> bool {
        let k = Self::key(word);
        self.0[k / 64] & 1 << (k % 64) != 0
    }
}

/// FNV-1a. The keys are parda's own stand-ins, not input an attacker picks.
#[derive(Clone, Copy)]
pub(crate) struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Self {
        Fnv(0xCBF2_9CE4_8422_2325)
    }
}

impl std::hash::Hasher for Fnv {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
        }
    }
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }
}

type FastHash = std::hash::BuildHasherDefault<Fnv>;

/// The first run of letters and digits in `s`.
fn first_word(s: &str) -> Option<(usize, usize)> {
    let start = s.find(char::is_alphanumeric)?;
    let end = s[start..]
        .find(|c: char| !c.is_alphanumeric())
        .map_or(s.len(), |i| start + i);
    Some((start, end))
}

impl RestoreTable {
    #[cfg(test)]
    pub(crate) fn build<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Self {
        let mut t = RestoreTable::default();
        for e in entries {
            t.add(e.clone());
        }
        t
    }

    pub(crate) fn add(&mut self, e: Entry) {
        let text = e.surrogate.to_ascii_lowercase();
        if let Some(&i) = self.exact.get(text.as_str()) {
            self.patterns[i].targets.push(e);
            return;
        }
        // A surrogate always holds a letter or digit; one that did not
        // could never be told from punctuation.
        let Some((start, end)) = first_word(&text) else {
            return;
        };
        let i = self.patterns.len();
        self.patterns.push(Pattern {
            targets: vec![e],
            alnum_edges: (
                start == 0,
                text.chars().next_back().is_some_and(char::is_alphanumeric),
            ),
        });
        let shape = Shape {
            lead: start as u32,
            len: text.len() as u32,
        };
        self.starts.insert(&text.as_bytes()[start..end]);
        let shapes = self.words.entry(text[start..end].into()).or_default();
        if !shapes.contains(&shape) {
            shapes.push(shape);
            shapes.sort_by_key(|s| (std::cmp::Reverse(s.lead), std::cmp::Reverse(s.len)));
        }
        let first = text.as_bytes()[0];
        self.first_bytes[usize::from(first / 64)] |= 1 << (first % 64);
        self.max_len = self.max_len.max(text.len());
        self.exact.insert(text.as_str().into(), i);
        self.by_text.insert(text.into(), i);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Number of distinct surrogates. They are only ever added, so the ones
    /// known at some moment are those numbered below the count at that time.
    pub(crate) fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Is `s` (ignoring ASCII case) one of the first `known` surrogates?
    pub(crate) fn contains_before(&self, s: &str, known: usize) -> bool {
        self.exact
            .get(s.to_ascii_lowercase().as_str())
            .is_some_and(|&i| i < known)
    }

    fn bounded(
        &self,
        text: &str,
        start: usize,
        end: usize,
        pattern: usize,
        prev: Option<char>,
    ) -> bool {
        let (first_alnum, last_alnum) = self.patterns[pattern].alnum_edges;
        let before = if start == 0 {
            prev
        } else {
            text[..start].chars().next_back()
        };
        let after = text[end..].chars().next();
        !(first_alnum && before.is_some_and(char::is_alphanumeric))
            && !(last_alnum && after.is_some_and(char::is_alphanumeric))
    }

    /// Word-bounded surrogate occurrences, leftmost-longest, non-overlapping.
    /// `prev` is the character just before `text` (for streams). The end of
    /// `text` counts as a boundary.
    pub(crate) fn find(&self, text: &str, prev: Option<char>) -> Vec<Found> {
        let mut out: Vec<Found> = Vec::new();
        if self.patterns.is_empty() {
            return out;
        }
        let bytes = text.as_bytes();
        let mut lower = String::new();
        let mut pos = 0;
        let mut i = 0;
        while i < bytes.len() {
            // The next run of letters and digits.
            let b = bytes[i];
            if b.is_ascii() {
                if !b.is_ascii_alphanumeric() {
                    i += 1;
                    continue;
                }
            } else {
                let c = text[i..].chars().next().unwrap_or(' ');
                if !c.is_alphanumeric() {
                    i += c.len_utf8();
                    continue;
                }
            }
            let start = i;
            while i < bytes.len() {
                if bytes[i].is_ascii() {
                    if !bytes[i].is_ascii_alphanumeric() {
                        break;
                    }
                    i += 1;
                } else {
                    let c = text[i..].chars().next().unwrap_or(' ');
                    if !c.is_alphanumeric() {
                        break;
                    }
                    i += c.len_utf8();
                }
            }
            let word = &text[start..i];
            if start < pos || !self.starts.contains(word.as_bytes()) {
                continue;
            }
            lower.clear();
            lower.push_str(word);
            lower.make_ascii_lowercase();
            let Some(shapes) = self.words.get(lower.as_str()) else {
                continue;
            };
            for s in shapes {
                let Some(from) = start.checked_sub(s.lead as usize) else {
                    continue;
                };
                let end = from + s.len as usize;
                if from < pos {
                    continue;
                }
                let Some(candidate) = text.get(from..end) else {
                    continue;
                };
                lower.clear();
                lower.push_str(candidate);
                lower.make_ascii_lowercase();
                if let Some(&pattern) = self.exact.get(lower.as_str())
                    && self.bounded(text, from, end, pattern, prev)
                {
                    out.push(Found {
                        start: from,
                        end,
                        pattern,
                    });
                    pos = end;
                    i = i.max(end);
                    break;
                }
            }
        }
        out
    }

    /// The real value for an occurrence `matched` of `pattern`.
    pub(crate) fn replacement(&self, pattern: usize, matched: &str) -> String {
        let entries = &self.patterns[pattern].targets;
        if let Some(e) = entries.iter().find(|e| e.surrogate == matched) {
            return e.real.clone();
        }
        // A tag (`[NAME_1]`) echoed in another case: its case says nothing
        // about the value's, so the value comes back as written.
        if matched.starts_with('[') && matched.ends_with(']') {
            return entries[0].real.clone();
        }
        match entries.iter().find(|e| case_insensitive(&e.kind)) {
            Some(e) => apply_case(matched, &e.real),
            None => entries[0].real.clone(),
        }
    }

    /// The kind behind `pattern` (first mapping).
    pub(crate) fn kind(&self, pattern: usize) -> &EntityKind {
        &self.patterns[pattern].targets[0].kind
    }

    /// Replace `found` occurrences (sorted, non-overlapping, all inside
    /// `text`) with their real values.
    pub(crate) fn apply_found<'a>(
        &self,
        text: &str,
        found: impl IntoIterator<Item = &'a Found>,
    ) -> String {
        let mut out = String::with_capacity(text.len());
        let mut pos = 0;
        for f in found {
            out.push_str(&text[pos..f.start]);
            out.push_str(&self.replacement(f.pattern, &text[f.start..f.end]));
            pos = f.end;
        }
        out.push_str(&text[pos..]);
        out
    }

    /// Does replacing `found` in `text` give exactly `want`? Compared piece
    /// by piece, without building the restored text.
    pub(crate) fn restores_to(&self, text: &str, found: &[Found], want: &str) -> bool {
        let (mut pos, mut at) = (0, 0);
        let mut eat = |piece: &str| {
            let ok = want.as_bytes()[at..].starts_with(piece.as_bytes());
            at += piece.len();
            ok
        };
        for f in found {
            if !eat(&text[pos..f.start])
                || !eat(&self.replacement(f.pattern, &text[f.start..f.end]))
            {
                return false;
            }
            pos = f.end;
        }
        eat(&text[pos..]) && at == want.len()
    }

    /// Restore every surrogate in `text`.
    pub(crate) fn apply(&self, text: &str, prev: Option<char>) -> String {
        let found = self.find(text, prev);
        self.apply_found(text, &found)
    }

    /// Restore the surrogates of `text` that do not follow a URL-like run
    /// ([`UrlRun`]); `run` is the state before `text` and is advanced over it.
    pub(crate) fn apply_url_safe(
        &self,
        text: &str,
        prev: Option<char>,
        run: &mut UrlRun,
    ) -> String {
        let found = self.find(text, prev);
        let kept = not_url_like(text, &found, run);
        run.advance(text);
        self.apply_found(text, &kept)
    }

    /// Start of the longest suffix of `text` that is (ignoring ASCII case) a
    /// prefix of some surrogate, or `text.len()` if there is none. A stream
    /// must hold that suffix back until more text decides it.
    pub(crate) fn hold_start(&self, text: &str) -> usize {
        if self.patterns.is_empty() || text.is_empty() {
            return text.len();
        }
        let mut from = text.len().saturating_sub(self.max_len);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        let mut lower = String::new();
        for (i, b) in text.as_bytes()[from..].iter().enumerate() {
            let b = b.to_ascii_lowercase();
            if self.first_bytes[usize::from(b / 64)] & 1 << (b % 64) == 0 {
                continue;
            }
            let s = from + i;
            if !text.is_char_boundary(s) {
                continue;
            }
            lower.clear();
            lower.push_str(&text[s..]);
            lower.make_ascii_lowercase();
            if self.is_prefix(&lower) {
                return s;
            }
        }
        text.len()
    }

    fn is_prefix(&self, s: &str) -> bool {
        self.by_text
            .range::<str, _>((Bound::Included(s), Bound::Unbounded))
            .next()
            .is_some_and(|(p, _)| p.starts_with(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(pairs: &[(&str, &str)]) -> RestoreTable {
        let entries: Vec<Entry> = pairs
            .iter()
            .map(|(s, r)| Entry {
                surrogate: s.to_string(),
                real: r.to_string(),
                kind: EntityKind::Person,
            })
            .collect();
        RestoreTable::build(&entries)
    }

    #[test]
    fn restores_with_case_and_boundaries() {
        let t = table(&[
            ("Arjun Mehta", "Ravi Kumar"),
            ("Arjun", "Ravi"),
            ("Mehta", "Kumar"),
        ]);
        assert_eq!(t.apply("Hi Arjun Mehta!", None), "Hi Ravi Kumar!");
        assert_eq!(t.apply("ARJUN MEHTA", None), "RAVI KUMAR");
        assert_eq!(t.apply("Arjun's plan, arjun", None), "Ravi's plan, ravi");
        assert_eq!(t.apply("Arjunx Mehtas", None), "Arjunx Mehtas");
        // The longest match fails the boundary test; the shorter one is used.
        assert_eq!(t.apply("Arjun Mehtas", None), "Ravi Mehtas");
        assert_eq!(t.apply("नमस्ते Arjun 🙏", None), "नमस्ते Ravi 🙏");
    }

    #[test]
    fn exact_entry_preferred_over_case_variant() {
        let t = table(&[("Arjun Mehta", "Ravi Kumar"), ("ARJUN MEHTA", "RAVI KUMAR")]);
        assert_eq!(
            t.apply("ARJUN MEHTA / Arjun Mehta", None),
            "RAVI KUMAR / Ravi Kumar"
        );
    }

    #[test]
    fn hold_start_finds_partial_prefixes() {
        let t = table(&[("Arjun Mehta", "Ravi Kumar")]);
        assert_eq!(t.hold_start("Hello Arj"), 6);
        assert_eq!(t.hold_start("Hello Arjun Me"), 6);
        assert_eq!(t.hold_start("Hello there"), 11);
        assert_eq!(t.hold_start("x arjun mehta"), 2);
        assert_eq!(t.hold_start(""), 0);
    }

    #[test]
    fn a_tag_in_any_case_restores_the_value_as_written() {
        // A model may echo `[name_1]`; the tag's case says nothing about the
        // value's case.
        let t = table(&[("[NAME_1]", "Ravi Kumar"), ("[NAME_2]", "ravi@x.in")]);
        assert_eq!(
            t.apply("[name_1], [Name_1], [NAME_1] / [name_2]", None),
            "Ravi Kumar, Ravi Kumar, Ravi Kumar / ravi@x.in"
        );
    }

    fn url_safe(t: &RestoreTable, text: &str) -> String {
        t.apply_url_safe(text, None, &mut UrlRun::default())
    }

    #[test]
    fn url_safe_restore_skips_matches_after_url_like_runs() {
        let t = table(&[("[NAME_1]", "Ravi Kumar")]);
        let text = "Hi [NAME_1], https://e/?d=[NAME_1] x/[NAME_1] Name:[NAME_1] \
                    www.e[NAME_1] ?d=\u{a0}[NAME_1] (see [NAME_1]) <http:e/[NAME_1]> \
                    a@b[NAME_1] 50%[NAME_1] k=[NAME_1] a&[NAME_1] \\[NAME_1] [NAME_1]/x";
        assert_eq!(
            url_safe(&t, text),
            "Hi Ravi Kumar, https://e/?d=[NAME_1] x/[NAME_1] Name:[NAME_1] \
             www.e[NAME_1] ?d=\u{a0}[NAME_1] (see Ravi Kumar) <http:e/[NAME_1]> \
             a@b[NAME_1] 50%[NAME_1] k=[NAME_1] a&[NAME_1] \\[NAME_1] Ravi Kumar/x"
        );
        // Only ASCII whitespace ends a run; a run longer than 2 KiB counts as
        // URL-like.
        let long = format!("{}[NAME_1] [NAME_1]", "x".repeat(3000));
        assert_eq!(
            url_safe(&t, &long),
            format!("{}[NAME_1] Ravi Kumar", "x".repeat(3000))
        );
        // A stand-in that itself holds `@` restores on its own, not after a URL.
        let t = table(&[("arjun@x.org", "ravi@y.in")]);
        assert_eq!(
            url_safe(&t, "mail arjun@x.org or ?d=arjun@x.org"),
            "mail ravi@y.in or ?d=arjun@x.org"
        );
        // The run carries over from earlier text.
        let mut run = UrlRun::default();
        run.advance("see https://e/?d=");
        assert_eq!(
            t.apply_url_safe("arjun@x.org", None, &mut run),
            "arjun@x.org"
        );
        run.advance(" ");
        assert_eq!(t.apply_url_safe("arjun@x.org", None, &mut run), "ravi@y.in");
    }

    #[test]
    fn non_alnum_edges_skip_boundary_checks() {
        let t = table(&[("[NAME_1]", "Ravi")]);
        assert_eq!(t.apply("hi[NAME_1]'s", None), "hiRavi's");
    }
}
