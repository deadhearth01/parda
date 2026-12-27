//! Finding people's names without a model.
//!
//! A single linear pass splits the text into words, looks each one up in a
//! built-in lexicon of names and everyday words ([`lexicon`]) and decides
//! from the words around it:
//!
//! * **known names**: "ask Priya", "RAVI KUMAR", "ravi kumar ko bolo";
//! * **names next to known names**, even unseen ones: "Tenzin Dorjee",
//!   "K. Venkataraman", "María José García López";
//! * **introductions**, whatever the name is: "my name is …", "mera naam …",
//!   "Dr. …", "Customer name: …", "मेरा नाम …", "我叫…";
//! * **names that are also words** ("Grace", "Will", "Mark") only where the
//!   sentence uses them as a name ("Hi Grace", "Mark said", "Grace Hopper").
//!
//! It needs no download, adds microseconds, and always runs beside the model
//! (when one is installed), which finds what is left.

mod cues;
pub(crate) use cues::Fnv;
mod fields;
pub(crate) mod lexicon;
mod scripts;

use std::collections::HashSet;

use parda_core::{Detection, EntityKind, Source, Span};

use crate::Detector;
use lexicon::{AMBIG, FIRST, Folded, LAST, LOWER, NAME, OTHER, WORD, lookup, shape_score};

/// The built-in name detector. Stateless.
#[derive(Debug, Clone, Copy, Default)]
pub struct NameDetector;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    Lower,
    /// `Ravi`, `O'Brien`, `Jean-Luc`, `McDonald`.
    Title,
    /// `RAVI` (two letters or more).
    Upper,
    /// One capital letter: `K.`, `R`.
    Initial,
    /// A script without letter case (Devanagari, Arabic …).
    Unicase,
    /// `iPhone`, `getName`: code or a brand.
    Mixed,
}

/// What separates a word from the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gap {
    /// Only spaces (or the dot of an initial or a title).
    Space,
    /// A comma, quote, bracket, colon … on the same line.
    Punct,
    /// A sentence end, a line break, the start of the text.
    Sentence,
}

#[derive(Debug, Clone, Copy)]
struct Tok {
    start: usize,
    end: usize,
    case: Case,
    gap: Gap,
    /// Lexicon flags ([`lexicon`]).
    flags: u8,
    /// Cue flags ([`cues`]).
    cues: u32,
    /// Part of a path, an identifier, an address …: never a name by itself.
    code: bool,
}

/// How a word may take part in a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// A name and nothing else.
    Strong,
    /// A name that is also a word or a place.
    Weak,
    /// Not in the lexicon, but shaped like a name.
    Likely,
    /// Not in the lexicon.
    Unknown,
    Initial,
    /// An everyday word, place, brand …
    Word,
}

impl Tok {
    fn capital(&self) -> bool {
        matches!(self.case, Case::Title | Case::Upper)
    }
}

/// Longest name accepted, in words.
const MAX_WORDS: usize = 6;

impl Detector for NameDetector {
    fn name(&self) -> &str {
        "names"
    }

    fn detect(&self, text: &str) -> Vec<Detection> {
        let toks = tokenize(text);
        let mut pass = Pass {
            text,
            toks: &toks,
            taken: vec![false; toks.len()],
            out: Vec::new(),
        };
        pass.introductions();
        pass.runs();
        pass.lower_case();
        pass.repeats();
        let mut out = pass.out;
        fields::detect(text, &mut out);
        fields::tables(text, &mut out);
        scripts::detect(text, &toks, &mut out);
        out.sort_by_key(|d| (d.span.start, std::cmp::Reverse(d.span.end)));
        // Drop findings inside a longer one.
        let mut end = 0;
        out.retain(|d| {
            let keep = d.span.end > end;
            end = end.max(d.span.end);
            keep
        });
        out
    }
}

fn person(span: Span, score: f32) -> Detection {
    Detection {
        span,
        kind: EntityKind::Person,
        score,
        source: Source::Rule { validated: false },
    }
}

pub(crate) fn is_mark(c: char) -> bool {
    // Combining marks and vowel signs that `is_alphabetic` leaves out.
    matches!(c, '\u{300}'..='\u{36f}' | '\u{93c}' | '\u{94d}' | '\u{9bc}' | '\u{9cd}' | '\u{a3c}'
        | '\u{a4d}' | '\u{abc}' | '\u{acd}' | '\u{b3c}' | '\u{b4d}' | '\u{bcd}' | '\u{c4d}'
        | '\u{ccd}' | '\u{d4d}' | '\u{200c}' | '\u{200d}' | '\u{64b}'..='\u{65f}')
}

fn is_apostrophe(c: char) -> bool {
    matches!(c, '\'' | '’' | 'ʼ' | 'ʻ' | '`')
}

/// Split `text` into words. Letters, marks, and apostrophes or hyphens
/// between letters belong to a word; a possessive `'s` does not.
fn tokenize(text: &str) -> Vec<Tok> {
    let mut toks: Vec<Tok> = Vec::with_capacity(text.len() / 6);
    let bytes = text.as_bytes();
    let letter_at = |i: usize| -> Option<(char, usize)> {
        let b = *bytes.get(i)?;
        if b.is_ascii() {
            return b.is_ascii_alphabetic().then_some((b as char, 1));
        }
        let c = text[i..].chars().next()?;
        (c.is_alphabetic() || is_mark(c)).then_some((c, c.len_utf8()))
    };
    let mut i = 0;
    let mut prev_end = 0;
    while i < bytes.len() {
        let Some((_, n)) = letter_at(i) else {
            i += if bytes[i].is_ascii() {
                1
            } else {
                text[i..].chars().next().map_or(1, char::len_utf8)
            };
            continue;
        };
        let start = i;
        i += n;
        loop {
            if let Some((_, n)) = letter_at(i) {
                i += n;
                continue;
            }
            let Some(&b) = bytes.get(i) else { break };
            let c = if b.is_ascii() {
                b as char
            } else {
                text[i..].chars().next().unwrap_or(' ')
            };
            if c != '-' && !is_apostrophe(c) {
                break;
            }
            let next = i + c.len_utf8();
            let Some((_, m)) = letter_at(next) else {
                break;
            };
            // `Ravi's`, `Ravi'll`: the ending is not part of the name.
            if is_apostrophe(c) {
                let tail = &text[next..];
                let len = tail
                    .find(|c: char| !c.is_ascii_alphabetic())
                    .unwrap_or(tail.len());
                let ends = !matches!(bytes.get(next + len), Some(b'\'' | b'-'));
                if ends && matches!(&tail[..len], "s" | "S" | "ll" | "d" | "ve" | "re" | "m") {
                    break;
                }
            }
            i = next + m;
        }
        let gap = gap_kind(text, prev_end, start, toks.last());
        toks.push(Tok {
            start,
            end: i,
            case: case_of(&text[start..i]),
            gap,
            flags: 0,
            cues: 0,
            code: code_context(text, start, i),
        });
        prev_end = i;
    }
    for t in &mut toks {
        let f = Folded::new(&text[t.start..t.end]);
        t.cues = cues::flags(f.bytes());
        if t.case != Case::Initial {
            t.flags = word_flags(&text[t.start..t.end], &f);
        }
    }
    toks
}

/// Lexicon flags of a word; a hyphenated or apostrophised word is judged by
/// its parts ("Jean-Luc", "Al-Zahra", "O'Brien").
fn word_flags(w: &str, f: &Folded) -> u8 {
    let b = f.bytes();
    let whole = lookup(b);
    if b.ends_with(b"'t") || w.ends_with("’t") {
        return WORD;
    }
    if whole != 0 || !w.contains(|c| c == '-' || is_apostrophe(c)) {
        return whole;
    }
    let mut flags = 0;
    let mut words = false;
    let mut longest = 0;
    for part in f.as_str().split(|c| c == '-' || is_apostrophe(c)) {
        let p = lookup(part.as_bytes());
        // Short particles (Al-, O', D') decide nothing.
        if part.chars().count() <= 2 {
            continue;
        }
        if p & (WORD | OTHER) != 0 && p & NAME == 0 {
            words = true;
        }
        if part.len() > longest {
            longest = part.len();
            flags = p;
        } else if p & NAME != 0 && flags & NAME == 0 {
            flags = p;
        }
    }
    if words {
        flags & !(NAME | LOWER) | WORD
    } else {
        flags & !LOWER
    }
}

fn case_of(w: &str) -> Case {
    let mut upper = 0;
    let mut lower = 0;
    let mut first_upper = false;
    let mut bad = false;
    let mut part_start = true;
    for c in w.chars() {
        if c == '-' || is_apostrophe(c) {
            part_start = true;
            continue;
        }
        if c.is_uppercase() {
            if upper + lower == 0 {
                first_upper = true;
            } else if !part_start && lower > 2 {
                // `getName`, `JavaScript` (but `McDonald`, `DeShawn`).
                bad = true;
            }
            upper += 1;
        } else if c.is_lowercase() {
            lower += 1;
        }
        part_start = false;
    }
    match (upper, lower) {
        (0, 0) => Case::Unicase,
        (0, _) => Case::Lower,
        (1, 0) => Case::Initial,
        (_, 0) => Case::Upper,
        _ if !first_upper || bad => Case::Mixed,
        // "McKenzie", "MacDonald"
        _ if w
            .strip_prefix("Mc")
            .or_else(|| w.strip_prefix("Mac"))
            .is_some_and(|r| r.len() >= 3 && r.starts_with(char::is_uppercase) && upper == 2) =>
        {
            Case::Title
        }
        // `USAir`, `DBs`: several capitals first.
        _ if w.chars().take(3).filter(|c| c.is_uppercase()).count() >= 2
            && !w.contains(is_apostrophe)
            && !w.contains('-') =>
        {
            Case::Mixed
        }
        _ => Case::Title,
    }
}

fn gap_kind(text: &str, from: usize, to: usize, prev: Option<&Tok>) -> Gap {
    let Some(prev) = prev else {
        return Gap::Sentence;
    };
    let g = &text[from..to];
    if g == " " {
        return Gap::Space;
    }
    let spaces = |s: &str| s.len() <= 3 && s.chars().all(|c| c == ' ' || c == '\u{a0}');
    if !g.is_empty() && spaces(g) {
        return Gap::Space;
    }
    // "K. Venkat", "J.R.R. Tolkien", "Dr. Rao", "Dr.Rao".
    if let Some(rest) = g.strip_prefix('.')
        && spaces(rest)
        && (prev.case == Case::Initial || cues::is_title(&text[prev.start..prev.end]))
    {
        return Gap::Space;
    }
    if g.contains(['\n', '.', '!', '?', '।', '•', ';', '…', '\r']) || g.contains(" - ") {
        Gap::Sentence
    } else {
        Gap::Punct
    }
}

/// Is the word at `start..end` a piece of a path, identifier, address …?
fn code_context(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let before = start.checked_sub(1).map(|i| b[i]);
    let before2 = start.checked_sub(2).map(|i| b[i]);
    let after = b.get(end).copied();
    let after2 = b.get(end + 1).copied();
    let alnum = |x: Option<u8>| x.is_some_and(|x| x.is_ascii_alphanumeric());
    let glued_before = match before {
        Some(b'_' | b'\\' | b'#' | b'$' | b'~' | b'%' | b'&' | b'<') => true,
        Some(b'0'..=b'9') => true,
        // `ravi@x.in`, but `@priya` is a mention.
        Some(b'@') => alnum(before2) || matches!(before2, Some(b'.' | b'_' | b'-')),
        // `obj.name`, but `Dr.Rao`, `K.Rao` (one capital or a title before).
        Some(b'.') => {
            alnum(before2) && {
                let head = &text[..start - 1];
                let word = head
                    .rfind(|c: char| !c.is_alphabetic())
                    .map_or(head, |i| &head[i..]);
                let word = word.trim_start_matches(|c: char| !c.is_alphabetic());
                !(word.len() == 1 && word.as_bytes()[0].is_ascii_uppercase())
                    && !cues::is_title(word)
            }
        }
        Some(b'/') => !slash_pair(text, start - 1),
        Some(b':') => before2 == Some(b':'),
        Some(b'-') => alnum(before2) || before2 == Some(b'-'),
        _ => false,
    };
    let glued_after = match after {
        Some(b'_' | b'\\' | b'@' | b'=' | b'~' | b'$' | b'%') => true,
        Some(b'0'..=b'9') => true,
        Some(b'.') => {
            alnum(after2)
                && !(end - start == 1)
                && !{
                    // "Dr.Rao": the title itself is not code either.
                    cues::is_title(&text[start..end])
                }
        }
        Some(b'/') => !slash_pair(text, end),
        Some(b':') => after2 == Some(b':'),
        Some(b'(') => true,
        Some(b'-') => alnum(after2),
        Some(b'>') => before == Some(b'<') || before == Some(b'/'),
        _ => false,
    };
    glued_before || glued_after
}

/// `Ravi/Priya`: a slash between two capitalised words with no other slash,
/// so an alternative and not a path.
fn slash_pair(text: &str, at: usize) -> bool {
    let run_end = |s: &str| s.find(|c: char| !c.is_alphabetic()).unwrap_or(s.len());
    let right = &text[at + 1..];
    let r = &right[..run_end(right)];
    let left = &text[..at];
    let l = left.rfind(|c: char| !c.is_alphabetic()).map_or(left, |i| {
        left[i..].trim_start_matches(|c: char| !c.is_alphabetic())
    });
    let cap = |w: &str| w.len() > 2 && w.starts_with(char::is_uppercase);
    cap(l)
        && cap(r)
        && !left[..left.len() - l.len()].ends_with(['/', '.', '\\', '~'])
        && !right[r.len()..].starts_with(['/', '.', '_', '\\'])
}

struct Pass<'a> {
    text: &'a str,
    toks: &'a [Tok],
    taken: Vec<bool>,
    out: Vec<Detection>,
}

impl Pass<'_> {
    fn word(&self, i: usize) -> &str {
        &self.text[self.toks[i].start..self.toks[i].end]
    }

    fn folded(&self, i: usize) -> Folded {
        Folded::new(self.word(i))
    }

    fn stop(&self, i: usize) -> bool {
        self.toks[i].cues & cues::STOP != 0
    }

    fn class(&self, i: usize) -> Class {
        let t = &self.toks[i];
        if t.case == Case::Initial {
            return Class::Initial;
        }
        let f = t.flags;
        if f & NAME != 0 {
            return if f & AMBIG != 0 || t.cues & cues::MONTH != 0 {
                Class::Weak
            } else {
                Class::Strong
            };
        }
        if f & (WORD | OTHER) != 0 {
            return Class::Word;
        }
        // Not in the lexicon: a hyphenated or long-tail name, or jargon.
        let w = self.folded(i);
        let s = w
            .as_str()
            .split(|c| c == '-' || is_apostrophe(c))
            .map(|p| shape_score(p.as_bytes()))
            .fold(f32::MIN, f32::max);
        if s > 0.6 {
            Class::Likely
        } else {
            Class::Unknown
        }
    }

    /// Record words `a..=b` as one name.
    fn take(&mut self, a: usize, b: usize, score: f32) {
        // Titles are not part of the name ("Dr. Rao" → "Rao").
        if (a..=b).any(|i| self.taken[i]) {
            return;
        }
        for i in a..=b {
            self.taken[i] = true;
        }
        self.out.push(person(
            Span::new(self.toks[a].start, self.toks[b].end),
            score,
        ));
    }

    /// May word `i` continue a name that word `i - 1` belongs to?
    fn joined(&self, i: usize) -> bool {
        self.toks
            .get(i)
            .is_some_and(|t| t.gap == Gap::Space && !t.code)
    }

    /// The end of a particle run at `i` that leads to a capitalised word.
    fn over_particles(&self, mut i: usize) -> Option<usize> {
        let from = i;
        while i < from + 3
            && self.joined(i)
            && self.toks[i].case == Case::Lower
            && self.toks[i].cues & cues::PARTICLE != 0
        {
            i += 1;
        }
        (i > from && self.joined(i) && self.toks[i].case == Case::Title).then_some(i)
    }

    /// "my name is …", "Dr. …", "Dear …": what follows is a name.
    fn introductions(&mut self) {
        for i in 0..self.toks.len() {
            if self.taken[i] || self.toks[i].code && self.toks[i].case != Case::Title {
                continue;
            }
            let cue = cues::before(self.text, self.toks, i);
            let Some(cue) = cue else { continue };
            if let Some((end, score)) = self.introduced(i, cue) {
                self.take(i, end, score);
            }
        }
    }

    /// The name starting at word `i`, given the cue before it.
    fn introduced(&self, i: usize, cue: cues::Cue) -> Option<(usize, f32)> {
        use cues::Cue;
        let t = &self.toks[i];
        let first = self.class(i);
        let cap = t.capital() || t.case == Case::Initial;
        let ok = match cue {
            // The sentence says it is a name.
            Cue::Declares => match first {
                Class::Strong | Class::Weak | Class::Likely | Class::Unknown => {
                    t.case != Case::Mixed && !self.stop(i)
                }
                Class::Initial => self.joined(i + 1),
                Class::Word => {
                    t.case == Case::Title && self.toks[i].flags & OTHER == 0 && !self.stop(i)
                }
            },
            Cue::Title => {
                let sure = self.toks[i - 1].cues & cues::SURE_TITLE != 0;
                cap && match first {
                    Class::Word => sure && t.flags & OTHER == 0,
                    Class::Unknown => sure,
                    _ => true,
                } && !self.stop(i)
                    && t.cues & cues::TITLE == 0
            }
            // "Hi …", "Regards, …", "patient …": names, but also other words.
            Cue::Suggests => {
                let pair = first == Class::Unknown
                    && self.joined(i + 1)
                    && self.toks[i + 1].case == Case::Title
                    && !matches!(self.class(i + 1), Class::Word | Class::Weak);
                // "Student Loan", "Patient Record", "Dear Loan Officer": the
                // word means itself.
                let word = first == Class::Weak && t.flags & WORD != 0 && {
                    let p = &self.toks[i - 1];
                    let greeting = matches!(
                        Folded::new(self.word(i - 1)).as_str(),
                        "hi" | "hello"
                            | "hey"
                            | "dear"
                            | "thanks"
                            | "regards"
                            | "cheers"
                            | "namaste"
                    );
                    let title = self.joined(i + 1)
                        && self.toks[i + 1].capital()
                        && self.class(i + 1) == Class::Word;
                    title || !greeting && p.case == Case::Title && t.gap == Gap::Space
                };
                (cap && !word
                    && (matches!(first, Class::Strong | Class::Weak | Class::Likely) || pair)
                    || t.case == Case::Lower && first == Class::Strong && self.word(i).len() >= 4)
                    && !self.stop(i)
                    && !(first == Class::Weak && self.place_like(i))
            }
        };
        if !ok || t.code {
            return None;
        }
        // Extend over the words that look like the rest of the name.
        let mut end = i;
        while end - i < MAX_WORDS - 1 {
            let n = end + 1;
            if let Some(p) = self.over_particles(n) {
                end = p;
                continue;
            }
            if !self.joined(n) || self.taken[n] {
                break;
            }
            let nt = &self.toks[n];
            let c = self.class(n);
            let fits = if t.case == Case::Lower {
                nt.case == Case::Lower
                    && (c == Class::Strong
                        || cue == Cue::Declares && matches!(c, Class::Likely | Class::Unknown))
                    && !self.stop(n)
            } else {
                match c {
                    Class::Strong | Class::Likely | Class::Unknown => nt.capital(),
                    Class::Weak => nt.capital() && !self.stop(n),
                    Class::Initial => true,
                    Class::Word => false,
                }
            };
            if !fits {
                break;
            }
            end = n;
        }
        if end == i && t.case == Case::Initial {
            return None;
        }
        if cue != Cue::Declares && self.names_a_thing(end) {
            return None;
        }
        Some((
            end,
            match cue {
                Cue::Declares | Cue::Title => 0.95,
                Cue::Suggests => 0.8,
            },
        ))
    }

    fn place_like(&self, i: usize) -> bool {
        self.toks[i].flags & OTHER != 0
    }

    /// "Gandhi Road", "Mehta Hospital", "Newton's law": the word after the
    /// name says it is a place, an organisation or a term.
    fn names_a_thing(&self, end: usize) -> bool {
        let Some(next) = self.toks.get(end + 1) else {
            return false;
        };
        let gap = &self.text[self.toks[end].end..next.start];
        if gap == " " && next.case != Case::Lower {
            // "Shivaji Park", but "Seo-yeon Park will join".
            return next.cues & cues::THING_AFTER != 0
                && !(next.flags & LAST != 0
                    && self.toks.get(end + 2).is_some_and(|t| {
                        t.gap == Gap::Space
                            && t.case == Case::Lower
                            && t.cues & (cues::SAYS_AFTER | cues::HAS_AFTER) != 0
                    }));
        }
        let possessive = matches!(gap, "'s " | "’s " | "' " | "’ ");
        (possessive || gap == " " || gap == "-") && next.cues & cues::TERM_AFTER != 0
    }

    /// Capitalised words: find the names among each run of them.
    fn runs(&mut self) {
        let n = self.toks.len();
        let mut i = 0;
        while i < n {
            let t = self.toks[i];
            let usable = |k: usize| {
                !self.toks[k].code
                    && !self.taken[k]
                    && (self.toks[k].capital() || self.toks[k].case == Case::Initial)
            };
            if !usable(i) || t.case == Case::Unicase {
                i += 1;
                continue;
            }
            // The run a..b of capitalised words joined by spaces.
            let a = i;
            let mut b = i + 1;
            while b < n {
                if self.joined(b) && usable(b) {
                    b += 1;
                } else if let Some(p) = self.over_particles(b).filter(|&p| usable(p)) {
                    b = p + 1;
                } else {
                    break;
                }
            }
            self.names_in(a, b);
            i = b;
        }
    }

    /// The names in the run of capitalised words `a..b`.
    fn names_in(&mut self, a: usize, b: usize) {
        let class: Vec<Class> = (a..b).map(|k| self.class(k)).collect();
        let at = |k: usize| class[k - a];
        let mut k = a;
        while k < b {
            if at(k) != Class::Strong {
                k += 1;
                continue;
            }
            // Grow left …
            let mut lo = k;
            while lo > a {
                let p = lo - 1;
                let ok = match at(p) {
                    Class::Initial => true,
                    Class::Likely => true,
                    Class::Unknown => {
                        self.toks[p].case == self.toks[k].case && !self.sentence_start(p)
                    }
                    Class::Weak => self.weak_first(p, lo),
                    _ => self.is_particle(p) && p > a && at(p - 1) != Class::Word,
                };
                if !ok || self.taken[p] {
                    break;
                }
                lo = p;
            }
            while self.is_particle(lo) && lo < k {
                lo += 1;
            }
            // … and right.
            let mut hi = k;
            while hi + 1 < b {
                let q = hi + 1;
                let ok = match at(q) {
                    Class::Strong | Class::Likely | Class::Unknown | Class::Initial => {
                        !(at(q) == Class::Unknown
                            && self.toks[q].case == Case::Upper
                            && self.toks[k].case != Case::Upper)
                    }
                    // "Nguyễn Văn An": a stop word, but not here.
                    Class::Weak => !self.stop(q) || !self.word(hi).is_ascii(),
                    Class::Word => self.is_particle(q) && q + 1 < b,
                };
                if !ok {
                    break;
                }
                hi = q;
            }
            while hi > k && (self.is_particle(hi) || self.lone_letter(hi, b)) {
                hi -= 1;
            }
            let hi = hi.min(lo + MAX_WORDS - 1);
            if self.accept(lo, hi, &class, a) {
                let score = if hi > lo { 0.9 } else { 0.75 };
                self.take(lo, hi, score);
            }
            k = hi + 1;
        }
        // Runs without a sure name: "Grace Hope", "Aroha Ngata", "Mark said".
        let mut k = a;
        while k < b {
            if self.taken[k] {
                k += 1;
                continue;
            }
            let mut e = k;
            while e < b
                && !self.taken[e]
                && matches!(
                    at(e),
                    Class::Weak | Class::Likely | Class::Unknown | Class::Initial
                )
            {
                e += 1;
            }
            if e == k {
                k += 1;
                continue;
            }
            self.weak_run(k, e, a, b, &class);
            k = e;
        }
    }

    fn is_particle(&self, k: usize) -> bool {
        self.toks[k].case == Case::Lower
    }

    /// A trailing single letter is an initial only before a dot or at the
    /// end of the run ("Ravi K."), not in "Plan B".
    fn lone_letter(&self, k: usize, _b: usize) -> bool {
        self.toks[k].case == Case::Initial
            && !self.text[self.toks[k].end..].starts_with('.')
            && self
                .toks
                .get(k + 1)
                .is_some_and(|t| t.gap == Gap::Space && t.case == Case::Lower)
            && matches!(self.word(k), "I" | "A")
    }

    fn sentence_start(&self, k: usize) -> bool {
        self.toks[k].gap == Gap::Sentence
    }

    /// May the ambiguous word `p` be the first name before the name at `s`?
    fn weak_first(&self, p: usize, s: usize) -> bool {
        if self.stop(p) || self.place_like(p) && self.toks[s].flags & LAST == 0 {
            return false;
        }
        // "Will Ravi come?", "Mark Priya as absent" against "Mark Evans".
        !(self.sentence_start(p)
            && self.toks[p].cues & cues::VERB_NAME != 0
            && self.toks[s].flags & FIRST != 0)
    }

    /// Final word on the candidate `lo..=hi` that holds a sure name.
    fn accept(&self, lo: usize, hi: usize, class: &[Class], a: usize) -> bool {
        if self.names_a_thing(hi) {
            return false;
        }
        // "San Francisco", "El Camino Real".
        let before = lo.checked_sub(1).map(|p| &self.toks[p]);
        if self.joined(lo)
            && before.is_some_and(|p| p.capital() && p.cues & cues::THING_BEFORE != 0)
            || hi > lo && self.toks[lo].cues & cues::THING_BEFORE != 0
        {
            return false;
        }
        if hi > lo {
            // "Phase I ESA": a lone capital and an acronym.
            let short = (lo..=hi).all(|i| {
                self.toks[i].case == Case::Initial
                    && !self.text[self.toks[i].end..].starts_with('.')
                    || self.toks[i].case == Case::Upper && self.word(i).len() <= 4
            });
            // … and "GB RAM": one of them is no name at all.
            let odd = (lo..=hi)
                .any(|i| self.toks[i].case == Case::Initial || self.toks[i].flags & NAME == 0);
            return !(short && odd);
        }
        let t = &self.toks[lo];
        debug_assert_eq!(class[lo - a], Class::Strong);
        let len = self.word(lo).chars().count();
        if t.case == Case::Upper {
            // A lone word in capitals is usually an acronym.
            return len >= 4 && t.flags & LOWER != 0;
        }
        if t.flags & FIRST == 0 {
            // A bare family name: also companies, towns and terms.
            return len >= 4
                && (t.flags & LOWER != 0 || cues::person_context(self.text, self.toks, lo, hi));
        }
        len >= 3
            && (t.flags & LOWER != 0
                || len >= 5
                || cues::person_context(self.text, self.toks, lo, hi))
    }

    /// A stretch `k..e` of ambiguous or unknown capitalised words inside the
    /// run `a..b`.
    fn weak_run(&mut self, mut k: usize, mut e: usize, a: usize, b: usize, class: &[Class]) {
        let at = |i: usize| class[i - a];
        // Sentence-start verbs and stop words are not names.
        while k < e
            && (self.stop(k)
                || self.sentence_start(k)
                    && e - k > 1
                    && self.toks[k].cues & cues::VERB_NAME != 0
                    && at(k + 1) != Class::Weak)
        {
            k += 1;
        }
        while e > k && at(e - 1) == Class::Initial && self.lone_letter(e - 1, b) {
            e -= 1;
        }
        if k >= e || self.names_a_thing(e - 1) {
            return;
        }
        // Everything around is capitalised too: a heading, not a person.
        let heading = (k > a && at(k - 1) == Class::Word && !self.sentence_start(k - 1))
            || (e < b && at(e) == Class::Word);
        let words: Vec<usize> = (k..e).filter(|&i| at(i) != Class::Initial).collect();
        let upper = words.iter().any(|&i| self.toks[i].case == Case::Upper);
        let context = cues::person_context(self.text, self.toks, k, e - 1);
        match words.len() {
            0 => {}
            1 => {
                let w = words[0];
                // "Student Loan": the word means itself.
                let itself = w > 0
                    && self.toks[w].flags & WORD != 0
                    && self.toks[w].gap == Gap::Space
                    && self.toks[w - 1].case == Case::Title
                    && self.toks[w - 1].flags & (WORD | OTHER) != 0
                    && self.toks[w - 1].cues & cues::TITLE == 0;
                let name = match at(w) {
                    Class::Weak if itself => false,
                    Class::Weak => {
                        self.toks[w].flags & FIRST != 0
                            && !self.place_like(w)
                            && (self.toks[w].cues & cues::MONTH == 0
                                || cues::strong_after(self.toks, w))
                            && !(self.sentence_start(w) && !cues::strong_after(self.toks, w))
                    }
                    Class::Likely => {
                        self.word(w).chars().count() >= 4
                            && (cues::strong_after(self.toks, w)
                                || cues::before(self.text, self.toks, w).is_some())
                    }
                    // "kal Sameer ka birthday hai": an unseen name, but the
                    // Hindi says it is one.
                    _ => {
                        let next = self.toks.get(w + 1);
                        let does = |bits: u32| {
                            next.is_some_and(|n| {
                                n.gap == Gap::Space && n.case == Case::Lower && n.cues & bits != 0
                            })
                        };
                        // "tell mummy that Chintu will come"
                        let between = w > 0
                            && self.toks[w].case == Case::Title
                            && self.toks[w - 1].case == Case::Lower
                            && self.toks[w - 1].cues & cues::PREP_BEFORE != 0
                            && does(cues::HAS_AFTER)
                            && shape_score(self.folded(w).bytes()) > 0.0;
                        self.toks[w].gap == Gap::Space
                            && self.word(w).chars().count() >= 3
                            && (between || does(cues::POSTPOSITION))
                    }
                };
                // "K. Raman": an initial and a name-like word.
                let initial = e - k > 1
                    && self.toks[k].case == Case::Initial
                    && at(w) != Class::Unknown
                    && self.text[self.toks[k].end..].starts_with('.');
                if !heading && !upper && (name && context || initial) {
                    self.take(k, e - 1, 0.65);
                }
            }
            n if n <= 4 => {
                let likely = words.iter().filter(|&&i| at(i) == Class::Likely).count();
                let weak_pair = self.toks[words[0]].flags & FIRST != 0
                    && self.toks[words[n - 1]].flags & LAST != 0
                    && !self.place_like(words[0]);
                let unknown = words.iter().filter(|&&i| at(i) == Class::Unknown).count();
                // "Madison Hicks" on a line of its own, or where a person
                // is meant: the first word is a town too, but the second is
                // a family name.
                let alone = self.sentence_start(k)
                    && self.toks.get(e).is_none_or(|t| t.gap == Gap::Sentence);
                let town_name = n == 2
                    && e - k == 2
                    && b - a == 2
                    && self.toks[words[0]].flags & FIRST != 0
                    && self.toks[words[1]].flags & LAST != 0
                    && self.toks[words[1]].flags & OTHER == 0
                    && (alone || self.toks[words[1]].flags & WORD == 0);
                let ok = if upper {
                    context && likely + usize::from(weak_pair) > 0 && !heading
                } else if heading {
                    false
                } else if town_name {
                    true
                } else if weak_pair {
                    // "Summer Sale": both are everyday words.
                    context || words.iter().any(|&i| self.toks[i].flags & WORD == 0)
                } else {
                    // Two unseen words: both must look like names, or one of
                    // them where the sentence is about a person.
                    let shape = |i: usize| {
                        let f = self.folded(i);
                        f.as_str()
                            .split(|c| c == '-' || is_apostrophe(c))
                            .map(|p| shape_score(p.as_bytes()))
                            .fold(f32::MIN, f32::max)
                    };
                    let sum: f32 = words.iter().map(|&i| shape(i).min(2.0)).sum();
                    let least = words.iter().map(|&i| shape(i)).fold(f32::MAX, f32::min);
                    let weak = words.iter().any(|&i| at(i) == Class::Weak);
                    // Neither word is known, both are capitalised, and the
                    // sentence is about a person.
                    let new = words
                        .iter()
                        .all(|&i| self.toks[i].flags & (WORD | OTHER) == 0);
                    likely == n
                        || context && new
                        || !weak && least > -1.0 && sum > 0.9
                        || (context && likely >= 1 && unknown <= 1)
                };
                if ok {
                    self.take(k, e - 1, if context { 0.75 } else { 0.6 });
                }
            }
            _ => {}
        }
    }

    /// Names typed in lower case: "ask priya sharma", "ravi ko bol dena".
    fn lower_case(&mut self) {
        let n = self.toks.len();
        let mut i = 0;
        while i < n {
            let t = &self.toks[i];
            if t.case != Case::Lower || t.flags & LOWER == 0 || t.code || self.taken[i] {
                i += 1;
                continue;
            }
            let same = |k: usize| {
                self.toks[k].case == Case::Lower
                    && !self.toks[k].code
                    && !self.taken[k]
                    && self.toks[k].flags & NAME != 0
                    && self.toks[k].flags & (AMBIG | WORD) == 0
            };
            let mut lo = i;
            while lo > 0 && self.joined(lo) && same(lo - 1) {
                lo -= 1;
            }
            let mut hi = i;
            while hi + 1 < n && self.joined(hi + 1) && same(hi + 1) {
                hi += 1;
            }
            if hi - lo < MAX_WORDS {
                self.take(lo, hi, if hi > lo { 0.85 } else { 0.7 });
            }
            i = hi + 1;
        }
    }

    /// A name found in full once is also found where only part of it is
    /// repeated ("Grace Wanjiru … Grace said").
    fn repeats(&mut self) {
        let mut parts: HashSet<&str> = HashSet::new();
        for d in &self.out {
            let words: Vec<&str> = self.text[d.span.start..d.span.end].split(' ').collect();
            if words.len() < 2 && d.score < 0.9 {
                continue;
            }
            for w in words {
                let f = Folded::new(w);
                let flags = lookup(f.bytes());
                // Only words that can be a name: a wrong guess must not
                // spread over the whole text.
                let name = flags & NAME != 0 && flags & AMBIG == 0
                    || flags & FIRST != 0 && flags & OTHER == 0
                    || flags == 0 && shape_score(f.bytes()) > 0.6;
                if name
                    && w.chars().count() >= 3
                    && w.starts_with(char::is_uppercase)
                    && cues::flags(f.bytes()) & (cues::STOP | cues::MONTH) == 0
                {
                    parts.insert(w);
                }
            }
        }
        if parts.is_empty() {
            return;
        }
        let mut found = Vec::new();
        for i in 0..self.toks.len() {
            let t = &self.toks[i];
            if self.taken[i] || t.code || !t.capital() || !parts.contains(self.word(i)) {
                continue;
            }
            // An ordinary word at the start of a sentence or after a colon
            // stays a word; a lone word in capitals is an acronym.
            let sure = t.flags & NAME != 0 && t.flags & AMBIG == 0;
            if !sure
                && (t.case == Case::Upper
                    || t.gap != Gap::Space && !cues::strong_after(self.toks, i))
            {
                continue;
            }
            if self.place_like(i) || self.names_a_thing(i) {
                continue;
            }
            found.push(i);
        }
        for i in found {
            self.take(i, i, 0.7);
        }
    }
}

#[cfg(test)]
mod tests;
