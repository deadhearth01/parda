//! Postal addresses.
//!
//! An address is grown outwards from a word that gives it away (a street
//! word, a flat or house number, "City 411001", "TX 78701", or a label such
//! as "address:" and "lives at") over everything that reads like more of it:
//! numbers, capitalised words, commas. It is reported when it holds enough
//! evidence: a street or unit together with a number, or a postal code after
//! a place.

use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::sync::LazyLock;

use parda_core::EntityKind as K;

use super::{Packs, Scan, has_context};
use crate::names::Fnv;
use crate::names::lexicon::{self, Folded};

/// Street and area words that need only a number nearby.
const ROADS: &str = "street|st|avenue|ave|road|rd|lane|ln|boulevard|blvd|nagar|marg|colony|salai|gali|chowk|vihar|enclave|society|apartments|apartment|residency|heights|towers|tower|layout|straße|strasse|str|rue|calle|via|viale|piazza|avenida|rua|ulica|ul|highway|hwy|parkway|pkwy|terrace|bagh|puram|peth|wadi|mohalla|bhavan|bhawan|niwas|sadan|nivas|chawl|bazar|bazaar|expressway|bypass|lines|extension|extn|phase|cross|main|mansion|manzil|villas|regency|crescent|cres|mews|ave|jalan|jl|via|laan|straat|weg|allee|platz|gasse|building|bldg|complex|estate|cantt|cantonment|chs";
/// Street words that are also everyday words.
const WEAK_ROADS: &str = "drive|dr|court|ct|place|pl|way|circle|cir|square|sq|trail|trl|park|hill|gate|view|close|row|walk|plaza|garden|gardens|city|village|house|villa|floor|loop|run|point|ridge|crossing";
/// The rest of the street words in use. Most are landscape, so they count
/// only in "95 Sanchez Copse": a number, a person's name, the word.
const RARE_ROADS: &str = "alley|alleyway|annex|arcade|bend|bluff|bluffs|branch|bridge|brook|brooks|burg|burgs|byway|camp|canyon|cape|causeway|center|centers|centre|cliff|cliffs|common|commons|copse|corner|corners|course|cove|coves|creek|crest|croft|crossroad|curve|dale|dam|dene|divide|drives|esplanade|estates|falls|ferry|field|fields|flats|ford|fords|forest|forge|fork|forks|fort|freeway|gateway|glen|glens|green|greens|grove|groves|harbor|harbors|harbour|haven|hills|hollow|inlet|island|islands|isle|junction|junctions|keys|knoll|knolls|lake|lakes|landing|locks|lodge|mall|manor|manors|meadow|meadows|mill|mills|motorway|mount|mountain|mountains|neck|orchard|oval|overpass|paddock|parade|parks|parkways|pass|passage|path|pike|pines|plain|plains|port|ports|prairie|promenade|quay|ramp|ranch|rapids|ridges|rise|river|roads|route|shoal|shoals|shore|shores|siding|skyway|spring|springs|spur|spurs|squares|station|stravenue|stream|streets|summit|throughway|trace|track|trafficway|tunnel|turnpike|underpass|union|unions|vale|valley|valleys|viaduct|views|villages|ville|vista|walks|well|wells|wharf|yard";
/// Words before a number: "Flat 12B", "House No. 45".
const UNITS: &str = "flat|house|h.no|hno|h.no.|h no|plot|door|d.no|d.no.|dno|shop|apt|apt.|apartment|unit|suite|ste|ste.|room|block|blk|bldg|building|floor|villa|quarter|qtr|qtrs|bungalow|sector|sec|ward|survey|gat|lot|level|po box|p.o. box|office|wing|tower|khasra|bis|no.|house#|flat#";

const US_STATES: &str = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC ON QC BC AB MB SK NS NB NL PE NSW VIC QLD WA SA TAS ACT NT";

const ROAD: u8 = 1;
const WEAK: u8 = 2;
const UNIT: u8 = 4;
const LINK: u8 = 8;
const RARE: u8 = 16;
const LINKS: &str = "near|opp|opposite|behind|beside|next|off|above|below|de|la|le|del|du|des|da|do|di|der|van|den|of|the|no|number|to|&|st|upon|bis|dist|tal|taluka|district|p.o|post|pin|zip";

type Table = HashMap<&'static [u8], u8, BuildHasherDefault<Fnv>>;

static WORDS: LazyLock<Table> = LazyLock::new(|| {
    let mut t = Table::default();
    for (bit, list) in [
        (ROAD, ROADS),
        (WEAK, WEAK_ROADS),
        (RARE, RARE_ROADS),
        (UNIT, UNITS),
        (LINK, LINKS),
    ] {
        for w in list.split('|') {
            *t.entry(w.as_bytes()).or_default() |= bit;
        }
    }
    t
});

/// Address-word flags of `w`, ignoring ASCII case.
fn kind_of(w: &str) -> u8 {
    let mut buf = [0u8; 12];
    if w.len() > buf.len() {
        return 0;
    }
    let buf = &mut buf[..w.len()];
    buf.copy_from_slice(w.as_bytes());
    buf.make_ascii_lowercase();
    WORDS.get(&*buf).copied().unwrap_or(0)
}

/// `Hauptstrasse`, `Kalverstraat`: a street word closing a longer one.
fn compound_street(w: &str) -> bool {
    let l = w.to_lowercase();
    l.len() > 7
        && ["straße", "strasse", "straat", "gasse", "allee"]
            .iter()
            .any(|s| l.ends_with(s))
        || l.len() > 5 && l.ends_with("weg") && w.starts_with(char::is_uppercase)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// `12`, `12B`, `4/12`, `#05-67`.
    Number,
    /// A 5- or 6-digit postal code (or a UK postcode).
    Code,
    Unit,
    Road,
    WeakRoad,
    /// A capitalised word; `true` if the lexicon knows it as a place.
    Cap(bool),
    /// `near`, `opp`, `de la`, `and` …: only between other parts.
    Link,
}

#[derive(Debug, Clone, Copy)]
struct Piece {
    start: usize,
    end: usize,
    part: Part,
}

/// `SW1A 1AA` at `at`: its end.
pub(super) fn uk_postcode(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let get = |i: usize| b.get(i).copied().unwrap_or(0);
    let mut i = at;
    while i < at + 2 && get(i).is_ascii_uppercase() {
        i += 1;
    }
    if i == at || !get(i).is_ascii_digit() {
        return None;
    }
    i += 1;
    if get(i).is_ascii_digit()
        && !(get(i + 1).is_ascii_uppercase() && get(i + 2).is_ascii_uppercase())
        || get(i).is_ascii_uppercase()
    {
        i += 1;
    }
    if get(i) == b' ' {
        i += 1;
    }
    let inward = [get(i), get(i + 1), get(i + 2)];
    let letter = |c: u8| c.is_ascii_uppercase() && !b"CIKMOV".contains(&c);
    let ok = inward[0].is_ascii_digit()
        && letter(inward[1])
        && letter(inward[2])
        && !get(i + 3).is_ascii_alphanumeric()
        // "M2 8GB" is a laptop.
        && !matches!(&inward[1..], b"GB" | b"TB");
    ok.then_some(i + 3)
}

impl Scan<'_> {
    fn piece(&self, start: usize, end: usize) -> Option<Part> {
        let w = self.str(start, end);
        let first = w.chars().next()?;
        let bare = w.trim_end_matches('.');
        if first.is_ascii_digit() || first == '#' {
            let n = w.bytes().filter(u8::is_ascii_digit).count();
            if n == 0
                || w.contains('.') && bare.contains('.')
                || w.starts_with("0x")
                || w.contains(':')
            {
                return None;
            }
            // "3rd", "2nd" (floor, cross); "14bis".
            let letters = w.bytes().filter(u8::is_ascii_alphabetic).count();
            if letters > 3 || n > 7 {
                return None;
            }
            return Some(
                if letters == 0
                    && (n == 5 || n == 6)
                    && w.bytes().all(|c| c.is_ascii_digit() || c == b'-')
                    || n == 9 && w.contains('-')
                {
                    Part::Code
                } else {
                    Part::Number
                },
            );
        }
        let kind = kind_of(w) | kind_of(bare);
        if kind & UNIT != 0 {
            return Some(Part::Unit);
        }
        if kind & ROAD != 0 || compound_street(bare) {
            return Some(Part::Road);
        }
        if start == self.street_at {
            return Some(Part::WeakRoad);
        }
        if kind & WEAK != 0 {
            return first.is_uppercase().then_some(Part::WeakRoad);
        }
        if kind & LINK != 0 {
            return Some(Part::Link);
        }
        if first.is_uppercase() || (!w.is_ascii() && !first.is_lowercase() && first.is_alphabetic())
        {
            let f = lexicon::lookup(Folded::new(bare).bytes());
            return Some(Part::Cap(
                f & lexicon::OTHER != 0 && f & lexicon::NAME == 0 || f & lexicon::OTHER != 0,
            ));
        }
        // Lower-case typing: "flat 12b, mg road, pune 411001".
        let f = lexicon::lookup(Folded::new(bare).bytes());
        (f & lexicon::OTHER != 0 && f & lexicon::WORD == 0).then_some(Part::Cap(true))
    }

    /// The word starting at or after `i`, if only an address separator lies
    /// between. `lines` allows line breaks.
    fn next_piece(&self, i: usize, lines: bool) -> Option<Piece> {
        let b = self.bytes;
        let mut s = i;
        let (mut commas, mut breaks) = (0, 0);
        loop {
            match self.byte(s) {
                b' ' | b'\t' | b'\r' => s += 1,
                b',' => {
                    commas += 1;
                    s += 1;
                }
                b'-' | b'/' | b'|' if self.byte(s + 1) == b' ' => s += 1,
                b'\n' if lines => {
                    breaks += 1;
                    s += 1;
                }
                0xE2 if self.text[s..].starts_with(['–', '—']) => s += 3,
                _ => break,
            }
            if commas > 2 || breaks > 1 || s >= b.len() {
                return None;
            }
        }
        if s == i && i > 0 && self.byte(i - 1) != b'.' && s > 0 {
            return None;
        }
        // "… Road. Please": a full stop ends an address unless it belongs to
        // a short word ("St.", "No.", "H.No.").
        let rest = &self.text[s..];
        let mut n = rest
            .find(|c: char| {
                !(c.is_alphanumeric()
                    || matches!(c, '/' | '-' | '#' | '’' | '\'' | '.' | '&')
                    || !c.is_ascii() && c.is_alphabetic()
                    || crate::names::is_mark(c))
            })
            .unwrap_or(rest.len());
        while n > 0 && matches!(rest.as_bytes()[n - 1], b'-' | b'/' | b'\'') {
            n -= 1;
        }
        if n == 0 {
            return None;
        }
        let word = &rest[..n];
        let e = if word.ends_with('.') {
            let bare = word.trim_end_matches('.');
            if bare.len() <= 4
                && ((kind_of(word) | kind_of(bare)) != 0 || bare.contains('.') || bare.len() == 1)
                && self.text[s + n..].starts_with([' ', ','])
                && self.text[s + n..]
                    .trim_start_matches([' ', ','])
                    .starts_with(|c: char| c.is_alphanumeric())
                && !(kind_of(bare) & ROAD != 0 && self.next_starts_sentence(s + n))
            {
                s + n
            } else {
                s + bare.len()
            }
        } else {
            s + n
        };
        let part = if let Some(end) = uk_postcode(self.text, s) {
            return Some(Piece {
                start: s,
                end,
                part: Part::Code,
            });
        } else {
            self.piece(s, e)?
        };
        Some(Piece {
            start: s,
            end: e,
            part,
        })
    }

    /// "… Main St. Please send": the word after the dot is a common word.
    fn next_starts_sentence(&self, at: usize) -> bool {
        let t = self.text[at..].trim_start();
        let n = t.find(|c: char| !c.is_alphabetic()).unwrap_or(t.len());
        let f = lexicon::lookup(Folded::new(&t[..n]).bytes());
        self.byte(at) == b' ' && f & lexicon::WORD != 0 && f & lexicon::OTHER == 0
    }

    /// Everything that reads like an address from `start` on.
    fn grow_right(&self, start: usize, lines: bool) -> Vec<Piece> {
        let mut v: Vec<Piece> = Vec::new();
        let mut i = start;
        while v.len() < 28 {
            // The first word has no separator before it.
            let p = if v.is_empty() {
                self.first_piece(i)
            } else {
                self.next_piece(i, lines)
            };
            let Some(p) = p else { break };
            // The end of a sentence.
            if let Some(last) = v.last() {
                if self.byte(last.end) == b'.' && self.byte(last.end - 1) != b'.' {
                    break;
                }
                // Past a postal code only its town or country may follow.
                if last.part == Part::Code && v.len() > 1 {
                    let town = matches!(p.part, Part::Cap(place) if place || v[v.len() - 2].part != Part::Cap(true));
                    if !town
                        || self.str(last.end, p.start).contains('\n')
                            && !matches!(p.part, Part::Cap(true))
                    {
                        break;
                    }
                }
                // A capitalised everyday word on a new line starts something else.
                if self.str(last.end, p.start).contains('\n')
                    && matches!(p.part, Part::Cap(false))
                    && !self.line_has_digit_or_comma(p.start)
                {
                    break;
                }
            }
            i = p.end;
            let after_code = v.last().is_some_and(|l| l.part == Part::Code) && v.len() > 1;
            v.push(p);
            if after_code && !matches!(self.byte(i), b',' | b' ') {
                break;
            }
            if after_code && self.byte(i) == b' ' {
                // "75002 Paris", "560123 Singapore": one word, or two if the
                // second is a place as well.
                if let Some(q) = self
                    .next_piece(i, false)
                    .filter(|q| q.part == Part::Cap(true))
                {
                    v.push(q);
                }
                break;
            }
        }
        while v.last().is_some_and(|p| matches!(p.part, Part::Link)) {
            v.pop();
        }
        v
    }

    fn line_has_digit_or_comma(&self, at: usize) -> bool {
        let line = self.text[at..].lines().next().unwrap_or("");
        line.len() < 80 && line.contains(|c: char| c == ',' || c.is_ascii_digit())
    }

    fn first_piece(&self, i: usize) -> Option<Piece> {
        let rest = &self.text[i..];
        let n = rest
            .find(|c: char| {
                !(c.is_alphanumeric()
                    || matches!(c, '/' | '-' | '#' | '’' | '\'' | '.')
                    || crate::names::is_mark(c))
            })
            .unwrap_or(rest.len());
        let w = rest[..n].trim_end_matches(['-', '/', '\'']);
        let e = if w.ends_with('.')
            && (kind_of(w) | kind_of(w.trim_end_matches('.'))) & (UNIT | ROAD) == 0
        {
            i + w.trim_end_matches('.').len()
        } else {
            i + w.len()
        };
        if e == i {
            return None;
        }
        if let Some(end) = uk_postcode(self.text, i) {
            return Some(Piece {
                start: i,
                end,
                part: Part::Code,
            });
        }
        self.piece(i, e).map(|part| Piece {
            start: i,
            end: e,
            part,
        })
    }

    /// Start of the address that holds the word at `at`: over numbers, units
    /// and capitalised words to its left, on the same line.
    fn grow_left(&self, at: usize) -> usize {
        let b = self.bytes;
        let mut start = at;
        // Best start so far: only a number or a unit opens an address.
        let mut best = at;
        for _ in 0..12 {
            // Back over one separator …
            let mut e = start;
            let mut commas = 0;
            while e > 0 && matches!(b[e - 1], b' ' | b',' | b'-') {
                commas += usize::from(b[e - 1] == b',');
                e -= 1;
            }
            if e == start || e == 0 || commas > 1 || start - e > 3 {
                break;
            }
            // … and one word.
            let head = &self.text[..e];
            let s = head
                .char_indices()
                .rev()
                .take(40)
                .take_while(|(_, c)| {
                    c.is_alphanumeric()
                        || matches!(c, '/' | '-' | '#' | '’' | '\'' | '.' | '&')
                        || crate::names::is_mark(*c)
                })
                .last()
                .map_or(e, |(i, _)| i);
            if s == e {
                break;
            }
            let w = &self.text[s..e];
            // "Hello. 12 Main Road"
            if w.ends_with('.')
                && (kind_of(w) | kind_of(w.trim_end_matches('.'))) & UNIT == 0
                && w.len() > 3
            {
                break;
            }
            let Some(part) = self.piece(s, e) else { break };
            match part {
                Part::Number | Part::Unit => best = s,
                // "46925 Mills Brook": five digits, but a house number.
                Part::Code if at == self.street_at => best = s,
                Part::Code => break,
                Part::Road | Part::WeakRoad | Part::Cap(_) | Part::Link => {}
            }
            start = s;
        }
        // "House No. 45": the unit word before the number.
        best
    }

    /// Called for every run of ASCII letters: is it a street or unit word
    /// that opens or closes an address?
    pub(super) fn address_word(&mut self, s: usize, e: usize) {
        let len = e - s;
        if !(2..=24).contains(&len) || !self.packs.has(Packs::GLOBAL) {
            return;
        }
        let w = self.str(s, e);
        let mut kind = kind_of(w);
        let mut end = e;
        if kind & (WEAK | RARE) != 0 && self.after_numbered_name(s) {
            self.street_at = s;
            kind = WEAK;
        }
        if kind & (ROAD | WEAK | UNIT) == 0 {
            let l = self.bytes[e - 1].to_ascii_lowercase();
            if l == b'a'
                && self.text[e..].starts_with("ße")
                && w.to_ascii_lowercase().ends_with("stra")
            {
                kind = ROAD;
                end = e + "ße".len();
            } else if len > 5 && matches!(l, b'e' | b't' | b'g') && compound_street(w) {
                kind = ROAD;
            } else {
                return;
            }
        }
        if self.address_end > s {
            return;
        }
        // Part of an identifier or a path?
        let next = self.text[end..].chars().next();
        let prev = self.text[..s].chars().next_back();
        if next.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '(' | '=' | '/' | ':'))
            || prev
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '/' | '-' | '$' | '\\'))
        {
            return;
        }
        let unit = kind & (ROAD | WEAK) == 0 || kind & UNIT != 0 && self.unit_number(end);
        // An address needs a number: a cheap test before the walk.
        if !self.digit_near(s, end) {
            return;
        }
        let from = if unit {
            // "H.No", "P.O. Box"
            let head = &self.text[..s];
            let lead = ["h.", "d.", "H.", "D.", "po ", "PO ", "p.o. ", "P.O. "]
                .into_iter()
                .find(|l| head.ends_with(l));
            s - lead.map_or(0, str::len)
        } else {
            // `Hauptstraße 12`, `Rue de Rivoli 5`: the number follows.
            let from = self.grow_left(s);
            if from == s {
                self.street_name_start(s)
            } else {
                from
            }
        };
        let pieces = self.grow_right(from, false);
        if let Some(end) = self.enough(&pieces, !unit && kind & ROAD != 0) {
            self.push(from, end, K::Address, 0.8, false);
            self.address_end = end;
        }
    }

    /// Does "95 Sanchez " or "46 Tanya J. Mills " stand right before `at`?
    fn after_numbered_name(&self, at: usize) -> bool {
        let b = self.bytes;
        let mut e = at;
        for n in 0..3 {
            if e == 0 || b[e - 1] != b' ' {
                return false;
            }
            e -= 1;
            let mut s = e;
            while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'-') {
                s -= 1;
            }
            let w = self.str(s, e);
            if w.is_empty() || !self.free_before(s) {
                return false;
            }
            if w.bytes().all(|c| c.is_ascii_digit()) {
                // Not a decimal, an amount, a list number of a sentence.
                return n > 0
                    && w.len() <= 5
                    && !(s > 0 && matches!(b[s - 1], b'.' | b'$' | b'/' | b':' | b'-'));
            }
            let f = lexicon::lookup(Folded::new(w).bytes());
            // "46925 Mills Brook", but not "3 Main fields".
            let name = f & lexicon::NAME != 0
                && (f & lexicon::WORD == 0
                    || n > 0
                    || b[at].is_ascii_uppercase()
                        && s >= 4
                        && b[s - 4..s - 1].iter().all(u8::is_ascii_digit));
            if !(w.starts_with(|c: char| c.is_ascii_uppercase()) && name) {
                return false;
            }
            e = s;
        }
        false
    }

    /// Does a number follow within a few bytes ("Flat 12", "House No. 45")?
    fn unit_number(&self, e: usize) -> bool {
        let to = (e + 8).min(self.bytes.len());
        self.bytes[e..to].iter().any(u8::is_ascii_digit)
    }

    fn digit_near(&self, s: usize, e: usize) -> bool {
        let from = s.saturating_sub(48);
        let to = (e + 48).min(self.bytes.len());
        self.bytes[from..s]
            .iter()
            .chain(&self.bytes[e..to])
            .any(u8::is_ascii_digit)
    }

    /// The capitalised words before a street word ("Hauptstraße", "Via Roma").
    fn street_name_start(&self, s: usize) -> usize {
        let mut i = s;
        while let Some(c) = self.text[..i].chars().next_back() {
            if c.is_alphabetic() {
                i -= c.len_utf8();
            } else {
                break;
            }
        }
        i
    }

    /// Is this enough to be an address? Returns where it ends.
    fn enough(&self, v: &[Piece], sure: bool) -> Option<usize> {
        let count = |f: &dyn Fn(Part) -> bool| v.iter().filter(|p| f(p.part)).count();
        let numbers = count(&|p| matches!(p, Part::Number | Part::Code));
        let codes = count(&|p| p == Part::Code);
        let roads = count(&|p| p == Part::Road);
        let weak = count(&|p| p == Part::WeakRoad);
        let units = count(&|p| p == Part::Unit);
        let caps = count(&|p| matches!(p, Part::Cap(_)));
        let places = count(&|p| p == Part::Cap(true));
        if numbers == 0 || v.len() < 3 {
            return None;
        }
        let last = v.last()?;
        // "Block 5 of the chain", "5 Main Points": units and streets count
        // only in the company of names and numbers.
        let span = self.str(v[0].start, last.end);
        let commas = span.matches(',').count();
        let named = caps >= 1;
        let ok = codes > 0
            && v.len() >= 3
            && named
            && (roads + weak + units > 0 || commas > 0 && places > 0)
            || sure && roads > 0 && named && self.street_shape(v)
            || units > 0 && roads + weak > 0 && named
            || units > 1 && named && commas > 0
            || units > 0 && commas >= 1 && places > 0
            || weak > 0
                && named
                && self.street_shape(v)
                && (commas > 0 && caps >= 2
                    || v.iter().any(|p| p.start == self.street_at)
                    || self.living(v[0].start));
        // Trailing words after the last sure part stay only after a comma or
        // when they are places.
        ok.then(|| {
            let mut end = last.end;
            let mut i = v.len() - 1;
            while i > 1 {
                let sep = self.str(v[i - 1].end, v[i].start);
                let plain = matches!(v[i].part, Part::Cap(false)) && {
                    let f = lexicon::lookup(Folded::new(self.str(v[i].start, v[i].end)).bytes());
                    f & lexicon::WORD != 0
                };
                if plain
                    && !sep.contains(',')
                    && matches!(v[i - 1].part, Part::Road | Part::WeakRoad | Part::Code)
                {
                    i -= 1;
                    end = v[i].end;
                } else {
                    break;
                }
            }
            end
        })
    }

    /// A number within a few words of the street word ("12 MG Road",
    /// "Hauptstraße 12").
    fn street_shape(&self, v: &[Piece]) -> bool {
        let road = v
            .iter()
            .position(|p| matches!(p.part, Part::Road | Part::WeakRoad));
        let Some(r) = road else { return false };
        let told = v[r].start == self.street_at;
        let before = v[..r]
            .iter()
            .rposition(|p| p.part == Part::Number || told && p.part == Part::Code);
        let after = v[r + 1..]
            .iter()
            .position(|p| matches!(p.part, Part::Number | Part::Code));
        let first_digit = |p: &Piece| {
            self.str(p.start, p.end)
                .starts_with(|c: char| c.is_ascii_digit() || c == '#')
        };
        before.is_some_and(|b| r - b >= 1 && r - b <= 5 && first_digit(&v[b]))
            // The number follows the name: a proper street name before it.
            || after.is_some_and(|a| a <= 3 && (r > 0 || self.str(v[r].start, v[r].end).starts_with(char::is_uppercase) && a >= 1 || self.str(v[r].start, v[r].end).len() > 8)
                && !self.str(v[r].start, v[r].end).starts_with(char::is_lowercase))
    }

    fn living(&self, at: usize) -> bool {
        has_context(
            self.text,
            at,
            24,
            &[
                "at", "address", "live", "lives", "to", "from", "near", "home", "house", "visit",
            ],
        )
    }

    /// `Pune 411001`, `Mumbai - 400 050`, `Austin, TX 78701`: the digits
    /// `s..i` are a postal code after a place, with whatever address stands
    /// before it.
    pub(super) fn coded_place(&mut self, s: usize, i: usize) {
        let b = self.bytes;
        let n = i - s;
        if s < 3 || !self.packs.has(Packs::GLOBAL) || b[s - 1].is_ascii_alphanumeric() {
            return;
        }
        let mut e = i;
        let pin = n == 6 && b[s] != b'0'
            || n == 3 && b[s] != b'0' && self.byte(i) == b' ' && {
                let m = b[i + 1..]
                    .iter()
                    .take(4)
                    .take_while(|c| c.is_ascii_digit())
                    .count();
                e = i + 1 + m;
                m == 3
            };
        let zip = n == 5;
        if !(pin || zip) || self.address_end >= e || !self.free_after(e) {
            return;
        }
        // Which place stands right before it?
        let head = self.text[..s].trim_end_matches([' ', '-', ',', '–']);
        if head.len() + 3 < s || head.len() == s {
            return;
        }
        let w0 = head
            .char_indices()
            .rev()
            .take(24)
            .take_while(|(_, c)| c.is_alphabetic() || crate::names::is_mark(*c))
            .last()
            .map_or(head.len(), |(i, _)| i);
        let word = &head[w0..];
        if word.is_empty() {
            return;
        }
        let state = zip && word.len() <= 3 && US_STATES.split(' ').any(|x| x == word);
        let flags = lexicon::lookup(Folded::new(word).bytes());
        let place = flags & lexicon::OTHER != 0
            && flags & lexicon::WORD == 0
            && (word.starts_with(char::is_uppercase) || pin);
        if !(state || pin && place) {
            return;
        }
        let from = self.grow_left(w0);
        // Without a number before it, the place itself is the start.
        let from = if from == w0 && state {
            let h = self.text[..w0].trim_end_matches([' ', ',']);
            h.char_indices()
                .rev()
                .take(30)
                .take_while(|(_, c)| c.is_alphabetic() || *c == ' ')
                .filter(|(_, c)| c.is_uppercase())
                .take(2)
                .last()
                .map_or(w0, |(i, _)| i)
        } else {
            from
        };
        if zip
            && self.byte(e) == b'-'
            && self.bytes[e + 1..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count()
                == 4
        {
            e += 5;
        }
        self.push(
            from,
            e,
            K::Address,
            if from < w0 { 0.85 } else { 0.7 },
            false,
        );
        self.address_end = e;
    }

    /// The address after a label that ends at `end`.
    pub(super) fn labelled_address(&mut self, end: usize) {
        // " is", ":", " - ", or nothing after "lives at".
        let mut i = end;
        let mut lines = 0;
        loop {
            match self.byte(i) {
                b' ' | b':' | b'"' | b'\'' | b'*' | b'-' | b'=' | b'\t' | b'\r' | b'`' => i += 1,
                b'\n' if lines < 1 => {
                    lines += 1;
                    i += 1;
                }
                _ if self.text[i..].starts_with("is ") => i += 3,
                _ if self.text[i..].starts_with("hai ") => i += 4,
                _ if self.text[i..].starts_with('：') => i += 3,
                _ if self.text[i..].starts_with("है ") => i += "है ".len(),
                _ => break,
            }
            if i > end + 12 || i >= self.bytes.len() {
                return;
            }
        }
        if i == end {
            return;
        }
        if let Some((s, e)) = self.address_value(i) {
            self.push(s, e, K::Address, 0.9, false);
        }
    }

    /// The address that starts at `i`, where a label says there is one.
    pub(super) fn address_value(&self, i: usize) -> Option<(usize, usize)> {
        let v = self.grow_right(i, true);
        let has = |f: &dyn Fn(Part) -> bool| v.iter().any(|p| f(p.part));
        let last = v.last()?;
        let commas = self.str(v[0].start, last.end).matches([',', '\n']).count();
        let number = has(&|p| matches!(p, Part::Number | Part::Code));
        let street = has(&|p| matches!(p, Part::Road | Part::WeakRoad | Part::Unit));
        let place = has(&|p| p == Part::Cap(true));
        let caps = v.iter().filter(|p| matches!(p.part, Part::Cap(_))).count();
        let ok = number && (street || place && caps >= 1 || commas >= 1 && caps >= 1)
            || street && commas >= 1 && caps >= 1
            || street && caps >= 2 && place
            || commas >= 1 && place && caps >= 2
            // "I reside at Ulitsa Seifullina, 34", "located at Ermou 56"
            || number && (1..=4).contains(&caps) && v.len() == caps + 1;
        ok.then_some((v[0].start, last.end))
    }
}
