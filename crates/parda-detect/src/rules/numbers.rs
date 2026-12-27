//! Numbers: phones, cards, Aadhaar, SSN and other ids made of digits.
//!
//! A number is read once as groups of digits with their separators; every
//! kind then tests the groups. Nothing here needs a keyword (those are in
//! [`super::keyed`]).

use super::checks::{self, Digits};
use super::{Packs, Scan, has_context};
use parda_core::{EntityKind as K, validators};

/// Words that make a bare number a phone number.
pub(super) const PHONE_WORDS: &[&str] = &[
    "phone",
    "mobile",
    "tel",
    "telephone",
    "call",
    "cell",
    "whatsapp",
    "contact",
    "ph",
    "mob",
    "number",
    "numéro",
    "numero",
    "número",
    "sms",
    "text",
    "dial",
    "ring",
    "fax",
    "no",
    "फोन",
    "फ़ोन",
    "मोबाइल",
    "नंबर",
    "संपर्क",
];

const MAX_GROUPS: usize = 8;

/// Digit groups at the start of a number: `4111 1111 1111 1111`.
struct Groups {
    n: usize,
    start: [usize; MAX_GROUPS],
    end: [usize; MAX_GROUPS],
    /// Separator before group `i` (0 for the first).
    sep: [u8; MAX_GROUPS],
}

impl Groups {
    fn len(&self, i: usize) -> usize {
        self.end[i] - self.start[i]
    }

    /// Lengths of the first `k` groups equal `want`, with one separator.
    fn shape(&self, want: &[usize]) -> bool {
        self.n >= want.len()
            && want.iter().enumerate().all(|(i, &w)| self.len(i) == w)
            && (2..want.len()).all(|i| self.sep[i] == self.sep[1])
    }
}

impl Scan<'_> {
    fn groups(&self, start: usize) -> Groups {
        let mut g = Groups {
            n: 0,
            start: [0; MAX_GROUPS],
            end: [0; MAX_GROUPS],
            sep: [0; MAX_GROUPS],
        };
        let mut at = start;
        let mut sep = 0;
        while g.n < MAX_GROUPS {
            let mut e = at;
            while self.byte(e).is_ascii_digit() {
                e += 1;
            }
            // "527-349-9987x13943": an extension may be glued on.
            let extension = g.n >= 2
                && e - at == 4
                && self.byte(e) == b'x'
                && self.byte(e + 1).is_ascii_digit();
            if e == at || !(extension || self.free_after(e)) {
                break;
            }
            g.start[g.n] = at;
            g.end[g.n] = e;
            g.sep[g.n] = sep;
            g.n += 1;
            let c = self.byte(e);
            at = match c {
                b' ' if self.bytes[e..].starts_with(b" - ") => {
                    sep = b'-';
                    e + 3
                }
                // Two spaces, as pasted from a table or a PDF.
                b' ' if self.byte(e + 1) == b' ' => {
                    sep = b' ';
                    e + 2
                }
                b' ' | b'-' | b'.' | b'/' => {
                    sep = c;
                    e + 1
                }
                _ => break,
            };
        }
        g
    }

    /// Everything a number starting at `start` can be. Returns the end of
    /// what was found, so the rest of the same number is not read again.
    pub(super) fn number(&mut self, start: usize, end: usize) -> usize {
        if start > 0 {
            let p = self.bytes[start - 1];
            // Inside a word, or the fraction of a decimal number.
            if !self.free_before(start)
                || p == b'.' && start > 1 && self.bytes[start - 2].is_ascii_digit()
            {
                return 0;
            }
            if p == b'+' {
                return self.international(start);
            }
            if p == b'(' {
                let end = self.parenthesised(start);
                if end > 0 {
                    return end;
                }
            }
        }
        let mut found = self.date(start);
        if self.packs.has(Packs::SECRETS)
            && (8..=10).contains(&(end - start))
            && self.byte(end) == b':'
        {
            // Telegram bot token: `6123456789:AAH…`
            let n = self.bytes[end + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                .count();
            if (33..=40).contains(&n) {
                self.push(start, end + 1 + n, K::Secret, 0.9, false);
                return end + 1 + n;
            }
        }
        let g = self.groups(start);
        // The rest of a longer dashed number (an ISBN) is not a number.
        if start > 1
            && matches!(self.bytes[start - 1], b'-' | b'/')
            && self.bytes[start - 2].is_ascii_digit()
            && (g.n == 0 || g.len(0) < 8)
        {
            return found;
        }
        if g.n == 0 {
            return found.max(self.coordinates(start));
        }
        if g.n >= 2 && g.sep[1] == b'.' {
            found = found.max(self.ipv4(start, &g));
            found = found.max(self.coordinates(start));
        }
        let total: usize = (0..g.n).map(|i| g.len(i)).sum();
        if total < 8 {
            return found;
        }
        let whole = |k: usize| Digits::of(&self.text[start..g.end[k - 1]]);
        let mut hits: Vec<(usize, K, f32, &'static [&'static str])> = Vec::new();

        if self.packs.has(Packs::GLOBAL) {
            // Written like a card, but with a wrong digit: a typo, or made up.
            let card_like = match self.bytes[start] {
                b'2'..=b'6' if g.shape(&[4, 4, 4, 4]) => Some(4),
                b'3' if g.shape(&[4, 4, 4, 3]) => Some(4),
                b'3' if g.shape(&[4, 6, 5]) => Some(3),
                _ => None,
            };
            if let Some(k) = card_like
                && matches!(g.sep[1], b' ' | b'-')
                && !whole(k).flat()
            {
                self.push(start, g.end[k - 1], K::CreditCard, 0.6, false);
                found = found.max(g.end[k - 1]);
            }
            // Cards: one run, or groups of four (4-6-5 for Amex).
            let mut n = 0;
            for k in 1..=g.n.min(6) {
                n += g.len(k - 1);
                if k > 1 && (g.sep[k - 1] != g.sep[1] || g.sep[1] == b'/') || n > 19 {
                    break;
                }
                if n >= 13 && checks::card(&whole(k)) {
                    hits.push((
                        g.end[k - 1],
                        K::CreditCard,
                        0.8,
                        &[
                            "card",
                            "visa",
                            "mastercard",
                            "credit",
                            "debit",
                            "amex",
                            "rupay",
                        ],
                    ));
                }
            }
        }
        if self.packs.has(Packs::INDIA)
            && (g.len(0) == 12 || g.shape(&[4, 4, 4]) && matches!(g.sep[1], b' ' | b'-' | b'.'))
        {
            let k = if g.len(0) == 12 { 1 } else { 3 };
            let d = whole(k);
            // A fourth group of four is a card, not an Aadhaar and a number.
            let longer = k == 3 && g.n > 3 && g.len(3) == 4 && g.sep[3] == g.sep[1];
            if d.at(0) >= 2 && !d.flat() && !longer && validators::verhoeff(d.as_str()) {
                hits.push((
                    g.end[k - 1],
                    K::Aadhaar,
                    0.8,
                    &["aadhaar", "aadhar", "uid", "आधार"],
                ));
            }
        }
        if self.packs.has(Packs::US_UK)
            && g.shape(&[3, 2, 4])
            && matches!(g.sep[1], b'-' | b' ')
            && checks::ssn(&whole(3))
        {
            hits.push((g.end[2], K::UsSsn, 0.8, &["ssn", "social security"]));
        }
        if self.packs.has(Packs::US_UK)
            && (g.len(0) == 10 || g.shape(&[3, 3, 4]))
            && has_context(self.text, start, 40, &["nhs"])
            && checks::nhs(&whole(if g.len(0) == 10 { 1 } else { 3 }))
        {
            let end = g.end[if g.len(0) == 10 { 0 } else { 2 }];
            hits.push((end, K::HealthId, 0.9, &["nhs"]));
        }
        if self.packs.has(Packs::WORLD) {
            self.world(start, &g, &mut hits);
        }
        if self.packs.0 & (Packs::GLOBAL | Packs::INDIA) != 0
            && let Some(end) = self.phone(start, &g)
        {
            hits.push((end, K::Phone, 0.7, PHONE_WORDS));
        }
        for (end, kind, base, words) in hits {
            let score = self.boost(start, base, words);
            let end = if kind == K::Phone {
                self.extension(end)
            } else {
                end
            };
            self.push(start, end, kind, score, true);
            found = found.max(end);
        }
        found
    }

    /// The end of a national phone number starting at `start`.
    fn phone(&self, start: usize, g: &Groups) -> Option<usize> {
        let first = self.bytes[start];
        let digits = |k: usize| Digits::of(&self.text[start..g.end[k - 1]]);
        let same = |k: usize| (2..k).all(|i| g.sep[i] == g.sep[1]);
        let known = |k: usize| k == 1 || matches!(g.sep[1], b' ' | b'-' | b'.');
        let mut total = 0;
        let mut best = None;
        for k in 1..=g.n.min(6) {
            total += g.len(k - 1);
            if !known(k) || !same(k) || total > 14 {
                break;
            }
            let ok = match total {
                // Indian mobile: 98765 43210, 987 654 3210, 9876543210 …
                10 if first >= b'6' && k <= 4 && (g.sep[1] != b'.' || k != 2) => {
                    let d = digits(k);
                    !(k == 1 && checks::round_binary(&d)) && !d.flat()
                }
                10 if first == b'0' => {
                    // Aus / NZ / FR / UK: 0412 345 678, 06 12 34 56 78.
                    let d = digits(k);
                    let french = k == 5 && (d.at(1) == 6 || d.at(1) == 7);
                    d.as_str() != "0123456789"
                        && (k < 5 || french || has_context(self.text, start, 40, PHONE_WORDS))
                        && !d.as_str().starts_with("00")
                        && (k > 1 || has_context(self.text, start, 40, PHONE_WORDS))
                }
                10 => {
                    // North America: 415-555-0132, 415.555.0132.
                    if g.shape(&[3, 3, 4]) {
                        matches!(g.sep[1], b'-' | b'.')
                            || first >= b'2' && self.bytes[g.start[1]] >= b'2'
                            || has_context(self.text, start, 40, PHONE_WORDS)
                    } else {
                        k == 1
                            && first >= b'2'
                            && self.bytes[start + 3] >= b'2'
                            && !checks::round_binary(&digits(1))
                            && has_context(self.text, start, 40, PHONE_WORDS)
                    }
                }
                // Trunk zero: 09876543210, 011-23456789, 020 7946 0958.
                11 | 12 if first == b'0' => {
                    let d = digits(k);
                    d.at(1) != 0
                        && !d.flat()
                        && k <= 4
                        && (total == 11 || k == 2 && (3..=5).contains(&g.len(0)) && g.len(1) >= 6)
                }
                // 91 98765 43210 and 1-415-555-0132.
                12 if self.bytes[start..].starts_with(b"91") => {
                    let d = digits(k);
                    d.at(2) >= 6
                        && (k > 1 && g.len(0) == 2 || k == 1 && !validators::verhoeff(d.as_str()))
                }
                11 if first == b'1' && k == 4 => g.shape(&[1, 3, 3, 4]),
                // 001-527-349-9987
                13 if k == 4 && self.bytes[start..].starts_with(b"001") => g.shape(&[3, 3, 3, 4]),
                // 0091 98765 43210
                14 if self.bytes[start..].starts_with(b"0091") => true,
                8 if k == 2 && g.shape(&[4, 4]) => {
                    // 8-digit national numbers (SG, HK, DK …) need a word.
                    has_context(self.text, start, 24, &PHONE_WORDS[..10])
                }
                _ => false,
            };
            if ok {
                best = Some(g.end[k - 1]);
                break;
            }
        }
        best
    }

    /// `+CC …`: 8 to 15 digits, or the exact length where it is known.
    fn international(&mut self, start: usize) -> usize {
        if !self.free_before(start - 1) || self.bytes[start] == b'0' {
            return 0;
        }
        // `(+91) 98765 43210` starts at the bracket.
        let open = start >= 2 && self.bytes[start - 2] == b'(';
        let b = self.bytes;
        let (mut i, mut n) = (start, 0);
        let mut ends: [(usize, usize); 8] = [(0, 0); 8];
        let mut k = 0;
        while k < ends.len() {
            while self.byte(i).is_ascii_digit() {
                i += 1;
                n += 1;
            }
            if n > 0 && (k == 0 || ends[k - 1].1 < n) {
                ends[k] = (i, n);
                k += 1;
            }
            let mut j = i;
            while j < i + 3 && matches!(self.byte(j), b' ' | b'-' | b'.' | b'(' | b')' | b'/') {
                j += 1;
            }
            if j == i || !self.byte(j).is_ascii_digit() {
                break;
            }
            i = j;
        }
        let is = |cc: &[u8]| b[start..].starts_with(cc);
        let want: &[usize] = if is(b"91") {
            &[12]
        } else if is(b"1") {
            &[11]
        } else if is(b"44") {
            &[13, 12, 11]
        } else {
            &[]
        };
        let ends = &ends[..k];
        let hit = want
            .iter()
            .find_map(|w| ends.iter().find(|(_, n)| n == w))
            .or_else(|| {
                ends.iter()
                    .rev()
                    .find(|(_, n)| (8..=if want.is_empty() { 15 } else { 13 }).contains(n))
            });
        let Some(&(end, _)) = hit else { return 0 };
        if !self.free_after(end) || self.packs.0 & (Packs::GLOBAL | Packs::INDIA) == 0 {
            return 0;
        }
        // "(+91) 98765 43210", but not the bracket of "(+91 98765 43210)".
        let from = if open && self.str(start, end).contains(')') {
            start - 2
        } else {
            start - 1
        };
        let end = self.extension(end);
        let score = self.boost(from, 0.8, PHONE_WORDS);
        self.push(from, end, K::Phone, score, true);
        end
    }

    /// `(415) 555-0132`, `(022) 2345 6789`, `+1 (415) …` is handled above.
    fn parenthesised(&mut self, start: usize) -> usize {
        let mut i = start;
        while self.byte(i).is_ascii_digit() {
            i += 1;
        }
        let area = i - start;
        if !(2..=5).contains(&area) || self.byte(i) != b')' {
            return 0;
        }
        i += 1;
        if matches!(self.byte(i), b' ' | b'-' | b'.') {
            i += 1;
        }
        let g = self.groups(i);
        if g.n == 0 {
            return 0;
        }
        let mut n = area;
        for k in 0..g.n.min(3) {
            n += g.len(k);
            if (10..=12).contains(&n) && (area == 3 || self.bytes[start] == b'0') {
                let from = start - 1;
                let end = self.extension(g.end[k]);
                let score = self.boost(from, 0.8, PHONE_WORDS);
                self.push(from, end, K::Phone, score, true);
                return end;
            }
        }
        0
    }

    /// "nine eight one one zero …": seven or more digits written as words,
    /// starting with the word at `s..e`.
    pub(super) fn spelled_number(&mut self, s: usize, e: usize) {
        let value = |w: &str| {
            let mut b = [0u8; 6];
            let w = w.as_bytes();
            if !(3..=6).contains(&w.len()) {
                return None;
            }
            b[..w.len()].copy_from_slice(w);
            b.make_ascii_lowercase();
            Some(match &b[..w.len()] {
                b"zero" => 0,
                b"one" => 1,
                b"two" => 2,
                b"three" => 3,
                b"four" => 4,
                b"five" => 5,
                b"six" => 6,
                b"seven" => 7,
                b"eight" => 8,
                b"nine" => 9,
                b"double" | b"triple" => 10,
                _ => return None,
            })
        };
        if s < self.spelled_end {
            return;
        }
        let Some(first) = value(self.str(s, e)) else {
            return;
        };
        let (mut n, mut end, mut last, mut counting) = (1, e, first, true);
        while n < 20 {
            let gap = self.bytes[end..]
                .iter()
                .take_while(|c| matches!(c, b' ' | b',' | b'-'))
                .count();
            let from = end + gap;
            let len = self.bytes[from..]
                .iter()
                .take(8)
                .take_while(|c| c.is_ascii_alphabetic())
                .count();
            let Some(v) = (1..=2)
                .contains(&gap)
                .then(|| value(self.str(from, from + len)))
                .flatten()
            else {
                break;
            };
            counting &= v == last + 1 || v + 1 == last;
            last = v;
            end = from + len;
            n += 1;
        }
        self.spelled_end = end;
        if n >= 7 && (!counting || has_context(self.text, s, 40, PHONE_WORDS)) {
            self.push(s, end, K::Phone, 0.8, false);
        }
    }

    /// ` x123`, ` ext. 45` after a phone number.
    fn extension(&self, end: usize) -> usize {
        let rest = &self.bytes[end..];
        let rest = rest.strip_prefix(b" ").unwrap_or(rest);
        let word = [&b"extension"[..], b"extn.", b"extn", b"ext.", b"ext", b"x"]
            .into_iter()
            .find(|w| rest.len() > w.len() && rest[..w.len()].eq_ignore_ascii_case(w));
        let Some(word) = word else { return end };
        let mut i = self.bytes.len() - rest.len() + word.len();
        if matches!(self.byte(i), b' ' | b':') {
            i += 1;
        }
        let from = i;
        while self.byte(i).is_ascii_digit() {
            i += 1;
        }
        if (1..=6).contains(&(i - from)) && self.free_after(i) {
            i
        } else {
            end
        }
    }

    fn world(
        &self,
        start: usize,
        g: &Groups,
        hits: &mut Vec<(usize, K, f32, &'static [&'static str])>,
    ) {
        const ID: &[&str] = &["id", "identity", "national"];
        let whole = |k: usize| Digits::of(&self.text[start..g.end[k - 1]]);
        let lens = |want: &[usize]| {
            g.n >= want.len() && want.iter().enumerate().all(|(i, &w)| g.len(i) == w)
        };
        let seps = |s: &[u8]| s.iter().enumerate().all(|(i, &c)| g.sep[i + 1] == c);
        let month = |d: &Digits, at: usize| (1..=12).contains(&(d.at(at) * 10 + d.at(at + 1)));
        if lens(&[3, 3, 3, 2]) && seps(b"..-") && checks::cpf(&whole(4)) {
            hits.push((g.end[3], K::NationalId, 0.9, ID));
        } else if lens(&[2, 3, 3, 4, 2]) && seps(b"../-") && checks::cnpj(&whole(5)) {
            hits.push((g.end[4], K::TaxId, 0.9, ID));
        } else if lens(&[5, 7, 1]) && seps(b"--") {
            hits.push((g.end[2], K::NationalId, 0.8, ID));
        } else if lens(&[3, 4, 7, 1]) && seps(b"---") && self.bytes[start..].starts_with(b"784") {
            hits.push((g.end[3], K::NationalId, 0.9, ID));
        } else if lens(&[6, 2, 4]) && seps(b"--") && month(&whole(3), 2) {
            hits.push((g.end[2], K::NationalId, 0.8, ID));
        } else if lens(&[6, 7]) && seps(b"-") && {
            let d = whole(2);
            month(&d, 2) && (1..=8).contains(&d.at(6))
        } {
            hits.push((g.end[1], K::NationalId, 0.8, ID));
        } else if (lens(&[6, 4]) || lens(&[8, 4])) && seps(b"-") {
            let d = whole(2);
            let s = &d.as_str()[d.len - 10..];
            if month(&Digits::of(s), 2) && validators::luhn(s) {
                hits.push((g.end[1], K::NationalId, 0.7, ID));
            }
        } else if lens(&[3, 3, 3])
            && (seps(b"--")
                || seps(b"  ") && has_context(self.text, start, 40, &["sin", "social insurance"]))
            && !whole(3).flat()
            && validators::luhn(whole(3).as_str())
        {
            hits.push((g.end[2], K::NationalId, 0.7, &["sin", "social insurance"]));
        } else if g.len(0) == 11 && checks::tckn(&whole(1)) {
            hits.push((g.end[0], K::NationalId, 0.7, ID));
        } else if g.len(0) == 15 && checks::insee(&whole(1)) {
            hits.push((g.end[0], K::NationalId, 0.7, ID));
        } else if lens(&[1, 2, 2, 2, 3, 3, 2]) && checks::insee(&whole(7)) {
            hits.push((g.end[6], K::NationalId, 0.9, ID));
        }
    }

    fn ipv4(&mut self, start: usize, g: &Groups) -> usize {
        if !self.packs.has(Packs::GLOBAL)
            || g.n < 4
            || !(1..4).all(|i| g.sep[i] == b'.')
            || (0..4).any(|i| g.len(i) > 3)
        {
            return 0;
        }
        let end = g.end[3];
        // A fifth group: a section or version number, not an address.
        if g.n > 4 && g.sep[4] == b'.' || self.byte(end) == b':' && self.byte(end + 1) == b':' {
            return end;
        }
        let text = self.str(start, end);
        let Ok(ip) = text.parse::<std::net::Ipv4Addr>() else {
            return 0;
        };
        // This machine, "any address" and netmasks say nothing about anyone.
        if ip.is_loopback() || ip.is_unspecified() || ip.octets()[0] == 255 {
            return end;
        }
        // Inside `::ffff:192.0.2.1`, or of a longer malformed address.
        if start > 0 && matches!(self.bytes[start - 1], b':' | b'.') && {
            let head = &self.text[..start];
            let run = head
                .rfind(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.'))
                .map_or(head, |i| &head[i + 1..]);
            run.contains("::")
                || run.len() > 1
                    && !run.ends_with(": ")
                    && run[..run.len() - 1].contains([':', '.'])
        } {
            return 0;
        }
        if self.version_before(start) {
            return end;
        }
        // `5.14.2.1`: a heading. Real addresses with four such small parts
        // are rare; the well-known resolvers are kept.
        let named = has_context(
            self.text,
            start,
            40,
            &["ip", "host", "address", "server", "from", "client", "addr"],
        );
        let small = (0..4).all(|i| {
            g.len(i) <= 2 && self.str(g.start[i], g.end[i]).parse::<u8>().unwrap_or(0) < 30
        });
        let first = self.str(g.start[0], g.end[0]);
        if small
            && !named
            && !matches!(first, "10")
            && !matches!(
                text,
                "8.8.8.8" | "8.8.4.4" | "1.1.1.1" | "1.0.0.1" | "9.9.9.9"
            )
        {
            return end;
        }
        self.push(
            start,
            end,
            K::IpAddress,
            if named { 1.0 } else { 0.8 },
            true,
        );
        end
    }

    /// `12.9716, 77.5946`: a pair of precise decimals.
    fn coordinates(&mut self, start: usize) -> usize {
        if !self.packs.has(Packs::GLOBAL) {
            return 0;
        }
        let decimal = |mut i: usize| -> Option<(usize, usize, u32)> {
            if self.byte(i) == b'-' {
                i += 1;
            }
            let from = i;
            while self.byte(i).is_ascii_digit() {
                i += 1;
            }
            if i == from || i - from > 3 || self.byte(i) != b'.' {
                return None;
            }
            let whole: u32 = self.text[from..i].parse().ok()?;
            let dot = i;
            i += 1;
            while self.byte(i).is_ascii_digit() {
                i += 1;
            }
            Some((i, i - dot - 1, whole))
        };
        let from = if start > 0 && self.bytes[start - 1] == b'-' {
            start - 1
        } else {
            start
        };
        let Some((mut i, p1, lat)) = decimal(from) else {
            return 0;
        };
        if p1 < 3 || lat > 90 {
            return 0;
        }
        while matches!(self.byte(i), b',' | b' ' | b'N' | b'S' | b';')
            || self.text[i..].starts_with('°')
        {
            i += if self.byte(i).is_ascii() {
                1
            } else {
                '°'.len_utf8()
            };
        }
        let gap = &self.text[from..i];
        if !gap.contains([',', ' ', ';']) {
            return 0;
        }
        let Some((end, p2, lon)) = decimal(i) else {
            return 0;
        };
        if p2 < 3 || lon > 180 {
            return 0;
        }
        let named = has_context(
            self.text,
            from,
            40,
            &[
                "lat",
                "latitude",
                "gps",
                "location",
                "coordinates",
                "coords",
                "coordinate",
                "maps",
                "at",
                "position",
                "geo",
            ],
        );
        // A pair on its own, not two numbers of a longer list.
        let head = self.text[..from].trim_end();
        let number = |s: &str| {
            s.trim_end_matches(',')
                .trim_end()
                .ends_with(|c: char| c.is_ascii_digit())
        };
        let pair = head.ends_with('[') && self.byte(end) == b']';
        let alone = pair || !(head.ends_with('[') || head.ends_with(',') && number(head));
        let tail = self.text[end..].trim_start();
        let alone = alone
            && !(tail.starts_with(',')
                && tail[1..]
                    .trim_start()
                    .starts_with(|c: char| c.is_ascii_digit() || c == '-'));
        if named || alone && p1 >= 4 && p2 >= 4 && lat >= 1 && lon >= 1 && p1 <= 8 && p2 <= 8 {
            self.push(from, end, K::Location, if named { 0.95 } else { 0.7 }, true);
            return end;
        }
        0
    }
}
