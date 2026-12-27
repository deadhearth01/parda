//! Dates of birth. Dates are common and rarely personal, so one is only
//! reported where the text says it is a birth date (or when `detect.dates`
//! asks for every date).

use super::{Packs, Scan, has_context};
use parda_core::EntityKind as K;

const BIRTH: &[&str] = &[
    "dob",
    "d.o.b",
    "d.o.b.",
    "date of birth",
    "birth date",
    "birthdate",
    "birth_date",
    "dateofbirth",
    "date_of_birth",
    "born on",
    "born",
    "birthday",
    "bday",
    "b'day",
    "janm",
    "janamdin",
    "janm din",
    "जन्म",
    "जन्मतिथि",
    "जन्मदिन",
    "geboren",
    "geburtsdatum",
    "né le",
    "née le",
    "date de naissance",
    "fecha de nacimiento",
    "nacido",
    "nacida",
    "nascimento",
    "data di nascita",
    "生年月日",
    "出生日期",
];

fn month(word: &str) -> Option<u32> {
    const M: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let w = word.to_ascii_lowercase();
    if w.len() < 3 {
        return None;
    }
    M.iter()
        .position(|m| m.starts_with(&w) || w == "sept" && *m == "september")
        .map(|i| i as u32 + 1)
}

fn valid(year: u32, month: u32, day: u32) -> bool {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    (1..=9999).contains(&year) && (1..=days).contains(&day)
}

impl Scan<'_> {
    /// A date starting with the digits at `start`; returns its end.
    pub(super) fn date(&mut self, start: usize) -> usize {
        if !self.packs.has(Packs::GLOBAL) {
            return 0;
        }
        let Some(end) = self.date_end(start) else {
            return 0;
        };
        self.birth_date(start, end)
    }

    /// A date starting with a month name at `start` ("April 23, 1990").
    pub(super) fn month_date(&mut self, start: usize, end: usize) {
        if month(self.str(start, end)).is_none() || !self.packs.has(Packs::GLOBAL) {
            return;
        }
        let mut i = end;
        if self.byte(i) == b'.' {
            i += 1;
        }
        if self.byte(i) != b' ' {
            return;
        }
        let (day, j) = self.digits(i + 1, 2);
        let mut j = self.ordinal(j);
        if self.byte(j) == b',' {
            j += 1;
        }
        if self.byte(j) == b' ' {
            j += 1;
        }
        let (year, e) = self.digits(j, 4);
        if (1..=31).contains(&day) && e - j == 4 && (1900..=2100).contains(&year) {
            self.birth_date(start, e);
        }
    }

    fn birth_date(&mut self, start: usize, end: usize) -> usize {
        let named = has_context(self.text, start, 48, BIRTH) && self.close_to_birth(start);
        if !named && !self.dates {
            return 0;
        }
        self.push(
            start,
            end,
            K::DateOfBirth,
            if named { 0.9 } else { 0.6 },
            true,
        );
        end
    }

    /// The birth word belongs to this date: no other date, sentence end or
    /// long gap between them.
    fn close_to_birth(&self, start: usize) -> bool {
        let mut from = start.saturating_sub(48);
        while !self.text.is_char_boundary(from) {
            from += 1;
        }
        let gap = self.text[from..start].to_lowercase();
        let after = BIRTH
            .iter()
            .filter_map(|w| gap.rfind(w).map(|i| i + w.len()))
            .max()
            .unwrap_or(0);
        // A few words at most ("of Ravi Kumar is").
        gap.len() - after <= 22
    }

    fn digits(&self, at: usize, max: usize) -> (u32, usize) {
        let (mut v, mut i) = (0, at);
        while i < at + max && self.byte(i).is_ascii_digit() {
            v = v * 10 + u32::from(self.bytes[i] - b'0');
            i += 1;
        }
        (v, i)
    }

    fn ordinal(&self, at: usize) -> usize {
        let s = &self.bytes[at.min(self.bytes.len())..];
        let two = s.len() >= 2
            && ["st", "nd", "rd", "th"]
                .iter()
                .any(|o| s[..2].eq_ignore_ascii_case(o.as_bytes()));
        if two { at + 2 } else { at }
    }

    fn date_end(&self, start: usize) -> Option<usize> {
        let (a, i) = self.digits(start, 4);
        let len = i - start;
        let sep = self.byte(i);
        if matches!(sep, b'/' | b'-' | b'.') {
            let (b, j) = self.digits(i + 1, 2);
            if j > i + 1 {
                if self.byte(j) != sep {
                    return None;
                }
                let (c, k) = self.digits(j + 1, 4);
                let year = |y: u32, n: usize| if n == 2 { 1900 + y } else { y };
                let ok = match (len, k - j - 1) {
                    (4, 1 | 2) => valid(a, b, c),
                    // Day first, or month first where only that is a date.
                    (1 | 2, n @ (2 | 4)) => valid(year(c, n), b, a) || valid(year(c, n), a, b),
                    _ => false,
                };
                return (ok && self.free_after(k)).then_some(k);
            }
        }
        // "23 April 1990", "23rd Apr 1990", "23-Apr-1990", "23 अप्रैल 1990"
        if len > 2 || !(1..=31).contains(&a) {
            return None;
        }
        let mut j = self.ordinal(i);
        if matches!(self.byte(j), b' ' | b'-' | b'/' | b'.') {
            j += 1;
        }
        if self.text[j.min(self.text.len())..].starts_with("of ") {
            j += 3;
        }
        let word = self.text.get(j..)?;
        let n = word
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(word.len());
        month(&word[..n])?;
        let mut k = j + n;
        while matches!(self.byte(k), b' ' | b'-' | b',' | b'.' | b'/' | b'\'') {
            k += 1;
        }
        let (y, e) = self.digits(k, 4);
        let ok = match e - k {
            4 => (1900..=2100).contains(&y),
            2 => true,
            _ => false,
        };
        (ok && self.free_after(e)).then_some(e)
    }
}
