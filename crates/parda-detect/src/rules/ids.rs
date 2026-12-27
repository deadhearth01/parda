//! Identifiers made of letters and digits: PAN, GSTIN, IFSC, plates, IBAN …

use super::checks::{self, Digits};
use super::{DIGIT, LOWER, Packs, Scan, UPPER, has_context};
use parda_core::{EntityKind as K, validators};

/// Total IBAN length by country, for the countries that issue them.
fn iban_len(country: &[u8]) -> Option<usize> {
    Some(match country {
        b"NO" => 15,
        b"BE" => 16,
        b"DK" | b"FI" | b"FO" | b"GL" | b"NL" | b"SD" => 18,
        b"MK" | b"SI" => 19,
        b"AT" | b"BA" | b"EE" | b"KZ" | b"LT" | b"LU" | b"XK" => 20,
        b"CH" | b"CR" | b"HR" | b"LI" | b"LV" => 21,
        b"BG" | b"BH" | b"DE" | b"GB" | b"GE" | b"IE" | b"ME" | b"RS" => 22,
        b"AE" | b"GI" | b"IL" | b"IQ" | b"SO" | b"TL" => 23,
        b"AD" | b"CZ" | b"ES" | b"MD" | b"PK" | b"RO" | b"SA" | b"SE" | b"SK" | b"TN" | b"VG" => 24,
        b"LY" | b"PT" | b"ST" => 25,
        b"IS" | b"TR" => 26,
        b"BI" | b"DJ" | b"FR" | b"GR" | b"IT" | b"MC" | b"MR" | b"SM" => 27,
        b"AL" | b"AZ" | b"BY" | b"CY" | b"DO" | b"GT" | b"HU" | b"LB" | b"NI" | b"PL" | b"SV" => 28,
        b"BR" | b"EG" | b"PS" | b"QA" | b"UA" => 29,
        b"JO" | b"KW" | b"MU" => 30,
        b"MT" | b"SC" => 31,
        b"LC" => 32,
        b"RU" => 33,
        _ => return None,
    })
}

impl Scan<'_> {
    /// The run `start..end` of letters and digits holds at least a digit, or
    /// is two capitals.
    pub(super) fn identifier(&mut self, start: usize, end: usize, seen: u8) {
        if !self.free_before(start) {
            return;
        }
        let b = self.bytes;
        let len = end - start;
        let run = self.str(start, end);
        if seen & LOWER == 0 && b[start].is_ascii_uppercase() {
            if self.packs.has(Packs::GLOBAL)
                && len >= 2
                && (len == 2 || b[start + 2].is_ascii_digit())
            {
                self.iban(start);
            }
            if self.packs.has(Packs::INDIA) {
                match len {
                    10 if validators::pan(run) => {
                        let s = self.boost(start, 0.8, &["pan"]);
                        self.push(start, end, K::Pan, s, true);
                    }
                    10 if b[start..start + 3].iter().all(u8::is_ascii_uppercase)
                        && b[start + 3..end].iter().all(u8::is_ascii_digit) =>
                    {
                        let s = self.boost(start, 0.7, &["voter", "epic"]);
                        self.push(start, end, K::VoterId, s, false);
                    }
                    11 if b[start..start + 4].iter().all(u8::is_ascii_uppercase)
                        && b[start + 4] == b'0' =>
                    {
                        let s = self.boost(start, 0.8, &["ifsc", "bank"]);
                        self.push(start, end, K::Ifsc, s, false);
                    }
                    _ => {}
                }
                if checks::indian_state(run) {
                    self.plate(start);
                }
            }
            if self.packs.has(Packs::US_UK) {
                self.nino(start);
            }
        }
        if seen & LOWER == 0 && b[start].is_ascii_digit() {
            if self.packs.has(Packs::INDIA) {
                if len == 15 && validators::gstin(run) {
                    let s = self.boost(start, 0.8, &["gst", "gstin"]);
                    self.push(start, end, K::Gstin, s, true);
                }
                self.bharat_plate(start);
            }
            if self.packs.has(Packs::US_UK) && len == 11 && medicare(b, start) {
                self.push(start, end, K::HealthId, 0.8, true);
            }
        }
        if self.packs.has(Packs::WORLD) && seen & (UPPER | LOWER) != 0 {
            let upper = seen & LOWER == 0;
            match len {
                9 if upper && (checks::nric(run) || checks::dni(run)) => {
                    self.push(start, end, K::NationalId, 0.8, true);
                }
                16 if checks::codice_fiscale(run)
                    && run[..6].bytes().all(|c| c.is_ascii_alphabetic()) =>
                {
                    self.push(start, end, K::NationalId, 0.9, true);
                }
                18 if upper && curp(b, start) => {
                    self.push(start, end, K::NationalId, 0.8, true);
                }
                18 if checks::china_id(run) => {
                    self.push(start, end, K::NationalId, 0.8, true);
                }
                7 | 8
                    if upper
                        && run[..len - 6].bytes().all(|c| c.is_ascii_uppercase())
                        && run[len - 6..].bytes().all(|c| c.is_ascii_digit())
                        && self.byte(end) == b'('
                        && matches!(self.byte(end + 1), b'0'..=b'9' | b'A')
                        && self.byte(end + 2) == b')' =>
                {
                    self.push(start, end + 3, K::NationalId, 0.8, true);
                }
                8 if run[..7].bytes().all(|c| c.is_ascii_digit()) && self.byte(end) == b'-' => {}
                _ => {}
            }
        } else if self.packs.has(Packs::WORLD) && len == 18 && checks::china_id(run) {
            self.push(start, end, K::NationalId, 0.8, true);
        }
        if self.packs.has(Packs::WORLD)
            && len == 8
            && seen == DIGIT
            && self.byte(end) == b'-'
            && self.byte(end + 1).is_ascii_uppercase()
            && checks::dni(&format!("{run}{}", self.byte(end + 1) as char))
        {
            self.push(start, end + 2, K::NationalId, 0.8, true);
        }
        if self.packs.has(Packs::GLOBAL) {
            self.wallet(start, end, run);
        }
    }

    fn wallet(&mut self, start: usize, end: usize, run: &str) {
        let hex = |s: &str| s.bytes().all(|c| c.is_ascii_hexdigit());
        let ok = (run.len() == 42 && run.starts_with("0x") && hex(&run[2..]))
            || (matches!(run.len(), 42 | 62)
                && run.starts_with("bc1")
                && run[3..]
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
            || (checks::base58_address(run)
                && (run.len() >= 33
                    || has_context(
                        self.text,
                        start,
                        40,
                        &["btc", "bitcoin", "wallet", "address"],
                    )))
            || (run.len() == 34
                && run.starts_with('T')
                && run.bytes().any(|c| c.is_ascii_lowercase())
                && run.bytes().any(|c| c.is_ascii_digit())
                && has_context(
                    self.text,
                    start,
                    40,
                    &["tron", "usdt", "trc20", "wallet", "trx"],
                ));
        if ok {
            let s = self.boost(
                start,
                0.8,
                &["wallet", "btc", "bitcoin", "eth", "ethereum", "address"],
            );
            self.push(start, end, K::CryptoWallet, s, false);
        }
    }

    /// `KA05MN1234`, `MH 12 AB 1234`, `DL-1C-AB-1234`, and licences
    /// (`MH14 20110062821`), which start the same way.
    fn plate(&mut self, start: usize) {
        let b = self.bytes;
        let sep = |i: usize| usize::from(matches!(self.byte(i), b' ' | b'-'));
        let count = |mut i: usize, max: usize, f: fn(&u8) -> bool| {
            let from = i;
            while i < from + max && b.get(i).is_some_and(f) {
                i += 1;
            }
            i - from
        };
        let mut i = start + 2;
        i += sep(i);
        let rto = count(i, 2, u8::is_ascii_digit);
        if rto == 0 {
            return;
        }
        i += rto;
        if rto == 2 {
            // Driving licence: state, RTO, year, seven digits.
            let j = i + sep(i);
            let n = count(j, 12, u8::is_ascii_digit);
            if n == 11 && (b[j..].starts_with(b"19") || b[j..].starts_with(b"20")) {
                let s = self.boost(start, 0.7, &["dl", "licence", "license"]);
                self.push(start, j + 11, K::DrivingLicence, s, false);
                return;
            }
        }
        i += sep(i);
        let series = count(i, 3, u8::is_ascii_uppercase);
        if series == 0 {
            return;
        }
        i += series;
        i += sep(i);
        let n = count(i, 5, u8::is_ascii_digit);
        if n == 4 {
            let s = self.boost(
                start,
                0.7,
                &["vehicle", "registration", "car", "bike", "plate"],
            );
            self.push(start, i + 4, K::IndianVehicleReg, s, false);
        }
    }

    /// `22 BH 1234 AA`: the all-India series.
    fn bharat_plate(&mut self, start: usize) {
        let t = &self.text[start..];
        let mut parts = [0usize; 1];
        let mut i = 0;
        let step = |i: &mut usize, n: usize, f: fn(u8) -> bool| {
            let s = &t.as_bytes()[*i..];
            let ok = s.len() >= n && s[..n].iter().all(|&c| f(c));
            if ok {
                *i += n;
                if matches!(t.as_bytes().get(*i), Some(b' ' | b'-')) {
                    parts[0] = *i;
                    *i += 1;
                }
            }
            ok
        };
        let digit = |c: u8| c.is_ascii_digit();
        let upper = |c: u8| c.is_ascii_uppercase();
        let mut step = step;
        if step(&mut i, 2, digit)
            && t[i..].starts_with("BH")
            && step(&mut i, 2, upper)
            && step(&mut i, 4, digit)
            && step(&mut i, 1, upper)
        {
            let more = t.as_bytes().get(i).is_some_and(u8::is_ascii_uppercase);
            let end = start + i + usize::from(more);
            let end = end - (self.text[start..end].len() - self.text[start..end].trim_end().len());
            self.push(start, end, K::IndianVehicleReg, 0.8, false);
        }
    }

    fn iban(&mut self, start: usize) {
        let b = self.bytes;
        let Some(want) = iban_len(&b[start..start + 2]) else {
            return;
        };
        if !(self.byte(start + 2).is_ascii_digit() && self.byte(start + 3).is_ascii_digit()) {
            return;
        }
        let (mut i, mut n) = (start, 0);
        while n < want {
            let c = self.byte(i);
            if c.is_ascii_uppercase() || c.is_ascii_digit() {
                n += 1;
            } else if !(matches!(c, b' ' | b'-') && n >= 4) {
                return;
            }
            i += 1;
        }
        let compact = self.str(start, i).replace('-', "");
        if validators::iban(&compact) {
            let s = self.boost(start, 0.8, &["iban", "account"]);
            self.push(start, i, K::Iban, s, true);
        }
    }

    /// `AB 12 34 56 C`
    fn nino(&mut self, start: usize) {
        let b = self.bytes;
        let ok_first = |c: u8| b"ABCEGHJKLMNOPRSTWXYZ".contains(&c);
        let ok_second = |c: u8| b"ABCEGHJKLMNPRSTWXYZ".contains(&c);
        if !(ok_first(b[start]) && ok_second(self.byte(start + 1))) {
            return;
        }
        let prefix = &b[start..start + 2];
        if [b"BG", b"GB", b"KN", b"NK", b"NT", b"TN", b"ZZ"]
            .iter()
            .any(|p| &p[..] == prefix)
        {
            return;
        }
        let (mut i, mut n) = (start + 2, 0);
        while n < 6 {
            if self.byte(i) == b' ' && n % 2 == 0 {
                i += 1;
            }
            if !self.byte(i).is_ascii_digit() {
                return;
            }
            i += 1;
            n += 1;
        }
        if self.byte(i) == b' ' {
            i += 1;
        }
        if matches!(self.byte(i), b'A'..=b'D') {
            let s = self.boost(start, 0.8, &["nino", "national insurance", "ni"]);
            self.push(start, i + 1, K::UkNino, s, true);
        }
    }

    /// `aa-bb-cc-dd-ee-ff`
    pub(super) fn dashed_mac(&mut self, start: usize) {
        let b = self.bytes;
        if !self.packs.has(Packs::GLOBAL)
            || self.byte(start + 2) != b'-'
            || start > 0 && matches!(b[start - 1], b'-' | b':')
            || start + 17 > b.len()
        {
            return;
        }
        let ok = (0..6).all(|i| {
            let at = start + i * 3;
            b[at].is_ascii_hexdigit()
                && b[at + 1].is_ascii_hexdigit()
                && (i == 5 || b[at + 2] == b'-')
        });
        if ok && self.byte(start + 17) != b'-' {
            let s = self.boost(start, 0.8, &["mac"]);
            self.push(start, start + 17, K::MacAddress, s, false);
        }
    }
}

/// US Medicare beneficiary identifier, e.g. `1EG4TE5MK73`.
fn medicare(b: &[u8], s: usize) -> bool {
    let letter = |c: u8| b"ACDEFGHJKMNPQRTUVWXY".contains(&c);
    let digit = |c: u8| c.is_ascii_digit();
    let any = |c: u8| letter(c) || digit(c);
    let b = &b[s..s + 11];
    matches!(b[0], b'1'..=b'9')
        && letter(b[1])
        && any(b[2])
        && digit(b[3])
        && letter(b[4])
        && any(b[5])
        && digit(b[6])
        && letter(b[7])
        && letter(b[8])
        && digit(b[9])
        && digit(b[10])
}

/// Mexico CURP: four letters, birth date, sex, state, …
fn curp(b: &[u8], s: usize) -> bool {
    let b = &b[s..s + 18];
    b[..4].iter().all(u8::is_ascii_uppercase)
        && b[4..10].iter().all(u8::is_ascii_digit)
        && matches!(b[10], b'H' | b'M' | b'X')
        && b[11..16].iter().all(u8::is_ascii_uppercase)
        && b[17].is_ascii_digit()
        && (1..=12).contains(&((b[6] - b'0') * 10 + b[7] - b'0'))
}

/// Digits in `s`.
pub(super) fn digits(s: &str) -> usize {
    Digits::of(s).len
}
