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

/// Prefixes that numbers of one organisation or another carry.
const ID_PREFIXES: &[(&str, K)] = &[
    ("EMP", K::PersonalId),
    ("EMPID", K::PersonalId),
    ("CUST", K::PersonalId),
    ("CUS", K::PersonalId),
    ("CID", K::PersonalId),
    ("UID", K::PersonalId),
    ("STU", K::PersonalId),
    ("MEM", K::PersonalId),
    ("POL", K::PersonalId),
    ("CLM", K::PersonalId),
    ("CERT", K::PersonalId),
    ("LIC", K::DrivingLicence),
    ("ACCT", K::BankAccount),
    ("ACC", K::BankAccount),
    ("MRN", K::HealthId),
    ("MED", K::HealthId),
    ("PAT", K::HealthId),
    ("PT", K::HealthId),
    ("HPBN", K::HealthId),
];

/// A vehicle identification number: 17 characters without I, O and Q, both
/// letters and digits, the last ones mostly digits.
fn vin(v: &str) -> bool {
    let b = v.as_bytes();
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    !b.iter().any(|c| matches!(c, b'I' | b'O' | b'Q')) && (4..=14).contains(&digits)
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
            if seen == UPPER | DIGIT {
                self.told_by_prefix(start, end);
            }
            if seen == UPPER | DIGIT && len == 17 && vin(run) {
                let s = self.boost(start, 0.75, &["vin", "vehicle", "car", "chassis"]);
                self.push(start, end, K::IndianVehicleReg, s, false);
            }
        }
    }

    /// `EMP545356`, `ACCT-7081325858`: numbers that say what they are.
    pub(super) fn told_by_prefix(&mut self, start: usize, end: usize) {
        let b = self.bytes;
        if !self.packs.has(Packs::GLOBAL) || !self.free_before(start) {
            return;
        }
        let run = &b[start..end];
        let head = run.iter().take_while(|c| c.is_ascii_uppercase()).count();
        let Some((_, kind)) = ID_PREFIXES
            .iter()
            .find(|(p, _)| p.as_bytes() == &run[..head])
        else {
            return;
        };
        let mut e = end;
        if head == run.len() {
            // `ACCT-7081325858`, `LIC-N4493030`, `ID-386-B`
            if !matches!(self.byte(e), b'-' | b'_') {
                return;
            }
            e += 1;
            while self.byte(e).is_ascii_uppercase()
                || self.byte(e).is_ascii_digit()
                || self.byte(e) == b'-'
                    && (self.byte(e + 1).is_ascii_digit() || self.byte(e + 1).is_ascii_uppercase())
            {
                e += 1;
            }
        }
        let tail = &b[start + head..e];
        let digits = tail.iter().filter(|c| c.is_ascii_digit()).count();
        let longest = tail
            .split(|c| !c.is_ascii_digit())
            .map(<[u8]>::len)
            .max()
            .unwrap_or(0);
        if digits >= 5 && longest >= 4 && e - start <= 32 {
            self.push(start, e, kind.clone(), 0.7, false);
        }
    }

    /// `diana.poole`, `ama_amoah`: a user name made of a first and a last
    /// name.
    pub(super) fn two_names(&mut self, start: usize, end: usize) {
        use crate::names::lexicon::{AMBIG, NAME, WORD, lookup};
        let b = self.bytes;
        if end - start < 3
            || !self.packs.has(Packs::GLOBAL)
            || start > 0
                && matches!(
                    b[start - 1],
                    b'/' | b'.' | b'-' | b'$' | b'\\' | b'#' | b'_'
                )
        {
            return;
        }
        let from = end + 1;
        let mut e = from;
        while self.byte(e).is_ascii_lowercase() {
            e += 1;
        }
        let next = self.byte(e);
        let glued = matches!(next, b'(' | b'[' | b'@' | b'-' | b'/' | b'_' | b'=' | b':')
            || next.is_ascii_alphanumeric()
            || next == b'.' && self.byte(e + 1).is_ascii_alphanumeric();
        if e - from < 3 || glued {
            return;
        }
        let (first, last) = (lookup(&b[start..end]), lookup(&b[from..e]));
        if first & NAME != 0 && first & (WORD | AMBIG) == 0 && last & NAME != 0 && last & WORD == 0
        {
            self.push(start, e, K::Username, 0.6, false);
        }
    }

    /// `emma_1941`, `daniel67`, `gabriela.alfaro92`: a user name made of a
    /// person's name.
    pub(super) fn name_with_digits(&mut self, start: usize, end: usize) {
        use crate::names::lexicon::{AMBIG, NAME, WORD, lookup};
        let b = self.bytes;
        // The run with the digits is the last; names may stand before it.
        let digits = b[start..end]
            .iter()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if !(2..=4).contains(&digits) || end - start > 24 {
            return;
        }
        let mut s = start;
        while s > 0
            && (b[s - 1].is_ascii_lowercase() || matches!(b[s - 1], b'_' | b'.'))
            && end - s < 40
        {
            s -= 1;
        }
        let v = self.str(s, end - digits);
        let named = v.split(['_', '.']).filter(|p| !p.is_empty()).all(|p| {
            let f = lookup(p.as_bytes());
            p.len() >= 4
                && p.bytes().all(|c| c.is_ascii_lowercase())
                && f & NAME != 0
                && f & (WORD | AMBIG) == 0
        });
        // `daniel67.jpg`, `daniel67(`, `/daniel67`: files, code, paths.
        let next = self.byte(end);
        let file = next == b'.' && self.byte(end + 1).is_ascii_alphanumeric();
        if named
            && !v.trim_matches(['_', '.']).is_empty()
            && !v.starts_with(['_', '.'])
            && !file
            && !matches!(next, b'(' | b'[' | b'@' | b'-' | b'/' | b'_' | b'=')
            && !(s > 0 && matches!(b[s - 1], b'/' | b'-' | b'$' | b'\\' | b'#'))
        {
            self.push(s, end, K::Username, 0.6, false);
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

    /// `AB 12 34 56 C`. With a prefix or suffix that is not issued
    /// (`ZZ 113432 T`) it is still somebody's number.
    fn nino(&mut self, start: usize) {
        let b = self.bytes;
        let ok_first = |c: u8| b"ABCEGHJKLMNOPRSTWXYZ".contains(&c);
        let ok_second = |c: u8| b"ABCEGHJKLMNPRSTWXYZ".contains(&c);
        if !(b[start].is_ascii_uppercase() && self.byte(start + 1).is_ascii_uppercase()) {
            return;
        }
        let prefix = &b[start..start + 2];
        let issued = ok_first(prefix[0])
            && ok_second(prefix[1])
            && ![b"BG", b"GB", b"KN", b"NK", b"NT", b"TN", b"ZZ"]
                .iter()
                .any(|p| &p[..] == prefix);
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
        match self.byte(i) {
            b'A'..=b'D' if issued => {
                let s = self.boost(start, 0.8, &["nino", "national insurance", "ni"]);
                self.push(start, i + 1, K::UkNino, s, true);
            }
            b'A'..=b'Z' => self.push(start, i + 1, K::PersonalId, 0.6, false),
            _ => {}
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
