//! Checksums and shape checks used only by the rule packs (the ones the
//! stand-in generator shares live in `parda_core::validators`).

use parda_core::validators::luhn;

/// Up to 24 digits collected from a match, separators dropped.
#[derive(Clone, Copy)]
pub(super) struct Digits {
    buf: [u8; 24],
    pub len: usize,
}

impl Digits {
    pub fn of(s: &str) -> Digits {
        let mut d = Digits {
            buf: [0; 24],
            len: 0,
        };
        for b in s.bytes().filter(u8::is_ascii_digit) {
            if d.len < d.buf.len() {
                d.buf[d.len] = b;
            }
            d.len += 1;
        }
        d
    }
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len.min(self.buf.len())]).unwrap_or("")
    }
    pub fn at(&self, i: usize) -> u32 {
        u32::from(self.buf[i] - b'0')
    }
    /// Every digit the same (`000…`, `111…`).
    pub fn flat(&self) -> bool {
        let n = self.len.min(self.buf.len());
        n > 0 && self.buf[..n].iter().all(|&b| b == self.buf[0])
    }
}

/// Card number: a length the issuer uses, a known issuer prefix, Luhn.
pub(super) fn card(d: &Digits) -> bool {
    if !(13..=19).contains(&d.len) || d.flat() {
        return false;
    }
    let s = d.as_str();
    let two = d.at(0) * 10 + d.at(1);
    let four = two * 100 + d.at(2) * 10 + d.at(3);
    let known = match d.at(0) {
        4 => matches!(d.len, 13 | 16 | 18 | 19),
        5 => (51..=55).contains(&two) && d.len == 16 || matches!(two, 50 | 56..=58),
        2 => (2221..=2720).contains(&four) && d.len == 16 || four == 2131,
        3 => {
            matches!(two, 34 | 37) && d.len == 15
                || matches!(two, 30 | 36 | 38 | 39) && (14..=19).contains(&d.len)
                || (3528..=3589).contains(&four) && d.len >= 16
        }
        6 => d.len >= 16,
        8 => matches!(two, 81 | 82) && d.len >= 16,
        _ => false,
    };
    known && luhn(s)
}

pub(super) fn ssn(d: &Digits) -> bool {
    if d.len != 9 {
        return false;
    }
    let area = d.at(0) * 100 + d.at(1) * 10 + d.at(2);
    let group = d.at(3) * 10 + d.at(4);
    area > 0 && area != 666 && area < 900 && group > 0 && &d.as_str()[5..] != "0000"
}

fn weighted(d: &Digits, weights: &[u32]) -> u32 {
    weights
        .iter()
        .enumerate()
        .map(|(i, w)| d.at(i) * w)
        .sum::<u32>()
}

/// Brazil CPF (11 digits, two mod-11 check digits).
pub(super) fn cpf(d: &Digits) -> bool {
    let check = |n: usize| {
        let s: u32 = (0..n).map(|i| d.at(i) * (n as u32 + 1 - i as u32)).sum();
        (s * 10 % 11) % 10 == d.at(n)
    };
    d.len == 11 && !d.flat() && check(9) && check(10)
}

/// Brazil CNPJ (14 digits).
pub(super) fn cnpj(d: &Digits) -> bool {
    let check = |w: &[u32]| {
        let r = weighted(d, w) % 11;
        let c = if r < 2 { 0 } else { 11 - r };
        c == d.at(w.len())
    };
    d.len == 14
        && !d.flat()
        && check(&[5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])
        && check(&[6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])
}

/// Spain DNI / NIE: the letter is the number mod 23.
pub(super) fn dni(s: &str) -> bool {
    let b: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| b.to_ascii_uppercase())
        .collect();
    if b.len() != 9 {
        return false;
    }
    let lead = match b[0] {
        b'X' => b'0',
        b'Y' => b'1',
        b'Z' => b'2',
        c if c.is_ascii_digit() => c,
        _ => return false,
    };
    if !b[1..8].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let n = b[1..8]
        .iter()
        .fold(u32::from(lead - b'0'), |n, c| n * 10 + u32::from(c - b'0'));
    b"TRWAGMYFPDXBNJZSQVHLCKE"[(n % 23) as usize] == b[8]
}

/// Italy codice fiscale: 16 characters with a mod-26 check letter.
pub(super) fn codice_fiscale(s: &str) -> bool {
    const ODD: [u32; 36] = [
        1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3,
        6, 8, 12, 14, 16, 10, 22, 25, 24, 23,
    ];
    let b = s.as_bytes();
    if b.len() != 16 || !b.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    let sum: u32 = b[..15]
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let c = c.to_ascii_uppercase();
            let v = if c.is_ascii_digit() {
                u32::from(c - b'0')
            } else {
                u32::from(c - b'A') + 10
            };
            if i % 2 == 0 {
                ODD[v as usize]
            } else if v >= 10 {
                v - 10
            } else {
                v
            }
        })
        .sum();
    b[15].to_ascii_uppercase() == b'A' + (sum % 26) as u8
}

/// France NIR / INSEE: 13 digits and a mod-97 key (no Corsican letters).
pub(super) fn insee(d: &Digits) -> bool {
    if d.len != 15 || !matches!(d.at(0), 1 | 2) {
        return false;
    }
    let n: u64 = d.as_str()[..13].parse().unwrap_or(0);
    let key: u64 = d.as_str()[13..].parse().unwrap_or(0);
    let month = d.at(3) * 10 + d.at(4);
    (1..=12).contains(&month) && 97 - n % 97 == key
}

/// UK NHS number (mod 11).
pub(super) fn nhs(d: &Digits) -> bool {
    d.len == 10 && !d.flat() && {
        let c = 11 - weighted(d, &[10, 9, 8, 7, 6, 5, 4, 3, 2]) % 11;
        c != 10 && c % 11 == d.at(9)
    }
}

/// China resident id: 17 digits and a mod 11-2 check character.
pub(super) fn china_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 18 || !b[..17].iter().all(u8::is_ascii_digit) || b[0] == b'0' {
        return false;
    }
    const W: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let sum: u32 = b[..17]
        .iter()
        .zip(W)
        .map(|(c, w)| u32::from(c - b'0') * w)
        .sum();
    b"10X98765432"[(sum % 11) as usize] == b[17].to_ascii_uppercase()
}

/// Singapore NRIC / FIN.
pub(super) fn nric(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 9 || !b[1..8].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let mut sum: u32 = b[1..8]
        .iter()
        .zip([2u32, 7, 6, 5, 4, 3, 2])
        .map(|(c, w)| u32::from(c - b'0') * w)
        .sum();
    let table: &[u8; 11] = match b[0] {
        b'S' => b"JZIHGFEDCBA",
        b'T' => {
            sum += 4;
            b"JZIHGFEDCBA"
        }
        b'F' => b"XWUTRQPNMLK",
        b'G' => {
            sum += 4;
            b"XWUTRQPNMLK"
        }
        b'M' => return b[8].is_ascii_uppercase(),
        _ => return false,
    };
    table[(sum % 11) as usize] == b[8]
}

/// Turkey T.C. kimlik no.
pub(super) fn tckn(d: &Digits) -> bool {
    if d.len != 11 || d.at(0) == 0 || d.flat() {
        return false;
    }
    let odd: u32 = [0, 2, 4, 6, 8].iter().map(|&i| d.at(i)).sum();
    let even: u32 = [1, 3, 5, 7].iter().map(|&i| d.at(i)).sum();
    let ten = (odd * 7 + 100 - even) % 10;
    let all: u32 = (0..10).map(|i| d.at(i)).sum();
    ten == d.at(9) && all % 10 == d.at(10)
}

/// Bitcoin base58 address shape (1… / 3…): the alphabet and a mixed body.
pub(super) fn base58_address(s: &str) -> bool {
    (26..=35).contains(&s.len())
        && s.starts_with(['1', '3'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
        && s.bytes().filter(u8::is_ascii_digit).count() >= 2
}

/// Two-letter Indian state and union-territory codes used on vehicle plates
/// and driving licences.
pub(super) fn indian_state(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && {
        let c = [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()];
        matches!(
            &c,
            b"AN"
                | b"AP"
                | b"AR"
                | b"AS"
                | b"BR"
                | b"CG"
                | b"CH"
                | b"CT"
                | b"DD"
                | b"DL"
                | b"DN"
                | b"GA"
                | b"GJ"
                | b"HP"
                | b"HR"
                | b"JH"
                | b"JK"
                | b"KA"
                | b"KL"
                | b"LA"
                | b"LD"
                | b"MH"
                | b"ML"
                | b"MN"
                | b"MP"
                | b"MZ"
                | b"NL"
                | b"OD"
                | b"OR"
                | b"PB"
                | b"PY"
                | b"RJ"
                | b"SK"
                | b"TN"
                | b"TR"
                | b"TS"
                | b"TG"
                | b"UA"
                | b"UK"
                | b"UP"
                | b"UT"
                | b"WB"
        )
    }
}

/// Integers that turn up in code and are not phone numbers: powers of two
/// and their neighbours.
pub(super) fn round_binary(d: &Digits) -> bool {
    let Ok(n) = d.as_str().parse::<u64>() else {
        return false;
    };
    [n, n + 1, n.saturating_sub(1)]
        .iter()
        .any(|v| v.is_multiple_of(1 << 16))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Digits {
        Digits::of(s)
    }

    #[test]
    fn checksums() {
        assert!(card(&d("4111 1111 1111 1111")) && card(&d("378282246310005")));
        assert!(card(&d("6011111111111117")) && card(&d("2223003122003222")));
        assert!(!card(&d("4111111111111112")) && !card(&d("1700000000000")));
        assert!(ssn(&d("123-45-6789")) && !ssn(&d("666-45-6789")) && !ssn(&d("123-45-0000")));
        assert!(cpf(&d("529.982.247-25")) && !cpf(&d("529.982.247-26")));
        assert!(cnpj(&d("11.222.333/0001-81")) && !cnpj(&d("11.222.333/0001-82")));
        assert!(dni("12345678Z") && dni("X1234567L") && !dni("12345678A"));
        assert!(codice_fiscale("RSSMRA85T10A562S") && !codice_fiscale("RSSMRA85T10A562A"));
        assert!(insee(&d("2 55 08 14 168 025 38")) && !insee(&d("255081416802539")));
        assert!(nhs(&d("943 476 5919")) && !nhs(&d("943 476 5918")));
        assert!(china_id("11010519491231002X") && !china_id("110105194912310021"));
        assert!(nric("S1234567D") && !nric("S1234567A"));
        assert!(tckn(&d("10000000146")) && !tckn(&d("10000000147")));
        assert!(base58_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(round_binary(&d("2147483648")) && round_binary(&d("4294967295")));
        assert!(!round_binary(&d("9876543210")));
        assert!(indian_state("MH12") && !indian_state("ZZ12"));
    }

    #[test]
    fn long_input_is_counted_not_kept() {
        let x = d(&"1".repeat(40));
        assert_eq!(x.len, 40);
        assert_eq!(x.as_str().len(), 24);
    }
}
