//! The built-in word lexicon and the name-shape classifier.
//!
//! Both are small static tables made by `training/namelex/build.py`: nothing
//! is parsed or allocated at start-up, and a lookup is one hash and three
//! memory reads.

/// Given name.
pub(crate) const FIRST: u8 = 1;
/// Family name.
pub(crate) const LAST: u8 = 2;
/// The name is also an everyday word, a place, a brand or a tool.
pub(crate) const AMBIG: u8 = 4;
/// Well-known name that is no ordinary word: found in lower case too.
pub(crate) const LOWER: u8 = 8;
/// Everyday word (English, or romanised Hindi).
pub(crate) const WORD: u8 = 16;
/// Place, brand, language, month …: capitalised but not a person.
pub(crate) const OTHER: u8 = 32;
/// Any name flag.
pub(crate) const NAME: u8 = FIRST | LAST;

static LEXICON: &[u8] = include_bytes!("../../data/lexicon.bin");
static SHAPE: &[u8] = include_bytes!("../../data/name_shape.bin");

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// FNV-1a with a splitmix finaliser (mirrors `hash64` in build.py).
fn hash64(b: &[u8], seed: u64) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325 ^ seed;
    for &x in b {
        h = (h ^ u64::from(x)).wrapping_mul(0x100_0000_01B3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

fn slot(i: usize) -> u32 {
    let b = &LEXICON[8 + i * 3..8 + i * 3 + 3];
    u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16
}

/// The flags of a folded word; 0 when the lexicon does not know it.
pub(crate) fn lookup(folded: &[u8]) -> u8 {
    if folded.len() < 2 {
        return 0;
    }
    let seed = u64::from(u32_at(LEXICON, 0));
    let seg = u64::from(u32_at(LEXICON, 4));
    let h = hash64(folded, seed);
    let pick = |shift: u32| ((((h >> shift) & 0x1F_FFFF) * seg) >> 21) as usize;
    let seg = seg as usize;
    let v = slot(pick(0)) ^ slot(seg + pick(21)) ^ slot(2 * seg + pick(42));
    let print = ((h >> 7) ^ (h >> 45)) & 0x3_FFFF;
    if u64::from(v >> 6) == print {
        (v & 0x3F) as u8
    } else {
        0
    }
}

const BUCKETS: u32 = 1 << 14;

/// How much a folded ASCII word looks like a name: the log-odds of a hashed
/// character n-gram model (0 is even, 2 is likely).
pub(crate) fn shape_score(folded: &[u8]) -> f32 {
    if folded.len() < 3 || folded.len() > 40 || !folded.iter().all(u8::is_ascii_lowercase) {
        return -9.0;
    }
    let mut s = [0u8; 42];
    s[0] = b'^';
    s[1..=folded.len()].copy_from_slice(folded);
    s[folded.len() + 1] = b'$';
    let s = &s[..folded.len() + 2];
    let mut sum = u32_at(SHAPE, 0) as i32;
    for n in 2..=4usize {
        for g in s.windows(n) {
            let mut h = (0x811C_9DC5 ^ n as u32).wrapping_mul(0x0100_0193);
            for &b in g {
                h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
            }
            let i = (h ^ (h >> 15)) % BUCKETS;
            sum += i32::from(SHAPE[4 + i as usize] as i8);
        }
    }
    sum as f32 / 32.0
}

/// ASCII base letter of a Latin letter with diacritics.
fn base_letter(c: char) -> Option<u8> {
    Some(match c {
        'à'..='å'
        | 'æ'
        | 'ā'
        | 'ă'
        | 'ą'
        | 'ǎ'
        | 'ạ'
        | 'ả'
        | 'ấ'
        | 'ầ'
        | 'ẩ'
        | 'ẫ'
        | 'ậ'
        | 'ắ'
        | 'ằ'
        | 'ẳ'
        | 'ẵ'
        | 'ặ' => b'a',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => b'c',
        'ð' | 'ď' | 'đ' | 'ḍ' | 'ḏ' | 'ɗ' => b'd',
        'è'..='ë'
        | 'ē'
        | 'ĕ'
        | 'ė'
        | 'ę'
        | 'ě'
        | 'ẹ'
        | 'ẻ'
        | 'ẽ'
        | 'ế'
        | 'ề'
        | 'ể'
        | 'ễ'
        | 'ệ'
        | 'ə'
        | 'ɛ' => b'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' | 'ǧ' => b'g',
        'ĥ' | 'ħ' | 'ḥ' => b'h',
        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ỉ' | 'ị' => b'i',
        'ĵ' => b'j',
        'ķ' | 'ĸ' | 'ḵ' | 'ƙ' => b'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' | 'ḷ' => b'l',
        'ṃ' | 'ṁ' => b'm',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' | 'ṇ' | 'ṅ' => b'n',
        'ò'..='ö'
        | 'ø'
        | 'œ'
        | 'ō'
        | 'ŏ'
        | 'ő'
        | 'ơ'
        | 'ọ'
        | 'ỏ'
        | 'ố'
        | 'ồ'
        | 'ổ'
        | 'ỗ'
        | 'ộ'
        | 'ớ'
        | 'ờ'
        | 'ở'
        | 'ỡ'
        | 'ợ'
        | 'ɔ' => b'o',
        'ŕ' | 'ŗ' | 'ř' | 'ṛ' => b'r',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'ß' | 'ṣ' => b's',
        'ţ' | 'ť' | 'ŧ' | 'ț' | 'þ' | 'ṭ' => b't',
        'ù'..='ü'
        | 'ũ'
        | 'ū'
        | 'ŭ'
        | 'ů'
        | 'ű'
        | 'ų'
        | 'ư'
        | 'ụ'
        | 'ủ'
        | 'ứ'
        | 'ừ'
        | 'ử'
        | 'ữ'
        | 'ự' => b'u',
        'ŵ' => b'w',
        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' | 'ƴ' => b'y',
        'ź' | 'ż' | 'ž' | 'ẓ' => b'z',
        _ => return None,
    })
}

/// A word lower-cased with Latin diacritics removed (`Müller` → `muller`),
/// kept on the stack. Longer words are cut: no name is that long.
#[derive(Clone, Copy)]
pub(crate) struct Folded {
    buf: [u8; 48],
    len: u8,
}

impl Folded {
    pub(crate) fn new(word: &str) -> Folded {
        let mut f = Folded {
            buf: [0; 48],
            len: 0,
        };
        if word.is_ascii() {
            for &b in word.as_bytes().iter().take(48) {
                f.buf[f.len as usize] = b.to_ascii_lowercase();
                f.len += 1;
            }
            return f;
        }
        for c in word.chars().flat_map(char::to_lowercase) {
            if c.is_ascii() {
                f.push(&[c as u8]);
            } else if let Some(b) = base_letter(c) {
                f.push(&[b]);
            } else if !('\u{300}'..='\u{36f}').contains(&c) {
                f.push(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        f
    }

    fn push(&mut self, b: &[u8]) {
        let n = self.len as usize;
        if n + b.len() <= self.buf.len() {
            self.buf[n..n + b.len()].copy_from_slice(b);
            self.len += b.len() as u8;
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.bytes()).unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(w: &str) -> u8 {
        lookup(Folded::new(w).bytes())
    }

    #[test]
    fn known_names_words_and_places() {
        for w in ["Priya", "Venkatesh", "Siobhan", "Müller", "José", "राहुल"] {
            assert!(flags(w) & NAME != 0, "{w}");
            assert!(flags(w) & AMBIG == 0, "{w}");
        }
        for w in ["Grace", "Will", "Mark", "Paris"] {
            assert!(
                flags(w) & NAME != 0 && flags(w) & AMBIG != 0,
                "{w} {}",
                flags(w)
            );
        }
        for w in ["please", "invoice", "the", "karna"] {
            assert!(flags(w) & NAME == 0 || flags(w) & AMBIG != 0, "{w}");
            assert!(flags(w) & (WORD | OTHER) != 0, "{w} {}", flags(w));
        }
        for w in ["Monday", "Aadhaar", "Mumbai", "Kubernetes"] {
            assert!(flags(w) & OTHER != 0, "{w} {}", flags(w));
        }
        assert_eq!(flags("qzxvkjw"), 0);
        assert_eq!(flags("x"), 0);
    }

    #[test]
    fn unknown_words_are_rarely_taken_for_known_ones() {
        let hits = (0..200_000u32)
            .filter(|i| lookup(format!("zq{i}x").as_bytes()) != 0)
            .count();
        assert!(hits < 8, "{hits}");
    }

    #[test]
    fn shape_prefers_names() {
        let score = |w: &str| shape_score(w.as_bytes());
        for w in ["venkateshwaran", "adebayowale", "krishnendu", "szymanska"] {
            assert!(score(w) > 0.0, "{w} {}", score(w));
        }
        for w in ["configuration", "running", "database", "unhelpful"] {
            assert!(score(w) < 0.0, "{w} {}", score(w));
        }
        assert!(score("ab") < -5.0);
    }

    #[test]
    fn folding() {
        assert_eq!(Folded::new("Nguyễn").as_str(), "nguyen");
        assert_eq!(Folded::new("Yılmaz").as_str(), "yilmaz");
        assert_eq!(Folded::new("Łukasz").as_str(), "lukasz");
        assert_eq!(Folded::new("Jose\u{301}").as_str(), "jose");
        assert_eq!(Folded::new(&"é".repeat(100)).as_str().len(), 48);
        Folded::new(&"क".repeat(100)).as_str();
    }
}
