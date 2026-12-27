//! IDs introduced by their name ("my Aadhaar number is …", "PAN: …",
//! "passport no. …"). The user has said what the value is, so it is masked
//! as that kind even when it fails the checksum — typos, partial numbers and
//! test data are still personal data.
//!
//! One automaton finds every keyword and key prefix; what follows a keyword
//! is read by hand from where it stands.

use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use parda_core::EntityKind as K;

use super::ids::digits;
use super::{Packs, Scan, secrets};

/// What the value after a keyword looks like.
#[derive(Debug, Clone, Copy)]
enum Value {
    /// Digits with single separators: how many (least, most).
    Number(usize, usize),
    /// Letters and digits: length (least, most), least digits, least letters.
    Code(usize, usize, usize, usize),
    /// Like `Code`, with single spaces, dashes or slashes inside.
    Spaced(usize, usize, usize),
    /// A user name; after a weaker label, where much else can follow.
    Handle,
    /// The same after "user name": anything that is no word.
    User,
    /// An address up to the end of the line or sentence.
    Address,
    /// A postal code.
    Postcode,
    /// `name@bank`.
    Vpa,
}

struct Keyed {
    kind: K,
    pack: u8,
    value: Value,
    words: &'static str,
}

/// Keywords are separated by `|`. They match ignoring ASCII case, as whole
/// words (`panNumber` and `pan_number` count).
static KEYED: &[Keyed] = &[
    // India
    Keyed {
        kind: K::Aadhaar,
        pack: Packs::INDIA,
        value: Value::Number(4, 16),
        words: "aadhaar|aadhar|adhaar|adhar|aadhaa|aadahr|adharcard|aadharcard|aadhaarcard|uidai|uid|आधार|ஆதார்|ఆధార్|আধার|આધાર|ಆಧಾರ್|ആധാർ|ਆਧਾਰ|virtual id",
    },
    Keyed {
        kind: K::Pan,
        pack: Packs::INDIA,
        value: Value::Code(5, 15, 2, 3),
        words: "pan|pancard|permanent account number|पैन",
    },
    Keyed {
        kind: K::VoterId,
        pack: Packs::INDIA,
        value: Value::Code(5, 15, 2, 1),
        words: "voter|voterid|epic",
    },
    Keyed {
        kind: K::DrivingLicence,
        pack: Packs::INDIA,
        value: Value::Spaced(6, 20, 4),
        words: "driving licence|driving license|dl",
    },
    Keyed {
        kind: K::Gstin,
        pack: Packs::INDIA,
        value: Value::Code(15, 15, 5, 5),
        words: "gstin|gst",
    },
    Keyed {
        kind: K::Ifsc,
        pack: Packs::INDIA,
        value: Value::Code(11, 11, 4, 4),
        words: "ifsc",
    },
    Keyed {
        kind: K::Upi,
        pack: Packs::INDIA,
        value: Value::Vpa,
        words: "upi|vpa",
    },
    Keyed {
        kind: K::IndianVehicleReg,
        pack: Packs::INDIA,
        value: Value::Spaced(6, 13, 3),
        words: "vehicle|car|bike|scooter|gaadi|gadi|registration number|rc",
    },
    Keyed {
        kind: K::IndianVehicleReg,
        pack: Packs::GLOBAL,
        value: Value::Spaced(4, 14, 2),
        words: "license plate|licence plate|license plate number|number plate|plate number|plate no|plate",
    },
    Keyed {
        kind: K::IndianVehicleReg,
        pack: Packs::GLOBAL,
        value: Value::Code(11, 18, 3, 3),
        words: "vin|vehicle identifier|vehicle identification number|vehicle id|chassis number|chassis no|engine number|engine no",
    },
    Keyed {
        kind: K::HealthId,
        pack: Packs::INDIA,
        value: Value::Number(10, 14),
        words: "abha|health id|ayushman",
    },
    Keyed {
        kind: K::NationalId,
        pack: Packs::INDIA,
        value: Value::Number(10, 14),
        words: "uan|esic|ckyc",
    },
    Keyed {
        kind: K::NationalId,
        pack: Packs::INDIA,
        value: Value::Spaced(8, 26, 5),
        words: "ration card|pf number|pf no|epf|pran",
    },
    Keyed {
        kind: K::TaxId,
        pack: Packs::INDIA,
        value: Value::Code(10, 10, 5, 5),
        words: "tan",
    },
    // Everywhere
    Keyed {
        kind: K::Passport,
        pack: Packs::GLOBAL,
        value: Value::Code(6, 12, 5, 0),
        words: "passport|पासपोर्ट|pasaporte|passeport|reisepass",
    },
    Keyed {
        kind: K::BankAccount,
        pack: Packs::GLOBAL,
        value: Value::Spaced(7, 24, 7),
        words: "account number|account no|bank account",
    },
    Keyed {
        kind: K::BankAccount,
        pack: Packs::GLOBAL,
        value: Value::Number(6, 18),
        words: "account|accounts|acct|a/c|ac no|acc no|acc|khata|खाता|खाते|cuenta|konto|kontonummer|compte|conta",
    },
    Keyed {
        kind: K::BankAccount,
        pack: Packs::GLOBAL,
        value: Value::Number(6, 9),
        words: "routing|routing number|aba|sort code|bsb|transit number",
    },
    Keyed {
        kind: K::BankAccount,
        pack: Packs::GLOBAL,
        value: Value::Code(8, 11, 0, 6),
        words: "swift|bic",
    },
    Keyed {
        kind: K::CreditCard,
        pack: Packs::GLOBAL,
        value: Value::Number(12, 19),
        words: "credit card|debit card|card number|card no|card|visa|mastercard|amex|rupay|कार्ड",
    },
    Keyed {
        kind: K::Secret,
        pack: Packs::SECRETS,
        value: Value::Number(3, 4),
        words: "cvv|cvc|cvv2|cvc2|cvv code|security code|card verification value",
    },
    Keyed {
        kind: K::Secret,
        pack: Packs::SECRETS,
        value: Value::Number(4, 8),
        words: "otp|mpin|tpin|upi pin|atm pin|verification code|passcode|one time password|one-time password|2fa code|login code|auth code|ओटीपी|验证码",
    },
    Keyed {
        kind: K::Secret,
        pack: Packs::SECRETS,
        value: Value::Number(4, 6),
        words: "pin|पिन",
    },
    Keyed {
        kind: K::Phone,
        pack: Packs::GLOBAL,
        value: Value::Number(7, 15),
        words: "phone|phones|telephone|tel|mobile|mob|cell|cellphone|whatsapp|whats app|contact|contact number|ph|phn|fax|helpline|फोन|फ़ोन|मोबाइल|मोबाईल|நம்பர்|தொலைபேசி|ఫోన్|ফোন|ફોન|ಫೋನ್|ഫോൺ|telefon|teléfono|telefono|téléphone|telefone|celular|móvil|handy|电话|手机|電話|携帯|전화|휴대폰|телефон|هاتف|جوال",
    },
    Keyed {
        kind: K::Phone,
        pack: Packs::GLOBAL,
        value: Value::Number(8, 15),
        words: "call me at|call me on|reach me at|reach me on|text me at|text me on|number|नंबर|ring me on|call",
    },
    Keyed {
        kind: K::DeviceId,
        pack: Packs::GLOBAL,
        value: Value::Number(14, 17),
        words: "imei|imsi|iccid",
    },
    Keyed {
        kind: K::DeviceId,
        pack: Packs::GLOBAL,
        value: Value::Spaced(6, 40, 3),
        words: "serial number|serial no|device identifier|device id|deviceid|device_id|udid|android id|android_id",
    },
    Keyed {
        kind: K::Username,
        pack: Packs::GLOBAL,
        value: Value::User,
        words: "username|user name|user_name|login id|login_id|loginid|login name|screen name",
    },
    Keyed {
        kind: K::Username,
        pack: Packs::GLOBAL,
        value: Value::Handle,
        words: "userid|user id|user_id|handle|instagram|insta id|insta|twitter|telegram|snapchat|discord|skype|skype id|ig|github username|linkedin id",
    },
    Keyed {
        kind: K::PersonalId,
        pack: Packs::GLOBAL,
        value: Value::Spaced(4, 24, 3),
        words: "employee|badge number|badge id|unique identifier|certificate number|certificate no|certificate id|certificate license number|customer number|customer no|customer|participant id|applicant id|loan number|loan no|employee id|employee_id|employeeid|emp id|emp_id|empid|employee code|emp code|employee number|staff id|student id|student_id|roll number|roll no|enrollment number|enrolment number|enrollment no|admission number|registration no|hall ticket|policy number|policy no|membership number|membership id|member id|member_id|customer id|customer_id|cust id|crn|cif|claim number|claim no|case number|folio number|folio no|demat account|dp id|client id|frequent flyer|pnr",
    },
    Keyed {
        kind: K::HealthId,
        pack: Packs::GLOBAL,
        value: Value::Spaced(4, 20, 3),
        words: "mrn|medical record number|medical record no|medical record|health plan beneficiary number|health plan beneficiary|health plan number|health plan id|beneficiary number|beneficiary id|hpbn|insurance policy number|subscriber id|patient number|patient|patient id|patient_id|patientid|uhid|insurance id|insurance number|health insurance",
    },
    Keyed {
        kind: K::Address,
        pack: Packs::GLOBAL,
        value: Value::Address,
        words: "address|addr|lives at|living at|live at|stays at|staying at|residing at|resides at|resident of|residence|ship to|deliver to|delivered to|located at|पता|पत्ता|முகவரி|చిరునామా|ঠিকানা|adresse|dirección|direccion|indirizzo|endereço|endereco|地址|住所|주소",
    },
    Keyed {
        kind: K::Address,
        pack: Packs::GLOBAL,
        value: Value::Postcode,
        words: "pincode|pin code|pin_code|postal code|postal_code|postcode|post code|zip|zipcode|zip code|zip_code|पिनकोड|पिन कोड|plz|code postal|codigo postal|código postal|cep",
    },
    // US and UK
    Keyed {
        kind: K::UsSsn,
        pack: Packs::US_UK,
        value: Value::Number(4, 11),
        words: "ssn|social security|itin|social security number",
    },
    Keyed {
        kind: K::TaxId,
        pack: Packs::US_UK,
        value: Value::Number(9, 10),
        words: "ein|employer identification number|tax id|tin|utr",
    },
    Keyed {
        kind: K::UkNino,
        pack: Packs::US_UK,
        value: Value::Spaced(8, 13, 6),
        words: "national insurance|nino",
    },
    Keyed {
        kind: K::HealthId,
        pack: Packs::US_UK,
        value: Value::Number(9, 10),
        words: "nhs",
    },
    Keyed {
        kind: K::HealthId,
        pack: Packs::US_UK,
        value: Value::Spaced(9, 15, 5),
        words: "medicare|medicaid",
    },
    Keyed {
        kind: K::DrivingLicence,
        pack: Packs::US_UK,
        value: Value::Spaced(6, 20, 4),
        words: "driver's license|drivers license|driver license|driver's licence|drivers licence|driver licence|driver’s license|license number|licence number|license no|licence no",
    },
    Keyed {
        kind: K::NationalId,
        pack: Packs::US_UK,
        value: Value::Spaced(7, 13, 7),
        words: "alien number|a-number|green card|uscis",
    },
    // Other countries
    Keyed {
        kind: K::NationalId,
        pack: Packs::WORLD,
        value: Value::Spaced(7, 24, 6),
        words: "national id|national identity|identity card|identity number|id card|id number|cpf|dni|nie|nif|curp|codice fiscale|insee|sécurité sociale|securite sociale|bsn|burgerservicenummer|pesel|personnummer|social insurance number|social insurance|nric|fin number|hkid|cnic|nid|nik|ktp|mykad|emirates id|iqama|tc kimlik|personalausweis|身份证|身份证号|マイナンバー|주민등록번호",
    },
    Keyed {
        kind: K::TaxId,
        pack: Packs::WORLD,
        value: Value::Spaced(8, 20, 7),
        words: "cnpj|vat number|vat no|vat id|vat reg|tfn|tax file number|abn|steuernummer|steuer-id|steuerid|partita iva|siret|siren|npwp",
    },
];

/// Words that may stand between a keyword and its value.
fn filler(w: &str) -> bool {
    matches!(
        w,
        "card"
            | "cards"
            | "number"
            | "numbers"
            | "num"
            | "nbr"
            | "nr"
            | "no"
            | "nos"
            | "id"
            | "ids"
            | "code"
            | "is"
            | "are"
            | "was"
            | "be"
            | "hai"
            | "he"
            | "h"
            | "ka"
            | "ki"
            | "ke"
            | "ye"
            | "yeh"
            | "my"
            | "the"
            | "mera"
            | "meri"
            | "uska"
            | "uski"
            | "detail"
            | "details"
            | "value"
            | "holder"
            | "new"
            | "old"
            | "current"
            | "currently"
            | "valid"
            | "updated"
            | "as"
            | "follows"
            | "following"
            | "below"
            | "given"
            | "linked"
            | "registered"
            | "primary"
            | "secondary"
            | "alternate"
            | "alternative"
            | "personal"
            | "home"
            | "work"
            | "office"
            | "will"
            | "should"
            | "it"
            | "it's"
            | "its"
            | "i"
            | "me"
            | "on"
            | "at"
            | "us"
            | "him"
            | "her"
            | "this"
            | "that"
            | "here"
            | "bank"
            | "savings"
            | "saving"
            | "salary"
            | "identification"
            | "identity"
            | "reference"
            | "है"
            | "नंबर"
            | "नम्बर"
            | "संख्या"
            | "क्रमांक"
            | "नं"
            | "कार्ड"
            | "मेरा"
            | "एनटी"
            | "es"
            | "ist"
            | "est"
            | "é"
            | "lautet"
            | "número"
            | "numero"
            | "numéro"
            | "nummer"
            | "address"
            | "addr"
            | "号码"
            | "番号"
            | "번호"
            | "là"
            | "adalah"
            | "номер"
            | "handle"
            | "name"
            | "username"
            | "with"
            | "digit"
            | "digits"
            | "so"
            | "please"
            | "note"
            | "to"
            | "of"
            | "such"
            | "like"
            | "e"
            | "g"
            | "eg"
            | "example"
            | "ending"
            | "in"
            | "being"
            | "using"
            | "used"
            | "numbered"
            | "assigned"
            | "provided"
            | "set"
            | "reads"
            | "called"
            | "which"
            | "identifier"
            | "identifiers"
    )
}

#[derive(Debug, Clone, Copy)]
enum Hit {
    Prefix(usize),
    Credential(bool),
    Keyed(usize),
    Bearer,
    /// ` -p` (false) or ` -u ` (true) of a command line.
    Flag(bool),
    Disguised,
    Seed,
}

struct Keywords {
    ac: AhoCorasick,
    hits: Vec<Hit>,
}

static KEYWORDS: LazyLock<Keywords> = LazyLock::new(|| {
    let (mut words, mut hits): (Vec<&str>, Vec<Hit>) = (Vec::new(), Vec::new());
    let mut joined: Vec<(String, Hit)> = Vec::new();
    let mut add = |w: &'static str, h: Hit| {
        words.push(w);
        hits.push(h);
    };
    for (i, (p, _, _)) in secrets::PREFIXES.iter().enumerate() {
        add(p, Hit::Prefix(i));
    }
    for (w, plain) in secrets::CREDENTIALS {
        add(w, Hit::Credential(*plain));
    }
    for (i, k) in KEYED.iter().enumerate() {
        for w in k.words.split('|') {
            add(w, Hit::Keyed(i));
            // `health id` is also `health_id`, `health-id` and `healthId`.
            if w.is_ascii() && w.contains(' ') {
                for sep in ["_", "-", ""] {
                    let v = w.replace(' ', sep);
                    if !KEYED.iter().any(|k| k.words.split('|').any(|x| x == v)) {
                        joined.push((v, Hit::Keyed(i)));
                    }
                }
            }
        }
    }
    add("bearer ", Hit::Bearer);
    add(" -p", Hit::Flag(false));
    add(" -u ", Hit::Flag(true));
    for w in [
        "[at]",
        "(at)",
        "{at}",
        "<at>",
        "[ at ]",
        "( at )",
        "(@)",
        "[@]",
        " dot com",
        " dot in",
        "[dot]",
        "(dot)",
        " at gmail",
        " at yahoo",
        " at outlook",
        " at hotmail",
    ] {
        add(w, Hit::Disguised);
    }
    for w in [
        "seed phrase",
        "recovery phrase",
        "mnemonic",
        "secret phrase",
        "backup phrase",
    ] {
        add(w, Hit::Seed);
    }
    let patterns: Vec<&str> = words
        .iter()
        .copied()
        .chain(joined.iter().map(|(w, _)| w.as_str()))
        .collect();
    hits.extend(joined.iter().map(|(_, h)| *h));
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::Standard)
        .kind(Some(AhoCorasickKind::DFA))
        .build(&patterns)
        .expect("keyword automaton");
    Keywords { ac, hits }
});

#[derive(Debug, Clone, Copy)]
enum Header {
    Keyed(usize),
    Secret,
}

/// Labels as table headers. Words that head other columns as well ("card",
/// "number", "plate") need the rest of their label.
static HEADERS: LazyLock<std::collections::HashMap<&'static str, Header>> = LazyLock::new(|| {
    const VAGUE: &[&str] = &[
        "number", "card", "call", "contact", "handle", "vehicle", "car", "account", "accounts",
        "pan", "tan", "employee", "customer", "patient", "cell", "nid", "nie", "epic", "uid",
        "crn", "cif",
    ];
    let mut m = std::collections::HashMap::new();
    for (i, k) in KEYED.iter().enumerate() {
        for w in k.words.split('|').filter(|w| !VAGUE.contains(w)) {
            m.insert(w, Header::Keyed(i));
        }
    }
    for (w, plain) in secrets::CREDENTIALS {
        if *plain
            || matches!(
                *w,
                "api key" | "secret key" | "access key" | "secret" | "token"
            )
        {
            m.insert(w, Header::Secret);
        }
    }
    m
});

impl Scan<'_> {
    pub(super) fn keywords(&mut self) {
        let kw = &*KEYWORDS;
        for m in kw.ac.find_overlapping_iter(self.text) {
            let (start, end) = (m.start(), m.end());
            match kw.hits[m.pattern().as_usize()] {
                Hit::Prefix(i) => {
                    if self.packs.has(Packs::SECRETS) {
                        self.prefixed(i, start);
                    }
                }
                Hit::Credential(plain) => {
                    if self.packs.has(Packs::SECRETS) && self.word_end(end) && self.key_start(start)
                    {
                        self.credential(start, end, plain);
                    }
                }
                Hit::Bearer => {
                    if self.packs.has(Packs::SECRETS) && self.free_before(start) {
                        self.bearer(end);
                    }
                }
                Hit::Flag(user) => {
                    if self.packs.has(Packs::SECRETS) {
                        self.command_flag(start, user);
                    }
                }
                Hit::Disguised => self.disguised(start + 1),
                Hit::Seed => {
                    if self.packs.has(Packs::SECRETS) && self.free_before(start) {
                        self.seed_phrase(end);
                    }
                }
                Hit::Keyed(i) => {
                    let k = &KEYED[i];
                    // "Employee IDs", "SSNs"
                    let end = if matches!(self.byte(end), b's' | b'S')
                        && !self.byte(end + 1).is_ascii_alphanumeric()
                        && end - start >= 3
                    {
                        end + 1
                    } else {
                        end
                    };
                    if self.packs.has(k.pack) && self.word_end(end) && self.word_start(start) {
                        self.keyed(k, end);
                    }
                }
            }
        }
    }

    /// Does a keyword end at `at`? (`panNumber`, `pan_no`, `pan1`: yes for
    /// the first two.)
    fn word_end(&self, at: usize) -> bool {
        match self.text[at..].chars().next() {
            Some(c) if c.is_alphanumeric() => {
                c.is_uppercase() && self.bytes[at - 1].is_ascii_lowercase()
                    || !self.bytes[at - 1].is_ascii() && !super::is_word(c)
            }
            _ => true,
        }
    }

    /// `aadhaar`, `user_aadhaar`, `userAadhaar`; not `company` for `pan`.
    fn word_start(&self, at: usize) -> bool {
        match self.text[..at].chars().next_back() {
            Some(c) if c.is_alphanumeric() => {
                c.is_lowercase()
                    && self.bytes[at].is_ascii_uppercase()
                    && self.byte(at + 1).is_ascii_lowercase()
            }
            _ => true,
        }
    }

    /// Credential words may end any identifier: `dbpassword`, `DB_PASSWORD`.
    fn key_start(&self, at: usize) -> bool {
        let long = self.bytes[at..].len() >= 8
            && self.str_ascii(at, at + 8).eq_ignore_ascii_case("password");
        long || self.word_start(at)
    }

    fn str_ascii(&self, a: usize, b: usize) -> &str {
        self.text.get(a..b).unwrap_or("")
    }

    /// Skip what may stand between a keyword and its value: punctuation, a
    /// few small words, "of Ravi Kumar is".
    pub(super) fn skip_filler(&self, mut at: usize, names: bool) -> usize {
        let limit = at + 64;
        let (mut words, mut lines) = (0, 0);
        loop {
            let Some(c) = self.text[at..].chars().next() else {
                return at;
            };
            if at > limit {
                return at;
            }
            match c {
                '\n' => {
                    lines += 1;
                    if lines > 2 {
                        return at;
                    }
                    at += 1;
                }
                ' ' | '\t' | '\r' | '\u{a0}' | ':' | '=' | '#' | '"' | '\'' | '`' | '“' | '”'
                | '’' | '‘' | '*' | '_' | '|' | '>' | '[' | ']' | '{' | ',' | '–' | '—' | '：'
                | '\\' | '(' | ')' => at += c.len_utf8(),
                '-' | '.' | '/' | '?'
                    if !self.byte(at + 1).is_ascii_digit()
                        || self.byte(at + 1) == 0
                        || c == '-' && self.byte(at.wrapping_sub(1)) == b' ' =>
                {
                    at += 1
                }
                _ if c.is_alphabetic() => {
                    let rest = &self.text[at..];
                    let n = rest
                        .find(|c: char| {
                            !(c.is_alphabetic() || matches!(c, '\u{93c}'..='\u{94d}' | '’' | '\''))
                        })
                        .unwrap_or(rest.len());
                    let w = rest[..n].to_lowercase();
                    // `panNumber`, `cardNo`
                    // `ID-102-Y` is a value that begins like a label.
                    if rest[..n].bytes().all(|c| c.is_ascii_uppercase())
                        && matches!(rest.as_bytes().get(n), Some(b'-'))
                        && rest[n + 1..].starts_with(|c: char| c.is_ascii_digit())
                    {
                        return at;
                    }
                    if names && matches!(w.as_str(), "of" | "for" | "on" | "associated") {
                        match self.over_clause(at + n).or_else(|| self.over_name(at + n)) {
                            Some(e) => at = e,
                            None if w == "of" => at += n,
                            None => return at,
                        }
                    } else if filler(&w) && !rest[n..].starts_with(|c: char| c.is_ascii_digit()) {
                        words += 1;
                        if words > 7 {
                            return at;
                        }
                        at += n;
                    } else {
                        return at;
                    }
                }
                _ => return at,
            }
        }
    }

    /// " Ravi Kumar" (up to three capitalised words, or a relation).
    fn over_name(&self, at: usize) -> Option<usize> {
        let mut e = at;
        let mut n = 0;
        while n < 3 && self.byte(e) == b' ' {
            let rest = &self.text[e + 1..];
            let len = rest
                .find(|c: char| !(c.is_alphabetic() || c == '.'))
                .unwrap_or(rest.len());
            let w = &rest[..len];
            if !(w.starts_with(char::is_uppercase)
                || matches!(
                    w,
                    "my" | "the"
                        | "a"
                        | "patient"
                        | "customer"
                        | "employee"
                        | "son"
                        | "wife"
                        | "mother"
                        | "father"
                        | "husband"
                        | "daughter"
                        | "user"
                        | "client"
                ))
                || len == 0
            {
                break;
            }
            e += 1 + len;
            n += 1;
        }
        (n > 0).then_some(e)
    }

    /// "… for record keeping is X", "… associated with her case is X": what
    /// follows the "is", when it comes soon and in the same sentence.
    fn over_clause(&self, at: usize) -> Option<usize> {
        let mut to = (at + 56).min(self.text.len());
        while !self.text.is_char_boundary(to) {
            to -= 1;
        }
        let s = &self.text[at..to];
        let s = &s[..s.find(['.', '\n', ';', '!', '?', ',']).unwrap_or(s.len())];
        [" is ", " was ", " are "]
            .iter()
            .filter_map(|w| s.find(w).map(|i| i + w.len()))
            .min()
            .map(|i| at + i)
    }

    /// Values under their label in a pasted table.
    pub(super) fn tables(&mut self) {
        let of = |h: &str| {
            let l = crate::table::label(h);
            let l = l.as_str();
            HEADERS
                .get(l)
                .or_else(|| HEADERS.get(l.strip_suffix('s').unwrap_or(l)))
                .copied()
        };
        for col in crate::table::columns(self.text, |h| of(h).is_some()) {
            let Some(h) = of(col.header) else { continue };
            for (a, z) in col.cells {
                match h {
                    Header::Keyed(i) => {
                        let k = &KEYED[i];
                        if !self.packs.has(k.pack) {
                            continue;
                        }
                        let v = self.str(a, z);
                        let plain = v.bytes().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'@')
                        });
                        let found = match k.value {
                            Value::User | Value::Handle => (plain
                                && v.len() >= 3
                                && v.contains(|c: char| c.is_ascii_alphabetic()))
                            .then_some((a, z)),
                            Value::Postcode => self.postcode_value(a),
                            Value::Address => self.address_value(a),
                            _ => self.listed(k, a),
                        };
                        if let Some((s, e)) = found
                            && e <= z
                        {
                            self.push(s, e, k.kind.clone(), 0.85, true);
                        }
                    }
                    Header::Secret => {
                        let v = self.str(a, z);
                        if self.packs.has(Packs::SECRETS)
                            && (4..=128).contains(&v.len())
                            && !v.contains(char::is_whitespace)
                            && !v.bytes().all(|c| c == b'*' || c == b'x')
                            && crate::names::lexicon::lookup(v.to_lowercase().as_bytes())
                                & crate::names::lexicon::WORD
                                == 0
                        {
                            self.push_loose(a, z, K::Secret, 0.8);
                        }
                    }
                }
            }
        }
    }

    /// The value of `k` at `at`, where a list goes on.
    fn listed(&self, k: &Keyed, at: usize) -> Option<(usize, usize)> {
        match k.value {
            Value::Number(min, max) => self.number_value(at, min, max),
            Value::Code(min, max, d, l) => self.code_value(at, min, max, d, l),
            Value::Spaced(min, max, d) => self.spaced_value(at, min, max, d),
            Value::Vpa => self.vpa_value(at),
            _ => None,
        }
    }

    /// "Employee IDs A1, A2 and A3": the values after the first one.
    fn list(&mut self, k: &Keyed, first: (usize, usize)) {
        let (mut s, mut e) = first;
        for _ in 0..64 {
            let mut i = e;
            while matches!(self.byte(i), b'`' | b'"' | b'\'' | b'*' | b')') {
                i += 1;
            }
            let mut sep = false;
            if matches!(self.byte(i), b',' | b';' | b'/' | b'&' | b'|') {
                sep = true;
                i += 1;
            }
            while matches!(
                self.byte(i),
                b' ' | b'`' | b'"' | b'\'' | b'*' | b'(' | b'&' | b'\n'
            ) && i < e + 6
            {
                i += 1;
            }
            for w in ["and ", "or ", "und ", "y "] {
                if self.text[i.min(self.text.len())..].starts_with(w) {
                    sep = true;
                    i += w.len();
                    while matches!(self.byte(i), b'`' | b'"' | b'\'' | b'*') {
                        i += 1;
                    }
                    break;
                }
            }
            if !sep || !self.text.is_char_boundary(i) {
                return;
            }
            let Some((a, b)) = self.listed(k, i) else {
                return;
            };
            // The same kind of thing: as many letters and digits, or nearly.
            let count = |s: usize, e: usize| {
                let v = self.str(s, e).as_bytes();
                let d = v.iter().filter(|c| c.is_ascii_digit()).count() as i32;
                let l = v.iter().filter(|c| c.is_ascii_alphabetic()).count() as i32;
                (d, l)
            };
            let ((d1, l1), (d2, l2)) = (count(s, e), count(a, b));
            if (d1 - d2).abs() > 3 || (l1 - l2).abs() > 2 || (l1 == 0) != (l2 == 0) && d2 < 6 {
                return;
            }
            self.push(a, b, k.kind.clone(), 0.85, true);
            (s, e) = (a, b);
        }
    }

    fn keyed(&mut self, k: &Keyed, end: usize) {
        let at = match k.value {
            Value::Address => {
                self.labelled_address(end);
                return;
            }
            _ => self.skip_filler(end, true),
        };
        // `"\nPAN\nVoter ID"`, a value glued to the keyword …
        if at == end
            && !matches!(k.value, Value::Handle | Value::User)
            && !self.byte(end).is_ascii_digit()
        {
            return;
        }
        let value = match k.value {
            Value::Number(min, max) => self.number_value(at, min, max),
            Value::Code(min, max, d, l) => self.code_value(at, min, max, d, l),
            Value::Spaced(min, max, d) => self.spaced_value(at, min, max, d),
            Value::Handle => self.handle_value(end, at, false),
            Value::User => self.handle_value(end, at, true),
            Value::Postcode => self.postcode_value(at),
            Value::Vpa => self.vpa_value(at),
            Value::Address => None,
        };
        let Some((s, e)) = value else { return };
        // "number", "call": any other name for the value says more, as in
        // "my aadhaar number is 123456789".
        let hint = k.kind == K::Phone && matches!(k.value, Value::Number(8, _));
        self.push(s, e, k.kind.clone(), if hint { 0.85 } else { 0.9 }, true);
        self.list(k, (s, e));
    }

    fn number_value(&self, at: usize, min: usize, max: usize) -> Option<(usize, usize)> {
        let mut s = at;
        if matches!(self.byte(s), b'+' | b'(') {
            s += 1;
            if self.byte(s) == b'+' {
                s += 1;
            }
        }
        if !self.byte(s).is_ascii_digit() || !self.free_before(at) {
            return None;
        }
        let (mut i, mut n, mut best) = (s, 0, None);
        loop {
            let from = i;
            while self.byte(i).is_ascii_digit() {
                i += 1;
            }
            n += i - from;
            if n > max {
                break;
            }
            if n >= min && self.free_after(i) {
                best = Some((at, i));
            }
            let sep = |c: u8| matches!(c, b' ' | b'-' | b'.' | b')' | b'(');
            if sep(self.byte(i)) && self.byte(i + 1).is_ascii_digit() {
                i += 1;
            } else if sep(self.byte(i))
                && sep(self.byte(i + 1))
                && self.byte(i + 2).is_ascii_digit()
            {
                i += 2;
            } else {
                break;
            }
        }
        let (a, b) = best?;
        // A date, a decimal, a percentage, an amount.
        let v = self.str(a, b);
        let decimal = v.matches('.').count() == 1 && digits(v) < 10;
        let tail = self.text[b..].trim_start();
        (!decimal
            && !tail.starts_with('%')
            && !self.date_like(a)
            && !(min == 4 && max <= 6 && self.year_like(a, b)))
        .then_some((a, b))
    }

    fn year_like(&self, a: usize, b: usize) -> bool {
        b - a == 4 && (self.str(a, b).starts_with("20") || self.str(a, b).starts_with("19"))
    }

    fn date_like(&self, at: usize) -> bool {
        let t = &self.bytes[at..];
        t.len() >= 10
            && t[..10].iter().enumerate().all(|(i, c)| {
                if i == 4 || i == 7 {
                    *c == b'-'
                } else {
                    c.is_ascii_digit()
                }
            })
            && !t.get(10).is_some_and(u8::is_ascii_digit)
            && matches!(&t[5..7], [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
            && t[8] <= b'3'
    }

    fn code_value(
        &self,
        at: usize,
        min: usize,
        max: usize,
        d: usize,
        l: usize,
    ) -> Option<(usize, usize)> {
        let t = &self.bytes[at..];
        let n = t.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
        let v = self.str(at, at + n);
        let nd = digits(v);
        ((min..=max).contains(&n) && nd >= d && n - nd >= l && self.free_after(at + n) && !self.unit_after(at, at + n)
            // A word in capitals is no SWIFT code, a word in small letters no id.
            && (nd > 0 || v.bytes().all(|c| c.is_ascii_uppercase()) && matches!(n, 8 | 11)))
        .then_some((at, at + n))
    }

    /// `11digits`, `24hours`
    fn unit_after(&self, a: usize, b: usize) -> bool {
        let v = self.str(a, b);
        let n = v.bytes().take_while(u8::is_ascii_digit).count();
        n > 0
            && n < v.len()
            && v[n..].bytes().all(|c| c.is_ascii_lowercase())
            && v.len() - n >= 3
            && crate::names::lexicon::lookup(&v.as_bytes()[n..]) & crate::names::lexicon::WORD != 0
    }

    /// Letters, digits and single separators; ends with the last piece that
    /// holds a digit (or a short capital suffix).
    fn spaced_value(&self, at: usize, min: usize, max: usize, d: usize) -> Option<(usize, usize)> {
        let mut e = at;
        let mut i = at;
        let mut n = 0;
        let mut pieces = 0;
        loop {
            let from = i;
            while self.byte(i).is_ascii_alphanumeric() {
                i += 1;
            }
            if i == from {
                break;
            }
            let piece = self.str(from, i);
            let has_digit = piece.bytes().any(|c| c.is_ascii_digit());
            let capital = piece.bytes().all(|c| c.is_ascii_uppercase()) && piece.len() <= 4;
            let glued = pieces == 0 || self.bytes[from - 1] != b' ';
            if !(has_digit || capital || glued) || n + piece.len() > max {
                break;
            }
            n += piece.len();
            pieces += 1;
            if has_digit || capital && e > at {
                e = i;
            }
            if matches!(self.byte(i), b' ' | b'-' | b'/' | b':' | b'.')
                && self.byte(i + 1).is_ascii_alphanumeric()
            {
                i += 1;
            } else {
                break;
            }
        }
        if e == at || !self.free_after(e) || self.unit_after(at, e) {
            return None;
        }
        let v = self.str(at, e);
        let len = v.bytes().filter(u8::is_ascii_alphanumeric).count();
        // Dates ("registration no. of 12 May"), code (`user_id: 42`) …
        ((min..=max).contains(&len) && digits(v) >= d && !self.date_like(at)).then_some((at, e))
    }

    fn handle_value(&self, end: usize, at: usize, user: bool) -> Option<(usize, usize)> {
        // Only after a separator or an `@`.
        let gap = self.str(end, at);
        let mention = self.byte(at) == b'@';
        let s = at + usize::from(mention);
        let t = &self.bytes[s..];
        let n = t
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
            .count();
        let v = self.str(s, s + n).trim_end_matches(['.', '-']);
        if !(3..=40).contains(&v.len())
            || matches!(self.byte(s + v.len()), b'@' | b'(' | b'[' | b':' | b'/')
            || self.byte(s + v.len()) == b'<' && self.byte(s + v.len() + 1) != b'/'
        {
            return None;
        }
        let digit = v.bytes().any(|c| c.is_ascii_digit());
        let alpha = v.bytes().any(|c| c.is_ascii_alphabetic());
        let sep = v.contains(['_', '.', '-']);
        let named = v.split(['_', '.', '-']).any(|p| {
            let p = p.trim_end_matches(|c: char| c.is_ascii_digit());
            let f = crate::names::lexicon::lookup(p.to_ascii_lowercase().as_bytes());
            f & crate::names::lexicon::NAME != 0 && f & crate::names::lexicon::AMBIG == 0
        });
        // `username: string`, `user_id: userId`: code.
        // Without a separator only what cannot be a word ("username ravi_92").
        let told = mention
            || gap.contains([':', '=', '>', '|', '\n', '\t'])
            || gap.contains(" is ")
            || gap.contains("- ");
        if !told && !(digit && (sep || v.len() >= 6)) {
            return None;
        }
        let camel = v.bytes().any(|c| c.is_ascii_uppercase())
            && v.starts_with(|c: char| c.is_ascii_lowercase());
        // `| User Name | Email |`: the next header.
        if gap.contains('|') && !digit && !sep && v.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        let word = crate::names::lexicon::lookup(v.to_ascii_lowercase().as_bytes());
        let odd = user
            && v.len() >= 5
            && word & (crate::names::lexicon::WORD | crate::names::lexicon::OTHER) == 0
            && v.bytes().all(|c| c.is_ascii_alphanumeric());
        (alpha
            && !camel
            && (mention || digit && v.len() >= 4 || named || odd)
            && !(sep && !digit && !named && !mention))
            .then_some((s, s + v.len()))
    }

    fn postcode_value(&self, at: usize) -> Option<(usize, usize)> {
        if let Some(e) = super::address::uk_postcode(self.text, at) {
            return Some((at, e));
        }
        let t = &self.bytes[at..];
        let n = t.iter().take_while(|c| c.is_ascii_digit()).count();
        let mut e = at + n;
        if n == 3
            && self.byte(e) == b' '
            && self.bytes[e + 1..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count()
                == 3
        {
            e += 4;
        } else if n == 5
            && matches!(self.byte(e), b'-')
            && self.bytes[e + 1..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count()
                >= 3
        {
            e += 1 + self.bytes[e + 1..]
                .iter()
                .take_while(|c| c.is_ascii_digit())
                .count();
        } else if !matches!(n, 4..=8) {
            return None;
        }
        self.free_after(e).then_some((at, e))
    }

    fn vpa_value(&self, at: usize) -> Option<(usize, usize)> {
        let t = &self.bytes[at..];
        let n = t
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'@'))
            .count();
        let v = self.str(at, at + n).trim_end_matches(['.', '-']);
        let (l, r) = v.split_once('@')?;
        (l.len() >= 2
            && r.len() >= 2
            && !r.contains('@')
            && r.starts_with(|c: char| c.is_ascii_alphabetic()))
        .then_some((at, at + v.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keywords_are_unique_and_lower_case() {
        let mut seen = std::collections::HashSet::new();
        for k in KEYED {
            for w in k.words.split('|') {
                assert!(!w.is_empty() && w.trim() == w, "{w:?}");
                assert!(!w.contains(|c: char| c.is_ascii_uppercase()), "{w:?}");
                assert!(seen.insert(w), "{w:?} appears twice");
            }
        }
    }
}
