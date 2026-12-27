//! Generators for every kind of value, in the formats people write.

use parda_core::validators::{gstin_check_char, luhn, verhoeff_check_digit};

use super::Rng;

pub struct Format {
    pub kind: &'static str,
    /// Names that introduce the value.
    pub names: &'static [&'static str],
    /// Recognisable without a name?
    pub alone: bool,
    pub make: fn(&mut Rng) -> String,
}

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &str = "0123456789abcdef";
const STATES: &[&str] = &[
    "MH", "KA", "DL", "TN", "UP", "GJ", "WB", "KL", "TS", "HR", "RJ", "PB",
];

fn group(s: &str, sizes: &[usize], sep: &str) -> String {
    let mut out = Vec::new();
    let mut at = 0;
    for n in sizes {
        out.push(&s[at..at + n]);
        at += n;
    }
    out.join(sep)
}

fn aadhaar(r: &mut Rng) -> String {
    let base = format!(
        "{}{}",
        r.pick(&["2", "3", "4", "5", "6", "7", "8", "9"]),
        r.digits(10)
    );
    let d = format!("{base}{}", verhoeff_check_digit(&base));
    match r.below(3) {
        0 => d,
        1 => group(&d, &[4, 4, 4], " "),
        _ => group(&d, &[4, 4, 4], "-"),
    }
}

fn wrong_aadhaar(r: &mut Rng) -> String {
    let n = 9 + r.below(4);
    let d = r.digits(n);
    if n == 12 {
        group(&d, &[4, 4, 4], " ")
    } else {
        d
    }
}

fn pan(r: &mut Rng) -> String {
    let holder = r.pick(&["P", "C", "H", "F", "A", "T"]);
    format!(
        "{}{holder}{}{}{}",
        r.from(UPPER, 3),
        r.from(UPPER, 1),
        r.digits(4),
        r.from(UPPER, 1)
    )
}

fn gstin(r: &mut Rng) -> String {
    let state = 1 + r.below(37);
    let first = format!("{state:02}{}{}Z", pan(r), 1 + r.below(9));
    let c = gstin_check_char(&first);
    format!("{first}{c}")
}

fn indian_mobile(r: &mut Rng) -> String {
    let d = format!("{}{}", r.pick(&["6", "7", "8", "9"]), r.digits(9));
    match r.below(9) {
        0 => d,
        1 => format!("+91 {}", group(&d, &[5, 5], " ")),
        2 => format!("+91-{d}"),
        3 => format!("+91{d}"),
        4 => group(&d, &[5, 5], " "),
        5 => group(&d, &[5, 5], "-"),
        6 => format!("0{d}"),
        7 => format!("(+91) {}", group(&d, &[5, 5], " ")),
        _ => group(&d, &[3, 3, 4], " "),
    }
}

fn us_phone(r: &mut Rng) -> String {
    let area = 201 + r.below(700);
    let ex = 200 + r.below(799);
    let last = r.digits(4);
    match r.below(6) {
        0 => format!("({area}) {ex}-{last}"),
        1 => format!("{area}-{ex}-{last}"),
        2 => format!("+1 {area} {ex} {last}"),
        3 => format!("+1 ({area}) {ex}-{last}"),
        4 => format!("{area}.{ex}.{last}"),
        _ => format!("+1{area}{ex}{last}"),
    }
}

fn world_phone(r: &mut Rng) -> String {
    let a = r.digits(4);
    let b = r.digits(4);
    match r.below(9) {
        0 => format!("+44 20 {a} {b}"),
        1 => format!("+44 7{} {}", r.digits(3), r.digits(6)),
        2 => format!("+49 30 {a}{b}"),
        3 => format!(
            "+33 6 {} {} {} {}",
            r.digits(2),
            r.digits(2),
            r.digits(2),
            r.digits(2)
        ),
        4 => format!("+971 50 {} {a}", r.digits(3)),
        5 => format!("+65 9{} {a}", r.digits(3)),
        6 => format!("+61 4{} {} {}", r.digits(2), r.digits(3), r.digits(3)),
        7 => format!("+55 11 9{a}-{b}"),
        _ => format!("+81 90-{a}-{b}"),
    }
}

fn landline(r: &mut Rng) -> String {
    match r.below(4) {
        0 => format!("022-2{}", r.digits(7)),
        1 => format!("080 4{} {}", r.digits(3), r.digits(4)),
        2 => format!("(044) 2{} {}", r.digits(3), r.digits(4)),
        _ => format!("0484-2{}", r.digits(6)),
    }
}

fn email(r: &mut Rng) -> String {
    let a = r.from(LOWER, 5);
    let b = r.from(LOWER, 6);
    let n = r.digits(2);
    let domain = r.pick(&[
        "gmail.com",
        "yahoo.co.in",
        "outlook.com",
        "acme-corp.in",
        "mail.example.org",
        "company.io",
        "iitb.ac.in",
        "sub.domain.co.uk",
    ]);
    match r.below(5) {
        0 => format!("{a}.{b}@{domain}"),
        1 => format!("{a}{n}@{domain}"),
        2 => format!("{a}_{b}@{domain}"),
        3 => format!("{a}+{b}@{domain}"),
        _ => format!("{}{}@{}", a.to_uppercase(), n, domain),
    }
}

fn upi(r: &mut Rng) -> String {
    let bank = r.pick(&[
        "okaxis",
        "oksbi",
        "okhdfcbank",
        "ybl",
        "paytm",
        "ibl",
        "apl",
        "upi",
        "axl",
    ]);
    match r.below(3) {
        0 => format!("9{}@{bank}", r.digits(9)),
        1 => format!("{}.{}@{bank}", r.from(LOWER, 4), r.from(LOWER, 3)),
        _ => format!("{}{}@{bank}", r.from(LOWER, 6), r.digits(2)),
    }
}

fn ifsc(r: &mut Rng) -> String {
    format!(
        "{}0{}",
        r.pick(&["HDFC", "SBIN", "ICIC", "UTIB", "KKBK", "PUNB"]),
        r.digits(6)
    )
}

fn voter(r: &mut Rng) -> String {
    format!("{}{}", r.from(UPPER, 3), r.digits(7))
}

fn plate(r: &mut Rng) -> String {
    let (s, d, l, n) = (
        r.pick(STATES),
        1 + r.below(60),
        r.from("ABCDEFGHJKLMNPRSTUVWXYZ", 2),
        r.digits(4),
    );
    let sep = r.pick(&["", " ", "-"]);
    format!("{s}{sep}{d:02}{sep}{l}{sep}{n}")
}

fn licence(r: &mut Rng) -> String {
    let (s, d, y, n) = (
        r.pick(STATES),
        1 + r.below(60),
        1995 + r.below(29),
        r.digits(7),
    );
    let sep = r.pick(&["", " ", "-"]);
    format!("{s}{sep}{d:02}{}{y}{n}", if sep == "-" { "" } else { sep })
}

fn passport(r: &mut Rng) -> String {
    format!(
        "{}{}{}",
        r.from("ABCDEFGHJKLMNPRSTUVWYZ", 1),
        1 + r.below(9),
        r.digits(6)
    )
}

fn card(r: &mut Rng) -> String {
    let (prefix, len) = *r.pick(&[
        &("4", 16),
        &("52", 16),
        &("6011", 16),
        &("37", 15),
        &("6521", 16),
    ]);
    loop {
        let body = format!("{prefix}{}", r.digits(len - prefix.len()));
        if luhn(&body) {
            return match (r.below(3), len) {
                (0, _) => body,
                (1, 16) => group(&body, &[4, 4, 4, 4], " "),
                (_, 16) => group(&body, &[4, 4, 4, 4], "-"),
                _ => group(&body, &[4, 6, 5], " "),
            };
        }
    }
}

fn iban(r: &mut Rng) -> String {
    let bban = format!("{}{}", r.pick(&["WEST", "BARC", "NWBK"]), r.digits(14));
    let rem = format!("{bban}GB00").bytes().fold(0u32, |m, b| {
        if b.is_ascii_digit() {
            (m * 10 + u32::from(b - b'0')) % 97
        } else {
            (m * 100 + u32::from(b - b'A') + 10) % 97
        }
    });
    let s = format!("GB{:02}{bban}", 98 - rem);
    if r.below(2) == 0 {
        s
    } else {
        group(&s, &[4, 4, 4, 4, 4, 2], " ")
    }
}

fn account(r: &mut Rng) -> String {
    let n = 9 + r.below(8);
    format!("{}{}", 1 + r.below(9), r.digits(n - 1))
}

fn ssn(r: &mut Rng) -> String {
    let (a, b, c) = (100 + r.below(560), 10 + r.below(89), 1000 + r.below(8999));
    format!("{a}-{b}-{c}")
}

fn nino(r: &mut Rng) -> String {
    let p = r.pick(&["AB", "CE", "JG", "PX", "SW"]);
    let d = r.digits(6);
    let e = r.pick(&["A", "B", "C", "D"]);
    if r.below(2) == 0 {
        format!("{p}{d}{e}")
    } else {
        format!("{p} {} {e}", group(&d, &[2, 2, 2], " "))
    }
}

fn dob(r: &mut Rng) -> String {
    let (y, m, d) = (1950 + r.below(60), 1 + r.below(12), 1 + r.below(28));
    let names = [
        "Jan", "February", "Mar", "April", "May", "June", "Jul", "August", "Sept", "October",
        "Nov", "December",
    ];
    match r.below(8) {
        0 => format!("{d:02}/{m:02}/{y}"),
        1 => format!("{y}-{m:02}-{d:02}"),
        2 => format!("{d:02}-{m:02}-{y}"),
        3 => format!("{d}.{m}.{y}"),
        4 => format!("{d} {} {y}", names[m - 1]),
        5 => format!("{} {d}, {y}", names[m - 1]),
        6 => format!("{d}-{}-{y}", names[m - 1]),
        _ => format!(
            "{d}{} {} {y}",
            match d {
                1 | 21 => "st",
                2 | 22 => "nd",
                3 | 23 => "rd",
                _ => "th",
            },
            names[m - 1]
        ),
    }
}

fn ipv4(r: &mut Rng) -> String {
    match r.below(3) {
        0 => format!("192.168.{}.{}", r.below(255), 40 + r.below(200)),
        1 => format!("10.{}.{}.{}", r.below(255), r.below(255), 1 + r.below(254)),
        _ => format!(
            "{}.{}.{}.{}",
            128 + r.below(90),
            32 + r.below(200),
            r.below(255),
            1 + r.below(254)
        ),
    }
}

fn ipv6(r: &mut Rng) -> String {
    match r.below(2) {
        0 => format!(
            "2001:db8:{}:{}::{}",
            r.from(HEX, 4),
            r.from(HEX, 4),
            r.from("123456789", 1)
        ),
        _ => (0..8)
            .map(|_| format!("1{}", r.from(HEX, 3)))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

fn mac(r: &mut Rng) -> String {
    let sep = r.pick(&[":", "-"]);
    (0..6).map(|_| r.from(HEX, 2)).collect::<Vec<_>>().join(sep)
}

fn api_key(r: &mut Rng) -> String {
    match r.below(22) {
        0 => format!("sk-{}", r.from(ALNUM, 48)),
        1 => format!("sk-proj-{}", r.from(ALNUM, 64)),
        2 => format!("sk-ant-api03-{}", r.from(ALNUM, 80)),
        3 => format!("ghp_{}", r.from(ALNUM, 36)),
        4 => format!("github_pat_{}_{}", r.from(ALNUM, 22), r.from(ALNUM, 59)),
        5 => format!("AKIA{}", r.from("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)),
        6 => format!("AIza{}", r.from(ALNUM, 35)),
        7 => format!(
            "xox{}-{}-{}-{}",
            r.pick(&["b", "p", "a"]),
            r.digits(12),
            r.digits(12),
            r.from(ALNUM, 24)
        ),
        8 => format!("glpat-{}", r.from(ALNUM, 20)),
        9 => format!("hf_{}", r.from(ALNUM, 34)),
        10 => format!("gsk_{}", r.from(ALNUM, 52)),
        11 => format!("sk_{}_{}", r.pick(&["live", "test"]), r.from(ALNUM, 24)),
        12 => format!("npm_{}", r.from(ALNUM, 36)),
        13 => format!("SG.{}.{}", r.from(ALNUM, 22), r.from(ALNUM, 43)),
        14 => format!("rzp_{}_{}", r.pick(&["live", "test"]), r.from(ALNUM, 14)),
        15 => format!("ya29.{}", r.from(ALNUM, 60)),
        16 => format!("shpat_{}", r.from(HEX, 32)),
        17 => format!("dop_v1_{}", r.from(HEX, 64)),
        18 => format!(
            "eyJ{}.eyJ{}.{}",
            r.from(ALNUM, 20),
            r.from(ALNUM, 40),
            r.from(ALNUM, 43)
        ),
        19 => format!("pplx-{}", r.from(ALNUM, 48)),
        20 => format!("xai-{}", r.from(ALNUM, 60)),
        _ => format!("GOCSPX-{}", r.from(ALNUM, 28)),
    }
}

fn password(r: &mut Rng) -> String {
    match r.below(6) {
        0 => format!(
            "{}@{}",
            r.pick(&["Sunshine", "Mumbai", "Welcome", "Qwerty"]),
            r.digits(4)
        ),
        1 => format!("{}{}!", r.from(LOWER, 6), r.digits(3)),
        2 => format!("{}#{}", r.from(ALNUM, 7), r.digits(2)),
        3 => format!("hunter{}", r.digits(2)),
        4 => format!("P@ss{}", r.digits(4)),
        _ => format!("{}7{}", r.from(ALNUM, 6), r.from(ALNUM, 6)),
    }
}

fn conn_string(r: &mut Rng) -> String {
    let scheme = r.pick(&["postgres", "mysql", "mongodb+srv", "redis", "amqp"]);
    format!(
        "{scheme}://admin:{}@db.internal:5432/app",
        r.from(ALNUM, 14)
    )
}

fn secret_url(r: &mut Rng) -> String {
    match r.below(4) {
        0 => format!("https://example.com/reset?token={}", r.from(ALNUM, 20)),
        1 => format!("https://user:{}@host.example.com/x", r.from(ALNUM, 9)),
        2 => format!(
            "https://crm.example.com/c?email={}%40gmail.com",
            r.from(LOWER, 7)
        ),
        _ => format!(
            "https://hooks.slack.com/services/T{}/B{}/{}",
            r.from(UPPER, 8),
            r.from(UPPER, 8),
            r.from(ALNUM, 24)
        ),
    }
}

fn short_code(r: &mut Rng) -> String {
    r.digits(6)
}

fn cvv(r: &mut Rng) -> String {
    r.digits(3)
}

fn wallet(r: &mut Rng) -> String {
    match r.below(2) {
        0 => format!("0x{}", r.from(HEX, 40)),
        _ => format!("bc1q{}", r.from("023456789acdefghjklmnpqrstuvwxyz", 38)),
    }
}

fn cpf(r: &mut Rng) -> String {
    let mut d: Vec<u32> = (0..9).map(|_| r.below(10) as u32).collect();
    d[0] = 1 + r.below(8) as u32;
    for n in [9u32, 10] {
        let s: u32 = d
            .iter()
            .enumerate()
            .map(|(i, x)| x * (n + 1 - i as u32))
            .sum();
        d.push((s * 10 % 11) % 10);
    }
    let s: String = d.iter().map(|x| char::from(b'0' + *x as u8)).collect();
    format!("{}.{}.{}-{}", &s[..3], &s[3..6], &s[6..9], &s[9..])
}

fn dni(r: &mut Rng) -> String {
    let n = 10_000_000 + r.below(80_000_000);
    format!("{n}{}", char::from(b"TRWAGMYFPDXBNJZSQVHLCKE"[n % 23]))
}

fn emirates(r: &mut Rng) -> String {
    format!("784-{}-{}-{}", 1960 + r.below(50), r.digits(7), r.digits(1))
}

fn abha(r: &mut Rng) -> String {
    let d = format!("{}{}", 1 + r.below(9), r.digits(13));
    group(&d, &[2, 4, 4, 4], "-")
}

fn employee(r: &mut Rng) -> String {
    format!("{}{}", r.pick(&["EMP", "E", "TCS", "INF-"]), r.digits(5))
}

fn imei(r: &mut Rng) -> String {
    format!("35{}", r.digits(13))
}

fn uan(r: &mut Rng) -> String {
    format!("10{}", r.digits(10))
}

fn gps(r: &mut Rng) -> String {
    format!(
        "{}.{}, {}.{}",
        8 + r.below(25),
        1000 + r.below(8999),
        68 + r.below(25),
        1000 + r.below(8999)
    )
}

fn address(r: &mut Rng) -> String {
    let n = 1 + r.below(98);
    let pin = |r: &mut Rng| format!("{}{}", 1 + r.below(8), r.digits(5));
    match r.below(12) {
        0 => format!(
            "Flat {n}B, Sunrise Apartments, Andheri West, Mumbai {}",
            pin(r)
        ),
        1 => format!("House No. {n}, Sector 15, Chandigarh {}", pin(r)),
        2 => format!("{n}/3 Civil Lines, Prayagraj {}", pin(r)),
        3 => format!("#{n}, 4th Cross, Indiranagar, Bengaluru - {}", pin(r)),
        4 => format!("{n} MG Road, Pune {}", pin(r)),
        5 => format!("{n} Main Street, Springfield, IL 6{}", r.digits(4)),
        6 => format!("{}0 Oak Avenue, Apt {n}, Austin, TX 78{}", n, r.digits(3)),
        7 => format!("{n} Baker Street, London NW1 6XE"),
        8 => format!("{n} Rue de la Paix, 75002 Paris"),
        9 => format!("Hauptstraße {n}, 10115 Berlin"),
        10 => format!("Plot No {n}, Gandhi Nagar, Hyderabad {}", pin(r)),
        _ => format!("{n}, Lake View Road, Kochi, Kerala {}", pin(r)),
    }
}

fn pincode(r: &mut Rng) -> String {
    format!("{}{}", 1 + r.below(8), r.digits(5))
}

fn username(r: &mut Rng) -> String {
    format!(
        "{}_{}",
        r.pick(&["ravi", "priya", "cool.dude", "shadow"]),
        r.digits(3)
    )
}

pub static FORMATS: &[Format] = &[
    Format {
        kind: "aadhaar",
        names: &["aadhaar", "aadhar", "aadhaar card", "adhar"],
        alone: true,
        make: aadhaar,
    },
    Format {
        kind: "aadhaar (invalid)",
        names: &["aadhaar", "aadhar card", "आधार"],
        alone: false,
        make: wrong_aadhaar,
    },
    Format {
        kind: "pan",
        names: &["pan", "pan card", "permanent account number"],
        alone: true,
        make: pan,
    },
    Format {
        kind: "gstin",
        names: &["gstin", "gst"],
        alone: true,
        make: gstin,
    },
    Format {
        kind: "indian mobile",
        names: &["phone", "mobile", "whatsapp", "contact", "phone number"],
        alone: true,
        make: indian_mobile,
    },
    Format {
        kind: "us phone",
        names: &["phone", "cell", "tel"],
        alone: true,
        make: us_phone,
    },
    Format {
        kind: "world phone",
        names: &["phone", "mobile", "telephone"],
        alone: true,
        make: world_phone,
    },
    Format {
        kind: "landline",
        names: &["phone", "landline phone"],
        alone: true,
        make: landline,
    },
    Format {
        kind: "email",
        names: &["email", "mail id", "e-mail"],
        alone: true,
        make: email,
    },
    Format {
        kind: "upi",
        names: &["upi", "upi id", "vpa"],
        alone: true,
        make: upi,
    },
    Format {
        kind: "ifsc",
        names: &["ifsc", "ifsc code"],
        alone: true,
        make: ifsc,
    },
    Format {
        kind: "voter id",
        names: &["voter id", "epic"],
        alone: true,
        make: voter,
    },
    Format {
        kind: "vehicle",
        names: &["vehicle", "car number", "bike"],
        alone: true,
        make: plate,
    },
    Format {
        kind: "driving licence",
        names: &["driving licence", "dl"],
        alone: true,
        make: licence,
    },
    Format {
        kind: "passport",
        names: &["passport", "passport number"],
        alone: false,
        make: passport,
    },
    Format {
        kind: "card",
        names: &["card", "credit card", "debit card number"],
        alone: true,
        make: card,
    },
    Format {
        kind: "iban",
        names: &["iban"],
        alone: true,
        make: iban,
    },
    Format {
        kind: "bank account",
        names: &["account", "bank account", "account number", "a/c", "acct"],
        alone: false,
        make: account,
    },
    Format {
        kind: "ssn",
        names: &["ssn", "social security number"],
        alone: true,
        make: ssn,
    },
    Format {
        kind: "nino",
        names: &["national insurance", "nino"],
        alone: true,
        make: nino,
    },
    Format {
        kind: "date of birth",
        names: &["dob", "date of birth", "birthday"],
        alone: false,
        make: dob,
    },
    Format {
        kind: "ipv4",
        names: &["ip", "ip address", "server ip"],
        alone: true,
        make: ipv4,
    },
    Format {
        kind: "ipv6",
        names: &["ip", "ipv6 address"],
        alone: true,
        make: ipv6,
    },
    Format {
        kind: "mac",
        names: &["mac", "mac address"],
        alone: true,
        make: mac,
    },
    Format {
        kind: "api key",
        names: &["api key", "token", "secret", "access token"],
        alone: true,
        make: api_key,
    },
    Format {
        kind: "password",
        names: &["password", "wifi password", "pwd", "passcode"],
        alone: false,
        make: password,
    },
    Format {
        kind: "connection string",
        names: &["database url", "dsn"],
        alone: true,
        make: conn_string,
    },
    Format {
        kind: "secret url",
        names: &["link", "url"],
        alone: true,
        make: secret_url,
    },
    Format {
        kind: "otp",
        names: &["otp", "verification code"],
        alone: false,
        make: short_code,
    },
    Format {
        kind: "cvv",
        names: &["cvv", "cvc"],
        alone: false,
        make: cvv,
    },
    Format {
        kind: "wallet",
        names: &["wallet", "wallet address"],
        alone: true,
        make: wallet,
    },
    Format {
        kind: "cpf",
        names: &["cpf"],
        alone: true,
        make: cpf,
    },
    Format {
        kind: "dni",
        names: &["dni"],
        alone: true,
        make: dni,
    },
    Format {
        kind: "emirates id",
        names: &["emirates id"],
        alone: true,
        make: emirates,
    },
    Format {
        kind: "abha",
        names: &["abha", "health id"],
        alone: false,
        make: abha,
    },
    Format {
        kind: "employee id",
        names: &["employee id", "emp id"],
        alone: false,
        make: employee,
    },
    Format {
        kind: "imei",
        names: &["imei"],
        alone: false,
        make: imei,
    },
    Format {
        kind: "uan",
        names: &["uan"],
        alone: false,
        make: uan,
    },
    Format {
        kind: "gps",
        names: &["location", "coordinates"],
        alone: true,
        make: gps,
    },
    Format {
        kind: "address",
        names: &["address", "home address", "shipping address"],
        alone: true,
        make: address,
    },
    Format {
        kind: "pin code",
        names: &["pincode", "pin code", "postal code"],
        alone: false,
        make: pincode,
    },
    Format {
        kind: "username",
        names: &["username", "user id"],
        alone: false,
        make: username,
    },
];

/// Text without personal data, from the kinds of requests AI tools send.
pub static ORDINARY: &[&str] = &[
    "Explain the difference between a PAN card and an Aadhaar card.",
    "Write a product description for the new Infosys cloud migration service.",
    "What's the weather like in Bengaluru in December?",
    "Summarise the release notes for version 2.4.1 of our app.",
    "Compare Tata Nexon and Hyundai Creta on mileage.",
    "Explain how UPI works for a school project.",
    "Translate \"good morning\" into Tamil, Telugu and Kannada.",
    "The quarterly report shows revenue grew 12% in Pune and Chennai.",
    "Recommend three books about the history of the Mughal empire.",
    "Our Diwali sale starts on the 20th with 30% off on all kurtas.",
    "Write SQL to count orders per city from the sales table.",
    "Plan a 3 day trip to Jaipur with a budget of 20000 rupees.",
    "The Chief Executive Officer will address all employees on Monday.",
    "Ticket TCK-4521 is assigned to the backend team.",
    "How do I reset my router to factory settings?",
    "The train from Howrah to Mumbai leaves at 22:35.",
    "Write a haiku about monsoon in Kerala.",
    "Order #88213 was shipped yesterday.",
    "fn main() { println!(\"Hello, world!\"); }",
    "const token = await getToken();",
    "password: String,",
    "let password = env::var(\"DB_PASSWORD\")?;",
    "if (!user.password) throw new Error('password is required');",
    "export function login(username: string, password: string): Promise<User>",
    "The password must be at least 8 characters long.",
    "password is incorrect, please try again",
    "Forgot your password? Click here to reset it.",
    "token: Literal[\"a\", \"b\"]",
    "self.token = token",
    "secret: ${{ secrets.GITHUB_TOKEN }}",
    "api_key = os.environ[\"OPENAI_API_KEY\"]",
    "apiKey: process.env.API_KEY,",
    "Set ANTHROPIC_API_KEY=<your key> before running.",
    "cargo build --release && cargo test --workspace",
    "git checkout -b feature/login && git push -u origin feature/login",
    "npm install react@18.2.0 lodash@4.17.21",
    "The function returns None when the key is missing.",
    "std::collections::HashMap::new()",
    "use std::net::IpAddr;",
    "for (let i = 0; i < 1024; i++) { sum += arr[i]; }",
    "SELECT id, name, email FROM users WHERE created_at > '2024-01-01';",
    "CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(255), phone VARCHAR(20));",
    "{\"type\": \"object\", \"properties\": {\"name\": {\"type\": \"string\"}}}",
    "{\"name\": \"react-dom\", \"version\": \"18.2.0\"}",
    "name: Build and test",
    "- name: Install dependencies\n  run: npm ci",
    "ERROR 2024-05-06 12:22:01 connection refused after 3000 ms",
    "Traceback (most recent call last):\n  File \"app.py\", line 42, in <module>\n    main()",
    "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 1024",
    "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
    "sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "UUID 550e8400-e29b-41d4-a716-446655440000 is the request id.",
    "Section 5.14.2.1 describes the maintainer scripts.",
    "Python 3.12.4 is faster than 3.11.9 on this benchmark.",
    "The array is [0.1234, 0.5678, 0.9012, 0.3456].",
    "https://doc.rust-lang.org/std/net/enum.IpAddr.html",
    "See https://example.com/docs?page=2&sort=asc for details.",
    "Chapter 3: The Road Ahead",
    "The street was empty and the house was dark.",
    "Turn left at the next street and walk for 5 minutes.",
    "Block 5 of the exam covers thermodynamics.",
    "I paid 45000 for the laptop and 1200 for the mouse.",
    "Revenue: 1,234,567.89 USD (up 4.5% from 1,181,404.67)",
    "The population of India is about 1428627663.",
    "0x7ffee4bff6c8 is the stack address.",
    "The max value of a 32-bit unsigned integer is 4294967295.",
    "let mask = 2147483648;",
    "Matrix A is 1024 x 768 and matrix B is 768 x 512.",
    "ISBN 978-0-306-40615-7 is out of print.",
    "Make a grocery list: atta, dal, paneer, tomatoes and dhania.",
    "Is it better to use Redis or Postgres for a job queue?",
    "Kubernetes pods keep restarting with exit code 137.",
    "Write unit tests for the date parser, including leap years like 2024-02-29.",
    "The meeting is on 23/04/2026 at 10:30.",
    "Release date: 2026-03-01",
    "The sky is blue because of Rayleigh scattering.",
    "Describe the French Revolution in five sentences.",
    "What does the Bayes theorem say?",
    "Newton's laws of motion are taught in class 9.",
    "The San Francisco office opens in March.",
    "New York and Los Angeles are in different time zones.",
    "Please review the pull request and leave comments.",
    "Thanks for the quick turnaround on this!",
    "Can you make this paragraph shorter and more formal?",
    "The customer wants a refund because the product arrived damaged.",
    "kal meeting kitne baje hai aur kaun kaun aa raha hai",
    "bhai laptop ka battery backup kaisa hai",
    "mujhe ek accha sa caption likh do instagram ke liye",
    "GST registration kaise karte hain step by step batao",
    "भारत की राजधानी क्या है?",
    "मुझे कल की मीटिंग के लिए एक ईमेल लिखना है",
    "¿Cuál es la capital de Francia?",
    "Wie spät ist es in Berlin?",
    "Quelle est la différence entre un avocat et un notaire ?",
    "今日の天気はどうですか",
    "请帮我写一份工作总结",
    "Use the Pythagorean theorem to find the hypotenuse.",
    "Convert 5 miles to kilometres.",
    "The API returns a 429 status code when rate limited.",
    "Docker image size went from 1.2 GB to 240 MB.",
    "color: #1a2b3c; background: #ffffff;",
    "@media (max-width: 768px) { .nav { display: none; } }",
    "x = np.random.randn(1000, 20)",
    "assert_eq!(result, 42);",
    "TODO: handle the empty case",
    "The default port is 5432 for Postgres and 3306 for MySQL.",
    "Set the timeout to 30000 milliseconds.",
    "Listen on 0.0.0.0:8080 and proxy to the backend.",
];
