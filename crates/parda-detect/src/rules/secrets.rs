//! API keys, tokens, passwords and private keys.

use super::net::placeholder;
use super::{Packs, Scan, has_context};
use crate::names::lexicon::{self, Folded};
use parda_core::{EntityKind as K, validators::shannon_entropy};

/// Distinctive key prefixes: `(prefix, shortest body, characters of the body)`.
/// The body starts right after the prefix.
pub(super) const PREFIXES: &[(&str, usize, Body)] = {
    use Body::{Alnum, Hex, Jwt, Pem, Upper, Word};
    &[
        // AI providers
        ("sk-", 20, Word),
        ("sess-", 32, Alnum),
        ("gsk_", 20, Alnum),
        ("xai-", 20, Alnum),
        ("pplx-", 20, Alnum),
        ("hf_", 20, Alnum),
        ("r8_", 20, Alnum),
        ("nvapi-", 20, Word),
        ("AIza", 35, Word),
        ("fw_", 20, Alnum),
        ("tgp_v1_", 20, Word),
        ("csk-", 20, Alnum),
        ("lsv2_pt_", 20, Word),
        ("tvly-", 16, Word),
        // Clouds and code hosts
        ("AKIA", 16, Upper),
        ("ASIA", 16, Upper),
        ("ABIA", 16, Upper),
        ("ACCA", 16, Upper),
        ("ghp_", 20, Alnum),
        ("gho_", 20, Alnum),
        ("ghu_", 20, Alnum),
        ("ghs_", 20, Alnum),
        ("ghr_", 20, Alnum),
        ("github_pat_", 20, Word),
        ("glpat-", 16, Word),
        ("glptt-", 16, Word),
        ("gldt-", 16, Word),
        ("glrt-", 16, Word),
        ("ATATT3", 20, Word),
        ("ATBB", 24, Alnum),
        ("ya29.", 20, Word),
        ("GOCSPX-", 20, Word),
        ("dop_v1_", 32, Hex),
        ("doo_v1_", 32, Hex),
        ("dor_v1_", 32, Hex),
        ("dapi", 32, Hex),
        ("hvs.", 20, Word),
        ("hvb.", 20, Word),
        ("dp.pt.", 20, Alnum),
        ("dp.st.", 20, Word),
        ("pscale_tkn_", 20, Word),
        ("pscale_pw_", 20, Word),
        ("sbp_", 20, Alnum),
        ("sb_secret_", 16, Word),
        ("vcp_", 20, Alnum),
        ("vercel_blob_rw_", 16, Word),
        ("nfp_", 20, Alnum),
        ("fly_at", 20, Word),
        ("FlyV1", 20, Word),
        ("rnd_", 20, Alnum),
        ("npm_", 20, Alnum),
        ("pypi-", 30, Word),
        ("rubygems_", 32, Hex),
        ("dckr_pat_", 16, Word),
        ("NRAK-", 20, Alnum),
        ("glsa_", 20, Word),
        ("sntrys_", 20, Word),
        ("sntryu_", 20, Word),
        ("phc_", 20, Word),
        ("phx_", 20, Word),
        ("dt0c01.", 20, Word),
        // Payments and commerce
        ("sk_live_", 10, Alnum),
        ("sk_test_", 10, Alnum),
        ("rk_live_", 10, Alnum),
        ("rk_test_", 10, Alnum),
        ("pk_live_", 10, Alnum),
        ("whsec_", 16, Word),
        ("rzp_live_", 10, Alnum),
        ("rzp_test_", 10, Alnum),
        ("sq0atp-", 20, Word),
        ("sq0csp-", 20, Word),
        ("EAAA", 50, Word),
        ("shpat_", 20, Alnum),
        ("shpca_", 20, Alnum),
        ("shppa_", 20, Alnum),
        ("shpss_", 20, Alnum),
        ("access_token$production$", 16, Word),
        // Messaging and SaaS
        ("xoxb-", 20, Word),
        ("xoxa-", 20, Word),
        ("xoxp-", 20, Word),
        ("xoxr-", 20, Word),
        ("xoxs-", 20, Word),
        ("xoxe-", 20, Word),
        ("xoxe.", 20, Word),
        ("xapp-", 20, Word),
        ("SG.", 40, Word),
        ("key-", 32, Hex),
        ("lin_api_", 20, Alnum),
        ("lin_oauth_", 20, Alnum),
        ("secret_", 32, Alnum),
        ("ntn_", 20, Alnum),
        ("figd_", 20, Word),
        ("figo_", 20, Word),
        ("PMAK-", 24, Word),
        ("EAAC", 60, Alnum),
        ("cio_", 20, Alnum),
        ("re_", 24, Word),
        ("ddp_", 20, Alnum),
        ("AGE-SECRET-KEY-1", 30, Upper),
        ("eyJ", 0, Jwt),
        ("-----BEGIN ", 0, Pem),
        ("PuTTY-User-Key-File-", 0, Pem),
    ]
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Body {
    /// Letters and digits.
    Alnum,
    /// Letters, digits, `_`, `-`, `.`.
    Word,
    Upper,
    Hex,
    Jwt,
    Pem,
}

/// Words that name a credential: `password: …`. The flag marks the family
/// whose value may be an ordinary word ("password: sunshine").
pub(super) const CREDENTIALS: &[(&str, bool)] = &[
    ("password", true),
    ("passwords", true),
    ("passwd", true),
    ("passphrase", true),
    ("passcode", true),
    ("pwd", true),
    ("pass", true),
    ("pswd", true),
    ("passwort", true),
    ("kennwort", true),
    ("contraseña", true),
    ("contrasena", true),
    ("senha", true),
    ("mot de passe", true),
    ("पासवर्ड", true),
    ("wachtwoord", true),
    ("пароль", true),
    ("密码", true),
    ("パスワード", true),
    ("비밀번호", true),
    ("secret", false),
    ("token", false),
    ("session id", false),
    ("session_id", false),
    ("sessionid", false),
    ("session token", false),
    ("session_token", false),
    ("jwt", false),
    ("apikey", false),
    ("api key", false),
    ("api_key", false),
    ("api-key", false),
    ("access key", false),
    ("access_key", false),
    ("accesskey", false),
    ("access-key", false),
    ("access_key_id", false),
    ("secret key", false),
    ("secret_key", false),
    ("secretkey", false),
    ("secret-key", false),
    ("private key", false),
    ("private_key", false),
    ("privatekey", false),
    ("private-key", false),
    ("encryption key", false),
    ("encryption_key", false),
    ("signing_key", false),
    ("signing key", false),
    ("license key", false),
    ("license_key", false),
    ("client_secret", false),
    ("clientsecret", false),
    ("auth_token", false),
    ("authtoken", false),
    ("access_token", false),
    ("accesstoken", false),
    ("refresh_token", false),
    ("bearer_token", false),
    ("session_token", false),
    ("credential", false),
    ("credentials", false),
    ("authorization", false),
    ("accountkey", false),
    ("sharedaccesskey", false),
    ("connection_string", false),
    ("app_secret", false),
    ("webhook_secret", false),
    ("jwt_secret", false),
];

/// Types, literals and words that follow `password:` in code and prose.
fn not_a_value(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase()
            .trim_end_matches(['.', ',', ')', '?']),
        "" | "string"
            | "str"
            | "varchar"
            | "char"
            | "text"
            | "bytes"
            | "int"
            | "integer"
            | "bool"
            | "boolean"
            | "number"
            | "any"
            | "object"
            | "option"
            | "optional"
            | "required"
            | "none"
            | "null"
            | "nil"
            | "undefined"
            | "true"
            | "false"
            | "empty"
            | "field"
            | "input"
            | "hash"
            | "hashed"
            | "encrypted"
            | "is"
            | "are"
            | "was"
            | "the"
            | "a"
            | "an"
            | "my"
            | "your"
            | "his"
            | "her"
            | "our"
            | "their"
            | "this"
            | "that"
            | "it"
            | "not"
            | "no"
            | "yes"
            | "invalid"
            | "incorrect"
            | "wrong"
            | "correct"
            | "missing"
            | "expired"
            | "weak"
            | "strong"
            | "same"
            | "different"
            | "too"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "from"
            | "of"
            | "with"
            | "and"
            | "or"
            | "must"
            | "should"
            | "will"
            | "can"
            | "may"
            | "reset"
            | "change"
            | "changed"
            | "protected"
            | "safe"
            | "secure"
            | "stored"
            | "sent"
            | "please"
            | "enter"
            | "default"
            | "self"
            | "os"
            | "env"
            | "process"
            | "config"
            | "settings"
            | "request"
            | "req"
            | "user"
            | "form"
            | "data"
            | "args"
            | "params"
            | "new"
            | "old"
            | "confirm"
            | "value"
            | "values"
            | "key"
            | "keys"
            | "password"
            | "secret"
            | "token"
            | "tokens"
            | "name"
            | "id"
            | "type"
            | "length"
            | "len"
            | "policy"
            | "manager"
            | "based"
            | "hai"
            | "kya"
            | "bhul"
            | "bhool"
            | "again"
            | "here"
            | "there"
            | "what"
            | "how"
            | "when"
            | "where"
            | "why"
            | "if"
            | "let"
            | "const"
            | "var"
            | "function"
            | "return"
            | "await"
            | "get"
            | "set"
            | "getenv"
            | "bearer"
            | "basic"
            | "digest"
            | "available"
            | "needed"
            | "found"
            | "working"
            | "accepted"
            | "rejected"
            | "being"
            | "also"
            | "only"
            | "still"
            | "already"
            | "now"
            | "then"
            | "very"
            | "so"
            | "just"
            | "going"
            | "used"
            | "using"
            | "known"
            | "literal"
            | "group"
            | "kind"
    )
}

/// `u32`, `__u64`, `int32_t`, `float64`: a machine type.
fn type_name(v: &str) -> bool {
    let v = v.trim_matches('_').trim_end_matches("_t");
    let head = v.trim_end_matches(|c: char| c.is_ascii_digit());
    head.len() < v.len()
        && matches!(
            head,
            "u" | "i" | "f" | "int" | "uint" | "float" | "utf" | "UInt" | "Int" | "Float"
        )
}

impl Scan<'_> {
    /// A key prefix (`PREFIXES[which]`) stands at `at`.
    pub(super) fn prefixed(&mut self, which: usize, at: usize) {
        let (prefix, min, body) = PREFIXES[which];
        // The automaton ignores case; prefixes do not.
        if !self.text[at..].starts_with(prefix) || !self.free_before(at) {
            return;
        }
        let from = at + prefix.len();
        let rest = &self.bytes[from..];
        let end = match body {
            Body::Pem => {
                self.pem(at);
                return;
            }
            Body::Jwt => {
                let part = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
                let mut i = 0;
                let mut dots = 0;
                loop {
                    let n = rest[i..].iter().take_while(|c| part(c)).count();
                    i += n;
                    if n > 0
                        && dots < 4
                        && rest.get(i) == Some(&b'.')
                        && rest.get(i + 1).is_some_and(part)
                    {
                        i += 1;
                        dots += 1;
                    } else {
                        break;
                    }
                }
                if dots < 2 {
                    return;
                }
                from + i
            }
            _ => {
                let ok = |c: u8| match body {
                    Body::Upper => c.is_ascii_uppercase() || c.is_ascii_digit(),
                    Body::Hex => c.is_ascii_hexdigit(),
                    Body::Alnum => c.is_ascii_alphanumeric() || c == b'_',
                    _ => c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'),
                };
                let mut n = rest.iter().take_while(|&&c| ok(c)).count();
                while n > 0 && matches!(rest[n - 1], b'.' | b'-') {
                    n -= 1;
                }
                if n < min {
                    return;
                }
                let value = self.str(from, from + n);
                // `sk-learn-contrib-something-long`: words, not a key.
                if matches!(body, Body::Word | Body::Alnum)
                    && !value.bytes().any(|c| c.is_ascii_digit())
                    && (value.contains(['-', '_']) || prefix.len() < 4)
                    && !value.bytes().any(|c| c.is_ascii_uppercase())
                {
                    return;
                }
                from + n
            }
        };
        let s = self.boost(
            at,
            0.8,
            &["key", "api_key", "token", "secret", "jwt", "bearer"],
        );
        self.push(at, end, K::Secret, s, false);
    }

    /// `-----BEGIN … PRIVATE KEY-----` up to its end line (or what there is).
    fn pem(&mut self, at: usize) {
        let head = &self.text[at..];
        if head.starts_with("PuTTY") {
            let end = head.find("Private-MAC:").map_or(head.len(), |i| {
                i + head[i..].find('\n').unwrap_or(head.len() - i)
            });
            self.push(at, at + head[..end].trim_end().len(), K::Secret, 0.9, false);
            return;
        }
        let line = head.lines().next().unwrap_or("");
        let Some(close) = line["-----BEGIN ".len()..].find("-----") else {
            return;
        };
        let label = &line["-----BEGIN ".len()..]["".len()..close];
        if !label.contains("PRIVATE KEY") {
            return;
        }
        let head_len = "-----BEGIN ".len() + close + 5;
        let foot = format!("-----END {label}-----");
        let end = match head.find(&foot) {
            Some(i) => i + foot.len(),
            None => {
                // Cut off: the header and the base64 that follows.
                let body = &head[head_len..];
                let n = body
                    .find(|c: char| {
                        !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '\n' | '\r'))
                    })
                    .unwrap_or(body.len());
                head_len + body[..n].trim_end().len()
            }
        };
        let span = &self.text[at..at + end];
        // The span ends in dashes or base64; either way it is whole.
        let _ = span;
        self.push(at, at + end, K::Secret, 0.9, false);
    }

    /// `password: …`, `API_KEY=…`, "the wifi password is …": `end` is the end
    /// of the keyword at `at`.
    pub(super) fn credential(&mut self, at: usize, end: usize, plain_word: bool) {
        let b = self.bytes;
        let mut i = end;
        // `PASSWORD_HASH=`, `token_count:`: about something else.
        if self.byte(i) == b'_' || self.byte(i) == b'-' && self.byte(i + 1).is_ascii_alphabetic() {
            return;
        }
        // A closing quote of a JSON key, markdown emphasis.
        while matches!(self.byte(i), b'"' | b'\'' | b'\\' | b'*' | b'`' | b')') && i < end + 3 {
            i += 1;
        }
        // "password number hai …", "Password No. …"
        for w in [
            " number", " no.", " No.", " no", " No", " Number", " code", " id",
        ] {
            if self.text[i..].starts_with(w)
                && !self.text[i + w.len()..].starts_with(char::is_alphabetic)
            {
                i += w.len();
                break;
            }
        }
        let spaces = |mut i: usize| {
            while matches!(self.byte(i), b' ' | b'\t') {
                i += 1;
            }
            i
        };
        // "the password of Ravi Kumar is …", "password for the wifi is …"
        for w in [" of ", " for ", " to ", " at ", " in ", " on "] {
            if self.text[i..].starts_with(w)
                && let Some(n) = self.text[i..]
                    .get(..48.min(self.text.len() - i))
                    .unwrap_or("")
                    .find(" is ")
                && !self.text[i..i + n].contains(['.', ',', '\n'])
            {
                i += n;
                break;
            }
        }
        i = spaces(i);
        let mut strong = true;
        // What stands between the word and its value.
        let rest = &self.text[i..];
        let sep = if rest.starts_with("::") {
            return;
        } else if rest.starts_with(":=")
            || rest.starts_with("=>")
            || rest.starts_with("->")
            || rest.starts_with(":-")
        {
            2
        } else if rest.starts_with("==") || rest.starts_with("!=") {
            return;
        } else if rest.starts_with([':', '=', '>', '|']) {
            1
        } else if rest.starts_with('：') {
            '：'.len_utf8()
        } else {
            strong = false;
            if rest.starts_with('(') && self.byte(i.wrapping_sub(1)) == b' ' {
                i += 1;
            }
            // "my password, P@ss0059, was rejected"
            if rest.starts_with(", ") {
                i += 2;
            }
            let rest = &self.text[i..];
            // "passwords such as X", "your password should be X"
            for w in [
                "such as ",
                "like ",
                "should be ",
                "will be ",
                "is set to ",
                "set to ",
                "e.g. ",
                "e.g., ",
                "for example ",
                "is now ",
            ] {
                if rest.starts_with(w) {
                    i += w.len() - 1;
                    break;
                }
            }
            let rest = &self.text[i..];
            // "password is X", "passcode hai X", "password - X", "password X"
            match rest.split_whitespace().next() {
                Some(w @ ("is" | "was" | "hai" | "ist" | "es" | "है" | "-" | "–" | "to")) => {
                    w.len()
                }
                _ => 0,
            }
        };
        i = spaces(i + sep);
        // A form: the label on one line, the value alone on the next.
        if !strong && self.byte(i) == b'\n' {
            let line = self.text[i + 1..].lines().next().unwrap_or("").trim();
            let first = line.split_whitespace().next().unwrap_or("");
            // More text on that line: only a word no sentence starts with.
            let odd = first.len() >= 8
                && first.bytes().any(|c| c.is_ascii_digit())
                && first.bytes().any(|c| c.is_ascii_alphabetic());
            if first.is_empty() || first.len() < line.len() && !odd {
                return;
            }
            i = spaces(i + 1);
        }
        if self.text[i..].starts_with("**") {
            // `**Password:** …`
            i = spaces(i + 2);
        }
        if strong && matches!(self.byte(i), b'\n' | b'\r') {
            // `password:\n  hunter2` in YAML or a form is rare; a key of a
            // nested object is common.
            return;
        }
        let mut quote = 0;
        while matches!(self.byte(i), b'"' | b'\'' | b'\\' | b'`') && i < b.len() {
            if b[i] != b'\\' {
                quote = b[i];
            }
            i += 1;
            if self.byte(i - 1) == quote && self.byte(i) == quote {
                return; // an empty string
            }
        }
        if quote == 0 && matches!(self.byte(i), b'*') && self.byte(i + 1) == b'*' {
            i += 2;
        }
        // `Bearer …` / `Basic …`
        for scheme in ["Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "] {
            if self.text[i..].starts_with(scheme) {
                self.bearer(i + scheme.len());
                return;
            }
        }
        // "Forgot Password: Use the link", "Pass | Brakes |": a word in its
        // everyday sense.
        if quote == 0 {
            let rest = &self.text[i..];
            let w = &rest[..rest
                .find(|c: char| !c.is_ascii_alphabetic())
                .unwrap_or(rest.len())];
            let tail = &rest[w.len()..];
            let prose = tail
                .strip_prefix(' ')
                .is_some_and(|t| t.starts_with(|c: char| c.is_ascii_lowercase()));
            let cell = self.str(end, i).contains('|');
            if w.starts_with(|c: char| c.is_ascii_uppercase())
                && (prose || cell && tail.trim_start().starts_with('|'))
                && w.bytes().skip(1).all(|c| c.is_ascii_lowercase())
                && crate::names::lexicon::lookup(w.to_ascii_lowercase().as_bytes())
                    & crate::names::lexicon::WORD
                    != 0
            {
                return;
            }
        }
        let stop = |c: char| {
            if quote != 0 {
                c == quote as char || c == '\n' || c == '\\'
            } else {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | ',' | ';' | '`' | '<' | '>' | '&' | '|' | ')'
                    )
            }
        };
        let tail = &self.text[i..];
        let mut len = tail.find(stop).unwrap_or(tail.len());
        if quote == 0 {
            len = tail[..len]
                .trim_end_matches(['.', ')', ']', '}', '!', '?', ':', '*'])
                .len()
                .max(
                    tail[..len]
                        .trim_end_matches(['.', ')', ']', '}', ',', ':', '*'])
                        .len(),
                );
        }
        if len == 0 || len > 512 {
            return;
        }
        let value = &tail[..len];
        if placeholder(value) || not_a_value(value) || value.chars().count() < 3 {
            return;
        }
        // Code that computes the value: `get_token()`, `os.environ[…]`.
        if quote == 0
            && (value.contains(['(', '[', '{'])
                && value.contains(|c: char| c.is_ascii_alphabetic())
                && !value.contains(['@', '#', '!', '$'])
                || value.starts_with(['(', '[', '{', '@', ':', '/'])
                    && !value.bytes().any(|c| c.is_ascii_digit())
                || value.contains("::")
                || tail[len..].starts_with(['(', '<']) && !tail[len..].starts_with("</"))
        {
            return;
        }
        if quote == 0 && (type_name(value) || value.starts_with('*')) {
            return;
        }
        let digit = value.bytes().any(|c| c.is_ascii_digit());
        let symbol = value
            .chars()
            .any(|c| !c.is_alphanumeric() && !matches!(c, '.' | '_' | '-' | '\''));
        let upper = value.chars().skip(1).any(char::is_uppercase);
        let lower = value.chars().any(char::is_lowercase);
        let dotted_path = quote == 0 && value.contains('.') && !digit && !symbol;
        let known_word = {
            let f = Folded::new(value);
            lexicon::lookup(f.bytes()) & (lexicon::WORD | lexicon::OTHER) != 0
        };
        let ok = if plain_word {
            if strong {
                // `password: sunshine` counts; `password: PasswordField` and
                // `password = user.password` are code.
                !dotted_path
                    && (digit || symbol || quote != 0 || !(upper && lower) && !value.contains('_'))
            } else {
                // "password is hunter2", never "password is easy".
                (digit || symbol || quote != 0) && value.chars().count() >= 4
                    || upper && lower && !known_word && value.chars().count() >= 6
            }
        } else {
            let long = value.len() >= 6;
            let mixed =
                digit && (value.bytes().any(|c| c.is_ascii_alphabetic()) || value.len() >= 8);
            if strong {
                long && !dotted_path
                    && (mixed
                        || symbol && quote != 0
                        || quote != 0
                            && !known_word
                            && value.len() >= 8
                            && !value.contains(' ')
                            && !value.contains(['_', '.', '-', '/']))
            } else {
                value.len() >= 12 && mixed && shannon_entropy(value) >= 3.0
            }
        };
        // Sentences in quotes are messages about the password.
        if !ok || quote != 0 && value.contains(' ') && !digit && !symbol {
            return;
        }
        // The value of the next key on a line of JSON is not this one's.
        let score = if strong { 0.85 } else { 0.75 };
        let _ = at;
        self.push_value(i, i + len, score);
    }

    /// Like `push`, for values whose neighbours are symbols they may touch.
    fn push_value(&mut self, start: usize, end: usize, score: f32) {
        self.push(start, end, K::Secret, score, false);
    }

    /// `mysql -pSecret`, `sshpass -p secret`, `curl -u user:secret`: `at` is
    /// where ` -p` or ` -u ` stands.
    pub(super) fn command_flag(&mut self, at: usize, user: bool) {
        let head = &self.text[..at];
        let line = head
            .rfind(['\n', ';', '|', '&'])
            .map_or(head, |i| &head[i + 1..]);
        let tool = |names: &[&str]| {
            line.split_whitespace()
                .any(|w| names.contains(&w.rsplit('/').next().unwrap_or(w)))
        };
        let mut i = at + 3;
        let spaced = self.byte(i) == b' ';
        if spaced {
            i += 1;
        }
        let quote = self.byte(i);
        let quoted = matches!(quote, b'"' | b'\'');
        if quoted {
            i += 1;
        }
        let rest = &self.text[i..];
        let n = rest
            .find(|c: char| {
                if quoted {
                    c == quote as char
                } else {
                    c.is_whitespace() || matches!(c, '"' | '\'')
                }
            })
            .unwrap_or(rest.len());
        let word = &rest[..n];
        let (from, value) = if user {
            if !tool(&["curl", "http", "https", "wget"]) {
                return;
            }
            match word.split_once(':') {
                Some((u, p)) => (i + u.len() + 1, p),
                None => return,
            }
        } else if !spaced
            && tool(&[
                "mysql",
                "mysqldump",
                "mysqladmin",
                "mariadb",
                "mongo",
                "mongosh",
            ])
            || tool(&["sshpass"])
        {
            (i, word)
        } else {
            return;
        };
        if value.len() >= 3 && !placeholder(value) {
            self.push(from, from + value.len(), K::Secret, 0.9, false);
        }
    }

    /// `Authorization: Bearer …`, with `at` where the credential starts.
    pub(super) fn bearer(&mut self, at: usize) {
        let tail = &self.bytes[at..];
        let n = tail
            .iter()
            .take_while(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
            })
            .count();
        let value = self.str(at, at + n).trim_end_matches('.');
        if value.len() >= 12
            && (value.bytes().any(|c| c.is_ascii_digit()) || shannon_entropy(value) > 3.8)
            && !placeholder(value)
        {
            self.push(at, at + value.len(), K::Secret, 0.9, false);
        }
    }

    /// A long random-looking token with a word such as "key" before it. The
    /// run `start..end` of letters and digits is part of it.
    pub(super) fn random_token(&mut self, start: usize, end: usize) {
        if !self.packs.has(Packs::SECRETS) {
            return;
        }
        let b = self.bytes;
        let part =
            |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'/' | b'=' | b'-');
        // Only the first run of a token looks at the whole of it.
        if start > 0 && part(b[start - 1]) {
            let mut i = start;
            let mut letters = false;
            while i > 0 && part(b[i - 1]) {
                i -= 1;
                letters |= b[i].is_ascii_digit();
            }
            if letters {
                return;
            }
        }
        let mut s = start;
        while s > 0 && part(b[s - 1]) && start - s < 512 {
            s -= 1;
        }
        // `key=VALUE`: the name is not part of the token.
        if let Some(i) = self.str(s, start).rfind('=') {
            s += i + 1;
        }
        let mut e = end;
        while e < b.len() && part(b[e]) && e - s < 4096 {
            e += 1;
        }
        let token = self.str(s, e);
        let hex = token.len() >= 32 && token.bytes().all(|c| c.is_ascii_hexdigit());
        if token.len() < 24 || !hex && shannon_entropy(token) < 4.0 {
            return;
        }
        // Paths and kebab-case names are not random.
        if token.matches('/').count() > 2
            && !token.contains(['+', '='])
            && !token.bytes().any(|c| c.is_ascii_uppercase())
            || token
                .split(['-', '_', '/'])
                .filter(|w| w.len() > 2 && w.bytes().all(|c| c.is_ascii_lowercase()))
                .count()
                >= 3
        {
            return;
        }
        if has_context(
            self.text,
            s,
            40,
            &[
                "key",
                "credential",
                "credentials",
                "auth",
                "authorization",
                "password",
                "secret",
                "token",
                "api_key",
                "apikey",
            ],
        ) {
            self.push(s, e, K::Secret, 0.8, true);
        }
    }

    /// "recovery phrase: abandon ability able …": 12 to 24 lower-case words.
    pub(super) fn seed_phrase(&mut self, end: usize) {
        let from = self.skip_filler(end, false);
        let tail = &self.text[from..];
        let (mut n, mut e) = (0, 0);
        for w in tail.split_inclusive(char::is_whitespace).take(24) {
            let word = w.trim_end();
            if !(3..=8).contains(&word.len()) || !word.bytes().all(|c| c.is_ascii_lowercase()) {
                break;
            }
            n += 1;
            e = word.as_ptr() as usize - tail.as_ptr() as usize + word.len();
        }
        if n >= 12 {
            self.push(from, from + e, K::Secret, 0.9, true);
        }
    }
}
