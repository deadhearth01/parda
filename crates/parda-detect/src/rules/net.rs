//! IPv6 and MAC addresses, URLs that carry personal data or credentials.

use super::{Packs, Scan, has_context};
use memchr::{memchr_iter, memmem};
use parda_core::EntityKind as K;

/// Query parameters whose value is personal or a credential.
fn sensitive_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    let k = k.trim_start_matches("x-amz-").trim_start_matches("x-goog-");
    let k: String = k
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .collect();
    matches!(
        k.as_str(),
        "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "authtoken"
            | "apikey"
            | "key"
            | "secret"
            | "clientsecret"
            | "password"
            | "passwd"
            | "pwd"
            | "pass"
            | "auth"
            | "authorization"
            | "signature"
            | "sig"
            | "credential"
            | "securitytoken"
            | "session"
            | "sessionid"
            | "sid"
            | "jwt"
            | "sas"
            | "email"
            | "mail"
            | "phone"
            | "mobile"
            | "tel"
            | "name"
            | "firstname"
            | "lastname"
            | "fullname"
            | "user"
            | "username"
            | "address"
            | "ssn"
            | "dob"
            | "birthdate"
            | "aadhaar"
            | "aadhar"
            | "pan"
            | "otp"
            | "pin"
            | "awsaccesskeyid"
            | "accesskey"
            | "resettoken"
            | "invitetoken"
            | "magiclink"
            | "account"
            | "accountnumber"
            | "card"
    )
}

impl Scan<'_> {
    pub(super) fn urls(&mut self) {
        let bytes = self.bytes;
        let finder = memmem::Finder::new(b"://");
        let mut from = 0;
        while let Some(at) = finder.find(&bytes[from..]).map(|i| from + i) {
            from = at + 3;
            let mut start = at;
            while start > 0
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[start - 1], b'+' | b'.' | b'-'))
            {
                start -= 1;
            }
            let scheme = self.str(start, at);
            if scheme.is_empty() || scheme.len() > 20 {
                continue;
            }
            let rest = &self.text[at + 3..];
            let mut end = at
                + 3
                + rest
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '|' | '\\')
                    })
                    .unwrap_or(rest.len());
            end = start
                + self
                    .str(start, end)
                    .trim_end_matches(['.', ',', ';', '!', '?', ')', ']', '}', '*'])
                    .len();
            if end <= at + 3 {
                continue;
            }
            from = end;
            let web = scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https");
            let body = self.str(at + 3, end);
            if web {
                if self.packs.has(Packs::GLOBAL) && sensitive_url(body) {
                    let s = self.boost(start, 0.7, &["url", "link"]);
                    self.push(start, end, K::Url, s, true);
                }
            } else if self.packs.has(Packs::SECRETS) {
                // `postgres://user:pass@host/db`: the credentials.
                let authority = body.split(['/', '?', '#']).next().unwrap_or("");
                if let Some(i) = authority.rfind('@')
                    && let Some(c) = authority[..i].find(':')
                    && i - c > 1
                    && !placeholder(&authority[c + 1..i])
                {
                    self.push(at + 3, at + 3 + i, K::Secret, 0.9, true);
                }
            }
        }
    }

    /// "version 1.2.3.4", on the same line.
    pub(super) fn version_before(&self, at: usize) -> bool {
        const WORDS: &[&str] = &["version", "ver", "v", "release"];
        has_context(self.text, at, 20, WORDS)
            && !has_context(self.text, at, 20, &["ip"])
            && self.text[..at]
                .rfind('\n')
                .is_none_or(|n| has_context(&self.text[n..], at - n, 20, WORDS))
    }

    /// `:` inside IPv6 and MAC addresses.
    pub(super) fn colons(&mut self) {
        if !self.packs.has(Packs::GLOBAL) {
            return;
        }
        let b = self.bytes;
        let hex = |i: usize| self.bytes.get(i).is_some_and(u8::is_ascii_hexdigit);
        let mut hits = Vec::new();
        let mut done = 0;
        for at in memchr_iter(b':', b) {
            if at < done {
                continue;
            }
            // Most colons are punctuation: a hex digit or a colon must follow.
            if !(hex(at + 1) || self.byte(at + 1) == b':') {
                continue;
            }
            let part = |c: u8| c.is_ascii_hexdigit() || c == b':' || c == b'.';
            let mut s = at;
            while s > 0 && part(b[s - 1]) {
                s -= 1;
            }
            let mut e = at + 1;
            while e < b.len() && part(b[e]) {
                e += 1;
            }
            done = e;
            while e > s && b[e - 1] == b'.' {
                e -= 1;
            }
            hits.push((s, e));
        }
        for (s, e) in hits {
            let t = self.str(s, e);
            if t.len() == 17
                && t.bytes().enumerate().all(|(i, c)| {
                    if i % 3 == 2 {
                        c == b':'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
            {
                if !matches!(
                    t,
                    "00:00:00:00:00:00" | "ff:ff:ff:ff:ff:ff" | "FF:FF:FF:FF:FF:FF"
                ) {
                    let score = self.boost(s, 0.8, &["mac"]);
                    self.push(s, e, K::MacAddress, score, false);
                }
                continue;
            }
            // `::` and `a::b` are paths in code; an address has a digit or
            // several groups.
            let groups = t.split(':').filter(|g| !g.is_empty()).count();
            if t.bytes().filter(|&c| c == b':').count() < 2
                || !(t.bytes().any(|c| c.is_ascii_digit()) || groups >= 3)
                || t.parse::<std::net::Ipv6Addr>().is_err()
                || self.version_before(s)
            {
                continue;
            }
            let score = self.boost(s, 0.8, &["ip", "host", "address"]);
            self.push(s, e, K::IpAddress, score, true);
        }
    }
}

/// `<password>`, `$PASS`, `***`, `password`: not a real credential.
pub(super) fn placeholder(s: &str) -> bool {
    s.is_empty()
        || s.starts_with(['<', '$', '{', '%', '['])
        || s.contains("${")
        || s.bytes()
            .all(|b| matches!(b, b'*' | b'x' | b'X' | b'.' | b'-' | b'_' | b'?' | b'#'))
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "password"
                | "pass"
                | "pwd"
                | "passwd"
                | "secret"
                | "token"
                | "yourpassword"
                | "your_password"
                | "your-password"
                | "changeme"
                | "mypassword"
                | "my_password"
                | "redacted"
                | "hidden"
                | "example"
        )
}

fn sensitive_url(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(i) = authority.rfind('@')
        && i > 0
    {
        return true;
    }
    // `hooks.slack.com/services/…`, `discord.com/api/webhooks/…`: the path is
    // the secret.
    let host = authority.to_ascii_lowercase();
    let path = &rest[authority.len()..];
    if host == "hooks.slack.com" && path.len() > 20
        || (host.ends_with("discord.com") || host.ends_with("discordapp.com"))
            && path.starts_with("/api/webhooks/")
        || host.ends_with("webhook.office.com")
        || host == "api.telegram.org" && path.starts_with("/bot")
    {
        return true;
    }
    let params = |s: &str| {
        s.split(['&', ';']).any(|pair| {
            pair.split_once('=')
                .is_some_and(|(k, v)| !v.is_empty() && sensitive_key(k))
        })
    };
    let (before, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    before.split_once('?').is_some_and(|(_, q)| params(q)) || params(fragment)
}
