//! E-mail addresses and UPI ids, written plainly or disguised
//! (`ravi [at] gmail [dot] com`).

use std::sync::LazyLock;

use super::{Packs, Scan};
use memchr::memchr_iter;
use parda_core::EntityKind as K;
use regex::Regex;

fn local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~.-".contains(&b)
}

static DISGUISED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?ix-u)
        [a-z0-9][a-z0-9._+-]{0,63} (?: \s+ (?:dot|\(dot\)|\[dot\]) \s+ [a-z0-9_-]{1,40} ){0,3}
        (?: \s* [\[({<] \s* (?:at|@) \s* [\])}>] \s*
            [a-z0-9-]{2,40} (?: \s* (?: \. | [\[({<]\s*(?:dot|\.)\s*[\])}>] | \s dot \s ) \s* [a-z0-9-]{2,24} ){1,3}
          | \s+ at \s+
            (?: [a-z0-9-]{2,40} (?: \s+ dot \s+ [a-z]{2,24} ){1,3}
              | (?: gmail | yahoo | outlook | hotmail | icloud | proton | protonmail | rediffmail | live )
                \s* \. \s* (?: com | in | co\.in | co\.uk | me ) ) )
        ",
    )
    .expect("built-in rule regex")
});

/// Providers whose domains hold mailboxes and little else.
const MAILBOXES: &[&str] = &[
    "gmail",
    "googlemail",
    "yahoo",
    "ymail",
    "outlook",
    "hotmail",
    "live",
    "msn",
    "icloud",
    "proton",
    "protonmail",
    "rediffmail",
    "aol",
    "gmx",
    "zoho",
    "fastmail",
    "yandex",
    "qq",
];
const COMMON_TLDS: &[&str] = &[
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "io", "ai", "co", "in", "uk",
    "us", "ca", "au", "nz", "ie", "de", "fr", "es", "it", "nl", "be", "ch", "at", "se", "no", "dk",
    "fi", "pl", "pt", "cz", "eu", "ru", "ua", "tr", "ae", "sa", "il", "za", "ng", "ke", "eg", "pk",
    "bd", "lk", "np", "sg", "my", "id", "ph", "th", "vn", "hk", "tw", "cn", "jp", "kr", "br", "mx",
    "ar", "cl", "dev", "app", "tech", "online", "example",
];
const CODE_EXT: &[&str] = &[
    "ts", "js", "tsx", "jsx", "mjs", "py", "rs", "go", "java", "kt", "rb", "php", "cs", "c", "h",
    "cpp", "md", "json", "yaml", "yml", "toml", "sh", "html", "css", "txt", "vue", "swift",
];

impl Scan<'_> {
    pub(super) fn at_signs(&mut self) {
        let mut done = 0;
        for at in memchr_iter(b'@', self.bytes) {
            if at >= done {
                done = self.address_at(at);
            }
        }
    }

    /// The e-mail address or UPI id around the `@` at `at`.
    fn address_at(&mut self, at: usize) -> usize {
        let b = self.bytes;
        let mut start = at;
        while start > 0 && at - start < 128 && local(b[start - 1]) {
            start -= 1;
        }
        let mut end = at + 1;
        while end < b.len() && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'-' | b'.')) {
            end += 1;
        }
        // Labels are separated by single dots and do not end in a hyphen.
        let mut domain = self.str(at + 1, end);
        if let Some(i) = domain.find("..") {
            domain = &domain[..i];
        }
        let domain = domain.trim_end_matches(['.', '-']);
        end = at + 1 + domain.len();
        if (start == at || domain.is_empty())
            && let Some(e) = self.split_address(at)
        {
            return e;
        }
        if domain.is_empty() || domain.starts_with(['.', '-']) || start == at {
            return at + 1;
        }
        let dotted = domain.contains('.')
            && domain
                .split('.')
                .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
        if dotted {
            // `scheme://user:pass@host` is a credential, not an address.
            if start > 0 && b[start - 1] == b':' {
                let head = &self.text[..start];
                let word = head.rfind(char::is_whitespace).map_or(head, |i| &head[i..]);
                if word.contains("://") {
                    return end;
                }
            }
            // Unicode letters before the ASCII local part belong to it
            // ("josé.garcía@…").
            start = self.unicode_local(start);
            // Quotes, separators and query syntax around it do not.
            let s = self.str(start, at);
            let cut = s
                .rfind(['=', '&', '?', '/', '|', '`', '{', '}'])
                .map_or(0, |i| i + 1);
            let s = &s[cut..];
            let lead = s.len()
                - s.trim_start_matches(['\'', '.', '*', '#', '!', '%', '^', '~', '$', '+', '-'])
                    .len();
            start += cut + lead;
            if start < at && self.packs.has(Packs::GLOBAL) {
                // A version or image tag, not an address: `lodash@4.17.21`.
                let last = domain.rsplit('.').next().unwrap_or("");
                if last.bytes().all(|c| c.is_ascii_digit())
                    && !domain.bytes().all(|c| c.is_ascii_digit() || c == b'.')
                {
                    return end;
                }
                if last.bytes().all(|c| c.is_ascii_digit()) && domain.split('.').count() != 4 {
                    return end;
                }
                let score = self.boost(start, 0.8, &["email", "mail"]);
                self.push(start, end, K::Email, score, false);
            }
            return end;
        }
        // `name@bank`: two or more of [\w.-] before, letters after.
        if self.packs.has(Packs::INDIA)
            && domain.len() >= 2
            && domain.bytes().all(|c| c.is_ascii_alphabetic())
        {
            let mut s = at;
            while s > 0
                && (b[s - 1].is_ascii_alphanumeric() || matches!(b[s - 1], b'_' | b'.' | b'-'))
            {
                s -= 1;
            }
            let lead = self.str(s, at);
            s += lead.len() - lead.trim_start_matches(['.', '-']).len();
            // rustdoc and Java: `struct@Mutex`, `name@version`.
            let code = matches!(
                self.str(s, at),
                "struct"
                    | "enum"
                    | "trait"
                    | "fn"
                    | "mod"
                    | "macro"
                    | "type"
                    | "const"
                    | "value"
                    | "derive"
                    | "method"
                    | "field"
                    | "primitive"
                    | "name"
                    | "package"
                    | "user"
                    | "username"
                    | "union"
                    | "git"
            );
            if at - s >= 2 && !code {
                let score = self.boost(
                    s,
                    0.7,
                    &["upi", "pay", "payment", "gpay", "phonepe", "paytm"],
                );
                self.push(s, end, K::Upi, score, false);
            }
        }
        end
    }

    /// `ravi.k @example.com`, `ravi @ gmail.com`: an address with a space
    /// beside its `@` (some tools put one there because `@name` means a
    /// file to them). A plain word before `@example.com` is prose ("follow
    /// us @example.com") unless the domain only serves mailboxes.
    fn split_address(&mut self, at: usize) -> Option<usize> {
        if !self.packs.has(Packs::GLOBAL) {
            return None;
        }
        let b = self.bytes;
        let gap = |i: usize| matches!(b.get(i), Some(b' ' | b'\t'));
        let mut e = at;
        while e > 0 && at - e < 2 && gap(e - 1) {
            e -= 1;
        }
        let mut s = e;
        while s > 0
            && e - s < 64
            && (b[s - 1].is_ascii_alphanumeric() || matches!(b[s - 1], b'.' | b'_' | b'+' | b'-'))
        {
            s -= 1;
        }
        let mut d = at + 1;
        while d - at <= 2 && gap(d) {
            d += 1;
        }
        let mut end = d;
        while end < b.len() && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'-' | b'.')) {
            end += 1;
        }
        let domain = self.str(d, end).trim_end_matches(['.', '-']);
        let end = d + domain.len();
        let name = self.str(s, e);
        let lead = name.len() - name.trim_start_matches(['.', '-', '+', '_']).len();
        let (s, name) = (s + lead, &name[lead..]);
        let (_, tld) = domain.rsplit_once('.')?;
        let host_ok = domain
            .split('.')
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
        // Something else than a word: `@/path`, `@name(`.
        let after = b.get(end).copied().unwrap_or(b' ');
        if name.len() < 2 || !host_ok || matches!(after, b'/' | b'(' | b'_' | b'@') {
            return None;
        }
        let d = domain.to_ascii_lowercase();
        let first = d.split('.').next().unwrap_or("");
        let mailbox = MAILBOXES.contains(&first);
        let address =
            name.contains(['.', '_', '+', '-']) || name.bytes().any(|c| c.is_ascii_digit());
        let known = COMMON_TLDS.contains(&tld.to_ascii_lowercase().as_str());
        // `utils.ts @next.dev`: a file, a version.
        let file = name.starts_with(|c: char| c.is_ascii_digit())
            || name
                .rsplit_once('.')
                .is_some_and(|(_, x)| CODE_EXT.contains(&x));
        if !(mailbox || address && known && !file) {
            return None;
        }
        self.push(s, end, K::Email, 0.75, false);
        Some(end)
    }

    fn unicode_local(&self, start: usize) -> usize {
        let mut s = start;
        for (i, c) in self.text[..start].char_indices().rev().take(64) {
            if c.is_ascii() && !local(c as u8)
                || !c.is_ascii() && !c.is_lowercase() && !c.is_uppercase()
            {
                break;
            }
            s = i;
        }
        s
    }

    /// `ravi dot k at gmail dot com`; `hit` is where "at" or "dot" stands.
    pub(super) fn disguised(&mut self, hit: usize) {
        if !self.packs.has(Packs::GLOBAL) || self.out.last().is_some_and(|d| d.span.end > hit) {
            return;
        }
        // Read from the start of the line, at most 80 bytes back.
        let mut from = hit.saturating_sub(80);
        while !self.text.is_char_boundary(from) {
            from += 1;
        }
        let from = self.text[from..hit]
            .rfind('\n')
            .map_or(from, |i| from + i + 1);
        let mut to = (hit + 120).min(self.text.len());
        while !self.text.is_char_boundary(to) {
            to -= 1;
        }
        let window = &self.text[from..to];
        let found = DISGUISED
            .find_iter(window)
            .find(|m| from + m.start() <= hit && hit < from + m.end())
            .map(|m| (from + m.start(), from + m.end()));
        if let Some((s, e)) = found {
            self.push(s, e, K::Email, 0.8, false);
        }
    }
}
