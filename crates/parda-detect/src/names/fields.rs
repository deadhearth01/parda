//! Names in labelled fields: `Customer name: …`, `"first_name": "…"`,
//! `पूरा नाम: …`.

use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use parda_core::{Detection, Span};

use super::lexicon::{AMBIG, Folded, NAME, OTHER, WORD, lookup, shape_score};
use super::{cues, is_apostrophe, is_mark, person};

/// Label words. A label may continue to the left ("customer name").
const LABELS: &[&str] = &[
    "name",
    "naam",
    "nombre",
    "nom",
    "nome",
    "surname",
    "holder",
    "nominee",
    "patient",
    "attn",
    "s/o",
    "d/o",
    "w/o",
    "c/o",
    "नाम",
    "नाव",
    "பெயர்",
    "పేరు",
    "ಹೆಸರು",
    "പേര്",
    "নাম",
    "નામ",
    "ਨਾਮ",
    "نام",
    "الاسم",
    "имя",
    "Имя",
    "ИМЯ",
    "фио",
    "ФИО",
];

static AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(LABELS)
        .expect("label automaton")
});

/// Words before `name` that make it a person's.
const PERSON_LABEL: &[&str] = &[
    "full",
    "first",
    "last",
    "middle",
    "given",
    "family",
    "sur",
    "maiden",
    "legal",
    "nick",
    "preferred",
    "customer",
    "client",
    "patient",
    "employee",
    "student",
    "candidate",
    "applicant",
    "tenant",
    "guest",
    "passenger",
    "beneficiary",
    "recipient",
    "sender",
    "driver",
    "holder",
    "cardholder",
    "insured",
    "payee",
    "payer",
    "father",
    "mother",
    "husband",
    "wife",
    "spouse",
    "guardian",
    "parent",
    "son",
    "daughter",
    "witness",
    "manager",
    "buyer",
    "seller",
    "landlord",
    "subscriber",
    "borrower",
    "billing",
    "shipping",
    "signatory",
    "person",
    "nominee",
    "your",
    "teacher",
    "doctor",
    "f",
    "l",
    "respondent",
    "complainant",
    "accused",
    "deceased",
    "member",
];

pub(super) fn detect(text: &str, out: &mut Vec<Detection>) {
    let mut done = 0;
    for m in AC.find_iter(text) {
        if m.start() < done {
            continue;
        }
        let Some(value_at) =
            after_separator(text, m.end()).or_else(|| said_name(text, m.start(), m.end()))
        else {
            continue;
        };
        let word = &text[m.start()..m.end()];
        let ascii = word.is_ascii();
        let before = &text[..m.start()];
        let glued = before
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric());
        // `firstName`, `customerName` continue a label; `rename`, `filename`
        // and `username` are other words.
        let camel = glued && ascii && word.starts_with('N');
        if glued && !camel && !(ascii && ends_with_label(before)) {
            continue;
        }
        let whole = !ascii
            || matches!(
                word.to_ascii_lowercase().as_str(),
                "naam" | "surname" | "holder" | "s/o" | "d/o" | "w/o" | "c/o"
            );
        let bare = !(whole || previous_is_person(before));
        // In `| Patient Name | Date |` the next cell is a header as well.
        let cell = text[m.end()..value_at].contains('|');
        if bare && camel {
            continue;
        }
        let value = value_run(text, value_at);
        // "Beneficiary Name: Percentage:", "| Patient Name | Age | Sex |":
        // the next label.
        if !value.contains(' ') && {
            let f = lookup(Folded::new(value).bytes());
            f & NAME == 0 && f & (WORD | OTHER) != 0
        } {
            continue;
        }
        let quoted = text[..value_at].ends_with(['"', '\'', '“']);
        let new_word = || {
            let f = Folded::new(value);
            !bare
                && !value.contains(' ')
                && value.chars().count() >= 4
                && value.starts_with(char::is_uppercase)
                && value.chars().skip(1).all(char::is_lowercase)
                && lookup(f.bytes()) == 0
        };
        let length =
            if cell && !value.contains(' ') && lookup(Folded::new(value).bytes()) & WORD != 0 {
                None
            } else if cell {
                name_length(value, true, false).or_else(|| new_word().then_some(value.len()))
            } else {
                name_length(value, bare, quoted)
            };
        if let Some(len) = length {
            let span = Span::new(value_at, value_at + len);
            // `name=ravi_1`, `name: foo/bar`: not a plain word.
            let tail = text[span.end..].chars().next();
            if tail
                .is_some_and(|c| matches!(c, '_' | '/' | '(' | '@' | '\\' | '=') || c.is_numeric())
            {
                continue;
            }
            done = span.end;
            out.push(person(span, 0.95));
        }
    }
}

/// "the first name Tuguldur, last name Tugs": nothing but a space between.
fn said_name(text: &str, start: usize, end: usize) -> Option<usize> {
    let r = text[end..].strip_prefix(' ')?;
    let which = last_word(&text[..start]);
    let ok = [
        "first", "last", "full", "middle", "given", "family", "maiden",
    ]
    .iter()
    .any(|w| w.eq_ignore_ascii_case(which));
    let w = &r[..r.find(|c: char| !c.is_alphabetic()).unwrap_or(r.len())];
    let flags = lookup(Folded::new(w).bytes());
    let heading = text[..start].ends_with(' ') && text[start..].starts_with('N');
    (ok && !heading && w.len() >= 3 && w.starts_with(char::is_uppercase))
        .then_some(())
        .filter(|()| flags & (WORD | OTHER) == 0 || flags & NAME != 0 && flags & WORD == 0)
        .map(|()| end + 1)
}

/// Column headers over people's names.
fn person_header(h: &str) -> Option<bool> {
    let h = crate::table::label(h);
    if matches!(h.as_str(), "name" | "names" | "naam" | "नाम") {
        return Some(true);
    }
    let (rest, last) = h.rsplit_once(' ').unwrap_or(("", &h));
    let people = [
        "employee",
        "customer",
        "patient",
        "student",
        "contact",
        "client",
        "manager",
        "tenant",
        "guest",
        "member",
        "applicant",
        "candidate",
        "attendee",
        "surname",
        "assignee",
        "teacher",
        "doctor",
        "nominee",
        "passenger",
        "participant",
        "reviewer",
        "technician",
        "instructor",
        "supervisor",
        "lastname",
        "firstname",
        "fullname",
    ];
    let named = matches!(last, "name" | "names" | "naam")
        && is_person_label(rest.rsplit(' ').next().unwrap_or(""));
    (named || rest.is_empty() && people.contains(&last.trim_end_matches('s'))).then_some(false)
}

/// The name cells of pasted tables.
pub(super) fn tables(text: &str, out: &mut Vec<Detection>) {
    for col in crate::table::columns(text, |h| person_header(h).is_some()) {
        let bare = person_header(col.header).unwrap_or(true);
        for (a, z) in col.cells {
            let value = value_run(text, a);
            // The whole cell is a name, or it is something else.
            if a + value.len() != z && !text[a..z].contains(',') || value.len() > 60 {
                continue;
            }
            let value = &text[a..z.min(a + value.len())];
            if let Some(n) = name_length(value, bare, false)
                && n == value.len()
                && !lone_word(value)
            {
                out.push(person(Span::new(a, a + n), 0.9));
            }
        }
    }
}

/// `Active`, `N/A`, `TBD`: a cell with one ordinary word or an acronym.
fn lone_word(v: &str) -> bool {
    !v.contains(' ') && {
        let f = lookup(Folded::new(v).bytes());
        f & NAME == 0
            && (f & (WORD | OTHER) != 0 || v.len() <= 4 && !v.contains(char::is_lowercase))
    }
}

/// Position of the value when `at` (the end of a label) is followed by a
/// separator: `: `, ` = `, `": "`, `** - `, ` is ` …
fn after_separator(text: &str, at: usize) -> Option<usize> {
    let mut rest = text[at..].trim_start_matches(['"', '\'', '”', '*', '_', '`', ')']);
    if rest.len() + 3 < text.len() - at {
        return None;
    }
    let spaces = |s: &str| s.len() - s.trim_start_matches([' ', '\t', '\u{a0}']).len();
    let n = spaces(rest);
    // `| First Name      | Julia |`
    if let Some(r) = rest[n..].strip_prefix('|') {
        let r = r.trim_start_matches([' ', '\t', '"', '*', '`']);
        return (!r.starts_with(['\n', '\r', '|'])).then(|| text.len() - r.len());
    }
    if n > 4 {
        return None;
    }
    rest = &rest[n..];
    let sep = if let Some(r) = rest.strip_prefix("::") {
        // `Name::new` is code.
        r.strip_prefix(' ')?
    } else if let Some(r) = rest.strip_prefix(":=") {
        r
    } else if let Some(r) = rest.strip_prefix(['：', ':']) {
        r
    } else if let Some(r) = rest.strip_prefix('=') {
        if r.starts_with(['=', '>']) {
            return None;
        }
        r
    } else if n > 0 {
        ["- ", "– ", "— ", "is ", "hai ", "है "]
            .iter()
            .find_map(|p| rest.strip_prefix(p))?
    } else {
        return None;
    };
    // Quotes, and the end of `**First Name:** Julia`.
    let sep = sep.trim_start_matches([' ', '\t', '\u{a0}', '"', '\'', '“', '*', '`', '_']);
    Some(text.len() - sep.len())
}

/// The words after a separator, up to six, on one line.
fn value_run(text: &str, at: usize) -> &str {
    let mut words = 1;
    let mut end = at;
    let mut last_space = true;
    for (i, c) in text[at..].char_indices() {
        let ok = c.is_alphabetic()
            || is_mark(c)
            || (is_apostrophe(c) || c == '.' || c == '-') && !last_space;
        if ok {
            last_space = false;
        } else if (c == ' ' || c == '\u{a0}') && !last_space && words < 6 {
            last_space = true;
            words += 1;
        } else {
            break;
        }
        end = at + i + c.len_utf8();
    }
    text[at..end].trim_end()
}

/// The word right before a label, folded: `Customer ` in `Customer name`,
/// `first` in `first_name` and `firstName`.
fn last_word(before: &str) -> &str {
    let t = before.trim_end_matches([' ', '_', '-', '\'', '’']);
    if before.len() - t.len() > 4 {
        return "";
    }
    let cut = t
        .char_indices()
        .rev()
        .take(24)
        .take_while(|(_, c)| c.is_alphabetic())
        .last()
        .map_or(t.len(), |(i, _)| i);
    let mut w = &t[cut..];
    // `customerFirst` → `First`
    if let Some((i, _)) = w.char_indices().rev().find(|(_, c)| c.is_uppercase())
        && i > 0
        && !w.chars().all(char::is_uppercase)
    {
        w = &w[i..];
    }
    w
}

fn is_person_label(w: &str) -> bool {
    !w.is_empty()
        && PERSON_LABEL.iter().any(|l| {
            l.eq_ignore_ascii_case(w)
                || (w.len() == l.len() + 1
                    && w.as_bytes()[l.len()].eq_ignore_ascii_case(&b's')
                    && l.eq_ignore_ascii_case(&w[..l.len()]))
        })
}

/// `lastname`, `fullname`, `cardholder`: a label word glued to the left.
fn ends_with_label(before: &str) -> bool {
    is_person_label(last_word(before)) || last_word(before).eq_ignore_ascii_case("card")
}

fn previous_is_person(before: &str) -> bool {
    let w = last_word(before);
    if is_person_label(w) {
        return true;
    }
    // "father's name": the `s` is a word of its own.
    w.eq_ignore_ascii_case("s") && {
        let t = before.trim_end_matches([' ', '_', '-']);
        t.char_indices()
            .next_back()
            .is_some_and(|(i, _)| is_person_label(last_word(&t[..i])))
    }
}

/// How much of `value` is the name, in bytes.
fn name_length(value: &str, bare: bool, quoted: bool) -> Option<usize> {
    let mut end = 0;
    let mut pos = 0;
    let (mut named, mut plain, mut words, mut capitals, mut unseen) = (0, 0, 0, 0, 0);
    for w in value.split_inclusive([' ', '\u{a0}']) {
        let raw = w.trim_end_matches([' ', '\u{a0}']);
        let word = raw.trim_end_matches(['.', '-', '\'', '’']);
        let at = pos;
        pos += w.len();
        let f = Folded::new(word);
        let flags = lookup(f.bytes());
        let cue = cues::flags(f.bytes());
        if cue & cues::TITLE != 0 && words == 0 {
            continue;
        }
        let letters = word.chars().count();
        let capital = word.starts_with(char::is_uppercase) || !word.is_ascii();
        let name = flags & NAME != 0 && flags & AMBIG == 0;
        let stop = cue & cues::STOP != 0;
        let ordinary = stop || (flags & (WORD | OTHER) != 0 && flags & NAME == 0);
        // The value ends where ordinary words begin.
        if ordinary && !(capital && !bare && !stop && flags & OTHER == 0) {
            if words == 0 {
                return None;
            }
            break;
        }
        if words > 0 && !capital && !name && letters > 3 && capitals > 0 {
            break;
        }
        if word.contains('.') && letters > 4 {
            // `foo.bar`: a module, a host.
            return None;
        }
        words += 1;
        capitals += usize::from(capital);
        unseen += usize::from(flags == 0 && capital && letters >= 3);
        if name || (flags & NAME != 0 && capital) {
            named += 1;
        } else if letters > 1 && word.is_ascii() && shape_score(f.bytes()) < 0.0 {
            plain += 1;
        }
        end = at + word.len();
        if raw.ends_with('.') && letters > 2 {
            break;
        }
    }
    if words == 0 {
        return None;
    }
    let ok = if bare {
        // `name: build`, `"name": "react-dom"` are everywhere.
        named > 0 && plain == 0 && (capitals > 0 || named == words)
            || words >= 2 && named + unseen == words && capitals == words
    } else {
        capitals > 0 || named > 0 || quoted && plain == 0
    };
    ok.then_some(end)
}
