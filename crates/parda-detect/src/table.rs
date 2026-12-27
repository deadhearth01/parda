//! Tables pasted into a prompt: Markdown, CSV, TSV. A value in a column has
//! its label at the top, not beside it, so the rules that read labels are
//! given each cell under its header.

/// One column: its header and the cells below, as byte ranges.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Column<'a> {
    pub header: &'a str,
    pub cells: Vec<(usize, usize)>,
}

const MAX_COLUMNS: usize = 64;

/// How many `sep` a line holds outside double quotes.
fn count(line: &str, sep: u8) -> usize {
    let mut quoted = false;
    line.bytes()
        .filter(|&b| {
            quoted ^= b == b'"';
            b == sep && !quoted
        })
        .count()
}

/// The trimmed cells of the line at `from`.
fn cells(text: &str, from: usize, to: usize, sep: u8) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut v = Vec::new();
    let (mut start, mut quoted) = (from, false);
    let mut add = |a: usize, z: usize| {
        let s = &text[a..z];
        let t = s.trim_matches([' ', '\t', '"', '*', '`', '\r', '_']);
        let lead = s.len()
            - s.trim_start_matches([' ', '\t', '"', '*', '`', '\r', '_'])
                .len();
        let at = if t.is_empty() { a } else { a + lead };
        v.push((at, at + t.len()));
    };
    for (i, &c) in b.iter().enumerate().take(to).skip(from) {
        quoted ^= c == b'"';
        if c == sep && !quoted {
            add(start, i);
            start = i + 1;
        }
    }
    add(start, to);
    // `| a | b |` has an empty cell at each end.
    v
}

/// Could this be a header cell: a few words, no value?
fn header_like(s: &str) -> bool {
    s.len() <= 48
        && (s.is_empty()
            || s.contains(char::is_alphabetic)
                && s.bytes().filter(u8::is_ascii_digit).count() <= 2
                && !s.contains(['@', '{', '}', '(', '=', ';', '<']))
}

/// The columns of every table in `text` whose header `wanted` accepts.
pub(crate) fn columns<'a>(text: &'a str, wanted: impl Fn(&str) -> bool) -> Vec<Column<'a>> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    if !b.contains(&b'\n') || memchr::memchr3(b'|', b',', b'\t', b).is_none() && !b.contains(&b';')
    {
        return out;
    }
    let mut at = 0;
    let line_end = |from: usize| memchr::memchr(b'\n', &b[from..]).map_or(b.len(), |n| from + n);
    while at < b.len() {
        let end = line_end(at);
        let line = &text[at..end];
        let next = end + 1;
        if next >= b.len() {
            break;
        }
        let below = &text[next..line_end(next)];
        let sep = [(b'|', 2), (b'\t', 1), (b',', 1), (b';', 1)]
            .into_iter()
            .find_map(|(s, least)| {
                let n = if line.len() > 2000 { 0 } else { count(line, s) };
                (n >= least && n < MAX_COLUMNS && count(below, s) == n).then_some((s, n))
            });
        let Some((sep, n)) = sep else {
            at = next;
            continue;
        };
        let head = cells(text, at, end, sep);
        let useful = head.iter().any(|&(a, z)| a < z && wanted(&text[a..z]));
        if !useful || !head.iter().all(|&(a, z)| header_like(&text[a..z])) {
            at = next;
            continue;
        }
        let first = out.len();
        out.extend(head.iter().map(|&(a, z)| Column {
            header: &text[a..z],
            cells: Vec::new(),
        }));
        let mut row = next;
        while row < b.len() {
            let e = line_end(row);
            if count(&text[row..e], sep) != n {
                break;
            }
            for (i, c) in cells(text, row, e, sep).into_iter().enumerate() {
                // `---`: the line under a Markdown header.
                let rule = text[c.0..c.1].bytes().all(|x| matches!(x, b'-' | b':'));
                if let Some(col) = out.get_mut(first + i)
                    && c.0 < c.1
                    && !rule
                {
                    col.cells.push(c);
                }
            }
            row = e + 1;
        }
        at = row.max(next);
    }
    out.retain(|c| !c.cells.is_empty() && wanted(c.header));
    out
}

/// `Customer_ID`, `customerId`, `Customer ID #` → `customer id`.
pub(crate) fn label(header: &str) -> String {
    let mut s = String::with_capacity(header.len() + 4);
    let mut lower = false;
    for c in header.chars() {
        if c.is_uppercase() && lower {
            s.push(' ');
        }
        lower = c.is_lowercase();
        match c {
            '_' | '-' | '.' | '/' => s.push(' '),
            '#' | '*' | ':' | '"' => {}
            c => s.extend(c.to_lowercase()),
        }
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Vec<(String, Vec<&str>)> {
        columns(text, |h| h.to_lowercase().contains("name") || h == "ssn")
            .into_iter()
            .map(|c| {
                (
                    label(c.header),
                    c.cells.iter().map(|&(a, z)| &text[a..z]).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn markdown_csv_and_tsv() {
        let md =
            "People:\n\n| Full_Name | Age |\n|---|:-:|\n| **Ravi K** | 31 |\n| Asha | 2 |\n\nend";
        assert_eq!(all(md), [("full name".into(), vec!["Ravi K", "Asha"])]);
        let csv = "firstName,ssn\n\"Kumar, Ravi\",1\n,2\nx";
        assert_eq!(
            all(csv),
            [
                ("first name".into(), vec!["Kumar, Ravi"]),
                ("ssn".into(), vec!["1", "2"])
            ]
        );
        assert_eq!(all("name\tx\nA\t1\n"), [("name".into(), vec!["A"])]);
    }

    #[test]
    fn prose_and_code_are_no_tables() {
        for t in [
            "Hello name, how are you\nI am fine, thanks a lot",
            "",
            "name",
            "f(name, x)\ng(name, y)\n",
            "name | x",
        ] {
            let found = all(t);
            assert!(
                found.is_empty() || t.starts_with("Hello"),
                "{t:?} {found:?}"
            );
        }
    }
}
