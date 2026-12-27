//! Reading digits of other scripts, full-width characters and text broken
//! up by invisible characters.

use parda_core::Span;

pub(super) struct Normalized {
    pub text: String,
    /// `(position in text, position in the original)` at every place where
    /// the distance between the two changes, and whether the character
    /// before it was dropped.
    steps: Vec<(usize, usize, bool)>,
    original_len: usize,
}

/// The ASCII digit written by `c`, for the scripts people type numbers in.
fn digit(c: char) -> Option<char> {
    let zero = match c {
        '٠'..='٩' => '٠',
        '۰'..='۹' => '۰',
        '०'..='९' => '०',
        '০'..='৯' => '০',
        '੦'..='੯' => '੦',
        '૦'..='૯' => '૦',
        '୦'..='୯' => '୦',
        '௦'..='௯' => '௦',
        '౦'..='౯' => '౦',
        '೦'..='೯' => '೦',
        '൦'..='൯' => '൦',
        '๐'..='๙' => '๐',
        _ => return None,
    };
    char::from_digit(c as u32 - zero as u32, 10)
}

fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}' | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// `text` with those characters replaced, or `None` when it has none.
pub(super) fn normalized(text: &str) -> Option<Normalized> {
    if text.is_ascii() {
        return None;
    }
    let special = |c: char| {
        c >= '\u{a0}'
            && (digit(c).is_some()
                || invisible(c)
                || matches!(c, '\u{ff01}'..='\u{ff5e}' | '\u{a0}' | '\u{202f}' | '\u{2007}' | '\u{2009}'
                    | '\u{2010}'..='\u{2015}' | '\u{2212}'))
    };
    if !text.chars().any(special) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut steps = vec![(0, 0, false)];
    for (i, c) in text.char_indices() {
        if !special(c) {
            out.push(c);
            continue;
        }
        if !invisible(c) {
            out.push(match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(' '),
                '\u{a0}' | '\u{202f}' | '\u{2007}' | '\u{2009}' => ' ',
                '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
                _ => digit(c).unwrap_or(' '),
            });
        }
        steps.push((out.len(), i + c.len_utf8(), invisible(c)));
    }
    Some(Normalized {
        text: out,
        steps,
        original_len: text.len(),
    })
}

impl Normalized {
    fn map(&self, at: usize) -> usize {
        let k = self.steps.partition_point(|&(n, _, _)| n <= at);
        let (n, o, _) = self.steps[k - 1];
        o + (at - n)
    }

    /// The original span of a span of `text`.
    pub(super) fn original(&self, s: Span) -> Option<Span> {
        // The end maps through its last character, so a dropped character
        // after the match stays outside.
        let last = self.text[..s.end].char_indices().next_back()?;
        let from = self.map(s.start);
        let k = self.steps.partition_point(|&(n, _, _)| n <= last.0);
        let end = match self.steps.get(k) {
            // The last character was itself replaced: the step after it says
            // where it ended.
            Some(&(n, o, false)) if n == s.end => o,
            _ => self.map(last.0) + last.1.len_utf8(),
        };
        (from < end && end <= self.original_len).then(|| Span::new(from, end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn back(text: &str, needle: &str) -> String {
        let n = normalized(text).unwrap();
        let s = n.text.find(needle).unwrap();
        let o = n.original(Span::new(s, s + needle.len())).unwrap();
        text[o.start..o.end].to_string()
    }

    #[test]
    fn maps_back_to_the_original() {
        assert_eq!(back("फोन ९८७६५४३२१० है", "9876543210"), "९८७६५४३२१०");
        assert_eq!(
            back("x９８７６５４３２１０", "9876543210"),
            "９８７６５４３２１０"
        );
        assert_eq!(
            back("no 98765\u{200b}43210 ok", "9876543210"),
            "98765\u{200b}43210"
        );
        assert_eq!(
            back("no 98765\u{a0}43210 ok", "98765 43210"),
            "98765\u{a0}43210"
        );
        assert_eq!(back("a\u{200b}12\u{200b} b", "12"), "12");
        assert!(normalized("plain é text").is_none());
        assert!(normalized("plain").is_none());
    }
}
