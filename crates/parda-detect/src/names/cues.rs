//! Words around a name that give it away.
//!
//! Every word of a text is looked up once in one table of cue flags; the
//! rules below only test bits.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::LazyLock;

use super::lexicon::Folded;
use super::{Case, Gap, Tok};

/// Titles and forms of address before a name.
pub(super) const TITLE: u32 = 1 << 0;
/// Words that are never the name itself.
pub(super) const STOP: u32 = 1 << 1;
/// Names that open a sentence as a verb or auxiliary ("Will Ravi come?").
pub(super) const VERB_NAME: u32 = 1 << 2;
/// Capitalised words after a name that make it a place, a firm or a term.
pub(super) const THING_AFTER: u32 = 1 << 3;
/// Words after a name that make it a term ("Bayes theorem", "Newton's law").
pub(super) const TERM_AFTER: u32 = 1 << 4;
/// Greetings, roles and relations before a name ("Hi …", "patient …").
pub(super) const RELATION: u32 = 1 << 5;
/// Verbs whose object is usually a person ("ask …", "call …").
pub(super) const ASKED: u32 = 1 << 6;
/// What follows a person ("… said", "… ji").
pub(super) const SAYS_AFTER: u32 = 1 << 7;
/// What may follow a person ("… needs", "… ka").
pub(super) const HAS_AFTER: u32 = 1 << 8;
/// What may stand before a person ("with …", "from …").
pub(super) const PREP_BEFORE: u32 = 1 << 9;
/// Lower-case particles inside names ("Vincent van Gogh").
pub(super) const PARTICLE: u32 = 1 << 10;
/// "name" in several languages.
pub(super) const NAME_KEY: u32 = 1 << 11;
/// What makes "… name is" a person's ("my name is").
pub(super) const WHOSE: u32 = 1 << 12;
/// What makes "… name is" a thing's ("file name is").
pub(super) const NOT_WHOSE: u32 = 1 << 13;
/// Months, some of which are names too.
pub(super) const MONTH: u32 = 1 << 14;
/// Words before a name that make it a place ("San Francisco").
pub(super) const THING_BEFORE: u32 = 1 << 15;
/// Titles used only before names ("Mr"), not also as other words ("CA").
pub(super) const SURE_TITLE: u32 = 1 << 16;
/// Hindi words that follow a person ("Sameer ko bolo", "Mahendra ji").
pub(super) const POSTPOSITION: u32 = 1 << 17;
/// Words that may end an introduction ("name is", "I am", "me llamo").
pub(super) const INTRO: u32 = 1 << 18;
/// Anything [`before`] reacts to.
pub(super) const ANY_BEFORE: u32 = TITLE | RELATION | ASKED | INTRO;

const GROUPS: &[(u32, &str)] = &[
    (
        TITLE,
        "mr mrs ms mx dr prof professor miss master shri shree sri smt shrimati kumari km \
         sushri adv advocate er ca capt captain col colonel maj lt sgt sergeant gen cpl cmdr \
         insp inspector rev reverend fr pastor pandit pt ustad maulana sardar mme mlle herr \
         frau sr sra srta senor senora signor signora doctor justice dra thiru tmt selvi mlada \
         dato datuk engr atty nurse sir dame lord lady",
    ),
    (
        STOP,
        "a an the and or of to in on at for from by with is are was were be been not no yes ok \
         okay it its this that these those there here he she they we you i me my your his her \
         their our us them him who what when where why how which if so as but all any every \
         each some please thanks thank hi hello hey dear regards sorry just very too also still \
         now then only same both sir madam maam team everyone all's folks guys friend friends \
         colleague colleagues customer client user admin support unknown null none nil \
         undefined string str true false number required optional default example test mr mrs \
         ms dr am going working looking trying new hai kya hain tha thi ka ki ke ko ne se aur \
         mein main mera meri nahi batao bata likho likh bol bolo monday tuesday wednesday \
         thursday friday saturday sunday today tomorrow tonight yesterday january february \
         march july august september october november december aadhaar pan do does did can \
         could would should being already called bhai bhaiya ji didi uncle aunty yaar let lets \
         get got api id url json sql html css http https ai",
    ),
    (
        VERB_NAME,
        "will mark may bill grant chase pat rob sue hope drew josh skip trace page price ask \
         art chance drop jot nick peg pierce rip tab ward wade scan dash guy don gene ray max \
         bob jack lance link reed rich stew tad tuck vie wing book mail post",
    ),
    (
        THING_AFTER,
        "academy act agency airlines airport algorithm apartments app arena associates ave \
         avenue award bagh bank bazaar bazar beach boulevard bridge building bus cafe camp \
         capital castle center centre chowk church circle city clinic club college colony \
         company complex consulting corp corporation council county court cup dam district \
         drive enclave engine engineering enterprises estate factory falls farm finance fort \
         foods foundation framework gali garden gardens gate ghat group hall heights highway \
         hill hills holdings hospital hotel house inc industries infotech institute island \
         islands jewellers labs laboratories lake lane layout library limited llc llp logistics \
         ltd mahal mall mandir marg market masjid medical memorial metro mills motors mount \
         mountain museum nagar net palace park partners path pharma place plaza point port \
         press prize project pur puram railway residency restaurant river road salai school \
         sector server services society software solutions square st stadium station steel \
         store stores street studio studios systems technologies technology temple terrace test \
         textiles theatre theorem tower towers trade traders transform trust university vihar \
         valley village way works puja pooja jayanti chalisa day week",
    ),
    (
        TERM_AFTER,
        "algorithm analysis coefficient conjecture constant criterion curve distribution effect \
         equation equations function functions hypothesis inequality integral kernel law laws \
         lemma matrix method model number numbers operator paradox postulate principle process \
         razor scale sequence series space syndrome test theorem theorems theory transform \
         machine",
    ),
    (
        RELATION,
        "attendees participants present panel members speakers panelists signatories hi hello hey dear hii namaste namaskar regards sincerely cheers attn cc signed hola \
         bonjour hallo ciao yours patient tenant customer client employee candidate applicant \
         nominee beneficiary cardholder passenger student witness neighbour neighbor colleague \
         husband wife son daughter brother sister mother father mom dad uncle aunt aunty nani \
         dadi nephew niece cousin friend boss manager landlord intern guest recipient sender \
         payee author spouse guardian fiance fiancee girlfriend boyfriend mama chacha bhai \
         bhaiya didi dost driver agent maid contact",
    ),
    (
        ASKED,
        "ask tell call meet ping email remind inform invite thank congratulate message text \
         contact notify greet ring told asked met called emailed texted messaged invited hired \
         fired married paid owe owes visit introduce nominate promote interviewed interview \
         whatsapp",
    ),
    (
        SAYS_AFTER,
        "said says asked asks told tells wants wanted called calls replied replies sent wrote \
         writes joined joins agreed agrees thinks thought mentioned emailed texted confirmed \
         lives lived works worked loves likes hates knows knew met married died resigned left \
         lost got bought paid owes borrowed complained requested reported signed approved \
         forgot promised suggested insisted disagreed ji bhai bhaiya didi sir madam uncle aunty \
         sahab saheb ne ko beta garu anna akka amma",
    ),
    (
        HAS_AFTER,
        "has had needs needed se ka ki ke who whose himself herself will would can should is \
         was",
    ),
    (
        PREP_BEFORE,
        "with from to for by and that whether if about let when because while copy cc give gave \
         send sent help see saw beside without behind miss love than named called like between \
         against yaar aur",
    ),
    (
        PARTICLE,
        "de da do dos das del della di du la le van von der den ter ten bin binti bint ibn al \
         el ul ur e y af av zu san st",
    ),
    (
        NAME_KEY,
        "name names naam nam nombre nome nom surname naav peru hesaru",
    ),
    (
        WHOSE,
        "my his her their your whose full first last real the mi mein il mon mother father \
         husband wife son daughter patient customer client legal maiden middle nick se meu su \
         employee friend",
    ),
    (
        NOT_WHOSE,
        "file user domain host class variable function package branch project company brand \
         product table column field model server city app",
    ),
    (
        MONTH,
        "january february march april may june july august september october november december \
         jan feb mar apr jun jul aug sep sept oct nov dec",
    ),
    (
        THING_BEFORE,
        "san santa los las fort port new saint mount mt lake rio puerto cape baton el monte isla \
         camino uttar madhya arunachal himachal",
    ),
    (
        SURE_TITLE,
        "mr mrs ms mx dr prof professor miss shri shree sri smt shrimati kumari sushri captain \
         colonel sergeant reverend pastor pandit mme mlle herr frau senor senora doctor justice",
    ),
    (
        POSTPOSITION,
        "ne ko ka ki ke ji bhai bhaiya didi sahab saheb garu",
    ),
    (
        INTRO,
        "is are was hai es ist est e naam nam llamo appelle chiamo heise heisse myself named \
         alias aka am i'm im main mai",
    ),
];

/// FNV-1a: the keys are a fixed list of short words, so no DoS-resistant
/// hash is needed.
#[derive(Default)]
pub(crate) struct Fnv(u64);

impl Hasher for Fnv {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
        }
    }
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 29)
    }
}

type Table = HashMap<&'static [u8], u32, BuildHasherDefault<Fnv>>;

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    let mut t = Table::default();
    for (bit, words) in GROUPS {
        for w in words.split_ascii_whitespace() {
            *t.entry(w.as_bytes()).or_default() |= bit;
        }
    }
    t
});

/// Longest cue word, in bytes.
const MAX_CUE: usize = 14;

/// The cue flags of a folded word.
pub(super) fn flags(folded: &[u8]) -> u32 {
    if folded.len() > MAX_CUE {
        return 0;
    }
    TABLE.get(folded).copied().unwrap_or(0)
}

pub(super) fn is_title(w: &str) -> bool {
    flags(Folded::new(w).bytes()) & TITLE != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cue {
    /// "my name is …": whatever follows is a name.
    Declares,
    /// "Dr. …", "Shri …".
    Title,
    /// "Hi …", "ask …", "patient …": a name is likely.
    Suggests,
}

/// The cue right before word `i`, if any.
pub(super) fn before(text: &str, toks: &[Tok], i: usize) -> Option<Cue> {
    let t = &toks[i];
    let p = toks.get(i.checked_sub(1)?)?;
    if p.cues & ANY_BEFORE == 0 {
        return None;
    }
    let gap = &text[p.end..t.start];
    // Only a short separator may stand between the cue and the name.
    if gap.len() > 6 {
        return None;
    }
    let near = t.gap == Gap::Space;
    let raw = &text[p.start..p.end];
    if near && p.cues & TITLE != 0 {
        // "sir please", "CA is": a title needs a capitalised name.
        let capital = p.case != Case::Lower
            || ["mr", "mrs", "ms", "dr", "prof", "smt", "shri"].contains(&raw);
        return (capital && t.case != Case::Lower).then_some(Cue::Title);
    }
    let soft = gap.trim_matches(' ');
    if p.end - p.start <= 7
        && matches!(
            soft,
            "" | ":" | "\"" | "'" | "“" | "‘" | ": \"" | "*" | "**"
        )
    {
        let f = Folded::new(raw);
        let bits = |k: usize| i.checked_sub(k).map_or(0, |j| toks[j].cues);
        let declared = match f.as_str() {
            "is" | "are" | "was" | "hai" | "es" | "ist" | "est" | "e" => {
                bits(2) & NAME_KEY != 0
                    && bits(3) & NOT_WHOSE == 0
                    && (bits(3) & WHOSE != 0 || i < 3 || toks[i - 2].gap != Gap::Space)
            }
            "naam" | "nam" => {
                i >= 2 && {
                    let q = &toks[i - 2];
                    let q = Folded::new(&text[q.start..q.end]);
                    matches!(
                        q.as_str(),
                        "mera"
                            | "mere"
                            | "meri"
                            | "uska"
                            | "iska"
                            | "unka"
                            | "inka"
                            | "apna"
                            | "tera"
                            | "hamara"
                    )
                }
            }
            "llamo" | "appelle" | "chiamo" | "heise" | "heisse" => true,
            "myself" => t.case != Case::Lower && p.gap != Gap::Space,
            _ => false,
        };
        if declared {
            return Some(Cue::Declares);
        }
    }
    if p.cues & RELATION != 0
        && (near
            || matches!(
                soft,
                "," | ":"
                    | ""
                    | "-"
                    | "–"
                    | "—"
                    | "\n"
                    | ",\n"
                    | "\n\n"
                    | ",\n\n"
                    | "\r\n"
                    | ",\r\n"
                    | "\""
                    | "("
                    | "@"
                    | ": @"
            ))
    {
        return Some(Cue::Suggests);
    }
    if !near {
        return None;
    }
    if p.cues & ASKED != 0 {
        return Some(Cue::Suggests);
    }
    // "I am Ravi", "this is Ravi", "I'm ravi", "main Ravi bol raha hoon".
    let second = |ws: &[&str]| {
        i >= 2 && {
            let q = &toks[i - 2];
            ws.iter()
                .any(|w| text[q.start..q.end].eq_ignore_ascii_case(w))
        }
    };
    let ok = match raw {
        "am" => second(&["i"]),
        "I'm" | "i'm" | "I’m" | "im" | "Im" => true,
        "named" | "alias" | "aka" => t.case == Case::Title,
        "is" => second(&["this", "it"]) && toks[i - 2].gap != Gap::Space,
        "main" | "Main" | "mai" | "Mai" => p.gap != Gap::Space,
        _ => false,
    };
    ok.then_some(Cue::Suggests)
}

/// Does what follows word `i` say a person does something? ("Grace said")
pub(super) fn strong_after(toks: &[Tok], i: usize) -> bool {
    toks.get(i + 1)
        .is_some_and(|n| n.gap == Gap::Space && n.case == Case::Lower && n.cues & SAYS_AFTER != 0)
}

/// Is the capitalised candidate `a..=b` used like a person in its sentence?
pub(super) fn person_context(text: &str, toks: &[Tok], a: usize, b: usize) -> bool {
    if strong_after(toks, b) || before(text, toks, a).is_some() {
        return true;
    }
    let t = &toks[a];
    if t.gap != Gap::Sentence
        && toks.get(b + 1).is_some_and(|n| {
            n.gap == Gap::Space && n.case == Case::Lower && n.cues & HAS_AFTER != 0
        })
    {
        return true;
    }
    t.gap == Gap::Space
        && a > 0
        && toks[a - 1].case == Case::Lower
        && toks[a - 1].cues & PREP_BEFORE != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cue_word_is_reachable() {
        for (bit, words) in GROUPS {
            for w in words.split_ascii_whitespace() {
                assert!(w.len() <= MAX_CUE, "{w}");
                assert!(
                    flags(Folded::new(w).bytes()) & bit != 0,
                    "{w} is not folded"
                );
            }
        }
        assert_eq!(flags(b"zebra"), 0);
    }
}
