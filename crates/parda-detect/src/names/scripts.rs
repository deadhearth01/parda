//! Names in scripts without letter case or word breaks.

use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use parda_core::{Detection, Span};
use regex::Regex;

use super::lexicon::{AMBIG, FIRST, NAME};
use super::{Case, Gap, Tok, person};

/// Words before a name (titles, "name is").
const BEFORE: &[&str] = &[
    "श्री",
    "श्रीमती",
    "डॉ",
    "डॉक्टर",
    "सुश्री",
    "कुमारी",
    "प्रो",
    "नाम",
    "नाव",
    "मैं",
    "प्रिय",
    "नमस्ते",
    "மருத்துவர்",
    "திரு",
    "திருமதி",
    "பெயர்",
    "పేరు",
    "శ్రీ",
    "শ্রী",
    "শ্রীমতী",
    "ডঃ",
    "নাম",
    "શ્રી",
    "નામ",
    "السيد",
    "السيدة",
    "الدكتور",
    "اسمي",
    "نام",
    "آقای",
    "خانم",
    "מר",
    "גברת",
    "שמי",
];

/// Words right after a name (Hindi postpositions and honorifics …).
const AFTER: &[&str] = &[
    "ने",
    "को",
    "से",
    "जी",
    "का",
    "की",
    "के",
    "भाई",
    "साहब",
    "सर",
    "मैडम",
    "दीदी",
    "और",
    "है",
    "ला",
    "नी",
    "ચે",
    "નો",
    "ની",
    "ને",
    "బాబు",
    "గారు",
    "গারু",
    "কে",
    "র",
    "দা",
    "দি",
];

/// Chinese, Japanese and Korean have no word breaks: only names that are
/// introduced, or carry an honorific, are found.
static CJK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)
        (?: 我叫 | 我是 | 名字叫 | 名字是 | 名叫 | 姓名\s?[:：]\s? | 联系人\s?[:：]\s? | 收件人\s?[:：]\s? | 患者\s?[:：]\s? )
            (?P<a>[\u{4e00}-\u{9fff}]{2,3})
        | (?P<b>[王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤張劉陳楊黃趙吳馬鄭謝許韓馮鄧葉蘇盧鍾譚陸賈]
            [\u{4e00}-\u{9fff}]{1,2}?)(?:先生|女士|小姐|老师|老師|经理|医生)
        | (?:名前は|名前[:：]\s?|氏名[:：]\s?|私は)(?P<c>[\u{4e00}-\u{9fff}\u{3040}-\u{30ff}ー]{2,8}?)(?:です|と申します|といいます|$|\n|、|。)
        | (?P<d>[\u{4e00}-\u{9fff}]{2,4}|[\u{30a0}-\u{30ff}ー]{2,8})(?:さん|様|氏|くん|ちゃん)
        | (?:제\s?이름은|이름은|이름\s?[:：]|성함은|저는)\s?(?P<e>[\u{ac00}-\u{d7af}]{2,4}?)(?:입니다|이에요|예요|이고|라고|\s|$|,|\.)
        | (?P<f>[김이박최정강조윤장임한오서신권황안송류전홍고문양손배백허유남심노하곽성차주우구민진지엄채원천방공][\u{ac00}-\u{d7af}]{2})\s?(?:씨|님|선생님|대리|과장|부장)
        ",
    )
    .expect("built-in CJK regex")
});

static CJK_ANY: LazyLock<AhoCorasick> = LazyLock::new(|| {
    AhoCorasick::new([
        "我叫",
        "我是",
        "名字",
        "名叫",
        "姓名",
        "联系人",
        "收件人",
        "患者",
        "先生",
        "女士",
        "小姐",
        "老师",
        "老師",
        "经理",
        "医生",
        "名前",
        "氏名",
        "私は",
        "さん",
        "様",
        "氏",
        "くん",
        "ちゃん",
        "이름",
        "성함",
        "저는",
        "씨",
        "님",
        "대리",
        "과장",
        "부장",
    ])
    .expect("CJK automaton")
});

pub(super) fn detect(text: &str, toks: &[Tok], out: &mut Vec<Detection>) {
    if text.is_ascii() {
        return;
    }
    if CJK_ANY.is_match(text) {
        for c in CJK.captures_iter(text) {
            if let Some(m) = c.iter().skip(1).flatten().next() {
                out.push(person(Span::new(m.start(), m.end()), 0.8));
            }
        }
    }
    let word = |i: usize| &text[toks[i].start..toks[i].end];
    let name = |i: usize| {
        let t: &Tok = &toks[i];
        t.case == Case::Unicase && !t.code && t.flags & NAME != 0 && t.flags & AMBIG == 0
    };
    let mut i = 0;
    while i < toks.len() {
        if toks[i].case != Case::Unicase {
            i += 1;
            continue;
        }
        let introduced = i > 0
            && toks[i].gap != Gap::Sentence
            && toks[i - 1].case == Case::Unicase
            && BEFORE.contains(&word(i - 1));
        // "मेरा नाम X Y है": whatever X is.
        let declared = introduced
            && matches!(
                word(i - 1),
                "नाम"
                    | "नाव"
                    | "பெயர்"
                    | "పేరు"
                    | "নাম"
                    | "નામ"
                    | "اسمي"
                    | "نام"
                    | "שמי"
            )
            && !AFTER.contains(&word(i));
        if !name(i) && !declared {
            i += 1;
            continue;
        }
        let mut e = i;
        while e + 1 < toks.len()
            && toks[e + 1].gap == Gap::Space
            && toks[e + 1].case == Case::Unicase
            && (name(e + 1) || declared && e == i && toks[e + 1].flags == 0)
            && !AFTER.contains(&word(e + 1))
        {
            e += 1;
        }
        let followed = toks
            .get(e + 1)
            .is_some_and(|t| t.gap == Gap::Space && AFTER.contains(&word(e + 1)));
        if e > i || introduced || (followed && toks[i].flags & FIRST != 0) {
            out.push(person(
                Span::new(toks[i].start, toks[e].end),
                if e > i { 0.85 } else { 0.7 },
            ));
        }
        i = e + 1;
    }
}
