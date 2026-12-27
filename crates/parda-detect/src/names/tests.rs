//! What counts as a person's name, and what does not. Each line is one
//! sentence people write to an AI.

use super::NameDetector;
use crate::Detector;

fn names(text: &str) -> Vec<&str> {
    NameDetector
        .detect(text)
        .iter()
        .map(|d| &text[d.span.start..d.span.end])
        .collect()
}

#[track_caller]
fn finds(cases: &[(&str, &[&str])]) {
    for (text, want) in cases {
        assert_eq!(names(text), *want, "in {text:?}");
    }
}

#[track_caller]
fn finds_nothing(cases: &[&str]) {
    for text in cases {
        assert_eq!(names(text), Vec::<&str>::new(), "in {text:?}");
    }
}

#[test]
fn known_names_in_any_case() {
    finds(&[
        ("ask Priya about it", &["Priya"]),
        ("RAVI KUMAR has not paid", &["RAVI KUMAR"]),
        ("ravi kumar ko bol dena", &["ravi kumar"]),
        (
            "a mail to Meenakshi Sundaram-Iyer",
            &["Meenakshi Sundaram-Iyer"],
        ),
        ("best regards, Declan McKenzie", &["Declan McKenzie"]),
        ("please contact Emma McCullough.", &["Emma McCullough"]),
    ]);
}

#[test]
fn unseen_names_next_to_known_ones_or_introduced() {
    finds(&[
        ("my name is Zubinova", &["Zubinova"]),
        ("mera naam Chintamani hai", &["Chintamani"]),
        ("Dr. Rao will see you", &["Rao"]),
        ("K. Venkataraman signed it", &["K. Venkataraman"]),
        (
            "the first name Tuguldur, last name Tugsov",
            &["Tuguldur", "Tugsov"],
        ),
    ]);
}

#[test]
fn labels_plain_markdown_and_tables() {
    finds(&[
        ("Customer name: Ravi Kumar", &["Ravi Kumar"]),
        ("- **First Name:** Julia", &["Julia"]),
        ("- **Last Name:** Tate\n", &["Tate"]),
        (r#"{"first_name": "Patty"}"#, &["Patty"]),
        ("| First Name | Yevheniia |", &["Yevheniia"]),
        (
            "| Name | Employee ID |\n|---|---|\n| Surachai Boonmee | 1 |\n| Tumelo Mokoena | 2 |",
            &["Surachai Boonmee", "Tumelo Mokoena"],
        ),
        ("name,ssn\nNhu Tran,1\n", &["Nhu Tran"]),
    ]);
    finds_nothing(&[
        "| Participant Name | Date | Age |",
        "Beneficiary Name: Percentage",
        "| Name | Version |\n|---|---|\n| react-dom | 18 |\n| lodash | 4 |",
        "name: build\non: push",
    ]);
}

#[test]
fn names_that_are_words_only_where_they_are_names() {
    finds(&[
        ("Hi Grace, thanks", &["Grace"]),
        ("Dear Mark,", &["Mark"]),
        ("Grace Hopper wrote it", &["Grace Hopper"]),
        ("Madison Hicks", &["Madison Hicks"]),
    ]);
    finds_nothing(&[
        "Will it rain?",
        "mark this as done",
        "Student Loan payment",
        "Patient Record",
        "Dear Loan Officer",
        "the Summer Sale starts",
        "I had a grace period",
    ]);
}

#[test]
fn places_things_and_code_are_no_people() {
    finds_nothing(&[
        "Gandhi Road is closed",
        "San Francisco",
        "Newton's law and Bayes theorem",
        "Phase I ESA",
        "16 GB RAM",
        "the full EULA",
        "import java.util.HashMap;",
        "let ravi_count = users.len();",
        "https://example.com/priya/photos",
        "git checkout feature/ravi",
    ]);
}

#[test]
fn spans_are_whole_and_ordered() {
    let text = "Ravi, Priya और अमित शर्मा met José García López — then Ravi left.";
    let found = NameDetector.detect(text);
    let mut end = 0;
    for d in &found {
        assert!(d.span.start >= end && text.get(d.span.start..d.span.end).is_some());
        end = d.span.end;
    }
    assert!(
        names(text).contains(&"José García López"),
        "{:?}",
        names(text)
    );
}
