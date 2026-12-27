//! Values as documents hold them: in sentences, lists, records and tables.

use parda_core::EntityKind as K;
use parda_detect::{Detector, RuleDetector};

fn found(text: &str) -> Vec<(K, String)> {
    let packs: Vec<String> = ["global", "india", "us_uk", "secrets", "world"]
        .map(String::from)
        .into();
    let mut v: Vec<(K, String)> = RuleDetector::new(&packs, false)
        .detect(text)
        .into_iter()
        .map(|d| (d.kind, text[d.span.start..d.span.end].to_string()))
        .collect();
    v.dedup();
    v
}

#[track_caller]
fn has(text: &str, kind: K, values: &[&str]) {
    let f = found(text);
    for v in values {
        assert!(
            f.iter().any(|(k, x)| *k == kind && x == v),
            "{v:?} as {kind:?} in {text:?}: {f:?}"
        );
    }
}

#[track_caller]
fn clean(texts: &[&str]) {
    for t in texts {
        assert_eq!(found(t), [], "in {t:?}");
    }
}

#[test]
fn values_said_in_a_sentence() {
    has(
        "The account number is Z98372651.",
        K::BankAccount,
        &["Z98372651"],
    );
    has("charged with a CVV of 742", K::Secret, &["742"]);
    has("The CVV for the account is 731", K::Secret, &["731"]);
    has("Kamogelo's PIN is 304580", K::Secret, &["304580"]);
    has(
        "Your SSN for record keeping is 521-44-9921",
        K::UsSsn,
        &["521-44-9921"],
    );
    has(
        "His health plan beneficiary number is 2BK7-PR8-FK15",
        K::HealthId,
        &["2BK7-PR8-FK15"],
    );
    has(
        "Medical Record Number: 1987-36-712",
        K::HealthId,
        &["1987-36-712"],
    );
    has("Customer ID: ID-102-Y", K::PersonalId, &["ID-102-Y"]);
}

#[test]
fn every_value_of_a_list() {
    has(
        "Routing numbers 267448103 and 238181068, 505714934",
        K::BankAccount,
        &["267448103", "238181068", "505714934"],
    );
    has(
        "Employee IDs B9448952, W2312090 and J9230584",
        K::PersonalId,
        &["B9448952", "W2312090", "J9230584"],
    );
    has(
        "SSNs: 521-44-9921, 521-44-9922",
        K::UsSsn,
        &["521-44-9921", "521-44-9922"],
    );
}

#[test]
fn numbers_that_say_what_they_are() {
    has("by EMP545356 today", K::PersonalId, &["EMP545356"]);
    has(
        "transfer to ACCT-7081325858",
        K::BankAccount,
        &["ACCT-7081325858"],
    );
    has("admit MRN-726966", K::HealthId, &["MRN-726966"]);
    has(
        "Route XPMRZ9899HEPCULLS to bay 4",
        K::IndianVehicleReg,
        &["XPMRZ9899HEPCULLS"],
    );
    has(
        "with license plate AB 587 CM.",
        K::IndianVehicleReg,
        &["AB 587 CM"],
    );
    clean(&[
        "see RFC-2119",
        "error E0308 in CVE-2024-3094",
        "ISO-8601",
        "SHA256 and UTF-16",
    ]);
}

#[test]
fn siblings_of_a_labelled_value() {
    has(
        "Medical record number: Q7203000. Later Q9544066 was admitted.",
        K::HealthId,
        &["Q7203000", "Q9544066"],
    );
}

#[test]
fn user_names_made_of_names() {
    has("created by emma_1941", K::Username, &["emma_1941"]);
    has("approved by diana.poole", K::Username, &["diana.poole"]);
    has("The user name is jkreis.", K::Username, &["jkreis"]);
    clean(&[
        "open emma_1941.jpg",
        "ubuntu22 and python39",
        "import os.path",
    ]);
}

#[test]
fn addresses_with_any_street_word() {
    for a in [
        "95 Sanchez Copse",
        "72 Jones drive",
        "46925 Mills Brook",
        "0 Steven shores",
    ] {
        has(&format!("deliver it to {a} please"), K::Address, &[a]);
    }
    clean(&["the 3 main fields", "5 Google drive links"]);
}

#[test]
fn split_and_mistyped_values() {
    has(
        "mail ravi.k @example.com",
        K::Email,
        &["ravi.k @example.com"],
    );
    has("mail ravi @gmail.com", K::Email, &["ravi @gmail.com"]);
    has(
        "paid with 4532 1897 6543 2911",
        K::CreditCard,
        &["4532 1897 6543 2911"],
    );
    has(
        "call 001-527-349-9987x13943",
        K::Phone,
        &["001-527-349-9987x13943"],
    );
    clean(&["follow us @example.com", "utils.ts @next.dev"]);
}

#[test]
fn tables() {
    let t = "| Employee ID | Password | Phone | SSN |\n|---|---|---|---|\n\
             | 23-38217 | K9$gH2mZpW5 | 98765 43210 | 521-44-9921 |\n";
    has(t, K::PersonalId, &["23-38217"]);
    has(t, K::Secret, &["K9$gH2mZpW5"]);
    has(t, K::UsSsn, &["521-44-9921"]);
    has("user_name;pin\nzork;4821\n", K::Username, &["zork"]);
    has("user_name;pin\nzork;4821\n", K::Secret, &["4821"]);
    clean(&["| Pass | Brakes | Wheels |\n|---|---|---|\n| Yes | ok | fine |"]);
    clean(&["Forgot Password: Use the link below"]);
}
