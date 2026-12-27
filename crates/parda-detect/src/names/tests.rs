use super::*;

#[test]
fn dbg_flags() {
    for w in [
        "Sameer", "seo", "yeon", "Park", "Toy", "Story", "Add", "sinhala", "ayush", "yash",
    ] {
        println!(
            "{w} {:06b} {}",
            lookup(Folded::new(w).bytes()),
            shape_score(Folded::new(w).bytes())
        );
    }
    let t = "bhai kal Sameer ka birthday hai. Pooja cake";
    println!(
        "{:?}",
        tokenize(t)
            .iter()
            .map(|x| (&t[x.start..x.end], x.flags, x.code, x.gap))
            .collect::<Vec<_>>()
    );
}
