pub const FILES: &[(&str, &str)] = &[
    (
        "10-protocol.waf",
        include_str!("../../../rules/10-protocol.waf"),
    ),
    ("20-sqli.waf", include_str!("../../../rules/20-sqli.waf")),
    ("30-xss.waf", include_str!("../../../rules/30-xss.waf")),
    (
        "40-traversal.waf",
        include_str!("../../../rules/40-traversal.waf"),
    ),
    ("50-rce.waf", include_str!("../../../rules/50-rce.waf")),
    (
        "60-reputation.waf",
        include_str!("../../../rules/60-reputation.waf"),
    ),
    (
        "70-injection.waf",
        include_str!("../../../rules/70-injection.waf"),
    ),
];

pub fn source() -> String {
    let mut out = String::with_capacity(FILES.iter().map(|(_, text)| text.len() + 1).sum());
    for (_, text) in FILES {
        out.push_str(text);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_file_is_embedded() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".waf"))
            .collect();
        on_disk.sort();
        let embedded: Vec<&str> = FILES.iter().map(|(name, _)| *name).collect();
        assert_eq!(on_disk, embedded);
    }

    #[test]
    fn the_embedded_set_compiles() {
        let program = waf_dsl::compile_str(&source()).unwrap();
        assert!(program.rules.len() > 20);
    }
}
