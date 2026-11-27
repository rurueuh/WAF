use bumpalo::Bump;
use waf_parsers::decode::{html_entity_decode, percent_decode};
use waf_parsers::values::{json_unescape, json_values};

fn valid(b: &[u8]) -> bool {
    std::str::from_utf8(b).is_ok()
}

#[test]
fn lone_surrogates_become_replacement_characters() {
    let bump = Bump::new();
    for (out, want) in [
        (percent_decode(b"a%uD800b", &bump), "a\u{FFFD}b"),
        (html_entity_decode(b"a&#xD800;b", &bump), "a\u{FFFD}b"),
        (html_entity_decode(b"a&#55296;b", &bump), "a\u{FFFD}b"),
        (json_unescape(br#"{"k":"a\ud800b"}"#, &bump), "a\u{FFFD}b"),
        (json_values(br#"{"k":"a\udc00b"}"#, &bump), "a\u{FFFD}b"),
    ] {
        assert!(valid(out), "{out:?}");
        assert!(
            std::str::from_utf8(out).unwrap().contains(want),
            "{:?}",
            String::from_utf8_lossy(out)
        );
    }
}

#[test]
fn real_characters_are_unchanged() {
    let bump = Bump::new();
    assert_eq!(percent_decode(b"%u00e9", &bump), "\u{e9}".as_bytes());
    assert_eq!(
        html_entity_decode(b"&#x1F600;", &bump),
        "\u{1F600}".as_bytes()
    );
    assert_eq!(
        json_values(
            &[&br#"{"k":""#[..], &[92], b"ud83d", &[92], b"ude00\"}"].concat(),
            &bump
        ),
        "\u{1F600}".as_bytes()
    );
    assert_eq!(html_entity_decode(b"&lt;x&gt;", &bump), b"<x>");
}
